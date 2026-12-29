#!/usr/bin/env python3
"""Observe protected hosted delivery and verify the exact public release bytes."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import platform
import re
import secrets
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts" / "ci"))
from scripts.ci import public_hygiene
from scripts.ci import repository_preflight
from scripts.release import promote

REQUIRED_JOBS = {"required-ci", "safety", "gameplay", "desktop", "package", "performance",
                 "attestation"}
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
HEX_RE = re.compile(r"^[0-9a-f]{64}$")
V02_REQUIREMENTS = ("EVID-03", "COMP-02", "PERF-03", "REL-04", "DOC-02")
V02_PACKET_SCHEMA = "genewhip.v02-publisher-packet.v1"
V02_PREPUBLICATION_SCOPE = "publisher-readiness"
V03_RELEASE_VERSIONS = ("0.3.0", "0.3.1")
V04_RELEASE_VERSION = "0.4.0"
V05_RELEASE_VERSION = "0.5.0"
V06_RELEASE_VERSION = "0.6.0"
V07_RELEASE_VERSION = "0.7.0"
V08_RELEASE_VERSION = "0.8.0"
V09_RELEASE_VERSION = "0.9.0"
V091_RELEASE_VERSION = "0.9.1"
V12_RELEASE_VERSION = promote.V12_SPEC.version
# The per-release limit names exist only to make each bound explicit. Every
# combined release shares one value triple; they are not per-release fields.
MAX_DELIVERY_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_DELIVERY_JSON_BYTES = 1024 * 1024
MAX_DELIVERY_SIDECAR_BYTES = 256
MAX_V04_ARCHIVE_BYTES = MAX_DELIVERY_ARCHIVE_BYTES
MAX_V04_JSON_BYTES = MAX_DELIVERY_JSON_BYTES
MAX_V04_SIDECAR_BYTES = MAX_DELIVERY_SIDECAR_BYTES
MAX_V05_ARCHIVE_BYTES = MAX_DELIVERY_ARCHIVE_BYTES
MAX_V05_JSON_BYTES = MAX_DELIVERY_JSON_BYTES
MAX_V05_SIDECAR_BYTES = MAX_DELIVERY_SIDECAR_BYTES
MAX_V06_ARCHIVE_BYTES = MAX_DELIVERY_ARCHIVE_BYTES
MAX_V06_JSON_BYTES = MAX_DELIVERY_JSON_BYTES
MAX_V06_SIDECAR_BYTES = MAX_DELIVERY_SIDECAR_BYTES


class DeliveryError(RuntimeError):
    pass


def validate_preflight(packet: Any, repository: str) -> list[str]:
    if not isinstance(packet, dict) or packet.get("schema") != "genewhip.publication-readiness-packet.v1":
        return ["preflight-schema-invalid"]
    if packet.get("repository") != repository:
        return ["preflight-destination-mismatch"]
    if packet.get("destination") != {"owner_repository": repository, "visibility": "public"}:
        return ["preflight-public-destination-unrecorded"]
    if packet.get("history_disposition") != "sanitized-snapshots-preserve-local-history":
        return ["preflight-history-disposition-unrecorded"]
    privacy = packet.get("privacy_scan")
    copy_scan = privacy.get("publication_copy") if isinstance(privacy, dict) else None
    if not isinstance(copy_scan, dict) or copy_scan.get("status") != "pass" \
            or copy_scan.get("findings") != []:
        return ["publication-privacy-findings"]
    observations = packet.get("repository_observations")
    if not isinstance(observations, dict) or observations.get("ready") is not True:
        return ["preflight-repository-policy-unobserved"]
    return []


def validate_status_checks(checks: Any) -> list[str]:
    if not isinstance(checks, list):
        return ["required-ci-missing"]
    required = []
    for check in checks:
        if not isinstance(check, dict):
            continue
        name = check.get("name") or check.get("context")
        conclusion = check.get("conclusion") or check.get("state")
        if name == "required-ci":
            status = str(check.get("status", "")).upper()
            if status and status != "COMPLETED" and not conclusion:
                return ["required-ci-pending"]
            required.append(str(conclusion).upper())
    if not required:
        return ["required-ci-missing"]
    if any(value not in {"SUCCESS", "SUCCESSFUL"} for value in required):
        return ["required-ci-not-success"]
    return []


def validate_pull_request(pr: Any, expected_head: str, expected_base: str,
                          check_status: bool = True) -> list[str]:
    if not isinstance(pr, dict) or pr.get("state") != "OPEN":
        return ["pull-request-not-open"]
    if pr.get("isDraft") is True or pr.get("baseRefName") != "main":
        return ["pull-request-base-or-draft-invalid"]
    if pr.get("headRefOid") != expected_head:
        return ["pull-request-head-moved"]
    if pr.get("baseRefOid") != expected_base:
        return ["pull-request-base-moved"]
    return validate_status_checks(pr.get("statusCheckRollup")) if check_status else []


def validate_main_run(run: Any, expected_sha: str) -> list[str]:
    if not isinstance(run, dict) or run.get("event") != "push":
        return ["main-run-event-invalid"]
    if run.get("headSha") != expected_sha:
        return ["main-run-source-mismatch"]
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        return ["main-run-not-success"]
    jobs = run.get("jobs")
    if not isinstance(jobs, list):
        return ["main-run-jobs-unavailable"]
    observed = {job.get("name"): job.get("conclusion") for job in jobs if isinstance(job, dict)}
    if not REQUIRED_JOBS <= observed.keys():
        return ["main-run-qualification-job-missing"]
    if any(observed[name] != "success" for name in REQUIRED_JOBS):
        return ["main-run-qualification-job-not-success"]
    return []


def validate_v02_qualification_run(run: Any, expected_sha: str, *,
                                   expected_event: str = "push") -> list[str]:
    """Require the exact successful qualification close and its trusted source run."""
    if (expected_event not in {"push", "workflow_dispatch"}
            or not isinstance(run, dict) or run.get("event") != expected_event):
        return ["v02-qualification-event-invalid"]
    if run.get("headSha") != expected_sha:
        return ["v02-qualification-source-mismatch"]
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        return ["v02-qualification-run-not-success"]
    jobs = run.get("jobs")
    if not isinstance(jobs, list):
        return ["v02-qualification-jobs-unavailable"]
    observed: dict[str, list[dict[str, Any]]] = {}
    for job in jobs:
        if isinstance(job, dict) and isinstance(job.get("name"), str):
            observed.setdefault(job["name"], []).append(job)
    required = {"required-ci", "attestation", "v02-release-qualification"}
    if not required <= observed.keys() or any(len(observed[name]) != 1 for name in required):
        return ["v02-qualification-job-missing-or-ambiguous"]
    if any(observed[name][0].get("status") != "completed"
           or observed[name][0].get("conclusion") != "success" for name in required):
        return ["v02-qualification-job-not-success"]
    return []


def validate_v02_publisher_packet(packet: Any, repository: str | None = None) -> list[str]:
    """Validate untrusted packet shape; this alone never authenticates a publisher."""
    if not isinstance(packet, dict) or packet.get("schema") != V02_PACKET_SCHEMA:
        return ["v02-publisher-packet-schema-invalid"]
    repo = packet.get("repository")
    if not isinstance(repo, str) or not promote.REPO_RE.fullmatch(repo) or ".." in repo.split("/"):
        return ["v02-publisher-packet-repository-invalid"]
    if repository is not None and repository != repo:
        return ["v02-publisher-packet-repository-mismatch"]
    if packet.get("release_tag") != "v0.2.0" or not SHA_RE.fullmatch(str(packet.get("source_sha", ""))):
        return ["v02-publisher-packet-release-identity-invalid"]
    preflight = packet.get("preflight")
    if validate_preflight(preflight, repo):
        return ["v02-publisher-packet-preflight-invalid"]
    qualification = packet.get("qualification")
    publisher = packet.get("publisher")
    if not isinstance(qualification, dict) or not isinstance(publisher, dict):
        return ["v02-publisher-packet-run-identity-invalid"]
    if (not str(qualification.get("run_id", "")).isdigit()
            or type(qualification.get("run_attempt")) is not int or qualification["run_attempt"] < 1
            or qualification.get("source_sha") != packet["source_sha"]
            or qualification.get("workflow_path") != ".github/workflows/ci.yml"
            or qualification.get("ref") != "refs/heads/main"
            or qualification.get("event") not in {"push", "workflow_dispatch"}):
        return ["v02-publisher-packet-qualification-identity-invalid"]
    if (not str(publisher.get("run_id", "")).isdigit()
            or type(publisher.get("run_attempt")) is not int or publisher["run_attempt"] < 1
            or not SHA_RE.fullmatch(str(publisher.get("source_sha", "")))
            or publisher.get("workflow_path") != ".github/workflows/release.yml"
            or publisher.get("ref") != "refs/heads/main"
            or publisher.get("event") != "workflow_dispatch"):
        return ["v02-publisher-packet-publisher-identity-invalid"]
    if not isinstance(packet.get("publisher_correlation_id"), str) or not packet["publisher_correlation_id"]:
        return ["v02-publisher-packet-correlation-id-invalid"]
    if not HEX_RE.fullmatch(str(packet.get("inventory_sha256", ""))):
        return ["v02-publisher-packet-inventory-digest-invalid"]
    if ("requirement_outcomes" in packet or "final_qualified" in packet
            or "final_outcomes" in packet):
        return ["v02-publisher-packet-final-claims-forbidden"]
    digests = packet.get("asset_digests")
    if not isinstance(digests, dict):
        return ["v02-publisher-packet-asset-digests-invalid"]
    expected_names = {
        name for prefix in ("genewhip-0.2.0-sdk-diagnostic-darwin-arm64",
                            "genewhip-0.2.0-playable-preview-macos-arm64")
        for name in (f"{prefix}-{packet['source_sha'][:12]}.tar.gz",
                     f"{prefix}-{packet['source_sha'][:12]}.tar.gz.sha256",
                     f"{prefix}-{packet['source_sha'][:12]}.tar.gz.qualification.json")
    } | {"inventory.json", "SHA256SUMS"}
    if set(digests) != expected_names or any(not HEX_RE.fullmatch(str(value)) for value in digests.values()):
        return ["v02-publisher-packet-asset-roster-invalid"]
    if digests.get("inventory.json") != packet["inventory_sha256"]:
        return ["v02-publisher-packet-inventory-digest-mismatch"]
    claims = packet.get("prepublication_outcomes")
    if (packet.get("prepublication_scope") != V02_PREPUBLICATION_SCOPE
            or not isinstance(claims, dict) or set(claims) != set(V02_REQUIREMENTS)
            or any(claims.get(name) != "pass" for name in V02_REQUIREMENTS)):
        return ["v02-publisher-packet-prepublication-readiness-incomplete"]
    return []


def validate_v02_authenticated_packet(packet: Any, repository: str,
                                      qualification_run: Any, qualification_identity: Any,
                                      publisher_run: Any, publisher_identity: Any) -> list[str]:
    """Bind packet claims to independently fetched GitHub run/attempt/workflow facts."""
    problems = validate_v02_publisher_packet(packet, repository)
    if problems:
        return problems
    qualification = packet["qualification"]
    publisher = packet["publisher"]
    problems = validate_v02_qualification_run(qualification_run, packet["source_sha"],
                                              expected_event=qualification["event"])
    if problems:
        return problems
    if (str(qualification_run.get("databaseId")) != str(qualification["run_id"])
            or qualification_run.get("attempt") != qualification["run_attempt"]):
        return ["v02-qualification-run-attempt-mismatch"]
    problems = validate_workflow_identity(qualification_identity, qualification["workflow_path"],
                                          packet["source_sha"], qualification["event"])
    if problems:
        return problems
    if (qualification["event"] == "workflow_dispatch"
            and qualification_identity.get("head_branch") != "main"):
        return ["v02-qualification-branch-invalid"]
    if str(qualification_identity.get("id")) != str(qualification["run_id"]) \
            or qualification_identity.get("run_attempt") != qualification["run_attempt"]:
        return ["v02-qualification-workflow-attempt-mismatch"]
    problems = validate_publisher_run(
        publisher_run, publisher["source_sha"], qualification["run_id"],
        qualification["run_attempt"], packet["publisher_correlation_id"],
        qualified_source_sha=packet["source_sha"])
    if problems:
        return problems
    if (str(publisher_run.get("databaseId")) != str(publisher["run_id"])
            or publisher_run.get("attempt") != publisher["run_attempt"]):
        return ["v02-publisher-run-attempt-mismatch"]
    problems = validate_workflow_identity(publisher_identity, publisher["workflow_path"],
                                          publisher["source_sha"], "workflow_dispatch")
    if problems:
        return problems
    if (str(publisher_identity.get("id")) != str(publisher["run_id"])
            or publisher_identity.get("run_attempt") != publisher["run_attempt"]):
        return ["v02-publisher-workflow-attempt-mismatch"]
    return validate_publisher_branch_identity(publisher_identity, publisher["source_sha"])


def make_v02_adoption_receipt(packet: dict[str, Any], release_info: dict[str, Any],
                              docs_receipt: dict[str, Any]) -> dict[str, Any]:
    """Create a directional receipt outside the immutable release subjects."""
    expected_commands = {"play", "build", "embed", "offline_source_core_build", "errors"}
    packages = docs_receipt.get("packages")
    expected_archives = {
        "sdk": f"genewhip-0.2.0-sdk-diagnostic-darwin-arm64-{packet.get('source_sha', '')[:12]}.tar.gz",
        "desktop": f"genewhip-0.2.0-playable-preview-macos-arm64-{packet.get('source_sha', '')[:12]}.tar.gz",
    }
    if (docs_receipt.get("outcome") != "pass" or docs_receipt.get("mode") != "public-downloaded"
            or docs_receipt.get("local_source_identity") != packet.get("source_sha")
            or not isinstance(docs_receipt.get("commands"), dict)
            or set(docs_receipt["commands"]) != expected_commands
            or any(value != "pass" for value in docs_receipt["commands"].values())
            or not isinstance(packages, dict) or set(packages) != {"sdk", "desktop"}
            or any(item.get("source_revision") != packet.get("source_sha")
                   or item.get("source_state") != "clean" for item in packages.values())
            or any(packages[role].get("archive") != archive
                   or packages[role].get("archive_sha256") != packet.get("asset_digests", {}).get(archive)
                   for role, archive in expected_archives.items())
            or release_info.get("tag") != packet.get("release_tag")):
        raise DeliveryError("downloaded-adoption-not-qualified")
    processes = docs_receipt.get("processes")
    if (not isinstance(processes, list) or not processes
            or any(not isinstance(item, dict) or item.get("process_group_cleanup") != "confirmed"
                   for item in processes)):
        raise DeliveryError("downloaded-adoption-cleanup-unconfirmed")
    assets = release_info.get("assets")
    if not isinstance(assets, list):
        raise DeliveryError("downloaded-adoption-assets-missing")
    digests = {row.get("name"): row.get("sha256") for row in assets if isinstance(row, dict)}
    if digests != packet.get("asset_digests"):
        raise DeliveryError("downloaded-adoption-subject-digest-mismatch")
    return {"schema": "genewhip-v02-downloaded-adoption-v1", "version": "0.2.0",
            "outcome": "pass", "final_qualified": True,
            "repository": packet["repository"], "tag": packet["release_tag"],
            "source_sha": packet["source_sha"], "inventory_sha256": packet["inventory_sha256"],
            "qualification": packet["qualification"], "publisher": packet["publisher"],
            "publisher_correlation_id": packet["publisher_correlation_id"],
            "asset_digests": digests,
            "requirement_outcomes": {name: "pass" for name in V02_REQUIREMENTS},
            "adoption": {"outcome": "pass", "docs_receipt_sha256": hashlib.sha256(
                json.dumps(docs_receipt, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}}


def validate_workflow_identity(run: Any, expected_path: str, expected_sha: str,
                               expected_event: str) -> list[str]:
    if not isinstance(run, dict) or run.get("path") != expected_path:
        return ["workflow-path-mismatch"]
    if run.get("head_sha") != expected_sha or run.get("event") != expected_event:
        return ["workflow-source-or-event-mismatch"]
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        return ["workflow-run-not-success"]
    return []


def publisher_display_title(source_sha: str, qualification_run_id: str,
                            qualification_attempt: int, correlation_id: str) -> str:
    return (f"Preview release for {source_sha} (qualification {qualification_run_id} "
            f"attempt {qualification_attempt}; dispatch {correlation_id})")


def select_v03_publisher_run(publishers: Any, source_sha: str, run_id: str,
                             attempt: int) -> tuple[dict[str, Any], str]:
    """Select the one successful publisher while rejecting active or ambiguous runs."""
    rows = publishers.get("workflow_runs") if isinstance(publishers, dict) else None
    if not isinstance(rows, list):
        raise DeliveryError("libretro-publisher-runs-unavailable")
    prefix = (f"Preview release for {source_sha} (qualification {run_id} "
              f"attempt {attempt}; dispatch ")
    matching: list[tuple[dict[str, Any], str]] = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("display_title"), str):
            continue
        title = row["display_title"]
        if not title.startswith(prefix) or not title.endswith(")"):
            continue
        correlation = title[len(prefix):-1]
        if not re.fullmatch(r"[A-Za-z0-9._-]{8,128}", correlation):
            raise DeliveryError("libretro-publisher-correlation-invalid")
        matching.append((row, correlation))
    if any(row.get("status") != "completed" for row, _ in matching):
        raise DeliveryError("libretro-publisher-run-active")
    successful = [(row, correlation) for row, correlation in matching
                  if row.get("conclusion") == "success"]
    if len(successful) != 1:
        raise DeliveryError("libretro-publisher-run-missing-or-ambiguous")
    return successful[0]


def validate_publisher_run(run: Any, expected_sha: str, qualification_run_id: str,
                           qualification_attempt: int, correlation_id: str,
                           *, qualified_source_sha: str | None = None) -> list[str]:
    if not isinstance(run, dict) or run.get("event") != "workflow_dispatch":
        return ["publisher-run-event-invalid"]
    if run.get("headSha") != expected_sha:
        return ["publisher-run-source-mismatch"]
    expected_title = publisher_display_title(qualified_source_sha or expected_sha,
                                             str(qualification_run_id),
                                             qualification_attempt, correlation_id)
    if run.get("displayTitle") != expected_title:
        return ["publisher-run-dispatch-identity-mismatch"]
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        return ["publisher-run-not-success"]
    if not any(isinstance(job, dict) and job.get("name") == "promote"
               and job.get("conclusion") == "success" for job in run.get("jobs", [])):
        return ["publisher-job-not-success"]
    return []


def validate_publisher_branch_identity(run: Any, expected_sha: str) -> list[str]:
    if not isinstance(run, dict) or run.get("head_sha") != expected_sha:
        return ["publisher-workflow-source-mismatch"]
    if run.get("head_branch") != "main":
        return ["publisher-workflow-not-main-branch"]
    return []


def validate_release(release: Any, repository: str, tag: str,
                     directory: pathlib.Path, expected_sha: str,
                     version: str = "0.1.0") -> dict[str, Any]:
    if not isinstance(release, dict) or release.get("tag_name") != tag \
            or release.get("draft") is not False or release.get("prerelease") is not True:
        raise DeliveryError("release-visibility-or-tag-invalid")
    if release.get("html_url") != f"https://github.com/{repository}/releases/tag/{tag}":
        raise DeliveryError("release-url-mismatch")
    inventory_path = directory / "inventory.json"
    try:
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise DeliveryError("release-inventory-missing-or-invalid") from None
    if inventory.get("source_revision") != expected_sha:
        raise DeliveryError("release-source-mismatch")
    expected_schema = ("genewhip.release-inventory.v3" if version in V03_RELEASE_VERSIONS else
                       promote.V12_INVENTORY_SCHEMA if version == V12_RELEASE_VERSION else
                       promote.V091_INVENTORY_SCHEMA if version == V091_RELEASE_VERSION else
                       promote.V09_INVENTORY_SCHEMA if version == V09_RELEASE_VERSION else
                       promote.V08_INVENTORY_SCHEMA if version == V08_RELEASE_VERSION else
                       promote.V07_INVENTORY_SCHEMA if version == V07_RELEASE_VERSION else
                       promote.V06_INVENTORY_SCHEMA if version == V06_RELEASE_VERSION else
                       promote.V05_INVENTORY_SCHEMA if version == V05_RELEASE_VERSION else
                       promote.V04_INVENTORY_SCHEMA if version == V04_RELEASE_VERSION else
                       promote.V02_INVENTORY_SCHEMA if version == "0.2.0"
                       else "genewhip.release-inventory.v1")
    if inventory.get("version") != version or inventory.get("schema") != expected_schema:
        raise DeliveryError("release-inventory-version-mismatch")
    digests, problems = promote.validate_release_inventory(directory, inventory)
    if problems:
        raise DeliveryError(problems[0])
    problems = promote.validate_qualified_inventory(directory, inventory, expected_sha)
    if problems:
        raise DeliveryError(problems[0])
    remote_assets = release.get("assets")
    if not isinstance(remote_assets, list):
        raise DeliveryError("release-assets-unavailable")
    remote = {row.get("name"): row for row in remote_assets if isinstance(row, dict)}
    if set(remote) != set(digests):
        raise DeliveryError("release-asset-roster-mismatch")
    for name, digest in digests.items():
        row = remote[name]
        server_digest = row.get("digest")
        expected_size = (inventory_path.stat().st_size if name == "inventory.json" else
                         (directory / "SHA256SUMS").stat().st_size if name == "SHA256SUMS" else
                         inventory.get("assets", {}).get(name, {}).get("size"))
        if row.get("state") != "uploaded" or row.get("size") != expected_size:
            raise DeliveryError("release-asset-size-or-state-mismatch")
        expected_url = f"https://github.com/{repository}/releases/download/{tag}/{name}"
        if row.get("browser_download_url") != expected_url:
            raise DeliveryError("release-asset-url-mismatch")
        if server_digest != "sha256:" + digest:
            raise DeliveryError("release-asset-server-digest-mismatch")
    archive_findings = []
    for name in inventory["assets"]:
        if name.endswith(".tar.gz"):
            archive_findings.extend(public_hygiene.scan_archive(directory / name))
    if archive_findings:
        raise DeliveryError("release-archive-privacy-findings")
    urls = {name: f"https://github.com/{repository}/releases/download/{tag}/{name}"
            for name in sorted(digests)}
    return {"tag": tag, "version": version, "source_sha": expected_sha,
            "release_url": release.get("html_url"),
            "assets": [{"name": name, "sha256": digests[name], "url": urls[name]}
                       for name in sorted(digests)], "inventory": inventory}


def validate_v03_delivery_record(evidence: Any) -> list[str]:
    """Validate success-record identity and internal consistency without reauthenticating GitHub."""
    if not isinstance(evidence, dict) or evidence.get("schema") != "genewhip-v03-libretro-delivery-v1":
        return ["libretro-evidence-schema-invalid"]
    version = evidence.get("version")
    repository = evidence.get("repository")
    source_sha = evidence.get("source_sha")
    if (evidence.get("outcome") != "qualified"
            or repository != "szTheory/genewhip"
            or version not in V03_RELEASE_VERSIONS
            or evidence.get("release_tag") != "v" + str(version)
            or not SHA_RE.fullmatch(str(source_sha or ""))):
        return ["libretro-evidence-release-identity-invalid"]
    qualification = evidence.get("qualification")
    publisher = evidence.get("publisher")
    if (not isinstance(qualification, dict)
            or not re.fullmatch(r"[1-9][0-9]*", str(qualification.get("run_id", "")))
            or type(qualification.get("run_attempt")) is not int or qualification["run_attempt"] < 1
            or qualification.get("workflow") != ".github/workflows/ci.yml"):
        return ["libretro-evidence-qualification-identity-invalid"]
    if (not isinstance(publisher, dict)
            or not re.fullmatch(r"[1-9][0-9]*", str(publisher.get("run_id", "")))
            or type(publisher.get("run_attempt")) is not int or publisher["run_attempt"] < 1
            or publisher.get("workflow") != ".github/workflows/release.yml"
            or not re.fullmatch(r"[A-Za-z0-9._-]{8,128}", str(publisher.get("correlation_id", "")))):
        return ["libretro-evidence-publisher-identity-invalid"]

    archive = f"genewhip-{version}-linux-x86_64-libretro.tar.gz"
    expected_assets = {archive, archive + ".sha256", archive + ".qualification.json",
                       "inventory.json", "SHA256SUMS"}
    assets = evidence.get("asset_digests")
    if (not isinstance(assets, dict) or set(assets) != expected_assets
            or any(not isinstance(value, str) or not HEX_RE.fullmatch(value)
                   for value in assets.values())):
        return ["libretro-evidence-asset-digests-invalid"]
    release = evidence.get("release")
    expected_url = f"https://github.com/{repository}/releases/tag/v{version}"
    expected_asset_rows = [{"name": name, "sha256": assets[name],
                            "url": f"https://github.com/{repository}/releases/download/v{version}/{name}"}
                           for name in sorted(expected_assets)]
    if (not isinstance(release, dict)
            or release.get("tag") != "v" + str(version)
            or release.get("version") != version
            or release.get("source_sha") != source_sha
            or release.get("release_url") != expected_url
            or release.get("assets") != expected_asset_rows):
        return ["libretro-evidence-release-assets-invalid"]
    if evidence.get("downloaded_bytes") != "verified" or evidence.get("linux_adoption") != "pass":
        return ["libretro-evidence-download-or-adoption-incomplete"]
    adoption = evidence.get("adoption")
    if (not isinstance(adoption, dict) or adoption.get("outcome") != "pass"
            or adoption.get("host") != "linux-x86_64-libretro_host"
            or adoption.get("fixture") != "generated-public-diagnostic"
            or adoption.get("source_sha") != source_sha
            or adoption.get("downloaded_archive_sha256") != assets[archive]
            or not isinstance(adoption.get("downloaded_module_sha256"), str)
            or not HEX_RE.fullmatch(adoption["downloaded_module_sha256"])
            or adoption.get("module_sha256") != adoption.get("downloaded_module_sha256")
            or adoption.get("adoption_workflow") !=
               f"{repository}/.github/workflows/libretro-adoption.yml@refs/heads/main"
            or not re.fullmatch(r"[1-9][0-9]*", str(adoption.get("adoption_run_id", "")))
            or int(adoption.get("adoption_run_id", 0)) < 1
            or not str(adoption.get("adoption_run_attempt", "")).isdigit()
            or int(adoption.get("adoption_run_attempt", 0)) < 1
            or adoption.get("qualification_run_id") != str(qualification["run_id"])
            or adoption.get("qualification_run_attempt") != qualification["run_attempt"]):
        return ["libretro-evidence-linux-adoption-invalid"]
    return []


def self_test() -> dict[str, Any]:
    sha = "a" * 40
    pr = {"state": "OPEN", "isDraft": False, "baseRefName": "main", "baseRefOid": "b" * 40,
          "headRefOid": sha, "statusCheckRollup": [{"name": "required-ci", "conclusion": "SUCCESS"}],
          "reviewDecision": None}
    jobs = [{"name": name, "conclusion": "success"} for name in REQUIRED_JOBS]
    run = {"event": "push", "headSha": sha, "status": "completed", "conclusion": "success",
           "jobs": jobs}
    ok = not validate_pull_request(pr, sha, "b" * 40) and not validate_main_run(run, sha)
    return {"schema": "genewhip.delivery-self-test.v1", "kind": "synthetic_contract_only",
            "pass": ok, "hosted_evidence": {"outcome": "not_run", "qualifies_rel_03": False},
            "mutations_performed": 0}


def _safe_path(value: pathlib.Path) -> pathlib.Path:
    path = value if value.is_absolute() else ROOT / value
    path = path.resolve()
    allowed = ((ROOT / "build" / "phase4").resolve(), (ROOT / "build" / "v02").resolve(),
               (ROOT / "build" / "phase9").resolve(), (ROOT / "build" / "phase13").resolve(),
               (ROOT / "build" / "phase20").resolve(),
               (ROOT / "build" / "phase28").resolve(),
               (ROOT / "build" / "phase35").resolve(),
               (ROOT / "build" / "phase42").resolve(),
               (ROOT / "build" / "phase48").resolve(),
               # Permanent root for release downloads and adoption, from v0.12.0.
               (ROOT / "build" / "release-verify").resolve(),
               (ROOT / "evidence").resolve())
    if not any(root == path or root in path.parents for root in allowed):
        raise DeliveryError("output-path-outside-build")
    return path


def _gh(args: list[str], timeout: int = 60) -> str:
    try:
        result = subprocess.run(["gh", *args], cwd=ROOT, text=True, capture_output=True,
                                timeout=promote.execution_window_timeout(timeout), check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise DeliveryError("github-cli-unavailable-or-timeout") from None
    except promote.PromotionError as error:
        raise DeliveryError(str(error)) from None
    if result.returncode:
        raise DeliveryError("github-command-failed-" + args[0])
    return result.stdout


def _gh_api_json(endpoint: str, timeout: int = 60) -> Any:
    """Preserve read-only API status classes needed for effective-policy checks."""
    try:
        result = subprocess.run(["gh", "api", endpoint], cwd=ROOT, text=True,
                                capture_output=True,
                                timeout=promote.execution_window_timeout(timeout), check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise repository_preflight.ServiceError("transport_error") from None
    except promote.PromotionError as error:
        raise DeliveryError(str(error)) from None
    if result.returncode:
        match = re.search(r"\(HTTP ([0-9]{3})\)", result.stderr)
        status = int(match.group(1)) if match else None
        if status == 404:
            raise repository_preflight.ServiceError("not_found", status)
        if status in (401, 403):
            raise repository_preflight.ServiceError("permission_denied", status)
        raise repository_preflight.ServiceError("transport_error")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        raise repository_preflight.ServiceError("transport_error") from None


def _gh_json(args: list[str], timeout: int = 60) -> Any:
    try:
        return json.loads(_gh(args, timeout))
    except json.JSONDecodeError:
        raise DeliveryError("github-response-invalid") from None


def authenticate_v02_publisher_packet(packet: Any, repository: str | None = None) -> dict[str, Any]:
    """Reopen every publisher/qualification identity through the live GitHub API."""
    problems = validate_v02_publisher_packet(packet, repository)
    if problems:
        raise DeliveryError(problems[0])
    repository = packet["repository"]
    qualification, publisher = packet["qualification"], packet["publisher"]
    qid, qattempt = str(qualification["run_id"]), qualification["run_attempt"]
    pid, pattempt = str(publisher["run_id"]), publisher["run_attempt"]
    qualification_run = _gh_json(["run", "view", qid, "--repo", repository,
                                  "--attempt", str(qattempt), "--json",
                                  "attempt,event,headSha,status,conclusion,jobs,workflowName,databaseId"])
    qualification_identity = _gh_json(["api", f"repos/{repository}/actions/runs/{qid}/attempts/{qattempt}"])
    publisher_run = _gh_json(["run", "view", pid, "--repo", repository,
                              "--attempt", str(pattempt), "--json",
                              "attempt,event,headSha,status,conclusion,jobs,workflowName,databaseId,displayTitle"])
    publisher_identity = _gh_json(["api", f"repos/{repository}/actions/runs/{pid}/attempts/{pattempt}"])
    problems = validate_v02_authenticated_packet(packet, repository, qualification_run,
                                                  qualification_identity, publisher_run,
                                                  publisher_identity)
    if problems:
        raise DeliveryError(problems[0])
    preflight = packet["preflight"]
    identity = preflight.get("expected_identity", {})
    head, base = identity.get("head"), identity.get("base")
    if not SHA_RE.fullmatch(str(head or "")) or not SHA_RE.fullmatch(str(base or "")):
        raise DeliveryError("v02-publisher-packet-preflight-identity-invalid")
    _inspect_live_repository(repository, head, base)
    release = _gh_json(["api", f"repos/{repository}/releases/tags/{packet['release_tag']}"])
    ref = _gh_json(["api", f"repos/{repository}/git/ref/tags/{packet['release_tag']}"])
    tag_object = ref.get("object") if isinstance(ref, dict) else None
    if not isinstance(tag_object, dict) or not isinstance(tag_object.get("sha"), str):
        raise DeliveryError("release-tag-reference-invalid")
    tag_sha = tag_object["sha"]
    if tag_object.get("type") == "tag":
        annotated = _gh_json(["api", f"repos/{repository}/git/tags/{tag_sha}"])
        target = annotated.get("object") if isinstance(annotated, dict) else None
        if not isinstance(target, dict) or target.get("type") != "commit":
            raise DeliveryError("release-tag-target-invalid")
        tag_sha = target.get("sha")
    if tag_sha != packet["source_sha"]:
        raise DeliveryError("release-tag-source-mismatch")
    return {"qualification_run": qualification_run, "qualification_identity": qualification_identity,
            "publisher_run": publisher_run, "publisher_identity": publisher_identity,
            "release": release, "tag_sha": tag_sha}


def verify_v02_subject_attestations(directory: pathlib.Path, packet: dict[str, Any]) -> None:
    """Verify archive and inventory provenance before parsing or executing package members."""
    directory = pathlib.Path(directory)
    for name, expected_digest in packet["asset_digests"].items():
        path = directory / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            raise DeliveryError("release-asset-missing-or-invalid") from None
        if path.is_symlink() or not path.is_file() or info.st_size > promote.MAX_RELEASE_ASSET_BYTES:
            raise DeliveryError("release-asset-missing-or-invalid")
        digest = hashlib.sha256()
        with path.open("rb") as asset:
            for chunk in iter(lambda: asset.read(1024 * 1024), b""):
                digest.update(chunk)
        if digest.hexdigest() != expected_digest:
            raise DeliveryError("release-asset-digest-mismatch")
    if hashlib.sha256((directory / "inventory.json").read_bytes()).hexdigest() != packet["inventory_sha256"]:
        raise DeliveryError("release-inventory-digest-mismatch")
    qualification = packet["qualification"]
    subject_names = [name for name in packet["asset_digests"] if name.endswith(".tar.gz")]
    subject_names.append("inventory.json")
    for name in subject_names:
        try:
            promote.verify_attestation(directory / name, packet["repository"], packet["source_sha"],
                                       str(qualification["run_id"]), qualification["run_attempt"],
                                       expected_event=qualification["event"])
        except promote.PromotionError as error:
            raise DeliveryError(str(error)) from None


def _read_json(path: pathlib.Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise DeliveryError("evidence-file-missing-or-invalid") from None


def _write_json(path: pathlib.Path, value: Any) -> None:
    path = _safe_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def _check_preflight(path: pathlib.Path, repository: str) -> dict[str, Any]:
    packet = _read_json(path)
    problems = validate_preflight(packet, repository)
    if problems:
        raise DeliveryError(problems[0])
    return packet


def _inspect_live_repository(repository: str, expected_head: str, expected_base: str) -> dict[str, Any]:
    def get_json(path: str) -> Any:
        return _gh_api_json(path)
    observed = repository_preflight.inspect_repository(
        repository, repository_preflight.GitHubClient(get_json), expected_head, expected_base)
    if observed.get("blockers"):
        raise DeliveryError("live-repository-policy-" + observed["blockers"][0])
    return observed


def prepare_merge(args: argparse.Namespace) -> dict[str, Any]:
    """Wait for the aggregate and return current identities before native auto-merge."""
    repository = args.repository
    packet = _check_preflight(args.preflight, repository)
    if not SHA_RE.fullmatch(args.expected_head or "") or not SHA_RE.fullmatch(args.expected_base or ""):
        raise DeliveryError("expected-pr-identity-invalid")
    fields = "state,isDraft,baseRefName,baseRefOid,headRefName,headRefOid,statusCheckRollup"
    pr = _gh_json(["pr", "view", str(args.pull_request), "--repo", repository, "--json", fields])
    problems = validate_pull_request(pr, args.expected_head, args.expected_base, check_status=False)
    if problems:
        raise DeliveryError(problems[0])
    _inspect_live_repository(repository, args.expected_head, args.expected_base)
    def aggregate_check():
        current = _gh_json(["pr", "view", str(args.pull_request), "--repo", repository,
                            "--json", fields])
        problems = validate_pull_request(current, args.expected_head, args.expected_base,
                                         check_status=False)
        if problems:
            raise DeliveryError(problems[0])
        checks = current.get("statusCheckRollup")
        if not isinstance(checks, list) or not any(
                isinstance(check, dict) and (check.get("name") or check.get("context")) == "required-ci"
                for check in checks):
            return None
        problems = validate_status_checks(checks)
        if problems == ["required-ci-pending"]:
            return None
        if problems:
            raise DeliveryError(problems[0])
        return current

    _wait_for(aggregate_check, args.timeout_seconds)
    pr = _gh_json(["pr", "view", str(args.pull_request), "--repo", repository,
                   "--json", fields + ",autoMergeRequest"])
    problems = validate_pull_request(pr, args.expected_head, args.expected_base)
    if problems:
        raise DeliveryError(problems[0])
    _inspect_live_repository(repository, args.expected_head, args.expected_base)
    if pr.get("baseRefOid") != packet["expected_identity"]["base"]:
        raise DeliveryError("preflight-base-changed")
    return {"schema": "genewhip.delivery-readiness.v1", "repository": repository,
            "pull_request": args.pull_request, "head_sha": args.expected_head,
            "base_sha": args.expected_base, "required_check": "required-ci",
            "native_auto_merge_enabled": bool(pr.get("autoMergeRequest")),
            "status": "ready-for-native-auto-merge", "mutations_performed": 0}


def _wait_for(predicate, seconds: int, interval: int = 15):
    end = time.monotonic() + seconds
    while True:
        value = predicate()
        if value is not None:
            return value
        if time.monotonic() >= end:
            raise DeliveryError("hosted-run-timeout")
        time.sleep(min(interval, max(1, int(end - time.monotonic()))))


def run_delivery(args: argparse.Namespace) -> dict[str, Any]:
    repository = args.repository
    readiness = prepare_merge(args)
    pr_fields = "state,isDraft,baseRefName,baseRefOid,headRefName,headRefOid,mergeCommit,mergeStateStatus,statusCheckRollup,autoMergeRequest"
    pr = _gh_json(["pr", "view", str(args.pull_request), "--repo", repository, "--json", pr_fields])
    problems = validate_pull_request(pr, args.expected_head, args.expected_base, check_status=False)
    if problems:
        raise DeliveryError(problems[0])
    # The caller enables GitHub native auto-merge through its authorized connector
    # after these checks pass. This process only observes the protected transition.
    if not pr.get("autoMergeRequest"):
        raise DeliveryError("native-auto-merge-not-enabled")

    def merged_pr():
        current = _gh_json(["pr", "view", str(args.pull_request), "--repo", repository,
                            "--json", pr_fields])
        if current.get("headRefOid") != args.expected_head or current.get("baseRefName") != "main" \
                or current.get("isDraft") is True:
            raise DeliveryError("pull-request-identity-changed-after-auto-merge")
        if current.get("state") == "MERGED":
            return current
        if current.get("state") != "OPEN":
            raise DeliveryError("pull-request-closed-without-merge")
        return None

    pr = _wait_for(merged_pr, args.timeout_seconds)
    merge = pr.get("mergeCommit") if isinstance(pr.get("mergeCommit"), dict) else {}
    source_sha = merge.get("oid")
    if not isinstance(source_sha, str) or len(source_sha) != 40:
        raise DeliveryError("merged-source-sha-unavailable")
    main_ref = _gh_json(["api", f"repos/{repository}/git/ref/heads/main"])
    if main_ref.get("object", {}).get("sha") != source_sha:
        raise DeliveryError("main-head-moved-after-merge")

    def main_run():
        rows = _gh_json(["run", "list", "--repo", repository, "--workflow", "ci.yml", "--branch",
                         "main", "--commit", source_sha, "--event", "push", "--limit", "10",
                         "--json", "databaseId,attempt,event,headSha,status,conclusion,workflowName,createdAt"])
        matches = [row for row in rows if isinstance(row, dict) and row.get("headSha") == source_sha
                   and row.get("event") == "push"]
        if not matches:
            return None
        row = matches[0]
        if row.get("status") != "completed":
            return None
        return _gh_json(["run", "view", str(row["databaseId"]), "--repo", repository,
                         "--json", "attempt,event,headSha,status,conclusion,jobs,workflowName,databaseId"])

    run = _wait_for(main_run, args.timeout_seconds)
    problems = (validate_v02_qualification_run(run, source_sha) if args.require_v02_qualification
                else validate_main_run(run, source_sha))
    if problems:
        raise DeliveryError(problems[0])
    run_id, attempt = str(run.get("databaseId")), int(run.get("attempt", 0))
    if not run_id or attempt < 1:
        raise DeliveryError("main-run-identity-invalid")
    main_ref = _gh_json(["api", f"repos/{repository}/git/ref/heads/main"])
    if main_ref.get("object", {}).get("sha") != source_sha:
        raise DeliveryError("main-head-moved-before-publication")
    publisher_sha = main_ref["object"]["sha"]
    main_identity = _gh_json(["api", f"repos/{repository}/actions/runs/{run_id}/attempts/{attempt}"])
    problems = validate_workflow_identity(main_identity, ".github/workflows/ci.yml", source_sha, "push")
    if problems:
        raise DeliveryError(problems[0])

    dispatch_time = dt.datetime.now(dt.timezone.utc)
    correlation_id = secrets.token_hex(16)
    _gh(["workflow", "run", "release.yml", "--repo", repository, "--ref", "main",
         "-f", f"source_sha={source_sha}", "-f", f"run_id={run_id}",
         "-f", f"run_attempt={attempt}", "-f", f"correlation_id={correlation_id}",
         "-f", f"release_version={args.version}"])

    def publisher_run():
        rows = _gh_json(["run", "list", "--repo", repository, "--workflow", "release.yml", "--branch",
                         "main", "--event", "workflow_dispatch", "--limit", "10",
                         "--json", "databaseId,attempt,event,headSha,status,conclusion,workflowName,createdAt,displayTitle"])
        expected_title = publisher_display_title(source_sha, run_id, attempt, correlation_id)
        for row in rows:
            if not isinstance(row, dict) or row.get("headSha") != publisher_sha \
                    or row.get("event") != "workflow_dispatch" \
                    or row.get("displayTitle") != expected_title:
                continue
            created = dt.datetime.fromisoformat(row["createdAt"].replace("Z", "+00:00"))
            if created < dispatch_time:
                continue
            if row.get("status") != "completed":
                return None
            return _gh_json(["run", "view", str(row["databaseId"]), "--repo", repository,
                             "--json", "attempt,event,headSha,status,conclusion,jobs,workflowName,databaseId,displayTitle"])
        return None

    publisher = _wait_for(publisher_run, args.timeout_seconds)
    problems = validate_publisher_run(publisher, publisher_sha, run_id, attempt,
                                      correlation_id, qualified_source_sha=source_sha)
    if problems:
        raise DeliveryError(problems[0])
    publisher_identity = _gh_json(["api", f"repos/{repository}/actions/runs/{publisher.get('databaseId')}/attempts/{publisher.get('attempt')}"])
    problems = validate_workflow_identity(publisher_identity, ".github/workflows/release.yml",
                                          publisher_sha, "workflow_dispatch")
    if problems:
        raise DeliveryError(problems[0])
    problems = validate_publisher_branch_identity(publisher_identity, publisher_sha)
    if problems:
        raise DeliveryError(problems[0])
    evidence = {"schema": "genewhip.hosted-delivery.v1", "repository": repository,
                "pull_request": args.pull_request, "pull_request_head_sha": args.expected_head,
                "pull_request_base_sha": args.expected_base, "merged_source_sha": source_sha,
                "merge_commit_sha": source_sha, "qualification_run_id": run_id,
                "qualification_run_attempt": attempt, "qualification_workflow": run.get("workflowName"),
                "publisher_correlation_id": correlation_id,
                "publisher_run_id": str(publisher.get("databaseId")),
                "publisher_run_attempt": publisher.get("attempt"),
                "publisher_source_sha": publisher_sha,
                "publisher_workflow": publisher.get("workflowName"),
                "hosted_evidence": {"outcome": "success", "qualifies_rel_03": False},
                "release": None, "merge_readiness": readiness}
    _write_json(args.evidence_out, evidence)
    return evidence


def verify_release(args: argparse.Namespace) -> dict[str, Any]:
    if args.download_only:
        if args.version == V12_RELEASE_VERSION:
            return verify_v12_download(args)
        if args.version == V091_RELEASE_VERSION:
            return verify_v091_download(args)
        if args.version == V09_RELEASE_VERSION:
            return verify_v09_download(args)
        if args.version == V08_RELEASE_VERSION:
            return verify_v08_download(args)
        if args.version == V07_RELEASE_VERSION:
            return verify_v07_download(args)
        if args.version == V06_RELEASE_VERSION:
            return verify_v06_download(args)
        if args.version == V05_RELEASE_VERSION:
            return verify_v05_download(args)
        if args.version == V04_RELEASE_VERSION:
            return verify_v04_download(args)
        if args.version in V03_RELEASE_VERSIONS:
            return verify_v03_download(args)
        return verify_v02_download(args)
    repository = args.repository
    _check_preflight(args.preflight, repository)
    evidence = _read_json(args.evidence)
    source_sha = args.source_sha or evidence.get("merged_source_sha")
    if evidence.get("repository") != repository or evidence.get("merged_source_sha") != source_sha \
            or evidence.get("hosted_evidence", {}).get("outcome") != "success":
        raise DeliveryError("hosted-delivery-evidence-mismatch")
    qualification_id = evidence.get("qualification_run_id")
    qualification_attempt = evidence.get("qualification_run_attempt")
    publisher_id = evidence.get("publisher_run_id")
    publisher_attempt = evidence.get("publisher_run_attempt")
    publisher_sha = evidence.get("publisher_source_sha")
    correlation_id = evidence.get("publisher_correlation_id")
    if not all((qualification_id, qualification_attempt, publisher_id, publisher_attempt,
                publisher_sha, correlation_id)):
        raise DeliveryError("hosted-run-identities-missing")
    qualification = _gh_json(["run", "view", str(qualification_id), "--repo", repository,
                              "--attempt", str(qualification_attempt),
                              "--json", "attempt,event,headSha,status,conclusion,jobs,workflowName,databaseId"])
    problems = validate_main_run(qualification, source_sha)
    if problems:
        raise DeliveryError(problems[0])
    problems = validate_workflow_identity(
        _gh_json(["api", f"repos/{repository}/actions/runs/{qualification_id}/attempts/{qualification_attempt}"]),
        ".github/workflows/ci.yml", source_sha, "push")
    if problems:
        raise DeliveryError(problems[0])
    publisher = _gh_json(["run", "view", str(publisher_id), "--repo", repository,
                          "--attempt", str(publisher_attempt),
                          "--json", "attempt,event,headSha,status,conclusion,jobs,workflowName,databaseId,displayTitle"])
    problems = validate_publisher_run(publisher, publisher_sha, qualification_id,
                                      int(qualification_attempt), correlation_id,
                                      qualified_source_sha=source_sha)
    if problems:
        raise DeliveryError(problems[0])
    problems = validate_workflow_identity(
        _gh_json(["api", f"repos/{repository}/actions/runs/{publisher_id}/attempts/{publisher_attempt}"]),
        ".github/workflows/release.yml", publisher_sha, "workflow_dispatch")
    if problems:
        raise DeliveryError(problems[0])
    publisher_identity = _gh_json(["api", f"repos/{repository}/actions/runs/{publisher_id}/attempts/{publisher_attempt}"])
    problems = validate_publisher_branch_identity(publisher_identity, publisher_sha)
    if problems:
        raise DeliveryError(problems[0])
    directory = _safe_path(args.download_dir)
    if directory.exists():
        if directory.is_symlink() or any(directory.iterdir()):
            raise DeliveryError("download-directory-not-empty")
    else:
        directory.mkdir(parents=True)
    release = _gh_json(["api", f"repos/{repository}/releases/tags/{args.release_tag}"])
    tag_ref = _gh_json(["api", f"repos/{repository}/git/ref/tags/{args.release_tag}"])
    if tag_ref.get("object", {}).get("sha") != source_sha:
        raise DeliveryError("release-tag-source-mismatch")
    _gh(["release", "download", args.release_tag, "--repo", repository, "--dir", str(directory)])
    release_info = validate_release(release, repository, args.release_tag, directory, source_sha,
                                    args.version)
    # Execute only after the archive inventory, SHA256SUMS, receipts, notices, and privacy scan pass.
    result = subprocess.run([sys.executable, str(ROOT / "tests/package/docs_commands.py"),
                             "--local-artifacts", str(directory),
                             "--release-url", release_info["release_url"]], cwd=ROOT, text=True,
                            capture_output=True, timeout=1800, check=False)
    if result.returncode:
        raise DeliveryError("downloaded-package-adoption-smoke-failed")
    evidence["release"] = release_info
    evidence["downloaded_package_adoption"] = "pass"
    evidence["hosted_evidence"] = {"outcome": "success", "qualifies_rel_03": True}
    evidence["requirements"] = {"REL-03": "pass", "REL-02": "pass", "DOC-01": "pass"}
    _write_json(args.evidence, evidence)
    return evidence


def resolve_v02_download_context(args: argparse.Namespace) -> dict[str, Any]:
    """Resolve optional repository/preflight from a valid packet before CLI guard bypass."""
    if args.version != "0.2.0" or args.release_tag != "v0.2.0":
        raise DeliveryError("download-only-requires-v0.2.0")
    packet = _read_json(args.evidence)
    problems = validate_v02_publisher_packet(packet, args.repository)
    if problems:
        raise DeliveryError(problems[0])
    if args.source_sha and args.source_sha != packet["source_sha"]:
        raise DeliveryError("v02-publisher-packet-source-mismatch")
    if args.preflight:
        supplied = _read_json(args.preflight)
        if supplied != packet["preflight"]:
            raise DeliveryError("v02-publisher-packet-preflight-mismatch")
    if pathlib.Path(args.evidence_out).resolve() == pathlib.Path(args.evidence).resolve():
        raise DeliveryError("download-adoption-output-would-overwrite-publisher-packet")
    facts = authenticate_v02_publisher_packet(packet, packet["repository"])
    args.repository = packet["repository"]
    args.packet = packet
    args.authenticated_facts = facts
    return packet


def resolve_v03_download_context(args: argparse.Namespace) -> dict[str, Any]:
    if (args.version not in V03_RELEASE_VERSIONS or args.release_tag != "v" + args.version
            or not promote.REPO_RE.fullmatch(args.repository or "")
            or not SHA_RE.fullmatch(args.source_sha or "")
            or not str(args.run_id or "").isdigit()
            or type(args.run_attempt) is not int or args.run_attempt < 1):
        raise DeliveryError("libretro-download-identity-invalid")
    if args.evidence_out.resolve() == args.download_dir.resolve():
        raise DeliveryError("libretro-evidence-overwrites-download-directory")
    run_id, attempt = str(args.run_id), args.run_attempt
    run = _gh_json(["run", "view", run_id, "--repo", args.repository, "--attempt", str(attempt),
                    "--json", "attempt,event,headSha,status,conclusion,jobs,databaseId"])
    if (run.get("event") != "push" or run.get("headSha") != args.source_sha
            or run.get("status") != "completed" or run.get("conclusion") != "success"
            or str(run.get("databaseId")) != run_id or run.get("attempt") != attempt):
        raise DeliveryError("libretro-source-run-identity-invalid")
    jobs = run.get("jobs")
    required = {"required-ci", "libretro", "attestation"}
    if not isinstance(jobs, list):
        raise DeliveryError("libretro-source-jobs-unavailable")
    observed: dict[str, list[dict[str, Any]]] = {}
    for job in jobs:
        if isinstance(job, dict) and isinstance(job.get("name"), str):
            observed.setdefault(job["name"], []).append(job)
    if any(len(observed.get(name, [])) != 1 or observed[name][0].get("status") != "completed"
           or observed[name][0].get("conclusion") != "success" for name in required):
        raise DeliveryError("libretro-source-required-job-invalid")
    identity = _gh_json(["api", f"repos/{args.repository}/actions/runs/{run_id}/attempts/{attempt}"])
    if validate_workflow_identity(identity, ".github/workflows/ci.yml", args.source_sha, "push"):
        raise DeliveryError("libretro-source-workflow-identity-invalid")
    if identity.get("head_branch") != "main" or str(identity.get("id")) != run_id \
            or identity.get("run_attempt") != attempt:
        raise DeliveryError("libretro-source-workflow-attempt-invalid")
    args.source_run = run
    args.source_workflow = identity
    return {"run": run, "workflow": identity}


def verify_v03_download(args: argparse.Namespace) -> dict[str, Any]:
    context = getattr(args, "v03_context", None) or resolve_v03_download_context(args)
    directory = _safe_path(args.download_dir)
    if directory.exists() and (directory.is_symlink() or any(directory.iterdir())):
        raise DeliveryError("download-directory-not-empty")
    directory.mkdir(parents=True, exist_ok=True)
    release = _gh_json(["api", f"repos/{args.repository}/releases/tags/{args.release_tag}"])
    publishers = _gh_json(["api", f"repos/{args.repository}/actions/workflows/release.yml/runs?event=workflow_dispatch&branch=main&per_page=100"])
    publisher, correlation = select_v03_publisher_run(
        publishers, args.source_sha, str(args.run_id), args.run_attempt)
    if (publisher.get("status") != "completed" or publisher.get("conclusion") != "success"
            or publisher.get("head_branch") != "main" or publisher.get("path") != ".github/workflows/release.yml"):
        raise DeliveryError("libretro-publisher-run-identity-invalid")
    publisher_id, publisher_attempt = publisher.get("id"), publisher.get("run_attempt")
    publisher_identity = _gh_json(["api", f"repos/{args.repository}/actions/runs/{publisher_id}/attempts/{publisher_attempt}"])
    if (validate_workflow_identity(publisher_identity, ".github/workflows/release.yml",
                                   publisher.get("head_sha"), "workflow_dispatch")
            or publisher_identity.get("head_branch") != "main"
            or str(publisher_identity.get("id")) != str(publisher_id)
            or publisher_identity.get("run_attempt") != publisher_attempt):
        raise DeliveryError("libretro-publisher-workflow-identity-invalid")
    publisher_run = _gh_json(["run", "view", str(publisher_id), "--repo", args.repository,
                              "--attempt", str(publisher_attempt), "--json",
                              "attempt,event,headSha,status,conclusion,jobs,displayTitle,databaseId"])
    problems = validate_publisher_run(publisher_run, publisher.get("head_sha"), str(args.run_id),
                                      args.run_attempt, correlation,
                                      qualified_source_sha=args.source_sha)
    if (problems or str(publisher_run.get("databaseId")) != str(publisher_id)
            or publisher_run.get("attempt") != publisher_attempt):
        raise DeliveryError("libretro-publisher-run-qualification-invalid")
    ref = _gh_json(["api", f"repos/{args.repository}/git/ref/tags/{args.release_tag}"])
    tag_object = ref.get("object") if isinstance(ref, dict) else None
    if not isinstance(tag_object, dict) or not isinstance(tag_object.get("sha"), str):
        raise DeliveryError("release-tag-source-mismatch")
    tag_sha = tag_object["sha"]
    if tag_object.get("type") == "tag":
        annotated = _gh_json(["api", f"repos/{args.repository}/git/tags/{tag_sha}"])
        target = annotated.get("object") if isinstance(annotated, dict) else None
        if not isinstance(target, dict) or target.get("type") != "commit":
            raise DeliveryError("release-tag-target-invalid")
        tag_sha = target.get("sha")
    if tag_sha != args.source_sha:
        raise DeliveryError("release-tag-source-mismatch")
    archive_name = f"genewhip-{args.version}-linux-x86_64-libretro.tar.gz"
    _gh(["release", "download", args.release_tag, "--repo", args.repository, "--dir", str(directory),
         "--pattern", archive_name, "--pattern", archive_name + ".sha256",
         "--pattern", archive_name + ".qualification.json", "--pattern", "inventory.json",
         "--pattern", "SHA256SUMS"])
    expected_files = {archive_name, archive_name + ".sha256", archive_name + ".qualification.json",
                      "inventory.json", "SHA256SUMS"}
    try:
        entries = list(directory.iterdir())
    except OSError:
        raise DeliveryError("release-asset-roster-mismatch") from None
    if (len(entries) != len(expected_files) or {path.name for path in entries} != expected_files
            or any(path.is_symlink() or not path.is_file() for path in entries)):
        raise DeliveryError("release-asset-roster-mismatch")
    limits = {archive_name: promote.MAX_LIBRETRO_ARCHIVE_BYTES,
              archive_name + ".sha256": 256,
              archive_name + ".qualification.json": promote.MAX_LIBRETRO_RECEIPT_BYTES,
              "inventory.json": 1024 * 1024, "SHA256SUMS": 4096}
    if any(path.stat().st_size > limits[path.name] for path in entries):
        raise DeliveryError("release-asset-size-limit")
    inventory_path = directory / "inventory.json"
    try:
        inventory_stat = inventory_path.lstat()
        if inventory_path.is_symlink() or not inventory_path.is_file() or inventory_stat.st_size > 1024 * 1024:
            raise DeliveryError("release-inventory-missing-or-invalid")
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise DeliveryError("release-inventory-missing-or-invalid") from None
    if (inventory.get("run_id") != str(args.run_id)
            or inventory.get("run_attempt") != str(args.run_attempt)):
        raise DeliveryError("libretro-inventory-run-attempt-mismatch")
    rows = inventory.get("assets")
    expected_archive = f"genewhip-{args.version}-linux-x86_64-libretro.tar.gz"
    expected_names = {expected_archive, expected_archive + ".sha256", expected_archive + ".qualification.json"}
    if not isinstance(rows, dict) or set(rows) != expected_names:
        raise DeliveryError("inventory-package-roster-incomplete")
    digest_rows: dict[str, str] = {}
    for name, row in rows.items():
        path = directory / name
        try:
            info = path.lstat()
        except OSError:
            raise DeliveryError("release-asset-missing-or-invalid") from None
        maximum = (promote.MAX_LIBRETRO_ARCHIVE_BYTES if name.endswith(".tar.gz") else
                   promote.MAX_LIBRETRO_RECEIPT_BYTES if name.endswith(".json") else 256)
        if path.is_symlink() or not path.is_file() or info.st_size > maximum:
            raise DeliveryError("release-asset-missing-or-invalid")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if (not isinstance(row, dict) or row.get("sha256") != digest
                or row.get("size") != info.st_size):
            raise DeliveryError("release-asset-digest-mismatch")
        digest_rows[name] = digest
    # The attested inventory binds the sidecar and qualification receipt bytes.
    # Sigstore provenance is required for the archive and inventory subjects.
    attested_paths = [directory / expected_archive, inventory_path]
    for path in attested_paths:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        try:
            promote.verify_attestation(path, args.repository, args.source_sha,
                                       str(args.run_id), args.run_attempt, expected_sha256=digest)
        except promote.PromotionError as error:
            raise DeliveryError(str(error)) from None
    problems = promote.validate_v03_libretro_inventory(directory, inventory, args.source_sha)
    if problems:
        raise DeliveryError(problems[0])
    digest_rows["inventory.json"] = hashlib.sha256(inventory_path.read_bytes()).hexdigest()
    release_info = validate_release(release, args.repository, args.release_tag,
                                    directory, args.source_sha, args.version)
    evidence = {"schema": "genewhip-v03-libretro-delivery-v1", "outcome": "qualified",
                "repository": args.repository, "version": args.version, "release_tag": args.release_tag,
                "source_sha": args.source_sha, "qualification": {"run_id": str(args.run_id),
                "run_attempt": args.run_attempt, "workflow": ".github/workflows/ci.yml"},
                "publisher": {"run_id": str(publisher_id), "run_attempt": publisher_attempt,
                "workflow": ".github/workflows/release.yml", "correlation_id": correlation},
                "asset_digests": digest_rows, "release": {"tag": release_info["tag"],
                    "version": release_info["version"], "source_sha": release_info["source_sha"],
                    "release_url": release_info["release_url"], "assets": release_info["assets"]},
                "downloaded_bytes": "verified", "linux_adoption": "not_run"}
    if args.linux_adoption:
        evidence["adoption"] = run_v03_linux_adoption(args, directory, evidence)
        evidence["linux_adoption"] = "pass"
    _write_json(args.evidence_out, evidence)
    return evidence


def run_v03_linux_adoption(args: argparse.Namespace, directory: pathlib.Path,
                           evidence: dict[str, Any]) -> dict[str, Any]:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        raise DeliveryError("linux-adoption-requires-linux-x86_64")
    try:
        source = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True,
                                 capture_output=True, timeout=10, check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        raise DeliveryError("linux-adoption-source-identity-unavailable") from None
    if source != args.source_sha:
        raise DeliveryError("linux-adoption-source-checkout-mismatch")
    module = directory / f"genewhip-{args.version}-linux-x86_64-libretro.tar.gz"
    with tempfile.TemporaryDirectory(prefix="genewhip-v03-adoption-") as temporary:
        build_dir = pathlib.Path(temporary) / "build"
        try:
            subprocess.run(["cmake", "-S", str(ROOT), "-B", str(build_dir), "-DBUILD_TESTING=ON",
                            "-DGENEWHIP_BUILD_LIBRETRO=ON", "-DGENEWHIP_BUILD_DESKTOP=OFF",
                            "-DCMAKE_BUILD_TYPE=Release"], cwd=ROOT,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=120, check=True)
            subprocess.run(["cmake", "--build", str(build_dir), "--target", "libretro_host",
                            "--parallel", "2"], cwd=ROOT, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,
                           timeout=180, check=True)
            extracted = pathlib.Path(temporary) / "genewhip_libretro.so"
            with __import__("tarfile").open(module, "r:gz") as archive:
                item = archive.getmember("genewhip_libretro.so")
                stream = archive.extractfile(item)
                if stream is None:
                    raise DeliveryError("linux-adoption-module-missing")
                module_bytes = stream.read(promote.MAX_LIBRETRO_ARCHIVE_BYTES + 1)
                if len(module_bytes) > promote.MAX_LIBRETRO_ARCHIVE_BYTES:
                    raise DeliveryError("linux-adoption-module-size-limit")
                module_sha256 = hashlib.sha256(module_bytes).hexdigest()
                extracted.write_bytes(module_bytes)
            result = subprocess.run([str(build_dir / "libretro_host"), "smoke",
                                     str(extracted), str(build_dir / "diagnostic.bin")],
                                    cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=30, check=False)
            if result.returncode:
                raise DeliveryError("downloaded-libretro-adoption-failed")
        except DeliveryError:
            raise
        except (OSError, ValueError, __import__("tarfile").TarError,
                subprocess.SubprocessError):
            raise DeliveryError("linux-adoption-host-or-smoke-failed") from None
    adoption_run_id = os.environ.get("GITHUB_RUN_ID")
    adoption_attempt = os.environ.get("GITHUB_RUN_ATTEMPT")
    workflow_ref = os.environ.get("GITHUB_WORKFLOW_REF")
    if adoption_run_id and not adoption_run_id.isdigit():
        adoption_run_id = None
    if adoption_attempt and (not adoption_attempt.isdigit() or int(adoption_attempt) < 1):
        adoption_attempt = None
    expected_workflow_ref = (
        f"{args.repository}/.github/workflows/libretro-adoption.yml@refs/heads/main")
    if workflow_ref != expected_workflow_ref:
        workflow_ref = None
    return {"outcome": "pass", "host": "linux-x86_64-libretro_host",
            "fixture": "generated-public-diagnostic", "source_sha": args.source_sha,
            "downloaded_module_sha256": evidence["asset_digests"][module.name],
            "module_sha256": module_sha256,
            "commands": ["cmake --build <temporary-build> --target libretro_host --parallel 2",
                         "libretro_host smoke <downloaded-module> <diagnostic-fixture>"],
            "adoption_workflow": workflow_ref, "adoption_run_id": adoption_run_id,
            "adoption_run_attempt": adoption_attempt,
            "qualification_run_id": str(args.run_id), "qualification_run_attempt": args.run_attempt}


def make_v03_failure(args: argparse.Namespace, reason: str) -> dict[str, Any]:
    return {"schema": "genewhip-v03-libretro-delivery-v1", "outcome": "failed",
            "repository": args.repository if promote.REPO_RE.fullmatch(args.repository or "") else None,
            "version": args.version if args.version in V03_RELEASE_VERSIONS else None,
            "release_tag": args.release_tag if re.fullmatch(r"v0\.3\.[01]", args.release_tag or "") else None,
            "source_sha": args.source_sha if SHA_RE.fullmatch(args.source_sha or "") else None,
            "qualification": {"run_id": str(args.run_id) if str(args.run_id or "").isdigit() else None,
                "run_attempt": args.run_attempt if type(args.run_attempt) is int and args.run_attempt > 0 else None,
                "workflow": ".github/workflows/ci.yml"},
            "downloaded_bytes": "not_qualified", "linux_adoption": "not_run",
            "blocker": reason}


def resolve_download_context(args: argparse.Namespace, spec) -> dict[str, Any]:
    """Validate the exact per-release qualification run before any download."""
    prefix = spec.blocker_prefix
    if (args.version != spec.version or args.release_tag != "v" + args.version
            or not promote.REPO_RE.fullmatch(args.repository or "")
            or not SHA_RE.fullmatch(args.source_sha or "")
            or not str(args.run_id or "").isdigit()
            or type(args.run_attempt) is not int or args.run_attempt < 1):
        raise DeliveryError(prefix + "-download-identity-invalid")
    if args.evidence_out.resolve() == args.download_dir.resolve():
        raise DeliveryError(prefix + "-evidence-overwrites-download-directory")
    run_id, attempt = str(args.run_id), args.run_attempt
    run = _gh_json(["run", "view", run_id, "--repo", args.repository, "--attempt", str(attempt),
                    "--json", "attempt,event,headSha,status,conclusion,jobs,databaseId"])
    if (run.get("event") != "push" or run.get("headSha") != args.source_sha
            or run.get("status") != "completed" or run.get("conclusion") != "success"
            or str(run.get("databaseId")) != run_id or run.get("attempt") != attempt):
        raise DeliveryError(prefix + "-source-run-identity-invalid")
    jobs = run.get("jobs")
    required = spec.required_jobs
    if not isinstance(jobs, list):
        raise DeliveryError(prefix + "-source-jobs-unavailable")
    observed: dict[str, list[dict[str, Any]]] = {}
    for job in jobs:
        if isinstance(job, dict) and isinstance(job.get("name"), str):
            observed.setdefault(job["name"], []).append(job)
    if any(len(observed.get(name, [])) != 1 or observed[name][0].get("status") != "completed"
           or observed[name][0].get("conclusion") != "success" for name in required):
        raise DeliveryError(prefix + "-source-required-job-invalid")
    identity = _gh_json(["api", f"repos/{args.repository}/actions/runs/{run_id}/attempts/{attempt}"])
    if validate_workflow_identity(identity, ".github/workflows/ci.yml", args.source_sha, "push"):
        raise DeliveryError(prefix + "-source-workflow-identity-invalid")
    if identity.get("head_branch") != "main" or str(identity.get("id")) != run_id \
            or identity.get("run_attempt") != attempt:
        raise DeliveryError(prefix + "-source-workflow-attempt-invalid")
    args.source_run = run
    args.source_workflow = identity
    return {"run": run, "workflow": identity}


def expected_files(spec) -> set[str]:
    names = {name for archive in spec.archives.values()
             for name in (archive, archive + ".sha256", archive + ".qualification.json")}
    names.update({"inventory.json", "SHA256SUMS"})
    return names


def size_limit(spec, name: str) -> int:
    if name.endswith(".tar.gz"):
        return MAX_DELIVERY_ARCHIVE_BYTES
    if name.endswith(".sha256"):
        return MAX_DELIVERY_SIDECAR_BYTES
    return MAX_DELIVERY_JSON_BYTES


def verify_download(args: argparse.Namespace, spec) -> dict[str, Any]:
    # The side effect that matters is the context resolution itself: it sets
    # args.source_run/args.source_workflow, which the publisher checks below
    # read. Callers may have resolved it already, so only resolve when absent.
    if (getattr(args, "context", None) is None
            and getattr(args, f"{spec.blocker_prefix}_context", None) is None):
        resolve_download_context(args, spec)
    prefix = spec.blocker_prefix
    directory = _safe_path(args.download_dir)
    if directory.exists() and (directory.is_symlink() or any(directory.iterdir())):
        raise DeliveryError("download-directory-not-empty")
    directory.mkdir(parents=True, exist_ok=True)
    release = _gh_json(["api", f"repos/{args.repository}/releases/tags/{args.release_tag}"])
    publishers = _gh_json(["api", f"repos/{args.repository}/actions/workflows/release.yml/runs?event=workflow_dispatch&branch=main&per_page=100"])
    publisher, correlation = select_v03_publisher_run(
        publishers, args.source_sha, str(args.run_id), args.run_attempt)
    if (publisher.get("status") != "completed" or publisher.get("conclusion") != "success"
            or publisher.get("head_branch") != "main"
            or publisher.get("path") != ".github/workflows/release.yml"):
        raise DeliveryError(prefix + "-publisher-run-identity-invalid")
    publisher_id, publisher_attempt = publisher.get("id"), publisher.get("run_attempt")
    publisher_identity = _gh_json(["api", f"repos/{args.repository}/actions/runs/{publisher_id}/attempts/{publisher_attempt}"])
    if (validate_workflow_identity(publisher_identity, ".github/workflows/release.yml",
                                   publisher.get("head_sha"), "workflow_dispatch")
            or publisher_identity.get("head_branch") != "main"
            or str(publisher_identity.get("id")) != str(publisher_id)
            or publisher_identity.get("run_attempt") != publisher_attempt):
        raise DeliveryError(prefix + "-publisher-workflow-identity-invalid")
    publisher_run = _gh_json(["run", "view", str(publisher_id), "--repo", args.repository,
                              "--attempt", str(publisher_attempt), "--json",
                              "attempt,event,headSha,status,conclusion,jobs,displayTitle,databaseId"])
    problems = validate_publisher_run(publisher_run, publisher.get("head_sha"), str(args.run_id),
                                      args.run_attempt, correlation,
                                      qualified_source_sha=args.source_sha)
    if (problems or str(publisher_run.get("databaseId")) != str(publisher_id)
            or publisher_run.get("attempt") != publisher_attempt):
        raise DeliveryError(prefix + "-publisher-run-qualification-invalid")
    ref = _gh_json(["api", f"repos/{args.repository}/git/ref/tags/{args.release_tag}"])
    tag_object = ref.get("object") if isinstance(ref, dict) else None
    if not isinstance(tag_object, dict) or not isinstance(tag_object.get("sha"), str):
        raise DeliveryError("release-tag-source-mismatch")
    tag_sha = tag_object["sha"]
    if tag_object.get("type") == "tag":
        annotated = _gh_json(["api", f"repos/{args.repository}/git/tags/{tag_sha}"])
        target = annotated.get("object") if isinstance(annotated, dict) else None
        if not isinstance(target, dict) or target.get("type") != "commit":
            raise DeliveryError("release-tag-target-invalid")
        tag_sha = target.get("sha")
    if tag_sha != args.source_sha:
        raise DeliveryError("release-tag-source-mismatch")
    patterns: list[str] = []
    for archive in spec.archives.values():
        patterns.extend(["--pattern", archive, "--pattern", archive + ".sha256",
                         "--pattern", archive + ".qualification.json"])
    patterns.extend(["--pattern", "inventory.json", "--pattern", "SHA256SUMS"])
    _gh(["release", "download", args.release_tag, "--repo", args.repository,
         "--dir", str(directory), *patterns])
    expected = expected_files(spec)
    try:
        entries = list(directory.iterdir())
    except OSError:
        raise DeliveryError("release-asset-roster-mismatch") from None
    if (len(entries) != len(expected) or {path.name for path in entries} != expected
            or any(path.is_symlink() or not path.is_file() for path in entries)):
        raise DeliveryError("release-asset-roster-mismatch")
    if any(path.stat().st_size > size_limit(spec, path.name) for path in entries):
        raise DeliveryError("release-asset-size-limit")
    inventory_path = directory / "inventory.json"
    try:
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise DeliveryError("release-inventory-missing-or-invalid") from None
    if (inventory.get("run_id") != str(args.run_id)
            or inventory.get("run_attempt") != str(args.run_attempt)):
        raise DeliveryError(prefix + "-inventory-run-attempt-mismatch")
    problems = promote.validate_combined_inventory(directory, inventory, args.source_sha, spec)
    if problems:
        raise DeliveryError(problems[0])
    digest_rows: dict[str, str] = {}
    for name in sorted(expected - {"inventory.json", "SHA256SUMS"}):
        digest_rows[name] = hashlib.sha256((directory / name).read_bytes()).hexdigest()
    for archive in spec.archives.values():
        path = directory / archive
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        try:
            promote.verify_attestation(path, args.repository, args.source_sha,
                                       str(args.run_id), args.run_attempt, expected_sha256=digest)
        except promote.PromotionError as error:
            raise DeliveryError(str(error)) from None
    inventory_digest = hashlib.sha256(inventory_path.read_bytes()).hexdigest()
    try:
        promote.verify_attestation(inventory_path, args.repository, args.source_sha,
                                   str(args.run_id), args.run_attempt, expected_sha256=inventory_digest)
    except promote.PromotionError as error:
        raise DeliveryError(str(error)) from None
    digest_rows["inventory.json"] = inventory_digest
    digest_rows["SHA256SUMS"] = hashlib.sha256((directory / "SHA256SUMS").read_bytes()).hexdigest()
    release_info = validate_release(release, args.repository, args.release_tag,
                                    directory, args.source_sha, args.version)
    evidence = {"schema": spec.delivery_schema, "outcome": "qualified",
                "repository": args.repository, "version": args.version,
                "release_tag": args.release_tag, "source_sha": args.source_sha,
                "qualification": {"run_id": str(args.run_id),
                                  "run_attempt": args.run_attempt,
                                  "workflow": ".github/workflows/ci.yml"},
                "publisher": {"run_id": str(publisher_id), "run_attempt": publisher_attempt,
                              "workflow": ".github/workflows/release.yml",
                              "correlation_id": correlation},
                "asset_digests": digest_rows,
                "release": {"tag": release_info["tag"], "version": release_info["version"],
                            "source_sha": release_info["source_sha"],
                            "release_url": release_info["release_url"],
                            "assets": release_info["assets"]},
                "downloaded_bytes": "verified", "adoption": "not_run",
                "release_signature_status": "unsigned_and_unnotarized"}
    _write_json(args.evidence_out, evidence)
    return evidence


def validate_delivery_record(evidence: Any, spec) -> list[str]:
    """Shape-only validation of a recorded download; GitHub provenance is not reauthenticated."""
    prefix = spec.blocker_prefix
    if not isinstance(evidence, dict) or evidence.get("schema") != spec.delivery_schema:
        return [prefix + "-record-schema-invalid"]
    if evidence.get("outcome") != "qualified":
        return [prefix + "-record-outcome-invalid"]
    if (evidence.get("version") != spec.version
            or evidence.get("release_tag") != "v" + spec.version):
        return [prefix + "-record-version-invalid"]
    if not promote.REPO_RE.fullmatch(str(evidence.get("repository", ""))):
        return [prefix + "-record-repository-invalid"]
    if not SHA_RE.fullmatch(str(evidence.get("source_sha", ""))):
        return [prefix + "-record-source-invalid"]
    if evidence.get("downloaded_bytes") != "verified":
        return [prefix + "-record-download-state-invalid"]
    if evidence.get("adoption") not in ("not_run", "pass", "partial", "unknown", "failed"):
        return [prefix + "-record-adoption-invalid"]
    if evidence.get("release_signature_status") != "unsigned_and_unnotarized":
        return [prefix + "-record-signature-status-invalid"]
    digests = evidence.get("asset_digests")
    if not isinstance(digests, dict) or set(digests) != expected_files(spec):
        return [prefix + "-record-asset-roster-invalid"]
    if any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
           for value in digests.values()):
        return [prefix + "-record-digest-invalid"]
    release = evidence.get("release")
    if not isinstance(release, dict) or release.get("source_sha") != evidence.get("source_sha"):
        return [prefix + "-record-release-source-invalid"]
    expected_url = (f"https://github.com/{evidence['repository']}/releases/tag/"
                    f"{evidence['release_tag']}")
    if release.get("release_url") != expected_url:
        return [prefix + "-record-release-url-invalid"]
    for key in ("qualification", "publisher"):
        block = evidence.get(key)
        if (not isinstance(block, dict) or not str(block.get("run_id", "")).isdigit()
                or type(block.get("run_attempt")) is not int or block["run_attempt"] < 1):
            return [f"{prefix}-record-{key}-invalid"]
    return []


def make_failure(args: argparse.Namespace, spec, reason: str) -> dict[str, Any]:
    return {"schema": spec.delivery_schema, "outcome": "failed",
            "repository": args.repository if promote.REPO_RE.fullmatch(args.repository or "") else None,
            "version": spec.version if args.version == spec.version else None,
            "release_tag": args.release_tag if args.release_tag == "v" + spec.version else None,
            "source_sha": args.source_sha if SHA_RE.fullmatch(args.source_sha or "") else None,
            "downloaded_bytes": "not_verified", "adoption": "not_run",
            "blocker": reason}


def resolve_v04_download_context(args: argparse.Namespace) -> dict[str, Any]:
    return resolve_download_context(args, promote.V04_SPEC)


def _v04_expected_files() -> set[str]:
    return expected_files(promote.V04_SPEC)


def _v04_size_limit(name: str) -> int:
    return size_limit(promote.V04_SPEC, name)


def verify_v04_download(args: argparse.Namespace) -> dict[str, Any]:
    return verify_download(args, promote.V04_SPEC)


def validate_v04_delivery_record(evidence: Any) -> list[str]:
    return validate_delivery_record(evidence, promote.V04_SPEC)


def make_v04_failure(args: argparse.Namespace, reason: str) -> dict[str, Any]:
    return make_failure(args, promote.V04_SPEC, reason)


def resolve_v05_download_context(args: argparse.Namespace) -> dict[str, Any]:
    return resolve_download_context(args, promote.V05_SPEC)


def _v05_expected_files() -> set[str]:
    return expected_files(promote.V05_SPEC)


def _v05_size_limit(name: str) -> int:
    return size_limit(promote.V05_SPEC, name)


def verify_v05_download(args: argparse.Namespace) -> dict[str, Any]:
    return verify_download(args, promote.V05_SPEC)


def validate_v05_delivery_record(evidence: Any) -> list[str]:
    return validate_delivery_record(evidence, promote.V05_SPEC)


def make_v05_failure(args: argparse.Namespace, reason: str) -> dict[str, Any]:
    return make_failure(args, promote.V05_SPEC, reason)


def resolve_v06_download_context(args: argparse.Namespace) -> dict[str, Any]:
    return resolve_download_context(args, promote.V06_SPEC)


def _v06_expected_files() -> set[str]:
    return expected_files(promote.V06_SPEC)


def _v06_size_limit(name: str) -> int:
    return size_limit(promote.V06_SPEC, name)


def verify_v06_download(args: argparse.Namespace) -> dict[str, Any]:
    return verify_download(args, promote.V06_SPEC)


def validate_v06_delivery_record(evidence: Any) -> list[str]:
    return validate_delivery_record(evidence, promote.V06_SPEC)


def make_v06_failure(args: argparse.Namespace, reason: str) -> dict[str, Any]:
    return make_failure(args, promote.V06_SPEC, reason)


def resolve_v07_download_context(args: argparse.Namespace) -> dict[str, Any]:
    return resolve_download_context(args, promote.V07_SPEC)


def _v07_expected_files() -> set[str]:
    return expected_files(promote.V07_SPEC)


def verify_v07_download(args: argparse.Namespace) -> dict[str, Any]:
    return verify_download(args, promote.V07_SPEC)


def validate_v07_delivery_record(evidence: Any,
                                 require_publication: bool = False) -> list[str]:
    """Validate the v0.7 record, optionally requiring the publication blocks.

    The downloaded-bytes record (``adoption: not_run``) predates publication and
    carries only the base shape. The release record adds the generated
    publication/source-commit/tag-commit/unknowns fields. Callers that validate
    a release record pass ``require_publication=True``; a record that already
    carries the publication fields is always checked for them, so removing the
    block from a release record cannot downgrade it to the base shape.
    """
    problems = validate_delivery_record(evidence, promote.V07_SPEC)
    if problems:
        return problems
    if not (require_publication or "publication" in evidence
            or "source_commit" in evidence):
        return []
    prefix = promote.V07_SPEC.blocker_prefix
    for key in ("source_commit", "tag_commit"):
        if evidence.get(key) != evidence.get("source_sha"):
            return [f"{prefix}-record-{key.replace('_', '-')}-invalid"]
    publication = evidence.get("publication")
    if not isinstance(publication, dict):
        return [f"{prefix}-record-publication-invalid"]
    if (publication.get("tag") != evidence.get("release_tag")
            or publication.get("source_sha") != evidence.get("source_sha")
            or publication.get("tag_commit") != evidence.get("source_sha")):
        return [f"{prefix}-record-publication-invalid"]
    publisher = evidence["publisher"]
    if (str(publication.get("publisher_run_id")) != str(publisher.get("run_id"))
            or publication.get("publisher_run_attempt") != publisher.get("run_attempt")
            or publication.get("correlation_id") != publisher.get("correlation_id")):
        return [f"{prefix}-record-publication-invalid"]
    if publication.get("observed_asset_count") != len(evidence["asset_digests"]):
        return [f"{prefix}-record-publication-invalid"]
    if publication.get("release_signature_status") != evidence.get("release_signature_status"):
        return [f"{prefix}-record-publication-invalid"]
    if evidence.get("unknowns") != promote.V07_UNKNOWNS:
        return [f"{prefix}-record-unknowns-invalid"]
    if evidence.get("unproven_claims") != promote.V07_UNPROVEN_CLAIMS:
        return [f"{prefix}-record-unproven-claims-invalid"]
    return []


def make_v07_failure(args: argparse.Namespace, reason: str) -> dict[str, Any]:
    return make_failure(args, promote.V07_SPEC, reason)


def resolve_v08_download_context(args: argparse.Namespace) -> dict[str, Any]:
    return resolve_download_context(args, promote.V08_SPEC)


def verify_v08_download(args: argparse.Namespace) -> dict[str, Any]:
    return verify_download(args, promote.V08_SPEC)


def validate_v08_delivery_record(evidence: Any,
                                 require_publication: bool = False) -> list[str]:
    """Validate the v0.8 record, optionally requiring the publication blocks.

    The downloaded-bytes record (``adoption: not_run``) predates publication and
    carries only the base shape. The release record adds the generated
    publication/source-commit/tag-commit/unknowns fields. Callers that validate
    a release record pass ``require_publication=True``; a record that already
    carries the publication fields is always checked for them, so removing the
    block from a release record cannot downgrade it to the base shape.
    """
    problems = validate_delivery_record(evidence, promote.V08_SPEC)
    if problems:
        return problems
    if not (require_publication or "publication" in evidence
            or "source_commit" in evidence):
        return []
    prefix = promote.V08_SPEC.blocker_prefix
    for key in ("source_commit", "tag_commit"):
        if evidence.get(key) != evidence.get("source_sha"):
            return [f"{prefix}-record-{key.replace('_', '-')}-invalid"]
    publication = evidence.get("publication")
    if not isinstance(publication, dict):
        return [f"{prefix}-record-publication-invalid"]
    if (publication.get("tag") != evidence.get("release_tag")
            or publication.get("source_sha") != evidence.get("source_sha")
            or publication.get("tag_commit") != evidence.get("source_sha")):
        return [f"{prefix}-record-publication-invalid"]
    publisher = evidence["publisher"]
    if (str(publication.get("publisher_run_id")) != str(publisher.get("run_id"))
            or publication.get("publisher_run_attempt") != publisher.get("run_attempt")
            or publication.get("correlation_id") != publisher.get("correlation_id")):
        return [f"{prefix}-record-publication-invalid"]
    if publication.get("observed_asset_count") != len(evidence["asset_digests"]):
        return [f"{prefix}-record-publication-invalid"]
    if publication.get("release_signature_status") != evidence.get("release_signature_status"):
        return [f"{prefix}-record-publication-invalid"]
    if evidence.get("unknowns") != promote.V08_UNKNOWNS:
        return [f"{prefix}-record-unknowns-invalid"]
    if evidence.get("unproven_claims") != promote.V08_UNPROVEN_CLAIMS:
        return [f"{prefix}-record-unproven-claims-invalid"]
    return []


def make_v08_failure(args: argparse.Namespace, reason: str) -> dict[str, Any]:
    return make_failure(args, promote.V08_SPEC, reason)


def resolve_v09_download_context(args: argparse.Namespace) -> dict[str, Any]:
    return resolve_download_context(args, promote.V09_SPEC)


def verify_v09_download(args: argparse.Namespace) -> dict[str, Any]:
    return verify_download(args, promote.V09_SPEC)


def validate_v09_delivery_record(evidence: Any,
                                 require_publication: bool = False) -> list[str]:
    """Validate the v0.9 record, optionally requiring the publication blocks.

    The downloaded-bytes record (``adoption: not_run``) predates publication and
    carries only the base shape. The release record adds the generated
    publication/source-commit/tag-commit/unknowns fields. Callers that validate
    a release record pass ``require_publication=True``; a record that already
    carries the publication fields is always checked for them, so removing the
    block from a release record cannot downgrade it to the base shape.
    """
    problems = validate_delivery_record(evidence, promote.V09_SPEC)
    if problems:
        return problems
    if not (require_publication or "publication" in evidence
            or "source_commit" in evidence):
        return []
    prefix = promote.V09_SPEC.blocker_prefix
    for key in ("source_commit", "tag_commit"):
        if evidence.get(key) != evidence.get("source_sha"):
            return [f"{prefix}-record-{key.replace('_', '-')}-invalid"]
    publication = evidence.get("publication")
    if not isinstance(publication, dict):
        return [f"{prefix}-record-publication-invalid"]
    if (publication.get("tag") != evidence.get("release_tag")
            or publication.get("source_sha") != evidence.get("source_sha")
            or publication.get("tag_commit") != evidence.get("source_sha")):
        return [f"{prefix}-record-publication-invalid"]
    publisher = evidence["publisher"]
    if (str(publication.get("publisher_run_id")) != str(publisher.get("run_id"))
            or publication.get("publisher_run_attempt") != publisher.get("run_attempt")
            or publication.get("correlation_id") != publisher.get("correlation_id")):
        return [f"{prefix}-record-publication-invalid"]
    if publication.get("observed_asset_count") != len(evidence["asset_digests"]):
        return [f"{prefix}-record-publication-invalid"]
    if publication.get("release_signature_status") != evidence.get("release_signature_status"):
        return [f"{prefix}-record-publication-invalid"]
    if evidence.get("unknowns") != promote.V09_UNKNOWNS:
        return [f"{prefix}-record-unknowns-invalid"]
    if evidence.get("unproven_claims") != promote.V09_UNPROVEN_CLAIMS:
        return [f"{prefix}-record-unproven-claims-invalid"]
    return []


def make_v09_failure(args: argparse.Namespace, reason: str) -> dict[str, Any]:
    return make_failure(args, promote.V09_SPEC, reason)


def resolve_v091_download_context(args: argparse.Namespace) -> dict[str, Any]:
    return resolve_download_context(args, promote.V091_SPEC)


def verify_v091_download(args: argparse.Namespace) -> dict[str, Any]:
    return verify_download(args, promote.V091_SPEC)


def validate_v091_delivery_record(evidence: Any,
                                  require_publication: bool = False) -> list[str]:
    """Validate the v0.9.1 corrective record, optionally requiring publication.

    The corrective release reuses the v0.9 delivery schema and blocker prefix;
    its version and release tag distinguish it. The same publication-block rule
    applies: a record that carries the block is always checked for it.
    """
    problems = validate_delivery_record(evidence, promote.V091_SPEC)
    if problems:
        return problems
    if not (require_publication or "publication" in evidence
            or "source_commit" in evidence):
        return []
    prefix = promote.V091_SPEC.blocker_prefix
    for key in ("source_commit", "tag_commit"):
        if evidence.get(key) != evidence.get("source_sha"):
            return [f"{prefix}-record-{key.replace('_', '-')}-invalid"]
    publication = evidence.get("publication")
    if not isinstance(publication, dict):
        return [f"{prefix}-record-publication-invalid"]
    if (publication.get("tag") != evidence.get("release_tag")
            or publication.get("source_sha") != evidence.get("source_sha")
            or publication.get("tag_commit") != evidence.get("source_sha")):
        return [f"{prefix}-record-publication-invalid"]
    publisher = evidence["publisher"]
    if (str(publication.get("publisher_run_id")) != str(publisher.get("run_id"))
            or publication.get("publisher_run_attempt") != publisher.get("run_attempt")
            or publication.get("correlation_id") != publisher.get("correlation_id")):
        return [f"{prefix}-record-publication-invalid"]
    if publication.get("observed_asset_count") != len(evidence["asset_digests"]):
        return [f"{prefix}-record-publication-invalid"]
    if publication.get("release_signature_status") != evidence.get("release_signature_status"):
        return [f"{prefix}-record-publication-invalid"]
    if evidence.get("unknowns") != promote.V091_UNKNOWNS:
        return [f"{prefix}-record-unknowns-invalid"]
    if evidence.get("unproven_claims") != promote.V091_UNPROVEN_CLAIMS:
        return [f"{prefix}-record-unproven-claims-invalid"]
    return []


def make_v091_failure(args: argparse.Namespace, reason: str) -> dict[str, Any]:
    return make_failure(args, promote.V091_SPEC, reason)


def resolve_v12_download_context(args: argparse.Namespace) -> dict[str, Any]:
    return resolve_download_context(args, promote.V12_SPEC)


def verify_v12_download(args: argparse.Namespace) -> dict[str, Any]:
    return verify_download(args, promote.V12_SPEC)


def make_v12_failure(args: argparse.Namespace, reason: str) -> dict[str, Any]:
    return make_failure(args, promote.V12_SPEC, reason)


def make_v02_adoption_failure(packet: dict[str, Any], reason: str, *, published: bool) -> dict[str, Any]:
    """Record authenticated-path failure without converting readiness into final claims."""
    return {"schema": "genewhip-v02-downloaded-adoption-v1", "version": "0.2.0",
            "outcome": "failed", "final_qualified": False,
            "status": "published-but-failed" if published else "not-qualified",
            "blockers": [reason], "repository": packet["repository"],
            "tag": packet["release_tag"], "source_sha": packet["source_sha"],
            "prepublication_scope": V02_PREPUBLICATION_SCOPE,
            "prepublication_outcomes": packet["prepublication_outcomes"],
            "requirement_outcomes": {name: "not-qualified" for name in V02_REQUIREMENTS}}


def _run_v02_download_docs(command: list[str], directory: pathlib.Path):
    """Let the existing PGID owner cancel nested adoption work in the fixed window."""
    if promote.execution_window_active():
        from scripts.release.v02_qualification import _external, _load_phase7_window_module
        scope = _load_phase7_window_module().load_public_scope(ROOT,
            scope_path=os.environ.get("GENEWHIP_QUALIFICATION_SCOPE_PATH", ""),
            scope_sha256=os.environ.get("GENEWHIP_QUALIFICATION_SCOPE_SHA256", ""))
        timeout = promote.execution_window_timeout(900, phase="close") - scope[
            "per_child_limits"]["cleanup_grace_seconds"]
        if timeout <= 0:
            raise DeliveryError("download-adoption-cleanup-reserve-exhausted")
        file_size_limit = scope.get("per_child_limits", {}).get("max_binary_file_bytes")
        if type(file_size_limit) is not int or file_size_limit <= 0:
            raise DeliveryError("download-adoption-binary-file-limit-invalid")
        return _external(command, cwd=ROOT, check=False, phase="close",
            timeout=timeout, owned_roots=(directory,),
            file_size_limit_bytes=file_size_limit)
    return subprocess.run(command, cwd=ROOT, text=True, capture_output=True,
                          timeout=14400, check=False)


def verify_v02_download(args: argparse.Namespace) -> dict[str, Any]:
    packet = args.packet
    facts = getattr(args, "authenticated_facts", None)
    authenticated = facts is not None
    directory = None
    published = False
    try:
        if facts is None:
            facts = authenticate_v02_publisher_packet(packet, args.repository)
            authenticated = True
        published = isinstance(facts.get("release"), dict) and facts["release"].get("draft") is False
        directory = _safe_path(args.download_dir)
        evidence_out = _safe_path(args.evidence_out)
        if evidence_out == directory or directory in evidence_out.parents:
            raise DeliveryError("download-adoption-output-inside-immutable-subjects")
        if directory.exists():
            if directory.is_symlink() or any(directory.iterdir()):
                raise DeliveryError("download-directory-not-empty")
        else:
            directory.mkdir(parents=True)
        _gh(["release", "download", packet["release_tag"], "--repo", packet["repository"],
             "--dir", str(directory)])
        # Hash and verify signed provenance before archive extraction or bundled execution.
        verify_v02_subject_attestations(directory, packet)
        release_info = validate_release(facts["release"], packet["repository"],
                                        packet["release_tag"], directory, packet["source_sha"], "0.2.0")
        if (hashlib.sha256((directory / "inventory.json").read_bytes()).hexdigest()
                != packet["inventory_sha256"]):
            raise DeliveryError("release-inventory-digest-mismatch")
        observed = {row["name"]: row["sha256"] for row in release_info["assets"]}
        if observed != packet["asset_digests"]:
            raise DeliveryError("release-asset-digest-mismatch")
        docs_receipt_path = pathlib.Path(args.evidence_out).with_name(
            pathlib.Path(args.evidence_out).stem + "-docs.json")
        docs_path = _safe_path(docs_receipt_path)
        if directory == docs_path or directory in docs_path.parents:
            raise DeliveryError("downloaded-adoption-receipt-inside-immutable-subjects")
        result = _run_v02_download_docs(
            [sys.executable, str(ROOT / "tests/package/docs_commands.py"),
             "--public-download", "--publisher-packet", str(pathlib.Path(args.evidence)),
             "--local-artifacts", str(directory), "--version", "0.2.0", "--offline",
             "--out", str(docs_path)], directory)
        if result.returncode:
            raise DeliveryError("downloaded-package-adoption-smoke-failed")
        try:
            docs_receipt = _read_json(docs_path)
        except (OSError, json.JSONDecodeError):
            raise DeliveryError("downloaded-package-adoption-receipt-invalid") from None
        adoption = make_v02_adoption_receipt(packet, release_info, docs_receipt)
        adoption["docs_receipt"] = str(docs_path.relative_to(ROOT))
        _write_json(args.evidence_out, adoption)
        return adoption
    except (DeliveryError, OSError, ValueError, TypeError, KeyError,
            subprocess.SubprocessError, promote.PromotionError) as error:
        reason = str(error) if isinstance(error, (DeliveryError, promote.PromotionError)) else type(error).__name__
        if authenticated and validate_v02_publisher_packet(packet, args.repository) == []:
            _write_json(args.evidence_out,
                        make_v02_adoption_failure(packet, reason, published=published))
        raise DeliveryError(reason) from None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=False)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--prepare-merge", action="store_true")
    mode.add_argument("--run", action="store_true")
    mode.add_argument("--verify", action="store_true")
    parser.add_argument("--contracts-only", action="store_true")
    parser.add_argument("--download-only", action="store_true")
    parser.add_argument("--require-v02-qualification", action="store_true")
    parser.add_argument("--version", choices=promote.RELEASE_VERSIONS, default="0.1.0")
    parser.add_argument("--repository")
    parser.add_argument("--preflight", type=pathlib.Path)
    parser.add_argument("--pull-request", type=int)
    parser.add_argument("--expected-head")
    parser.add_argument("--expected-base")
    parser.add_argument("--timeout-seconds", type=int, default=21600)
    parser.add_argument("--evidence-out", type=pathlib.Path,
                        default=pathlib.Path("build/phase4/delivery-evidence.json"))
    parser.add_argument("--evidence", type=pathlib.Path,
                        default=pathlib.Path("build/phase4/delivery-evidence.json"))
    parser.add_argument("--source-sha")
    parser.add_argument("--run-id")
    parser.add_argument("--run-attempt", type=int)
    parser.add_argument("--release-tag")
    parser.add_argument("--download-dir", type=pathlib.Path,
                        default=pathlib.Path("build/phase4/downloaded-release"))
    parser.add_argument("--linux-adoption", action="store_true")
    parser.add_argument("--validate-libretro-evidence", type=pathlib.Path)
    parser.add_argument("--validate-v04-evidence", type=pathlib.Path)
    parser.add_argument("--validate-v05-evidence", type=pathlib.Path)
    parser.add_argument("--validate-v06-evidence", type=pathlib.Path)
    parser.add_argument("--validate-v07-evidence", type=pathlib.Path)
    parser.add_argument("--validate-v08-evidence", type=pathlib.Path)
    parser.add_argument("--validate-v09-evidence", type=pathlib.Path)
    parser.add_argument("--validate-v091-evidence", type=pathlib.Path)
    parser.add_argument("--require-publication", action="store_true",
                        help="require the v0.7/v0.8/v0.9/v0.9.1 publication/source-commit blocks")
    args = parser.parse_args()
    try:
        if not (args.self_test or args.prepare_merge or args.run or args.verify or args.contracts_only
                or args.validate_libretro_evidence or args.validate_v04_evidence
                or args.validate_v05_evidence or args.validate_v06_evidence
                or args.validate_v07_evidence or args.validate_v08_evidence
                or args.validate_v09_evidence or args.validate_v091_evidence):
            parser.error("select --self-test, --prepare-merge, --run, --verify, or --contracts-only")
        if args.release_tag is None:
            args.release_tag = "v" + args.version
        if args.validate_libretro_evidence:
            evidence = _read_json(args.validate_libretro_evidence)
            problems = validate_v03_delivery_record(evidence)
            if problems:
                raise DeliveryError(problems[0])
            print(json.dumps({"valid": True, "record_complete": True,
                              "external_claims_reverified": False}, sort_keys=True))
            return 0
        if args.validate_v04_evidence:
            evidence = _read_json(args.validate_v04_evidence)
            problems = validate_v04_delivery_record(evidence)
            if problems:
                raise DeliveryError(problems[0])
            print(json.dumps({"valid": True, "record_complete": True,
                              "external_claims_reverified": False}, sort_keys=True))
            return 0
        if args.validate_v05_evidence:
            evidence = _read_json(args.validate_v05_evidence)
            problems = validate_v05_delivery_record(evidence)
            if problems:
                raise DeliveryError(problems[0])
            print(json.dumps({"valid": True, "record_complete": True,
                              "external_claims_reverified": False}, sort_keys=True))
            return 0
        if args.validate_v06_evidence:
            evidence = _read_json(args.validate_v06_evidence)
            problems = validate_v06_delivery_record(evidence)
            if problems:
                raise DeliveryError(problems[0])
            print(json.dumps({"valid": True, "record_complete": True,
                              "external_claims_reverified": False}, sort_keys=True))
            return 0
        if args.validate_v07_evidence:
            evidence = _read_json(args.validate_v07_evidence)
            problems = validate_v07_delivery_record(
                evidence, require_publication=args.require_publication)
            if problems:
                raise DeliveryError(problems[0])
            print(json.dumps({"valid": True, "record_complete": True,
                              "external_claims_reverified": False}, sort_keys=True))
            return 0
        if args.validate_v08_evidence:
            evidence = _read_json(args.validate_v08_evidence)
            problems = validate_v08_delivery_record(
                evidence, require_publication=args.require_publication)
            if problems:
                raise DeliveryError(problems[0])
            print(json.dumps({"valid": True, "record_complete": True,
                              "external_claims_reverified": False}, sort_keys=True))
            return 0
        if args.validate_v09_evidence:
            evidence = _read_json(args.validate_v09_evidence)
            problems = validate_v09_delivery_record(
                evidence, require_publication=args.require_publication)
            if problems:
                raise DeliveryError(problems[0])
            print(json.dumps({"valid": True, "record_complete": True,
                              "external_claims_reverified": False}, sort_keys=True))
            return 0
        if args.validate_v091_evidence:
            evidence = _read_json(args.validate_v091_evidence)
            problems = validate_v091_delivery_record(
                evidence, require_publication=args.require_publication)
            if problems:
                raise DeliveryError(problems[0])
            print(json.dumps({"valid": True, "record_complete": True,
                              "external_claims_reverified": False}, sort_keys=True))
            return 0
        if args.contracts_only:
            result = self_test()
            print(json.dumps(result, sort_keys=True))
            return 0 if result["pass"] else 1
        if args.self_test:
            result = self_test()
            print(json.dumps(result, sort_keys=True))
            return 0 if result["pass"] else 1
        if args.download_only:
            if not args.verify:
                parser.error("--download-only requires --verify")
            if args.version in V03_RELEASE_VERSIONS:
                if not args.repository or not args.source_sha or not args.run_id or args.run_attempt is None:
                    parser.error("v0.3 --download-only requires repository, source SHA, run ID and attempt")
                args.v03_context = resolve_v03_download_context(args)
                result = verify_release(args)
                print(json.dumps(result, sort_keys=True))
                return 0
            if args.version == V04_RELEASE_VERSION:
                if not args.repository or not args.source_sha or not args.run_id or args.run_attempt is None:
                    parser.error("v0.4 --download-only requires repository, source SHA, run ID and attempt")
                args.v04_context = resolve_v04_download_context(args)
                result = verify_release(args)
                print(json.dumps(result, sort_keys=True))
                return 0
            if args.version == V05_RELEASE_VERSION:
                if not args.repository or not args.source_sha or not args.run_id or args.run_attempt is None:
                    parser.error("v0.5 --download-only requires repository, source SHA, run ID and attempt")
                args.v05_context = resolve_v05_download_context(args)
                result = verify_release(args)
                print(json.dumps(result, sort_keys=True))
                return 0
            if args.version == V07_RELEASE_VERSION:
                if not args.repository or not args.source_sha or not args.run_id or args.run_attempt is None:
                    parser.error("v0.7 --download-only requires repository, source SHA, run ID and attempt")
                args.spec = promote.V07_SPEC
                args.context = resolve_v07_download_context(args)
                result = verify_release(args)
                print(json.dumps(result, sort_keys=True))
                return 0
            if args.version == V08_RELEASE_VERSION:
                if not args.repository or not args.source_sha or not args.run_id or args.run_attempt is None:
                    parser.error("v0.8 --download-only requires repository, source SHA, run ID and attempt")
                args.spec = promote.V08_SPEC
                args.context = resolve_v08_download_context(args)
                result = verify_release(args)
                print(json.dumps(result, sort_keys=True))
                return 0
            if args.version == V09_RELEASE_VERSION:
                if not args.repository or not args.source_sha or not args.run_id or args.run_attempt is None:
                    parser.error("v0.9 --download-only requires repository, source SHA, run ID and attempt")
                args.spec = promote.V09_SPEC
                args.context = resolve_v09_download_context(args)
                result = verify_release(args)
                print(json.dumps(result, sort_keys=True))
                return 0
            if args.version == V091_RELEASE_VERSION:
                if not args.repository or not args.source_sha or not args.run_id or args.run_attempt is None:
                    parser.error("v0.9.1 --download-only requires repository, source SHA, run ID and attempt")
                args.spec = promote.V091_SPEC
                args.context = resolve_v091_download_context(args)
                result = verify_release(args)
                print(json.dumps(result, sort_keys=True))
                return 0
            if args.version == V06_RELEASE_VERSION:
                if not args.repository or not args.source_sha or not args.run_id or args.run_attempt is None:
                    parser.error("v0.6 --download-only requires repository, source SHA, run ID and attempt")
                args.spec = promote.V06_SPEC
                args.context = resolve_v06_download_context(args)
                result = verify_release(args)
                print(json.dumps(result, sort_keys=True))
                return 0
            if args.version == V12_RELEASE_VERSION:
                if not args.repository or not args.source_sha or not args.run_id or args.run_attempt is None:
                    parser.error("v0.12 --download-only requires repository, source SHA, run ID and attempt")
                args.spec = promote.V12_SPEC
                args.context = resolve_v12_download_context(args)
                result = verify_release(args)
                print(json.dumps(result, sort_keys=True))
                return 0
            try:
                resolve_v02_download_context(args)
            except (DeliveryError, OSError, ValueError, TypeError, KeyError) as error:
                reason = str(error) if isinstance(error, DeliveryError) else type(error).__name__
                print("BLOCKED: " + reason, file=sys.stderr)
                return 1
            result = verify_release(args)
            print(json.dumps(result, sort_keys=True))
            return 0
        if not args.repository or not args.preflight:
            parser.error("--prepare-merge/--run/--verify require --repository and --preflight")
        if args.require_v02_qualification and args.version != "0.2.0":
            parser.error("--require-v02-qualification requires --version 0.2.0")
        if args.version == "0.2.0" and args.run and not args.require_v02_qualification:
            parser.error("v0.2 --run requires --require-v02-qualification")
        if args.timeout_seconds < 1 or args.timeout_seconds > 86400:
            parser.error("--timeout-seconds must be from 1 through 86400")
        if args.prepare_merge or args.run:
            if args.pull_request is None or args.expected_head is None or args.expected_base is None:
                parser.error("--prepare-merge/--run require --pull-request and both expected identities")
        result = (prepare_merge(args) if args.prepare_merge else
                  run_delivery(args) if args.run else verify_release(args))
        print(json.dumps(result, sort_keys=True))
        return 0
    except (DeliveryError, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, DeliveryError) else type(error).__name__
        if (args.download_only and args.version in V03_RELEASE_VERSIONS
                and args.evidence_out is not None):
            try:
                _write_json(args.evidence_out, make_v03_failure(args, reason))
            except (DeliveryError, OSError, ValueError, TypeError):
                pass
        if (args.download_only and args.version == V04_RELEASE_VERSION
                and args.evidence_out is not None):
            try:
                _write_json(args.evidence_out, make_v04_failure(args, reason))
            except (DeliveryError, OSError, ValueError, TypeError):
                pass
        if (args.download_only and args.version == V05_RELEASE_VERSION
                and args.evidence_out is not None):
            try:
                _write_json(args.evidence_out, make_v05_failure(args, reason))
            except (DeliveryError, OSError, ValueError, TypeError):
                pass
        if (args.download_only and args.version == V07_RELEASE_VERSION
                and args.evidence_out is not None):
            try:
                _write_json(args.evidence_out, make_v07_failure(args, reason))
            except (DeliveryError, OSError, ValueError, TypeError):
                pass
        if (args.download_only and args.version == V08_RELEASE_VERSION
                and args.evidence_out is not None):
            try:
                _write_json(args.evidence_out, make_v08_failure(args, reason))
            except (DeliveryError, OSError, ValueError, TypeError):
                pass
        if (args.download_only and args.version == V09_RELEASE_VERSION
                and args.evidence_out is not None):
            try:
                _write_json(args.evidence_out, make_v09_failure(args, reason))
            except (DeliveryError, OSError, ValueError, TypeError):
                pass
        if (args.download_only and args.version == V091_RELEASE_VERSION
                and args.evidence_out is not None):
            try:
                _write_json(args.evidence_out, make_v091_failure(args, reason))
            except (DeliveryError, OSError, ValueError, TypeError):
                pass
        if (args.download_only and args.version == V06_RELEASE_VERSION
                and args.evidence_out is not None):
            try:
                _write_json(args.evidence_out, make_v06_failure(args, reason))
            except (DeliveryError, OSError, ValueError, TypeError):
                pass
        if (args.download_only and args.version == V12_RELEASE_VERSION
                and args.evidence_out is not None):
            try:
                _write_json(args.evidence_out, make_v12_failure(args, reason))
            except (DeliveryError, OSError, ValueError, TypeError):
                pass
        print("BLOCKED: " + reason,
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
