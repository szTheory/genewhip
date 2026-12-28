#!/usr/bin/env python3
"""Phase 28 combined eleven-file v6 release inventory contract."""
from __future__ import annotations

import hashlib
import io
import json
import pathlib
import sys
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.release import promote  # noqa: E402
from scripts.release import spec as release_spec  # noqa: E402
from scripts.ci import verify_attestation_inputs as attestation  # noqa: E402

VERSION = "0.6.0"
SOURCE = "a" * 40
RUN_ID = "7"
RUN_ATTEMPT = "2"
ROSTER_PATH = ROOT / "packaging/v06-members.json"
ROSTER = json.loads(ROSTER_PATH.read_text(encoding="utf-8"))


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit("FAIL: " + message)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tar_bytes(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in sorted(members.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def roster_for(spec):
    return json.loads((ROOT / spec.roster_path).read_text(encoding="utf-8"))


def mac_assets(kind: str, metadata_source: str = SOURCE,
               metadata_version: str = VERSION, spec=None) -> dict[str, bytes]:
    spec = spec or promote.V06_SPEC
    archive_name = spec.archives[kind]
    root = archive_name.removesuffix(".tar.gz")
    roster = roster_for(spec)["sdk" if kind == promote.V04_KIND_SDK else "desktop"]["members"]
    members = {root + "/" + row["path"]: ("member:" + row["path"]).encode()
               for row in roster}
    members[root + "/metadata.json"] = json.dumps({
        "version": metadata_version, "release_version": metadata_version,
        "source_revision": metadata_source}).encode()
    members[root + "/checksums.json"] = b"{}"
    return members


def linux_assets(version: str = VERSION) -> dict[str, bytes]:
    info = ('display_name = "Genewhip"\ncorename = "genewhip_libretro"\n'
            'version = "%s"\nsupported_extensions = "bin|gen"\n'
            'need_fullpath = "false"\nblock_extract = "false"\nsupports_no_game = "false"\n'
            % version).encode()
    module = bytearray(64)
    module[:6] = b"\x7fELF\x02\x01"
    module[18:20] = (62).to_bytes(2, "little")
    return {"LIBRETRO-HEADER-LICENSE.txt": b"header\n", "LICENSE": b"license\n",
            "genewhip_libretro.info": info, "genewhip_libretro.so": bytes(module)}


def write_mac(directory: pathlib.Path, kind: str, source: str = SOURCE,
              metadata_source: str | None = None,
              metadata_version: str = VERSION, spec=None) -> None:
    spec = spec or promote.V06_SPEC
    metadata_version = metadata_version if spec is promote.V06_SPEC else spec.version
    archive_name = spec.archives[kind]
    members = mac_assets(kind, metadata_source=source, metadata_version=metadata_version,
                         spec=spec)
    if metadata_source is not None:
        root = archive_name.removesuffix(".tar.gz")
        members[root + "/metadata.json"] = json.dumps({
            "version": metadata_version, "release_version": metadata_version,
            "source_revision": metadata_source}).encode()
    data = tar_bytes(members)
    (directory / archive_name).write_bytes(data)
    (directory / (archive_name + ".sha256")).write_text(f"{digest(data)}  {archive_name}\n")
    receipt = {"schema": "genewhip-local-package-qualification", "version": 2,
               "release_version": spec.version, "kind": kind, "outcome": "pass",
               "source_revision": source, "source_state": "clean",
               "archive": archive_name, "archive_sha256": digest(data),
               "smoke": {"outcome": "pass"}, "run_id": RUN_ID, "run_attempt": RUN_ATTEMPT}
    (directory / (archive_name + ".qualification.json")).write_text(
        json.dumps(receipt, sort_keys=True))


def write_linux(directory: pathlib.Path, source: str = SOURCE,
                version: str = VERSION, module_version: str = VERSION,
                info_version: str = VERSION, run_id: str = RUN_ID,
                run_attempt: str = RUN_ATTEMPT, spec=None) -> None:
    spec = spec or promote.V06_SPEC
    version = version if spec is promote.V06_SPEC else spec.version
    module_version = module_version if spec is promote.V06_SPEC else spec.version
    info_version = info_version if spec is promote.V06_SPEC else spec.version
    archive_name = spec.archives[promote.V04_KIND_LINUX]
    members = linux_assets(info_version)
    data = tar_bytes(members)
    (directory / archive_name).write_bytes(data)
    (directory / (archive_name + ".sha256")).write_text(f"{digest(data)}  {archive_name}\n")
    receipt = {"schema": "genewhip-libretro-qualification-v1", "outcome": "pass",
               "source_revision": source, "run_id": run_id, "run_attempt": run_attempt,
               "version": version, "module_version": module_version,
               "archive": archive_name, "archive_sha256": digest(data),
               "members": [{"name": name, "size": len(value), "sha256": digest(value)}
                           for name, value in sorted(members.items())]}
    (directory / (archive_name + ".qualification.json")).write_text(
        json.dumps(receipt, sort_keys=True))


def populate(directory: pathlib.Path, spec=None) -> None:
    spec = spec or promote.V06_SPEC
    write_mac(directory, promote.V04_KIND_SDK, spec=spec)
    write_mac(directory, promote.V04_KIND_DESKTOP, spec=spec)
    write_linux(directory, spec=spec)


def fresh(root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    inputs, outputs = root / "inputs", root / "outputs"
    inputs.mkdir(parents=True)
    outputs.mkdir(parents=True)
    return inputs, outputs


def expect_reject(callable_, reason: str) -> None:
    try:
        callable_()
    except (promote.PromotionError, ValueError) as error:
        check(reason in str(error), f"unexpected rejection {error!r} (wanted {reason})")
    else:
        raise SystemExit("FAIL: expected rejection " + reason)


def rewrite_inventory(directory: pathlib.Path, mutate) -> dict:
    """Apply a mutation and keep inventory.json/SHA256SUMS mutually consistent."""
    inventory = json.loads((directory / "inventory.json").read_text())
    mutate(inventory)
    data = (json.dumps(inventory, sort_keys=True, separators=(",", ":")) + "\n").encode()
    (directory / "inventory.json").write_bytes(data)
    sums = (directory / "SHA256SUMS").read_text().splitlines()
    rebuilt = [line for line in sums if not line.endswith("  inventory.json")]
    rebuilt.append(f"{digest(data)}  inventory.json")
    (directory / "SHA256SUMS").write_text(
        "".join(line + "\n" for line in sorted(rebuilt, key=lambda row: row.split("  ", 1)[1])))
    return inventory


def job(name: str, conclusion: str = "success") -> dict[str, str]:
    return {"name": name, "status": "completed", "conclusion": conclusion}


def required_jobs(conclusions: dict[str, str] | None = None,
                  omit: str | None = None) -> list[dict[str, str]]:
    conclusions = conclusions or {}
    names = [name for name in sorted(promote.V06_SPEC.required_jobs) if name != omit]
    return [job(name, conclusions.get(name, "success")) for name in names]


class FakeGitHub(promote.GitHub):
    """Serve verified jobs without touching the network."""

    def __init__(self, jobs: list[dict[str, str]]) -> None:
        super().__init__("token", "example/genewhip")
        self.jobs = jobs

    def get(self, path: str):
        return {"jobs": self.jobs}


def check_release_body() -> None:
    body = promote.release_body_for(VERSION)
    check(body == promote.V06_RELEASE_BODY, "0.6.0 does not select V06_RELEASE_BODY")
    check(promote.release_body_for("0.5.0") == promote.V05_RELEASE_BODY,
          "0.5.0 no longer selects its own body")
    check(promote.release_body_for("0.4.0") == promote.RELEASE_BODY,
          "0.4.0 no longer selects the historical body")
    for token in ("unsigned and unnotarized", "Whole-game compatibility",
                  "physical display and audio quality", "latency", "unmeasured platforms",
                  "43 private commercial named rows", "private-rom-not-available",
                  "No cycle-accuracy claim", "write-completion question remains UNKNOWN"):
        check(token in body, "release body omits documented limitation: " + token)


def check_registry_consistency() -> None:
    check(release_spec.RELEASE_SPECS["0.4.0"].archives == promote.V04_ARCHIVES ==
          release_spec.V04_SPEC.archives, "0.4.0 archives drifted from the registry")
    check(release_spec.RELEASE_SPECS["0.5.0"].archives == promote.V05_ARCHIVES,
          "0.5.0 archives drifted from the registry")
    check(release_spec.RELEASE_SPECS["0.5.0"].inventory_schema == promote.V05_INVENTORY_SCHEMA,
          "0.5.0 inventory schema drifted from the registry")
    check(release_spec.RELEASE_SPECS["0.6.0"].archives == promote.V06_ARCHIVES,
          "0.6.0 archives drifted from the registry")
    check(promote.V06_PACKAGE_KINDS is promote.V04_PACKAGE_KINDS,
          "package kinds are not the shared invariant triple")
    check(promote.V06_SPEC.required_jobs == frozenset(
        {"required-ci", "v06-package", "release-source", "libretro", "attestation"}),
        "v0.6 required job set is wrong")


def check_roster() -> None:
    check(ROSTER.get("schema") == "genewhip-v06-package-members-v1", "roster schema")
    check(ROSTER.get("release_version") == VERSION, "roster release version")
    for section in ("sdk", "desktop"):
        for row in ROSTER[section]["members"]:
            check(row.get("rights") in ROSTER["rights"],
                  f"{section} member lacks a declared rights id: {row.get('path')}")
        shipped = [row["path"] for row in ROSTER[section]["members"]
                   if row["path"].endswith("members.json")]
        check(shipped == ["share/genewhip/v06-members.json"],
              f"{section} roster row ships {shipped}")
    desktop_paths = {row["path"] for row in ROSTER["desktop"]["members"]}
    for member in ("share/genewhip/fixtures/triage-controls/control.bin",
                   "share/genewhip/fixtures/triage-controls/checkpoint.json",
                   "share/genewhip/fixtures/triage-controls/NOTICES.md",
                   "bin/gw_headless"):
        check(member in desktop_paths, "desktop roster omits " + member)


def check_publisher_gate() -> None:
    FakeGitHub(required_jobs()).verify_required_check(RUN_ID, 2, VERSION)

    for missing, blocker in ((None, None),
                             ("v06-package", "v06-package-job-not-success"),
                             ("release-source", "release-source-job-not-success"),
                             ("libretro", "libretro-qualification-job-not-success"),
                             ("attestation", "trusted-attestation-job-not-success"),
                             ("required-ci", "required-qualification-check-not-success")):
        if missing is None:
            continue
        expect_reject(lambda missing=missing: FakeGitHub(required_jobs(omit=missing))
                      .verify_required_check(RUN_ID, 2, VERSION), blocker)

    expect_reject(lambda: FakeGitHub(required_jobs({"v06-package": "failure"}))
                  .verify_required_check(RUN_ID, 2, VERSION), "v06-package-job-not-success")
    expect_reject(lambda: FakeGitHub(required_jobs({"release-source": "failure"}))
                  .verify_required_check(RUN_ID, 2, VERSION), "release-source-job-not-success")



def v02_inputs(directory: pathlib.Path) -> None:
    """Synthetic v0.2.0 qualified packages accepted by the legacy dispatch."""
    roster = json.loads((ROOT / "packaging/v02-members.json").read_text(encoding="utf-8"))
    packages = (
        ("sdk", "genewhip-0.2.0-sdk-diagnostic-darwin-arm64", "SDL-free SDK/diagnostic archive"),
        ("desktop", "genewhip-0.2.0-playable-preview-macos-arm64", "curated SDL3 desktop archive"),
    )
    for role, prefix, kind in packages:
        archive_name = prefix + "-" + SOURCE[:12] + ".tar.gz"
        performance = b'{"schema":"test-performance"}'
        performance_digest = digest(performance)
        metadata = json.dumps({"performance_evidence_digest": performance_digest},
                              sort_keys=True).encode()
        members = {}
        for row in roster[role]["members"]:
            path = row["path"]
            members["package/" + path] = (performance
                if path == "share/genewhip/evidence/performance.json" else
                metadata if path == "metadata.json" else path.encode())
        data = tar_bytes(members)
        (directory / archive_name).write_bytes(data)
        (directory / (archive_name + ".sha256")).write_text(
            f"{digest(data)}  {archive_name}\n")
        receipt = {"schema": "genewhip-local-package-qualification", "version": 2,
                   "release_version": "0.2.0", "kind": kind, "outcome": "pass",
                   "source_revision": SOURCE, "source_state": "clean",
                   "archive": archive_name, "archive_sha256": digest(data),
                   "performance_evidence_digest": performance_digest,
                   "smoke": {"outcome": "pass"}}
        (directory / (archive_name + ".qualification.json")).write_text(
            json.dumps(receipt, sort_keys=True))


def build_v01_inventory(directory: pathlib.Path) -> dict:
    """Synthetic v0.1.0 fixed set accepted by the explicit v0.1 dispatch."""
    suffix = "-" + SOURCE[:12] + ".tar.gz"
    packages = {
        "SDL-free API 4 SDK archive": (
            f"genewhip-0.1.0-sdk-diagnostic-darwin-arm64{suffix}",
            ("SingleStepTests-LICENSE", "THIRD-PARTY-ymfm.txt",
             "diagnostic-evidence.json", "metadata.json")),
        "native macOS arm64 desktop archive": (
            f"genewhip-0.1.0-playable-preview-macos-arm64{suffix}",
            ("LICENSE", "SDL3-LICENSE.txt", "THIRD-PARTY-ymfm.txt",
             "phase4-evidence.json", "phase4-gameplay.json", "manifest.json")),
    }
    rows = {}
    for kind, (archive_name, required) in packages.items():
        data = tar_bytes({name: b"x" for name in required})
        (directory / archive_name).write_bytes(data)
        (directory / (archive_name + ".sha256")).write_text(
            f"{digest(data)}  {archive_name}\n")
        receipt = {"schema": "genewhip-local-package-qualification", "outcome": "pass",
                   "kind": kind, "source_revision": SOURCE, "archive": archive_name,
                   "archive_sha256": digest(data)}
        (directory / (archive_name + ".qualification.json")).write_text(
            json.dumps(receipt, sort_keys=True))
        for name in (archive_name, archive_name + ".sha256",
                     archive_name + ".qualification.json"):
            payload = (directory / name).read_bytes()
            rows[name] = {"sha256": digest(payload), "size": len(payload)}
    return {"schema": "genewhip.release-inventory.v1", "version": "0.1.0",
            "source_revision": SOURCE, "assets": dict(sorted(rows.items()))}


def check_behavior_preserved(root: pathlib.Path) -> None:
    """The shared implementation is behavior-preserving for v0.4 and v0.5."""
    for version in ("0.4.0", "0.5.0"):
        spec = promote.RELEASE_SPECS[version]
        case = root / ("preserve-" + version.replace(".", ""))
        case.mkdir()
        case_inputs, case_outputs = fresh(case)
        populate(case_inputs, spec)
        inventory = promote._prepare_combined_assets(case_inputs, case_outputs, SOURCE, spec)
        check(inventory["schema"] == spec.inventory_schema, f"{version} inventory schema")
        historical = (promote.validate_v04_inventory if version == "0.4.0"
                      else promote.validate_v05_inventory)
        check(historical(case_outputs, inventory, SOURCE) == [],
              f"{version} historical validator rejected the prepared set")
        check(historical(case_outputs, inventory, SOURCE) ==
              promote.validate_combined_inventory(case_outputs, inventory, SOURCE, spec),
              f"{version} entry points disagree on the prepared set")
        wrong = dict(inventory, schema="genewhip.release-inventory.v1")
        check(historical(case_outputs, wrong, SOURCE) ==
              promote.validate_combined_inventory(case_outputs, wrong, SOURCE, spec) ==
              ["inventory-version-invalid"],
              f"{version} entry points disagree on a wrong schema")

    # RELEASE_VERSIONS covers both --release-version choice lists.
    source = (ROOT / "scripts/release/promote.py").read_text(encoding="utf-8")
    choice_lines = [line for line in source.splitlines() if "--release-version" in line]
    check(len(choice_lines) == 2, "expected exactly two --release-version choice lists")
    check(all("choices=RELEASE_VERSIONS" in line for line in choice_lines),
          "a --release-version choice list does not use RELEASE_VERSIONS")
    check(set(promote.RELEASE_VERSIONS) ==
          {"0.1.0", "0.2.0", "0.3.0", "0.3.1", "0.4.0", "0.5.0", "0.6.0", "0.7.0",
           "0.8.0", "0.9.0", "0.9.1", "0.12.0"},
          "RELEASE_VERSIONS does not cover every exposed version")

    # Recovery gate: 0.6.0 rejects a non-zero id and the legacy 0.2.0 entry survives.
    check(promote.validate_recovery_version("0.6.0", 0) == [],
          "0.6.0 rejected a zero recovery id")
    check(promote.validate_recovery_version("0.6.0", 1) ==
          ["release-draft-recovery-version-forbidden"], "0.6.0 accepted a recovery id")
    check(promote.validate_recovery_version("0.2.0", 420400458) ==
          ["release-draft-recovery-version-forbidden"],
          "the explicit legacy 0.2.0 forbidden entry did not survive")

    # The v0.6 publisher branch is additive next to the historical v0.5 branch.
    v05_jobs = [job(name) for name in ("required-ci", "v05-package", "libretro", "attestation")]
    FakeGitHub(v05_jobs).verify_required_check(RUN_ID, 2, "0.5.0")
    expect_reject(lambda: FakeGitHub([row for row in v05_jobs if row["name"] != "v05-package"])
                  .verify_required_check(RUN_ID, 2, "0.5.0"), "v05-package-job-not-success")
    FakeGitHub(required_jobs()).verify_required_check(RUN_ID, 2, VERSION)

    # The explicit v0.1-v0.3 dispatch still runs unchanged.
    legacy_inputs, _ = fresh(root / "legacy-v02")
    v02_inputs(legacy_inputs)
    prepared = promote.prepare_assets(legacy_inputs, root / "legacy-v02-out", SOURCE, "0.2.0")
    check(prepared["schema"] == "genewhip.release-inventory.v2",
          "0.2.0 no longer dispatches to the v2 schema")
    check(len(promote.expected_asset_names(prepared)) == 8, "0.2.0 asset count changed")
    v01_dir = root / "legacy-v01"
    v01_dir.mkdir()
    v01_inventory = build_v01_inventory(v01_dir)
    check(promote.validate_qualified_inventory(v01_dir, v01_inventory, SOURCE) == [],
          "the v0.1 legacy dispatch no longer resolves a v0.1 inventory")


def main() -> int:
    check_release_body()
    check_registry_consistency()
    check_roster()
    check_publisher_gate()
    with tempfile.TemporaryDirectory(prefix="gw-v06-inventory-") as temporary:
        root = pathlib.Path(temporary)
        inputs, outputs = fresh(root)
        populate(inputs)
        inventory = promote.prepare_assets(inputs, outputs, SOURCE, VERSION)
        check(inventory["schema"] == "genewhip.release-inventory.v6", "inventory schema")
        check(inventory["version"] == VERSION, "inventory version")
        check(inventory["run_id"] == RUN_ID and inventory["run_attempt"] == RUN_ATTEMPT,
              "inventory run identity")
        check({row["kind"] for row in inventory["packages"]} == set(promote.V06_PACKAGE_KINDS),
              "inventory package kinds")
        files = sorted(path.name for path in outputs.iterdir() if path.is_file())
        check(len(files) == 11, f"expected eleven files, found {files}")
        check("inventory.json" in files and "SHA256SUMS" in files, "inventory sidecars")
        sums = dict(line.split("  ", 1)[::-1] for line in
                    (outputs / "SHA256SUMS").read_text().splitlines())
        check(set(sums) == set(inventory["assets"]) | {"inventory.json"},
              "SHA256SUMS does not describe every package file and the inventory")
        check(promote.validate_release_inventory(outputs, inventory)[1] == [],
              "validate_release_inventory rejected the prepared set")
        check(promote.validate_v06_inventory(outputs, inventory, SOURCE) == [],
              "validate_v06_inventory rejected the prepared set")
        check(promote.validate_qualified_inventory(outputs, inventory, SOURCE) == [],
              "validate_qualified_inventory rejected the prepared set")

        # Attestation identity binding uses the same v6 bundle and inventory.
        expected = attestation.identity("example/genewhip", SOURCE, RUN_ID, RUN_ATTEMPT,
                                        "push", "refs/heads/main", "Required preview checks")
        identity_dir = root / "identity"
        identity_dir.mkdir()
        (identity_dir / "_ci-identity.json").write_text(json.dumps(expected))
        check(attestation.validate_inputs(outputs, expected, identity_dir) == [],
              "attestation inputs rejected the exact v6 bundle")
        bad_identity = dict(expected, run_attempt="3")
        (identity_dir / "_ci-identity.json").write_text(json.dumps(bad_identity))
        check(attestation.validate_inputs(outputs, bad_identity, identity_dir)
              == ["attestation-input-run-identity-mismatch"],
              "attestation inputs accepted a wrong run attempt")
        (identity_dir / "_ci-identity.json").write_text(json.dumps(expected))

        def prepared() -> pathlib.Path:
            case_root = root / ("case-" + str(len(list(root.glob("case-*")))))
            case_root.mkdir()
            local_inputs, local_outputs = fresh(case_root)
            populate(local_inputs)
            promote.prepare_assets(local_inputs, local_outputs, SOURCE, VERSION)
            return local_outputs

        # Attestation-input v0.6 mutations carry the versioned blocker prefix.
        case = prepared()
        rewrite_inventory(case, lambda value: value["packages"].pop())
        check(attestation.validate_inputs(case, expected, identity_dir) ==
              ["attestation-input-v06-inventory-package-roster-incomplete"],
              "attestation inputs accepted a missing package kind")
        case = prepared()
        rewrite_inventory(case, lambda value: value["packages"][0].update(
            {"archive": "genewhip-0.6.0-other.tar.gz"}))
        check(attestation.validate_inputs(case, expected, identity_dir) ==
              ["attestation-input-v06-inventory-package-receipt-invalid"],
              "attestation inputs accepted a wrong archive name")

        # Wrong schema.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["schema"] = "genewhip.release-inventory.v5"
        check(promote.validate_v06_inventory(case, inventory_bad, SOURCE)
              == ["inventory-version-invalid"], "wrong schema was accepted")
        # Wrong version.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["version"] = "0.5.0"
        check(promote.validate_v06_inventory(case, inventory_bad, SOURCE)
              == ["inventory-source-mismatch"], "wrong version was accepted")
        # Wrong source revision.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["source_revision"] = "b" * 40
        check(promote.validate_v06_inventory(case, inventory_bad, SOURCE)
              == ["inventory-source-mismatch"], "wrong source was accepted")
        # Missing package kind.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["packages"] = [row for row in inventory_bad["packages"]
                                     if row["kind"] != promote.V04_KIND_LINUX]
        check(promote.validate_v06_inventory(case, inventory_bad, SOURCE)
              == ["inventory-package-roster-incomplete"], "missing kind was accepted")
        # Duplicate kind.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["packages"] = inventory_bad["packages"] + [dict(inventory_bad["packages"][0])]
        check(promote.validate_v06_inventory(case, inventory_bad, SOURCE)
              == ["inventory-package-roster-incomplete"], "duplicate kind was accepted")
        # Wrong archive name.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["packages"][0]["archive"] = "genewhip-0.6.0-other.tar.gz"
        check("inventory-package-receipt-invalid" in promote.validate_v06_inventory(
            case, inventory_bad, SOURCE), "wrong archive name was accepted")
        # Wrong checksum sidecar.
        case = prepared()
        desktop = promote.V06_ARCHIVES[promote.V04_KIND_DESKTOP]
        (case / (desktop + ".sha256")).write_text("0" * 64 + "  " + desktop + "\n")
        check("inventory-package-receipt-invalid" in promote.validate_v06_inventory(
            case, json.loads((case / "inventory.json").read_text()), SOURCE),
            "wrong checksum sidecar was accepted")
        # Receipt digest mismatch (receipt bound to different bytes).
        case = prepared()
        linux_receipt = case / (promote.V06_ARCHIVES[promote.V04_KIND_LINUX]
                                + ".qualification.json")
        receipt = json.loads(linux_receipt.read_text())
        receipt["archive_sha256"] = "0" * 64
        linux_receipt.write_text(json.dumps(receipt, sort_keys=True))
        inventory_case = json.loads((case / "inventory.json").read_text())
        receipt_row = inventory_case["assets"][linux_receipt.name]
        receipt_row["sha256"] = digest(linux_receipt.read_bytes())
        receipt_row["size"] = linux_receipt.stat().st_size
        (case / "inventory.json").write_text(json.dumps(inventory_case, sort_keys=True) + "\n")
        check("inventory-package-receipt-invalid" in promote.validate_v06_inventory(
            case, inventory_case, SOURCE), "receipt digest mismatch was accepted")
        # Wrong module version inside the Linux receipt.
        case = prepared()
        linux_receipt = case / (promote.V06_ARCHIVES[promote.V04_KIND_LINUX]
                                + ".qualification.json")
        receipt = json.loads(linux_receipt.read_text())
        receipt["module_version"] = "0.5.0"
        linux_receipt.write_text(json.dumps(receipt, sort_keys=True))
        inventory_case = json.loads((case / "inventory.json").read_text())
        receipt_row = inventory_case["assets"][linux_receipt.name]
        receipt_row["sha256"] = digest(linux_receipt.read_bytes())
        receipt_row["size"] = linux_receipt.stat().st_size
        (case / "inventory.json").write_text(json.dumps(inventory_case, sort_keys=True) + "\n")
        check("inventory-package-receipt-invalid" in promote.validate_v06_inventory(
            case, inventory_case, SOURCE), "wrong module version was accepted")
        # Prepare-time wrong archive name.
        case = prepared()
        case_inputs, _ = fresh(case / "wrong-name")
        populate(case_inputs)
        receipt_path = next(case_inputs.glob("*.qualification.json"))
        wrong = json.loads(receipt_path.read_text())
        wrong["archive"] = "genewhip-0.6.0-other.tar.gz"
        receipt_path.write_text(json.dumps(wrong, sort_keys=True))
        expect_reject(lambda: promote.prepare_assets(case_inputs, case / "wrong-name-out",
                                                    SOURCE, VERSION),
                      "package-archive-name-invalid")
        # Prepare-time duplicate kind.
        case = prepared()
        case_inputs, _ = fresh(case / "duplicate")
        populate(case_inputs)
        duplicate = case_inputs / "duplicate.tar.gz.qualification.json"
        duplicate.write_text(json.dumps({"schema": "genewhip-local-package-qualification",
                                         "version": 2, "release_version": VERSION,
                                         "kind": promote.V04_KIND_SDK, "outcome": "pass",
                                         "source_revision": SOURCE, "source_state": "clean",
                                         "archive": "duplicate.tar.gz",
                                         "archive_sha256": "0" * 64,
                                         "smoke": {"outcome": "pass"}}))
        expect_reject(lambda: promote.prepare_assets(case_inputs, case / "duplicate-out",
                                                    SOURCE, VERSION),
                      "package-archive-name-invalid")
        # Prepare-time wrong source selects no package.
        case = prepared()
        case_inputs, _ = fresh(case / "source")
        populate(case_inputs)
        expect_reject(lambda: promote.prepare_assets(case_inputs, case / "source-out",
                                                    "b" * 40, VERSION),
                      "required-qualified-packages-missing")

        check_behavior_preserved(root)

    print("PASS: v06_inventory_contract")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
