#!/usr/bin/env python3
"""Phase 20 combined eleven-file v5 release inventory contract."""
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
from scripts.ci import verify_attestation_inputs as attestation  # noqa: E402

SOURCE = "a" * 40
RUN_ID = "7"
RUN_ATTEMPT = "2"
ROSTER = json.loads((ROOT / "packaging/v05-members.json").read_text(encoding="utf-8"))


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


def mac_assets(kind: str, metadata_source: str = SOURCE,
               metadata_version: str = "0.5.0") -> dict[str, bytes]:
    archive_name = promote.V05_ARCHIVES[kind]
    root = archive_name.removesuffix(".tar.gz")
    roster = ROSTER["sdk" if kind == promote.V04_KIND_SDK else "desktop"]["members"]
    members = {root + "/" + row["path"]: ("member:" + row["path"]).encode()
               for row in roster}
    members[root + "/metadata.json"] = json.dumps({
        "version": metadata_version, "release_version": metadata_version,
        "source_revision": metadata_source}).encode()
    members[root + "/checksums.json"] = b"{}"
    return members


def linux_assets(version: str = "0.5.0") -> dict[str, bytes]:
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
              metadata_version: str = "0.5.0") -> None:
    archive_name = promote.V05_ARCHIVES[kind]
    members = mac_assets(kind, metadata_source=source, metadata_version=metadata_version)
    if metadata_source is not None:
        root = archive_name.removesuffix(".tar.gz")
        members[root + "/metadata.json"] = json.dumps({
            "version": metadata_version, "release_version": metadata_version,
            "source_revision": metadata_source}).encode()
    data = tar_bytes(members)
    (directory / archive_name).write_bytes(data)
    (directory / (archive_name + ".sha256")).write_text(f"{digest(data)}  {archive_name}\n")
    receipt = {"schema": "genewhip-local-package-qualification", "version": 2,
               "release_version": "0.5.0", "kind": kind, "outcome": "pass",
               "source_revision": source, "source_state": "clean",
               "archive": archive_name, "archive_sha256": digest(data),
               "smoke": {"outcome": "pass"}, "run_id": RUN_ID, "run_attempt": RUN_ATTEMPT}
    (directory / (archive_name + ".qualification.json")).write_text(
        json.dumps(receipt, sort_keys=True))


def write_linux(directory: pathlib.Path, source: str = SOURCE,
                version: str = "0.5.0", module_version: str = "0.5.0",
                info_version: str = "0.5.0", run_id: str = RUN_ID,
                run_attempt: str = RUN_ATTEMPT) -> None:
    archive_name = promote.V05_ARCHIVES[promote.V04_KIND_LINUX]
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


def populate(directory: pathlib.Path) -> None:
    write_mac(directory, promote.V04_KIND_SDK)
    write_mac(directory, promote.V04_KIND_DESKTOP)
    write_linux(directory)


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


def job(name: str, conclusion: str = "success") -> dict[str, str]:
    return {"name": name, "status": "completed", "conclusion": conclusion}


def required_jobs(v05_conclusion: str = "success", include_v05: bool = True,
                  libretro_conclusion: str = "success") -> list[dict[str, str]]:
    jobs = [job("required-ci"), job("libretro", libretro_conclusion), job("attestation")]
    if include_v05:
        jobs.append(job("v05-package", v05_conclusion))
    return jobs


class FakeGitHub(promote.GitHub):
    """Serve verified jobs and a mutable draft without touching the network."""

    def __init__(self, jobs: list[dict[str, str]], draft: dict | None = None) -> None:
        super().__init__("token", "example/genewhip")
        self.jobs = jobs
        self.draft = draft

    def get(self, path: str):
        return {"jobs": self.jobs}

    def tag_commit(self, tag: str) -> str:
        return SOURCE

    def patch(self, path: str, value):
        self.draft = {**self.draft, **value}
        return self.draft

    def release_by_id(self, release_id: int):
        return self.draft

    def release_by_tag(self, tag: str):
        return self.draft


def draft(body: str) -> dict:
    return {"id": 41, "name": "0.5.0", "body": body, "tag_name": "v0.5.0",
            "target_commitish": SOURCE, "draft": True, "prerelease": True, "assets": []}


def check_release_body() -> None:
    body = promote.release_body_for("0.5.0")
    check(body == promote.V05_RELEASE_BODY, "0.5.0 does not select V05_RELEASE_BODY")
    check(promote.release_body_for("0.4.0") == promote.RELEASE_BODY,
          "0.4.0 no longer selects the historical body")
    for token in ("unsigned and unnotarized", "Whole-game compatibility",
                  "physical display and audio quality", "latency", "unmeasured platforms",
                  "43 private commercial named rows", "private-rom-not-available"):
        check(token in body, "release body omits documented limitation: " + token)


def check_publisher_gate() -> None:
    api = FakeGitHub(required_jobs())
    api.verify_required_check(RUN_ID, 2, "0.5.0")

    expect_reject(lambda: FakeGitHub(required_jobs(include_v05=False))
                  .verify_required_check(RUN_ID, 2, "0.5.0"), "v05-package-job-not-success")
    expect_reject(lambda: FakeGitHub(required_jobs(v05_conclusion="failure"))
                  .verify_required_check(RUN_ID, 2, "0.5.0"), "v05-package-job-not-success")
    expect_reject(lambda: FakeGitHub(required_jobs(libretro_conclusion="failure"))
                  .verify_required_check(RUN_ID, 2, "0.5.0"),
                  "libretro-qualification-job-not-success")

    accepted = FakeGitHub(required_jobs(), draft(promote.V05_RELEASE_BODY))
    accepted.verify_draft_write_access(accepted.draft, "v0.5.0", SOURCE, {},
                                       promote.V05_RELEASE_BODY)
    check(accepted.draft["body"] == promote.V05_RELEASE_BODY, "accepted draft body changed")

    rejected = FakeGitHub(required_jobs(), draft(promote.RELEASE_BODY))
    expect_reject(lambda: rejected.verify_draft_write_access(
        rejected.draft, "v0.5.0", SOURCE, {}, promote.V05_RELEASE_BODY),
        "publication-write-probe-input-invalid")


def main() -> int:
    check_release_body()
    check_publisher_gate()
    with tempfile.TemporaryDirectory(prefix="gw-v05-inventory-") as temporary:
        root = pathlib.Path(temporary)
        inputs, outputs = fresh(root)
        populate(inputs)
        inventory = promote.prepare_assets(inputs, outputs, SOURCE, "0.5.0")
        check(inventory["schema"] == "genewhip.release-inventory.v5", "inventory schema")
        check(inventory["version"] == "0.5.0", "inventory version")
        check(inventory["run_id"] == RUN_ID and inventory["run_attempt"] == RUN_ATTEMPT,
              "inventory run identity")
        check({row["kind"] for row in inventory["packages"]} == set(promote.V05_PACKAGE_KINDS),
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
        check(promote.validate_v05_inventory(outputs, inventory, SOURCE) == [],
              "validate_v05_inventory rejected the prepared set")
        check(promote.validate_qualified_inventory(outputs, inventory, SOURCE) == [],
              "validate_qualified_inventory rejected the prepared set")

        # Attestation identity binding uses the same v5 bundle and inventory.
        expected = attestation.identity("example/genewhip", SOURCE, RUN_ID, RUN_ATTEMPT,
                                        "push", "refs/heads/main", "Required preview checks")
        identity_dir = root / "identity"
        identity_dir.mkdir()
        (identity_dir / "_ci-identity.json").write_text(json.dumps(expected))
        check(attestation.validate_inputs(outputs, expected, identity_dir) == [],
              "attestation inputs rejected the exact v5 bundle")
        bad_identity = dict(expected, run_attempt="3")
        (identity_dir / "_ci-identity.json").write_text(json.dumps(bad_identity))
        check(attestation.validate_inputs(outputs, bad_identity, identity_dir)
              == ["attestation-input-run-identity-mismatch"],
              "attestation inputs accepted a wrong run attempt")

        def prepared() -> pathlib.Path:
            case_root = root / ("case-" + str(len(list(root.glob("case-*")))))
            case_root.mkdir()
            local_inputs, local_outputs = fresh(case_root)
            populate(local_inputs)
            promote.prepare_assets(local_inputs, local_outputs, SOURCE, "0.5.0")
            return local_outputs

        # Wrong schema.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["schema"] = "genewhip.release-inventory.v4"
        check(promote.validate_v05_inventory(case, inventory_bad, SOURCE)
              == ["inventory-version-invalid"], "wrong schema was accepted")
        # Wrong version.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["version"] = "0.4.0"
        check(promote.validate_v05_inventory(case, inventory_bad, SOURCE)
              == ["inventory-source-mismatch"], "wrong version was accepted")
        # Wrong source revision.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["source_revision"] = "b" * 40
        check(promote.validate_v05_inventory(case, inventory_bad, SOURCE)
              == ["inventory-source-mismatch"], "wrong source was accepted")
        # Missing package kind.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["packages"] = [row for row in inventory_bad["packages"]
                                     if row["kind"] != promote.V04_KIND_LINUX]
        check(promote.validate_v05_inventory(case, inventory_bad, SOURCE)
              == ["inventory-package-roster-incomplete"], "missing kind was accepted")
        # Duplicate kind.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["packages"] = inventory_bad["packages"] + [dict(inventory_bad["packages"][0])]
        check(promote.validate_v05_inventory(case, inventory_bad, SOURCE)
              == ["inventory-package-roster-incomplete"], "duplicate kind was accepted")
        # Wrong archive name.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["packages"][0]["archive"] = "genewhip-0.5.0-other.tar.gz"
        check("inventory-package-receipt-invalid" in promote.validate_v05_inventory(
            case, inventory_bad, SOURCE), "wrong archive name was accepted")
        # Wrong checksum sidecar.
        case = prepared()
        desktop = promote.V05_ARCHIVES[promote.V04_KIND_DESKTOP]
        (case / (desktop + ".sha256")).write_text("0" * 64 + "  " + desktop + "\n")
        check("inventory-package-receipt-invalid" in promote.validate_v05_inventory(
            case, json.loads((case / "inventory.json").read_text()), SOURCE),
            "wrong checksum sidecar was accepted")
        # Receipt digest mismatch (receipt bound to different bytes).
        case = prepared()
        linux_receipt = case / (promote.V05_ARCHIVES[promote.V04_KIND_LINUX]
                                + ".qualification.json")
        receipt = json.loads(linux_receipt.read_text())
        receipt["archive_sha256"] = "0" * 64
        linux_receipt.write_text(json.dumps(receipt, sort_keys=True))
        inventory_case = json.loads((case / "inventory.json").read_text())
        receipt_row = inventory_case["assets"][linux_receipt.name]
        receipt_row["sha256"] = digest(linux_receipt.read_bytes())
        receipt_row["size"] = linux_receipt.stat().st_size
        (case / "inventory.json").write_text(json.dumps(inventory_case, sort_keys=True) + "\n")
        check("inventory-package-receipt-invalid" in promote.validate_v05_inventory(
            case, inventory_case, SOURCE), "receipt digest mismatch was accepted")
        # Wrong module version inside the Linux receipt.
        case = prepared()
        linux_receipt = case / (promote.V05_ARCHIVES[promote.V04_KIND_LINUX]
                                + ".qualification.json")
        receipt = json.loads(linux_receipt.read_text())
        receipt["module_version"] = "0.4.0"
        linux_receipt.write_text(json.dumps(receipt, sort_keys=True))
        inventory_case = json.loads((case / "inventory.json").read_text())
        receipt_row = inventory_case["assets"][linux_receipt.name]
        receipt_row["sha256"] = digest(linux_receipt.read_bytes())
        receipt_row["size"] = linux_receipt.stat().st_size
        (case / "inventory.json").write_text(json.dumps(inventory_case, sort_keys=True) + "\n")
        check("inventory-package-receipt-invalid" in promote.validate_v05_inventory(
            case, inventory_case, SOURCE), "wrong module version was accepted")
        # Prepare-time wrong archive name.
        case = prepared()
        case_inputs, _ = fresh(case / "wrong-name")
        populate(case_inputs)
        receipt_path = next(case_inputs.glob("*.qualification.json"))
        wrong = json.loads(receipt_path.read_text())
        wrong["archive"] = "genewhip-0.5.0-other.tar.gz"
        receipt_path.write_text(json.dumps(wrong, sort_keys=True))
        expect_reject(lambda: promote.prepare_assets(case_inputs, case / "wrong-name-out",
                                                    SOURCE, "0.5.0"),
                      "package-archive-name-invalid")
        # Prepare-time duplicate kind.
        case = prepared()
        case_inputs, _ = fresh(case / "duplicate")
        populate(case_inputs)
        duplicate = case_inputs / "duplicate.tar.gz.qualification.json"
        duplicate.write_text(json.dumps({"schema": "genewhip-local-package-qualification",
                                         "version": 2, "release_version": "0.5.0",
                                         "kind": promote.V04_KIND_SDK, "outcome": "pass",
                                         "source_revision": SOURCE, "source_state": "clean",
                                         "archive": "duplicate.tar.gz",
                                         "archive_sha256": "0" * 64,
                                         "smoke": {"outcome": "pass"}}))
        expect_reject(lambda: promote.prepare_assets(case_inputs, case / "duplicate-out",
                                                    SOURCE, "0.5.0"),
                      "package-archive-name-invalid")
        # Prepare-time wrong source selects no package.
        case = prepared()
        case_inputs, _ = fresh(case / "source")
        populate(case_inputs)
        expect_reject(lambda: promote.prepare_assets(case_inputs, case / "source-out",
                                                    "b" * 40, "0.5.0"),
                      "required-qualified-packages-missing")

    print("PASS: v05_inventory_contract")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
