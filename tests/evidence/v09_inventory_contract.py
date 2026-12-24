#!/usr/bin/env python3
"""Phase 48 combined eleven-file v9 release inventory contract."""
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

VERSION = "0.9.0"
SOURCE = "a" * 40
RUN_ID = "9"
RUN_ATTEMPT = "2"
ROSTER_PATH = ROOT / "packaging/v09-members.json"
ROSTER = json.loads(ROSTER_PATH.read_text(encoding="utf-8"))
SPEC = promote.V09_SPEC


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
    spec = spec or SPEC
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
            'version = "%s"\nsupported_extensions = "bin|gen|md|smd|mdx"\n'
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
    spec = spec or SPEC
    metadata_version = spec.version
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
    spec = spec or SPEC
    version = module_version = info_version = spec.version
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
    spec = spec or SPEC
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
    names = [name for name in sorted(SPEC.required_jobs) if name != omit]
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
    check(body == promote.V09_RELEASE_BODY, "0.9.0 does not select V09_RELEASE_BODY")
    check(promote.release_body_for("0.7.0") == promote.V07_RELEASE_BODY,
          "0.7.0 no longer selects its own body")
    check(promote.release_body_for("0.6.0") == promote.V06_RELEASE_BODY,
          "0.6.0 no longer selects its own body")
    check(promote.release_body_for("0.5.0") == promote.V05_RELEASE_BODY,
          "0.5.0 no longer selects its own body")
    check(promote.release_body_for("0.4.0") == promote.RELEASE_BODY,
          "0.4.0 no longer selects the historical body")
    for token in ("unsigned and unnotarized", "Whole-game compatibility",
                  "physical display and audio quality", "latency", "unmeasured platforms",
                  "43 private commercial named rows", "private-rom-not-available",
                  "No cycle-accuracy claim", "write-completion question remains UNKNOWN"):
        check(token in body, "release body omits documented limitation: " + token)
    for token in ("Interlace mode 1", "window left-boundary disfigurement bug",
                  "VRAM-copy/sprite-cache corruption asymmetry",
                  "line-224 HINT/VINT race fallback", "per-tick H table",
                  "CRAM mid-line effects", "128 KiB VRAM"):
        check(token in body, "release body omits a deferred VDP depth unknown: " + token)
    check("The Phase 12 desktop stock-RetroArch lanes remain owner-deferred human items "
          "and are unknown." in body,
          "release body omits the Phase 12 owner-deferred lanes")
    for token in ("MDX support is emulator-derived and declared approximate",
                  "not proven against a real MDX file",
                  "serial and Z80 word lanes are measured-secondary",
                  "no-black-frame-hypothesis observations",
                  "PAL/SECAM automatic region selection remains deferred and unmodeled",
                  "Save states are implemented for the admitted MIT fixtures; rewind and "
                  "run-ahead remain deferred and unmodeled"):
        check(token in body, "release body omits a v0.9 limitation: " + token)
    check("deferred to v0.9" not in body.lower(),
          "release body still promises deferred work for v0.9")
    check(body.startswith("Qualified Genewhip v0.9.0 preview artifacts; see the attached "
                          "package inventory and checksums."),
          "release body opening sentence is not the v0.9 sentence")


def check_registry_consistency() -> None:
    check(release_spec.RELEASE_SPECS["0.9.0"].archives == promote.V09_ARCHIVES ==
          release_spec.V09_SPEC.archives, "0.9.0 archives drifted from the registry")
    check(release_spec.RELEASE_SPECS["0.9.0"].inventory_schema ==
          promote.V09_INVENTORY_SCHEMA == "genewhip.release-inventory.v9",
          "0.9.0 inventory schema drifted from the registry")
    check(promote.V09_PACKAGE_KINDS is promote.V04_PACKAGE_KINDS,
          "package kinds are not the shared invariant triple")
    check(SPEC.required_jobs == frozenset(
        {"required-ci", "v09-package", "release-source", "libretro", "attestation"}),
        "v0.9 required job set is wrong")
    for historical in ("0.4.0", "0.5.0", "0.6.0", "0.7.0", "0.8.0"):
        check(historical in release_spec.RELEASE_SPECS,
              f"RELEASE_SPECS lost the historical {historical} entry")


def check_roster() -> None:
    check(ROSTER.get("schema") == "genewhip-v09-package-members-v1", "roster schema")
    check(ROSTER.get("release_version") == VERSION, "roster release version")
    for section in ("sdk", "desktop"):
        for row in ROSTER[section]["members"]:
            check(row.get("rights") in ROSTER["rights"],
                  f"{section} member lacks a declared rights id: {row.get('path')}")
        shipped = [row["path"] for row in ROSTER[section]["members"]
                   if row["path"].endswith("members.json")]
        check(shipped == ["share/genewhip/v09-members.json"],
              f"{section} roster row ships {shipped}")
    desktop_paths = {row["path"] for row in ROSTER["desktop"]["members"]}
    for member in ("share/genewhip/fixtures/triage-controls/control.bin",
                   "share/genewhip/fixtures/triage-controls/checkpoint.json",
                   "share/genewhip/fixtures/triage-controls/NOTICES.md",
                   "share/genewhip/fixtures/battery-save-v1/save.smd",
                   "share/genewhip/fixtures/battery-save-v1/save.mdx",
                   "share/genewhip/fixtures/state-stress/state-stress.bin",
                   "share/genewhip/fixtures/state-stress/NOTICES.md",
                   "share/genewhip/state.md",
                   "share/genewhip/image.md",
                   "bin/gw_headless"):
        check(member in desktop_paths, "desktop roster omits " + member)
    sdk_paths = {row["path"] for row in ROSTER["sdk"]["members"]}
    for member in ("share/genewhip/image.md", "share/genewhip/state.md"):
        check(member in sdk_paths, "sdk roster omits " + member)


def check_publisher_gate() -> None:
    FakeGitHub(required_jobs()).verify_required_check(RUN_ID, 2, VERSION)

    for missing, blocker in (
            ("v09-package", "v09-package-job-not-success"),
            ("release-source", "release-source-job-not-success"),
            ("libretro", "libretro-qualification-job-not-success"),
            ("attestation", "trusted-attestation-job-not-success"),
            ("required-ci", "required-qualification-check-not-success")):
        expect_reject(lambda missing=missing: FakeGitHub(required_jobs(omit=missing))
                      .verify_required_check(RUN_ID, 2, VERSION), blocker)

    expect_reject(lambda: FakeGitHub(required_jobs({"v09-package": "failure"}))
                  .verify_required_check(RUN_ID, 2, VERSION), "v09-package-job-not-success")
    expect_reject(lambda: FakeGitHub(required_jobs({"release-source": "failure"}))
                  .verify_required_check(RUN_ID, 2, VERSION), "release-source-job-not-success")
    expect_reject(lambda: FakeGitHub(required_jobs() + [job("release-source")])
                  .verify_required_check(RUN_ID, 2, VERSION), "release-source-job-not-success")


def main() -> int:
    check_release_body()
    check_registry_consistency()
    check_roster()
    check_publisher_gate()
    with tempfile.TemporaryDirectory(prefix="gw-v09-inventory-") as temporary:
        root = pathlib.Path(temporary)
        inputs, outputs = fresh(root)
        populate(inputs)
        inventory = promote.prepare_assets(inputs, outputs, SOURCE, VERSION)
        check(inventory["schema"] == "genewhip.release-inventory.v9", "inventory schema")
        check(inventory["version"] == VERSION, "inventory version")
        check(inventory["run_id"] == RUN_ID and inventory["run_attempt"] == RUN_ATTEMPT,
              "inventory run identity")
        check({row["kind"] for row in inventory["packages"]} == set(promote.V09_PACKAGE_KINDS),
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
        check(promote.validate_v09_inventory(outputs, inventory, SOURCE) == [],
              "validate_v09_inventory rejected the prepared set")
        check(promote.validate_qualified_inventory(outputs, inventory, SOURCE) == [],
              "validate_qualified_inventory rejected the prepared set")

        def prepared() -> pathlib.Path:
            case_root = root / ("case-" + str(len(list(root.glob("case-*")))))
            case_root.mkdir()
            local_inputs, local_outputs = fresh(case_root)
            populate(local_inputs)
            promote.prepare_assets(local_inputs, local_outputs, SOURCE, VERSION)
            return local_outputs

        # Wrong schema.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["schema"] = "genewhip.release-inventory.v7"
        check(promote.validate_v09_inventory(case, inventory_bad, SOURCE)
              == ["inventory-version-invalid"], "wrong schema was accepted")
        # Wrong version.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["version"] = "0.7.0"
        check(promote.validate_v09_inventory(case, inventory_bad, SOURCE)
              == ["inventory-source-mismatch"], "wrong version was accepted")
        # Wrong source revision.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["source_revision"] = "b" * 40
        check(promote.validate_v09_inventory(case, inventory_bad, SOURCE)
              == ["inventory-source-mismatch"], "wrong source was accepted")
        # Missing package kind.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["packages"] = [row for row in inventory_bad["packages"]
                                     if row["kind"] != promote.V04_KIND_LINUX]
        check(promote.validate_v09_inventory(case, inventory_bad, SOURCE)
              == ["inventory-package-roster-incomplete"], "missing kind was accepted")
        # Duplicate kind.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["packages"] = inventory_bad["packages"] + [dict(inventory_bad["packages"][0])]
        check(promote.validate_v09_inventory(case, inventory_bad, SOURCE)
              == ["inventory-package-roster-incomplete"], "duplicate kind was accepted")
        # Wrong archive name.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["packages"][0]["archive"] = "genewhip-0.9.0-other.tar.gz"
        check("inventory-package-receipt-invalid" in promote.validate_v09_inventory(
            case, inventory_bad, SOURCE), "wrong archive name was accepted")
        # Wrong checksum sidecar.
        case = prepared()
        desktop = promote.V09_ARCHIVES[promote.V04_KIND_DESKTOP]
        (case / (desktop + ".sha256")).write_text("0" * 64 + "  " + desktop + "\n")
        check("inventory-package-receipt-invalid" in promote.validate_v09_inventory(
            case, json.loads((case / "inventory.json").read_text()), SOURCE),
            "wrong checksum sidecar was accepted")
        # Receipt digest mismatch (receipt bound to different bytes).
        case = prepared()
        linux_receipt = case / (promote.V09_ARCHIVES[promote.V04_KIND_LINUX]
                                + ".qualification.json")
        receipt = json.loads(linux_receipt.read_text())
        receipt["archive_sha256"] = "0" * 64
        linux_receipt.write_text(json.dumps(receipt, sort_keys=True))
        inventory_case = json.loads((case / "inventory.json").read_text())
        receipt_row = inventory_case["assets"][linux_receipt.name]
        receipt_row["sha256"] = digest(linux_receipt.read_bytes())
        receipt_row["size"] = linux_receipt.stat().st_size
        (case / "inventory.json").write_text(json.dumps(inventory_case, sort_keys=True) + "\n")
        check("inventory-package-receipt-invalid" in promote.validate_v09_inventory(
            case, inventory_case, SOURCE), "receipt digest mismatch was accepted")
        # Wrong module version inside the Linux receipt.
        case = prepared()
        linux_receipt = case / (promote.V09_ARCHIVES[promote.V04_KIND_LINUX]
                                + ".qualification.json")
        receipt = json.loads(linux_receipt.read_text())
        receipt["module_version"] = "0.7.0"
        linux_receipt.write_text(json.dumps(receipt, sort_keys=True))
        inventory_case = json.loads((case / "inventory.json").read_text())
        receipt_row = inventory_case["assets"][linux_receipt.name]
        receipt_row["sha256"] = digest(linux_receipt.read_bytes())
        receipt_row["size"] = linux_receipt.stat().st_size
        (case / "inventory.json").write_text(json.dumps(inventory_case, sort_keys=True) + "\n")
        check("inventory-package-receipt-invalid" in promote.validate_v09_inventory(
            case, inventory_case, SOURCE), "wrong module version was accepted")
        # Prepare-time wrong archive name.
        case = prepared()
        case_inputs, _ = fresh(case / "wrong-name")
        populate(case_inputs)
        receipt_path = next(case_inputs.glob("*.qualification.json"))
        wrong = json.loads(receipt_path.read_text())
        wrong["archive"] = "genewhip-0.9.0-other.tar.gz"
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

    print("PASS: v09_inventory_contract")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
