#!/usr/bin/env python3
"""Phase 13 combined eleven-file v4 release inventory contract."""
from __future__ import annotations

import hashlib
import io
import json
import pathlib
import re
import shutil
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
ROSTER = json.loads((ROOT / "packaging/v04-members.json").read_text(encoding="utf-8"))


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


def mac_assets(kind: str) -> dict[str, bytes]:
    archive_name = promote.V04_ARCHIVES[kind]
    root = archive_name.removesuffix(".tar.gz")
    roster = ROSTER["sdk" if kind == promote.V04_KIND_SDK else "desktop"]["members"]
    members = {root + "/" + row["path"]: ("member:" + row["path"]).encode()
               for row in roster}
    members[root + "/metadata.json"] = json.dumps({
        "version": "0.4.0", "release_version": "0.4.0", "source_revision": SOURCE}).encode()
    members[root + "/checksums.json"] = b"{}"
    return members


def linux_assets() -> dict[str, bytes]:
    info = ('display_name = "Genewhip"\ncorename = "genewhip_libretro"\n'
            'version = "0.4.0"\nsupported_extensions = "bin|gen"\n'
            'need_fullpath = "false"\nblock_extract = "false"\nsupports_no_game = "false"\n').encode()
    module = bytearray(64)
    module[:6] = b"\x7fELF\x02\x01"
    module[18:20] = (62).to_bytes(2, "little")
    return {"LIBRETRO-HEADER-LICENSE.txt": b"header\n", "LICENSE": b"license\n",
            "genewhip_libretro.info": info, "genewhip_libretro.so": bytes(module)}


def write_mac(directory: pathlib.Path, kind: str, source: str = SOURCE,
              metadata_source: str | None = None, extra_member: str | None = None) -> None:
    archive_name = promote.V04_ARCHIVES[kind]
    members = mac_assets(kind)
    if metadata_source is not None:
        root = archive_name.removesuffix(".tar.gz")
        members[root + "/metadata.json"] = json.dumps({
            "version": "0.4.0", "release_version": "0.4.0",
            "source_revision": metadata_source}).encode()
    data = tar_bytes(members)
    if extra_member:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            captured = {row.name: archive.extractfile(row).read() for row in archive.getmembers()}
        captured[extra_member] = b"escape"
        data = tar_bytes(captured)
    (directory / archive_name).write_bytes(data)
    (directory / (archive_name + ".sha256")).write_text(f"{digest(data)}  {archive_name}\n")
    receipt = {"schema": "genewhip-local-package-qualification", "version": 2,
               "release_version": "0.4.0", "kind": kind, "outcome": "pass",
               "source_revision": source, "source_state": "clean",
               "archive": archive_name, "archive_sha256": digest(data),
               "smoke": {"outcome": "pass"}, "run_id": RUN_ID, "run_attempt": RUN_ATTEMPT}
    (directory / (archive_name + ".qualification.json")).write_text(
        json.dumps(receipt, sort_keys=True))


def write_linux(directory: pathlib.Path, source: str = SOURCE,
                module_version: str = "0.4.0", run_id: str = RUN_ID,
                run_attempt: str = RUN_ATTEMPT) -> None:
    archive_name = promote.V04_ARCHIVES[promote.V04_KIND_LINUX]
    members = linux_assets()
    data = tar_bytes(members)
    (directory / archive_name).write_bytes(data)
    (directory / (archive_name + ".sha256")).write_text(f"{digest(data)}  {archive_name}\n")
    receipt = {"schema": "genewhip-libretro-qualification-v1", "outcome": "pass",
               "source_revision": source, "run_id": run_id, "run_attempt": run_attempt,
               "version": "0.4.0", "module_version": module_version,
               "archive": archive_name, "archive_sha256": digest(data),
               "members": [{"name": name, "size": len(value), "sha256": digest(value)}
                           for name, value in sorted(members.items())]}
    (directory / (archive_name + ".qualification.json")).write_text(
        json.dumps(receipt, sort_keys=True))


def populate(directory: pathlib.Path, **overrides) -> None:
    write_mac(directory, promote.V04_KIND_SDK)
    write_mac(directory, promote.V04_KIND_DESKTOP)
    write_linux(directory, **overrides)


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


def check_ci_wiring() -> None:
    """Require the v04 job, artifact names and attestation subjects to be paired."""
    text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    job = re.search(r"(?ms)^  v04-package:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
    check(job is not None, "v04-package job missing")
    body = job["body"]
    check("python3 -I tests/evidence/v04_package_contract.py" in body,
          "v04-package job does not run the package contract")
    check("python3 -I tests/evidence/v04_inventory_contract.py" in body,
          "v04-package job does not run the inventory contract")
    check("--release-version 0.4.0" in body, "v04-package job does not build 0.4.0")
    check("promote.py prepare --release-version 0.4.0" in body,
          "v04-package job does not assemble the combined inventory")
    check("name: v04-release-input-${{ github.run_id }}-${{ github.run_attempt }}" in body,
          "v04 release input artifact name missing")
    check("name: v04-release-identity-${{ github.run_id }}-${{ github.run_attempt }}" in body,
          "v04 release identity artifact name missing")
    attest = re.search(r"(?ms)^  attestation:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
    check(attest is not None, "attestation job missing")
    attest_body = attest["body"]
    check("verify --version 0.4.0" in attest_body, "attestation does not verify v0.4.0")
    check("build/v04-release-assets/*.tar.gz,build/v04-release-assets/inventory.json" in attest_body,
          "attestation does not cover the v04 archives and inventory")
    aggregate = re.search(r"(?ms)^  required-aggregate:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
    check(aggregate is not None and "v04-package" in aggregate["body"],
          "required aggregate does not wait for v04-package")


def main() -> int:
    check_ci_wiring()
    with tempfile.TemporaryDirectory(prefix="gw-v04-inventory-") as temporary:
        root = pathlib.Path(temporary)
        inputs, outputs = fresh(root)
        populate(inputs)
        inventory = promote.prepare_assets(inputs, outputs, SOURCE, "0.4.0")
        check(inventory["schema"] == "genewhip.release-inventory.v4", "inventory schema")
        check(inventory["version"] == "0.4.0", "inventory version")
        check(inventory["run_id"] == RUN_ID and inventory["run_attempt"] == RUN_ATTEMPT,
              "inventory run identity")
        check({row["kind"] for row in inventory["packages"]} == set(promote.V04_PACKAGE_KINDS),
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
        check(promote.validate_v04_inventory(outputs, inventory, SOURCE) == [],
              "validate_v04_inventory rejected the prepared set")
        check(promote.validate_qualified_inventory(outputs, inventory, SOURCE) == [],
              "validate_qualified_inventory rejected the prepared set")

        # Attestation identity binding.
        expected = attestation.identity("example/genewhip", SOURCE, RUN_ID, RUN_ATTEMPT,
                                        "push", "refs/heads/main", "Required preview checks")
        identity_dir = root / "identity"
        identity_dir.mkdir()
        (identity_dir / "_ci-identity.json").write_text(json.dumps(expected))
        check(attestation.validate_inputs(outputs, expected, identity_dir) == [],
              "attestation inputs rejected the exact v4 bundle")
        bad_identity = dict(expected, run_attempt="3")
        (identity_dir / "_ci-identity.json").write_text(json.dumps(bad_identity))
        check(attestation.validate_inputs(outputs, bad_identity, identity_dir)
              == ["attestation-input-run-identity-mismatch"],
              "attestation inputs accepted a wrong run attempt")

        # Each negative control gets a fresh prepared directory.
        def prepared() -> pathlib.Path:
            nonlocal_counter = root / ("case-" + str(len(list(root.glob("case-*")))))
            nonlocal_counter.mkdir()
            local_inputs, local_outputs = fresh(nonlocal_counter)
            populate(local_inputs)
            promote.prepare_assets(local_inputs, local_outputs, SOURCE, "0.4.0")
            return local_outputs

        # Missing kind.
        case = prepared()
        sdk = promote.V04_ARCHIVES[promote.V04_KIND_SDK]
        for suffix in ("", ".sha256", ".qualification.json"):
            (case / (sdk + suffix)).unlink()
        check("inventory-incomplete" in promote.validate_release_inventory(
            case, json.loads((case / "inventory.json").read_text()))[1],
            "missing kind was accepted")
        # Missing sidecar/receipt.
        case = prepared()
        desktop = promote.V04_ARCHIVES[promote.V04_KIND_DESKTOP]
        (case / (desktop + ".sha256")).unlink()
        check("inventory-incomplete" in promote.validate_release_inventory(
            case, json.loads((case / "inventory.json").read_text()))[1],
            "missing sidecar was accepted")
        # Digest mismatch.
        case = prepared()
        (case / desktop).write_bytes(b"tampered")
        check("inventory-digest-mismatch" in promote.validate_release_inventory(
            case, json.loads((case / "inventory.json").read_text()))[1],
            "archive digest mismatch was accepted")
        # Extra file.
        case = prepared()
        (case / "extra.txt").write_text("x")
        check("inventory-incomplete" in promote.validate_release_inventory(
            case, json.loads((case / "inventory.json").read_text()))[1],
            "extra file was accepted")
        # Symlink.
        case = prepared()
        target = case / desktop
        data = target.read_bytes()
        target.unlink()
        replacement = case / "real-archive"
        replacement.write_bytes(data)
        target.symlink_to(replacement)
        check("inventory-file-type-or-size-invalid" in promote.validate_release_inventory(
            case, json.loads((case / "inventory.json").read_text()))[1],
            "symlink was accepted")
        # Wrong source revision.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["source_revision"] = "b" * 40
        check(promote.validate_v04_inventory(case, inventory_bad, SOURCE)
              == ["inventory-source-mismatch"], "wrong source was accepted")
        # Wrong run/attempt.
        case = prepared()
        inventory_bad = json.loads((case / "inventory.json").read_text())
        inventory_bad["run_attempt"] = "9"
        check(promote.validate_v04_inventory(case, inventory_bad, SOURCE)
              == ["inventory-run-identity-mismatch"], "wrong run attempt was accepted")
        # Wrong module version.
        case = prepared()
        linux_receipt = case / (promote.V04_ARCHIVES[promote.V04_KIND_LINUX]
                                + ".qualification.json")
        receipt = json.loads(linux_receipt.read_text())
        receipt["module_version"] = "0.3.0"
        linux_receipt.write_text(json.dumps(receipt, sort_keys=True))
        inventory_case = json.loads((case / "inventory.json").read_text())
        receipt_row = inventory_case["assets"][linux_receipt.name]
        receipt_row["sha256"] = digest(linux_receipt.read_bytes())
        receipt_row["size"] = linux_receipt.stat().st_size
        (case / "inventory.json").write_text(json.dumps(inventory_case, sort_keys=True) + "\n")
        check("inventory-package-receipt-invalid" in promote.validate_v04_inventory(
            case, inventory_case, SOURCE), "wrong module version was accepted")
        # Unsafe archive member.
        case = prepared()
        case_inputs, _ = fresh(case / "unsafe")
        write_mac(case_inputs, promote.V04_KIND_SDK, extra_member="../escape")
        write_mac(case_inputs, promote.V04_KIND_DESKTOP)
        write_linux(case_inputs)
        expect_reject(lambda: promote.prepare_assets(case_inputs, case / "unsafe-out",
                                                    SOURCE, "0.4.0"),
                      "inventory-package-archive-invalid")
        # Wrong source inside an archive's metadata.
        case = prepared()
        case_inputs, _ = fresh(case / "metadata")
        write_mac(case_inputs, promote.V04_KIND_SDK, metadata_source="b" * 40)
        write_mac(case_inputs, promote.V04_KIND_DESKTOP)
        write_linux(case_inputs)
        expect_reject(lambda: promote.prepare_assets(case_inputs, case / "metadata-out",
                                                    SOURCE, "0.4.0"),
                      "inventory-package-archive-invalid")
        # Duplicate kind / wrong archive name.
        case = prepared()
        case_inputs, _ = fresh(case / "duplicate")
        populate(case_inputs)
        duplicate = case_inputs / "duplicate.tar.gz.qualification.json"
        duplicate.write_text(json.dumps({"schema": "genewhip-local-package-qualification",
                                         "version": 2, "release_version": "0.4.0",
                                         "kind": promote.V04_KIND_SDK, "outcome": "pass",
                                         "source_revision": SOURCE, "source_state": "clean",
                                         "archive": "duplicate.tar.gz",
                                         "archive_sha256": "0" * 64,
                                         "smoke": {"outcome": "pass"}}))
        expect_reject(lambda: promote.prepare_assets(case_inputs, case / "duplicate-out",
                                                    SOURCE, "0.4.0"),
                      "package-archive-name-invalid")
        # Wrong source revision at prepare time cannot select any package.
        case = prepared()
        case_inputs, _ = fresh(case / "source")
        populate(case_inputs)
        expect_reject(lambda: promote.prepare_assets(case_inputs, case / "source-out",
                                                    "b" * 40, "0.4.0"),
                      "required-qualified-packages-missing")

    print("PASS: v04_inventory_contract")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
