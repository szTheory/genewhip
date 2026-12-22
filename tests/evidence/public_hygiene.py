"""Regression controls for public-source privacy and fixture binary policy."""
from pathlib import Path
import importlib.util
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch
from types import SimpleNamespace


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "public_hygiene", ROOT / "scripts/ci/public_hygiene.py")
hygiene = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hygiene)

_controls_passed = 0


def pass_control(message):
    """Record and print one passing control so the final count is derived."""
    global _controls_passed
    _controls_passed += 1
    print("PASS: " + message)


with tempfile.TemporaryDirectory(prefix="gw-public-hygiene-") as temporary:
    root = Path(temporary)
    shutil.copy(ROOT / "LICENSE", root / "LICENSE")
    shutil.copytree(ROOT / "tests/vectors", root / "tests/vectors")
    shutil.copytree(ROOT / "fixtures/independent-game", root / "fixtures/independent-game")
    shutil.copytree(ROOT / "fixtures/phase5-a", root / "fixtures/phase5-a",
                    ignore=shutil.ignore_patterns("raw-build-*.bin"))
    shutil.copytree(ROOT / "fixtures/phase5-b", root / "fixtures/phase5-b",
                    ignore=shutil.ignore_patterns("raw-build-*.bin"))
    shutil.copy(ROOT / "fixtures/manifest.json", root / "fixtures/manifest.json")
    shutil.copytree(ROOT / "fixtures/independent-game-v2", root / "fixtures/independent-game-v2")
    shutil.copytree(ROOT / "evidence", root / "evidence")
    (root / "tools").mkdir()
    shutil.copytree(ROOT / "tools/evidence", root / "tools/evidence")
    for relative in (
        "tests/fixtures/game_successor_reference.py",
        "tests/evidence/game_successor_admission.py",
        "scripts/fixtures/source_provenance.py",
        "scripts/fixtures/public_admission.py",
    ):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / relative, target)
    candidate = "fixtures/independent-game/game.bin"
    assert hygiene.inspect(root, [candidate]) == [], (
        "the exact admitted versioned ROM with current rights/evidence identity must be public"
    )
    pass_control("admitted versioned ROM with current evidence identity is public")

    admitted_phase5 = ("fixtures/phase5-a/game.bin", "fixtures/phase5-b/game.bin")
    for relative in admitted_phase5:
        assert hygiene.inspect(ROOT, [relative]) == [], (
            "the canonical Phase 5 ROM must pass its local admission, source, notice, and rights chain"
        )
    admission_spec = importlib.util.spec_from_file_location(
        "gw_public_admission_test", ROOT / "scripts/fixtures/public_admission.py")
    admission_module = importlib.util.module_from_spec(admission_spec)
    admission_spec.loader.exec_module(admission_module)
    public_projection = ROOT / "evidence/phase5-public-admissions.json"
    if public_projection.is_file():
        public_records = json.loads(public_projection.read_text())["admissions"]
    else:
        public_records = []
        for suffix in ("a", "b"):
            private_record = json.loads((ROOT / f"evidence/phase5-admission-{suffix}.json").read_text())
            public_records.append(admission_module.project_private_record(private_record))
    for projected in public_records:
        assert admission_module.validate_projection(projected, ROOT.resolve(), projected["fixture_id"]) == "ok"
    projection_bytes = (json.dumps({"schema": "genewhip-phase5-public-admission-set-v1",
        "admissions": public_records}, sort_keys=True, indent=2) + "\n").encode()
    projection_path = root / "evidence/phase5-public-admissions.json"
    projection_path.write_bytes(projection_bytes)
    manifest = json.loads((root / "fixtures/manifest.json").read_text())
    for row in manifest["fixtures"]:
        if row.get("kind") == "phase5-independent-game-v1":
            row["admission"] = {"path": "evidence/phase5-public-admissions.json",
                                "sha256": hashlib.sha256(projection_bytes).hexdigest()}
    (root / "fixtures/manifest.json").write_text(json.dumps(manifest))
    assert hygiene.inspect(root, list(admitted_phase5)) == [], (
        "the public projection must independently qualify both canonical Phase 5 fixtures without .planning"
    )
    for relative in admitted_phase5:
        raw = relative.rsplit("/", 1)[0] + "/raw-build-1.bin"
        assert not (root / raw).exists(), "sanitized snapshots must omit raw Phase 5 build products"
        (root / raw).write_bytes(b"synthetic prohibited intermediate bytes")
        assert hygiene.inspect(root, [raw]) == [(raw, "private-fixture-or-config")], (
            "the production scanner must reject bytes at a prohibited raw-build path"
        )
        (root / raw).unlink()
    pass_control("only the exact admitted Phase 5 ROMs are public; raw build products remain private")

    pass_control("public Phase 5 rights projection validates in a checkout without .planning")

    successor = "fixtures/independent-game-v2/game.bin"
    manifest_path = root / "fixtures/manifest.json"
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    successor_row = next(row for row in manifest["fixtures"]
                         if row.get("id") == "genewhip-independent-game-v2")

    def fake_git_revision(*, source_bytes=None, missing_revision=False):
        def run(command, **_kwargs):
            if (len(command) >= 5 and command[:2] == ["git", "-C"]
                    and Path(command[2]).resolve() == root.resolve()
                    and command[3] == "show"):
                if command[4] == f"{successor_row['revision']}:{successor_row['source']}":
                    if missing_revision:
                        raise subprocess.CalledProcessError(1, command)
                    return SimpleNamespace(stdout=(source_bytes if source_bytes is not None
                                                   else (root / successor_row["source"]).read_bytes()))
                if command[4] == "HEAD^:fixtures/manifest.json":
                    return SimpleNamespace(stdout=manifest_bytes)
                if command[4] == "HEAD^:evidence/independent-game-v2.json":
                    return SimpleNamespace(stdout=(root / "evidence/independent-game-v2.json").read_bytes())
            raise AssertionError(f"unexpected process in offline public-fixture validation: {command!r}")
        return run

    with patch("subprocess.run", side_effect=fake_git_revision()):
        observed = hygiene.inspect(root, [successor])
        assert observed == [], (
            f"the exact admitted v2 successor with its committed source bytes and complete production evidence must be public: {observed}"
        )
        pass_control("admitted v2 ROM validates via its recorded commit bytes and current rights/build/reference identities")

        successor_row["revision"] = "e" * 40
        manifest_path.write_text(json.dumps(manifest))
        with patch("subprocess.run", side_effect=fake_git_revision(
                source_bytes=b"different committed source")):
            assert hygiene.inspect(root, [successor]) == [(successor, "unverified-public-binary")], (
                "a recorded revision that differs from the previously admitted source revision must not qualify the binary"
            )
        manifest_path.write_bytes(manifest_bytes)
        manifest = json.loads(manifest_bytes)
        successor_row = next(row for row in manifest["fixtures"]
                             if row.get("id") == "genewhip-independent-game-v2")
        pass_control("recorded revision with mismatched source bytes is rejected")

        successor_row["revision"] = "e" * 40
        manifest_path.write_text(json.dumps(manifest))
        with patch("subprocess.run", side_effect=fake_git_revision(missing_revision=True)):
            assert hygiene.inspect(root, [successor]) == [(successor, "unverified-public-binary")], (
                "a missing recorded source commit must reject the binary without crashing the hygiene scan"
            )
        manifest_path.write_bytes(manifest_bytes)
        manifest = json.loads(manifest_bytes)
        successor_row = next(row for row in manifest["fixtures"]
                             if row.get("id") == "genewhip-independent-game-v2")
        pass_control("missing recorded source commit is rejected")

        with patch("subprocess.run", side_effect=fake_git_revision(
                source_bytes=b"different source revision")):
            assert hygiene.inspect(root, [successor]) == [(successor, "unverified-public-binary")], (
                "a recorded revision whose source bytes differ from the admitted source digest must be rejected"
            )
        pass_control("mismatched committed source bytes are rejected")

        # Each control passes through inspect(), which is also used by the actual
        # public-hygiene command. No path-prefix exception or fixture allowlist is used.
        rom_path = root / successor
        original_rom = rom_path.read_bytes()
        rom_path.write_bytes(original_rom[:-1] + bytes([original_rom[-1] ^ 1]))
        assert hygiene.inspect(root, [successor]) == [(successor, "unverified-public-binary")], (
            "tampered successor bytes must lose the public-binary exception"
        )
        rom_path.write_bytes(original_rom)
        pass_control("tampered v2 ROM bytes are rejected")

        successor_row["outcome"] = "unknown"
        manifest_path.write_text(json.dumps(manifest))
        assert hygiene.inspect(root, [successor]) == [(successor, "unverified-public-binary")], (
            "a non-pass v2 admission must not receive the public-binary exception"
        )
        manifest_path.write_bytes(manifest_bytes)
        pass_control("non-pass v2 admission is rejected")

        manifest = json.loads(manifest_bytes)
        successor_row = next(row for row in manifest["fixtures"]
                             if row.get("id") == "genewhip-independent-game-v2")
        evidence_path = root / "evidence/independent-game-v2.json"
        evidence_bytes = evidence_path.read_bytes()
        evidence = json.loads(evidence_bytes)
        evidence["outcome_counts"]["unknown"] = 1
        evidence_path.write_text(json.dumps(evidence))
        successor_row["evidence_sha256"] = hashlib.sha256(evidence_path.read_bytes()).hexdigest()
        manifest_path.write_text(json.dumps(manifest))
        assert hygiene.inspect(root, [successor]) == [(successor, "unverified-public-binary")], (
            "refreshing the evidence digest must not hide an unknown v2 reference outcome"
        )
        evidence_path.write_bytes(evidence_bytes)
        manifest_path.write_bytes(manifest_bytes)
        pass_control("digest-current evidence with an unknown result is rejected")

    untrusted = "fixtures/independent-game/unreviewed.bin"
    (root / untrusted).write_bytes(bytes(32))
    assert hygiene.inspect(root, [untrusted]) == [(untrusted, "private-fixture-or-config")], (
        "arbitrary binary files must remain rejected"
    )
    pass_control("arbitrary binary remains rejected")

    # Authored bus-window fixtures bind through the bus ledger and the directory
    # notice instead of a manifest row. The admission is pinned to exactly three
    # fixture/source pairs; a fourth entry, an absolute source or a binary
    # outside the set cannot widen it, and a changed byte loses the exception.
    bus_dir = root / "tests/devices/roms"
    bus_dir.mkdir(parents=True)
    bus_fixtures = {
        "io_window.bin": b"\x00\x01\x02\x03",
        "z80_ram_word.bin": b"\x10\x11\x12\x13",
        "init_combined.bin": b"\x20\x21\x22\x23",
    }
    for filename, data in bus_fixtures.items():
        (bus_dir / filename.replace(".bin", ".s")).write_text("; authored source\n")
        (bus_dir / filename).write_bytes(data)
    (bus_dir / "NOTICES.md").write_text(
        "io_window.s, z80_ram_word.s and init_combined.s are original Genewhip "
        "MIT sources authored solely for the bus-window controls. No emulator "
        "output, third-party implementation or commercial ROM byte is an oracle "
        "or input. repository MIT license.\n")
    ledger_path = root / "evidence/bus_sources.json"
    ledger = json.loads(ledger_path.read_text())
    ledger["authored_fixtures"] = [
        {
            "fixture": "tests/devices/roms/" + filename,
            "sha256": hashlib.sha256(data).hexdigest(),
            "source": "tests/devices/roms/" + filename.replace(".bin", ".s"),
            "source_sha256": hashlib.sha256(
                (bus_dir / filename.replace(".bin", ".s")).read_bytes()).hexdigest(),
        }
        for filename, data in bus_fixtures.items()
    ]
    ledger_path.write_text(json.dumps(ledger))
    assert hygiene.inspect(root, ["tests/devices/roms/io_window.bin"]) == [], (
        "the digest-bound authored bus-window fixture must be public"
    )
    pass_control("authored bus-window fixture is admitted only by its ledger digest")

    # A fourth ledger entry cannot widen the exact-three admission.
    (bus_dir / "extra.bin").write_bytes(b"\x30\x31\x32\x33")
    (bus_dir / "extra.s").write_text("; authored source\n")
    ledger["authored_fixtures"].append({
        "fixture": "tests/devices/roms/extra.bin",
        "sha256": hashlib.sha256((bus_dir / "extra.bin").read_bytes()).hexdigest(),
        "source": "tests/devices/roms/extra.s",
        "source_sha256": hashlib.sha256((bus_dir / "extra.s").read_bytes()).hexdigest(),
    })
    ledger_path.write_text(json.dumps(ledger))
    assert hygiene.inspect(root, ["tests/devices/roms/extra.bin"]) == [
        ("tests/devices/roms/extra.bin", "private-fixture-or-config")], (
        "a fourth authored-fixture entry must not be admitted"
    )
    pass_control("a fourth authored-fixture entry is refused")

    # An absolute source is not repository-relative and stays rejected.
    ledger["authored_fixtures"].pop()
    ledger["authored_fixtures"][0]["source"] = "/etc/hosts"
    ledger_path.write_text(json.dumps(ledger))
    assert hygiene.inspect(root, ["tests/devices/roms/io_window.bin"]) == [
        ("tests/devices/roms/io_window.bin", "private-fixture-or-config")], (
        "an absolute authored source must not be admitted"
    )
    pass_control("an absolute authored source is refused")

    # A binary outside tests/devices/roms is refused even with a ledger entry.
    ledger["authored_fixtures"][0]["source"] = "tests/devices/roms/io_window.s"
    (root / "evil").mkdir()
    (root / "evil/commercial.bin").write_bytes(b"\x40\x41\x42\x43")
    ledger["authored_fixtures"].append({
        "fixture": "evil/commercial.bin",
        "sha256": hashlib.sha256((root / "evil/commercial.bin").read_bytes()).hexdigest(),
        "source": "tests/devices/roms/io_window.s",
        "source_sha256": hashlib.sha256((bus_dir / "io_window.s").read_bytes()).hexdigest(),
    })
    ledger_path.write_text(json.dumps(ledger))
    assert hygiene.inspect(root, ["evil/commercial.bin"]) == [
        ("evil/commercial.bin", "private-fixture-or-config")], (
        "a binary outside the three declared fixtures must not be admitted"
    )
    pass_control("a binary outside the authored set is refused")
    ledger["authored_fixtures"].pop()
    ledger_path.write_text(json.dumps(ledger))

    # A changed byte still loses the exception.
    (bus_dir / "io_window.bin").write_bytes(b"\x00\x01\x02\x04")
    assert hygiene.inspect(root, ["tests/devices/roms/io_window.bin"]) == [
        ("tests/devices/roms/io_window.bin", "private-fixture-or-config")], (
        "changed bus-window fixture bytes must lose the public exception"
    )
    pass_control("changed bus-window fixture bytes lose the exception")

    manifest_path = root / "fixtures/manifest.json"
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    game = next(row for row in manifest["fixtures"]
                if row.get("id") == "genewhip-independent-game-v1")
    game["outcome"] = "unknown"
    manifest_path.write_text(json.dumps(manifest))
    assert hygiene.inspect(root, [candidate]) == [(candidate, "unverified-public-binary")], (
        "a tampered fixture outcome must not inherit the public-binary exception"
    )
    manifest_path.write_bytes(manifest_bytes)
    pass_control("tampered manifest outcome loses public-binary exception")

    evidence_path = root / "evidence/independent-game.json"
    evidence_bytes = evidence_path.read_bytes()
    evidence = json.loads(evidence_bytes)
    evidence.pop("temporal_scope", None)
    evidence_path.write_text(json.dumps(evidence))
    manifest = json.loads(manifest_bytes)
    game = next(row for row in manifest["fixtures"]
                if row.get("id") == "genewhip-independent-game-v1")
    game["evidence_sha256"] = hashlib.sha256(evidence_path.read_bytes()).hexdigest()
    manifest_path.write_text(json.dumps(manifest))
    assert hygiene.inspect(root, [candidate]) == [(candidate, "unverified-public-binary")], (
        "missing historical scope must not inherit the public-binary exception, even with a refreshed digest"
    )
    evidence_path.write_bytes(evidence_bytes)
    manifest_path.write_bytes(manifest_bytes)
    pass_control("missing historical scope loses public-binary exception with refreshed digest")

    rom = root / candidate
    content = bytearray(rom.read_bytes())
    content[-1] ^= 1
    rom.write_bytes(content)
    assert hygiene.inspect(root, [candidate]) == [(candidate, "unverified-public-binary")], (
        "changed candidate bytes must not inherit the public exception"
    )
    pass_control("tampered ROM bytes are rejected")

    personal_path = "path.txt"
    private_path = "/" + "Users" + "/fixture/private/file\n"
    (root / personal_path).write_text(private_path)
    assert hygiene.inspect(root, [personal_path]) == [(personal_path, "personal-path")], (
        "personal-path privacy control must remain active"
    )
    pass_control("personal-path privacy control remains active")

    raster_bin = "raster-magic.bin"
    (root / raster_bin).write_bytes(b"\x89PNG\r\n\x1a\n" + bytes(24))
    assert hygiene.inspect(root, [raster_bin]) == [(raster_bin, "raster-image-bytes")], (
        "PNG magic bytes under a .bin extension must be rejected as a pixel capture"
    )
    (root / raster_bin).unlink()
    pass_control("PNG magic under a non-image extension is rejected")

    raster_suffix = "plain-text.png"
    (root / raster_suffix).write_text("plain public text\n")
    assert hygiene.inspect(root, [raster_suffix]) == [(raster_suffix, "private-fixture-or-config")], (
        "a raster suffix must be rejected even when the bytes carry no known signature"
    )
    (root / raster_suffix).unlink()
    pass_control("raster suffix is rejected regardless of magic bytes")

    clean_text = "clean.txt"
    (root / clean_text).write_text("plain public text\n")
    assert hygiene.inspect(root, [clean_text]) == [], "plain text with no raster rule must be accepted"
    (root / clean_text).unlink()
    pass_control("plain text is accepted")

print(f"public hygiene regressions: {_controls_passed}/{_controls_passed} passed")
