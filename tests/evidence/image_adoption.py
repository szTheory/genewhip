#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prove a downloaded, release-shaped archive reaches the twin checkpoint.

The Phase 40 lane stages a deterministic release-shaped archive from the just
built binaries and the committed battery-save twins, serves it from a loopback
HTTP endpoint, downloads the archive and its SHA-256 sidecar, verifies the
sidecar digest, extracts with a bounded no-follow reader, and runs the twin
checkpoint with the extracted ``gw_headless``:

* the ``.bin`` twin writes a fresh save container A;
* the ``.smd`` twin writes a separate fresh container B;
* both fresh runs must report the same decoded ``rom_size``, ``rom_digest`` and
  ``header_flags``, a different container ``input_digest``, the same per-field
  ``fnv1a64`` sequence and the same final ``ram_fnv1a64``;
* the ``.smd`` twin then continues container A with the SRAM word advancing
  from 1 to 2 and no ``SAVE: reject identity``.

When ``--host`` and ``--library`` are supplied the Libretro ``image-parity``
route runs on both twins; when ``--desktop`` is supplied the real desktop runner
does. The record schema is ``genewhip-image-adoption-v1`` with
``byte_source: release-shaped-local``. It carries repository-relative member
names, sizes and digests only - no absolute path, ROM byte or save byte.

``--downloaded`` (Phase 42) consumes the verified delivery record produced by
``scripts/release/qualify_delivery.py`` plus the directory that holds the
published bytes. It validates the delivery record (its schema, tag and version
come from the release spec for the selected version), selects the platform
archive, re-checks its SHA-256 against ``asset_digests``, safely extracts it and
runs the same twin checkpoint. macOS uses the downloaded Desktop archive's
``bin/gw_headless`` and its packaged ``save.bin``/``save.smd``/``save.mdx``
twins; Linux uses the downloaded module and the exact-source
``gw_headless``/``libretro_host`` plus the committed authored twins. The record
carries ``byte_source: downloaded-release`` and a ``fixture_source`` of
``downloaded-archive`` (macOS) or ``committed-authored`` (Linux).

``--self-test`` runs the positive release-shaped lane and then three named
controls, each in its own process: a decoded-body byte flipped at container
offset ``0x300`` must report ``twin-identity-mismatch:rom_digest``, a corrupted
sidecar must report ``archive-digest-mismatch`` and a ``../escape`` member must
report ``archive-member-unsafe``. A control exits 0 only when its named refusal
fires. The self-test then stages a copy of the built archive under the macOS
release name, writes a synthetic shape-valid delivery record for the live
version and runs the downloaded lane once, comparing its decoded identity,
checkpoint and save word with the release-shaped lane; three more controls flip
``downloaded_bytes``, the release tag and the archive digest and must reject
before extraction.

Standard library plus the repository's stdlib-only release modules, so
``python3 -I`` can run it once ``ROOT`` is placed on ``sys.path``. The default
version is read from the live packager (``package_libretro.VERSIONS[-1]``) and
the tag, delivery schema and archive names come from ``release_spec``; the
``--version`` override exists for the retained historical downloaded lane, which
validates a previously published delivery record.
"""
from __future__ import annotations

import argparse
import functools
import hashlib
import http.server
import io
import json
import os
import pathlib
import platform as host_platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.parse
import urllib.request
from pathlib import PurePosixPath

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from scripts import package_libretro  # noqa: E402
from scripts.release import spec as release_spec  # noqa: E402

SCHEMA = "genewhip-image-adoption-v1"
IMAGE_LINE_SCHEMA = "genewhip-image-v1"
SELF_TEST_SCHEMA = SCHEMA

#: The default version is the live packager's only build version. The
#: ``--version`` override exists for the retained historical downloaded lane,
#: which validates a previously published delivery record.
LIVE_VERSION = package_libretro.VERSIONS[-1]

FIELDS = 8
SAVE_PROFILE = "sram-8k"
SRAM_HEADER_FLAG = 1
CONTAINER_OFFSET_FLIP = 0x300

RAW_NAME = "save.bin"
SMD_NAME = "save.smd"
MDX_NAME = "save.mdx"
FIXTURE_MEMBER_DIR = "share/genewhip/fixtures/battery-save-v1"
HEADLESS_MEMBER = "bin/gw_headless"
DESKTOP_MEMBER = "bin/genewhip-desktop"
INFO_MEMBER = "genewhip_libretro.info"
MODULE_MEMBER = "genewhip_libretro.so"


def delivery_schema(version):
    return release_spec.RELEASE_SPECS[version].delivery_schema


def release_tag(version):
    return release_spec.RELEASE_SPECS[version].release_tag


def package_archive(version):
    return release_spec.RELEASE_SPECS[version].archives[release_spec.V04_KIND_LINUX]


def desktop_archive(version):
    return release_spec.RELEASE_SPECS[version].archives[release_spec.V04_KIND_DESKTOP]

MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_MEMBERS = 4096

HOST_TIMEOUT_SECONDS = 60
PACKAGE_TIMEOUT_SECONDS = 180
DOWNLOAD_TIMEOUT_SECONDS = 30
SIDECAR_LINE = re.compile(r"^([0-9a-f]{64})\s+\S+\s*$")
PRIVATE_PATTERNS = ("/Users/", "/home/", "/private/", "/tmp/", "\\", "@")

DESKTOP_ENVIRONMENT = {"SDL_VIDEODRIVER": "dummy", "SDL_AUDIODRIVER": "dummy"}

CONTROLS = (
    "twin-identity-mismatch:rom_digest",
    "archive-digest-mismatch",
    "archive-member-unsafe",
)

BYTE_SOURCE_RELEASE_SHAPED = "release-shaped-local"
BYTE_SOURCE_DOWNLOADED_RELEASE = "downloaded-release"
FIXTURE_SOURCE_DOWNLOADED_ARCHIVE = "downloaded-archive"
FIXTURE_SOURCE_COMMITTED_AUTHORED = "committed-authored"

IMAGE_FIELDS = ("format", "input_size", "input_digest", "rom_size",
                "rom_digest", "header_flags")


class AdoptionError(RuntimeError):
    """A fail-closed condition with a visible, sanitized reason."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise AdoptionError(reason)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def read_json(path: pathlib.Path):
    try:
        return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise AdoptionError("release-record-unreadable") from None


def json_lines(text: str):
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict):
            yield value


def image_line(text: str):
    lines = [value for value in json_lines(text)
             if value.get("schema") == IMAGE_LINE_SCHEMA]
    if len(lines) != 1:
        return None
    return {key: lines[0].get(key) for key in IMAGE_FIELDS}


def field_hashes(text: str):
    return [value.get("fnv1a64") for value in json_lines(text)
            if "sequence" in value and "fnv1a64" in value]


def final_record(text: str):
    final = {}
    for value in json_lines(text):
        if "fields" in value and "ram_fnv1a64" in value:
            final = value
    return final


def sram_word(container: pathlib.Path) -> int:
    data = pathlib.Path(container).read_bytes()
    require(len(data) >= 36 + 2, "save-container-truncated")
    return int.from_bytes(data[36:38], "big")


def resolve_platform(args) -> str:
    if args.platform is not None:
        return args.platform
    return "macos" if sys.platform == "darwin" else "linux"


def git_head() -> str:
    result = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                            capture_output=True, text=True, timeout=30)
    sha = result.stdout.strip()
    require(result.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", sha) is not None,
            "source-identity-unavailable")
    return sha


def require_inside(path: pathlib.Path, root: pathlib.Path, label: str) -> None:
    resolved = pathlib.Path(path).resolve()
    root = pathlib.Path(root).resolve()
    require(resolved == root or root in resolved.parents,
            f"binary-outside-build-root:{label}")


# --------------------------------------------------------------------------
# Archive staging
# --------------------------------------------------------------------------


def tar_bytes(members: dict) -> bytes:
    """Deterministic gzip tar: fixed order, mtime 0, uid/gid 0, no names."""
    raw = io.BytesIO()
    with __import__("gzip").GzipFile(fileobj=raw, mode="wb", filename="", mtime=0,
                                     compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name in sorted(members):
                data, mode = members[name]
                item = tarfile.TarInfo(name)
                item.size = len(data)
                item.mode = mode
                item.uid = item.gid = 0
                item.uname = item.gname = ""
                item.mtime = 0
                archive.addfile(item, io.BytesIO(data))
    return raw.getvalue()


def package_members(args) -> dict:
    """Build the Linux module asset archive with the release tooling."""
    library = pathlib.Path(args.library)
    require(library.is_file(), "missing-library")
    source_sha = args.source_sha or git_head()
    with tempfile.TemporaryDirectory(prefix="genewhip-image-adoption-package-") as temp:
        output = pathlib.Path(temp) / "package"
        command = [sys.executable, "-I", str(ROOT / "scripts/package_libretro.py"),
                   "--library", str(library), "--source-sha", source_sha,
                   "--version", args.version, "--output-dir", str(output),
                   "--run-id", "1", "--run-attempt", "1"]
        result = subprocess.run(command, capture_output=True, text=True,
                                timeout=PACKAGE_TIMEOUT_SECONDS)
        require(result.returncode == 0,
                "release-packaging-failed:" + (result.stderr.strip().splitlines()[-1]
                                               if result.stderr.strip() else "unknown"))
        archive_path = output / package_archive(args.version)
        require(archive_path.is_file(), "release-packaging-archive-missing")
        sidecar = output / (package_archive(args.version) + ".sha256")
        require(sidecar.is_file(), "release-packaging-sidecar-missing")
        expected = sidecar.read_text(encoding="utf-8").split()[0]
        require(expected == sha256_file(archive_path),
                "release-packaging-digest-mismatch")
        members = {}
        count = 0
        total = 0
        with tarfile.open(archive_path, "r:gz") as bundle:
            for member in bundle:
                count += 1
                require(count <= MAX_MEMBERS, "release-packaging-member-unsafe")
                require(member.isfile(), "release-packaging-member-unsafe")
                require(member.size <= MAX_MEMBER_BYTES,
                        "release-packaging-member-unsafe")
                total += member.size
                require(total <= MAX_TOTAL_BYTES,
                        "release-packaging-member-unsafe")
                stream = bundle.extractfile(member)
                require(stream is not None, "release-packaging-member-unreadable")
                members[member.name] = (stream.read(), member.mode & 0o777)
        return members


def stage_members(args, platform: str, use_release_tooling: bool) -> dict:
    members = {}
    headless = pathlib.Path(args.headless)
    require(headless.is_file(), "missing-headless-binary")
    members[HEADLESS_MEMBER] = (headless.read_bytes(), 0o755)
    if args.desktop is not None:
        desktop = pathlib.Path(args.desktop)
        require(desktop.is_file(), "missing-desktop-binary")
        members[DESKTOP_MEMBER] = (desktop.read_bytes(), 0o755)

    fixtures = pathlib.Path(args.fixtures_dir)
    for name in (RAW_NAME, SMD_NAME, MDX_NAME):
        path = fixtures / name
        require(path.is_file(), f"missing-fixture:{name}")
        members[f"{FIXTURE_MEMBER_DIR}/{name}"] = (path.read_bytes(), 0o644)

    if platform == "linux" and use_release_tooling:
        members.update(package_members(args))
    else:
        info = ROOT / "packaging/libretro/genewhip_libretro.info"
        require(info.is_file(), "missing-release-info")
        members[INFO_MEMBER] = (info.read_bytes(), 0o644)
        if platform == "linux" and args.library is not None:
            library = pathlib.Path(args.library)
            require(library.is_file(), "missing-library")
            members[MODULE_MEMBER] = (library.read_bytes(), 0o755)
    return members


# --------------------------------------------------------------------------
# Loopback endpoint and bounded extraction
# --------------------------------------------------------------------------


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):  # noqa: D401 - silence the request log
        return


def start_server(directory: pathlib.Path):
    handler = functools.partial(_QuietHandler, directory=str(directory))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def stop_server(server, thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=10)


def fetch(url: str, destination: pathlib.Path) -> None:
    try:
        with urllib.request.urlopen(url, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
            data = response.read(MAX_ARCHIVE_BYTES + 1)
    except OSError as error:
        raise AdoptionError(f"download-failed:{error}") from None
    require(len(data) <= MAX_ARCHIVE_BYTES, "archive-size-limit")
    destination.write_bytes(data)


def safe_extract(archive: pathlib.Path, destination: pathlib.Path):
    """Extract with no-follow, path and size bounds; name every refusal."""
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()
    written = []
    total = 0
    with tarfile.open(archive, "r:gz") as bundle:
        count = 0
        for member in bundle:
            count += 1
            require(count <= MAX_MEMBERS, "archive-member-unsafe")
            name = member.name
            pure = PurePosixPath(name)
            require(not pure.is_absolute(), "archive-member-unsafe")
            require(".." not in pure.parts, "archive-member-unsafe")
            require(not member.issym() and not member.islnk(), "archive-member-unsafe")
            require(member.isdir() or member.isreg(), "archive-member-unsafe")
            target = (root / pure).resolve()
            require(target == root or root in target.parents, "archive-member-unsafe")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                os.chmod(target, 0o755)
                continue
            require(member.size <= MAX_MEMBER_BYTES, "archive-member-unsafe")
            total += member.size
            require(total <= MAX_TOTAL_BYTES, "archive-member-unsafe")
            target.parent.mkdir(parents=True, exist_ok=True)
            stream = bundle.extractfile(member)
            require(stream is not None, "archive-member-unsafe")
            remaining = member.size
            with open(target, "wb") as output:
                while remaining > 0:
                    block = stream.read(min(65536, remaining))
                    require(bool(block), "archive-member-unsafe")
                    output.write(block)
                    remaining -= len(block)
            os.chmod(target, member.mode & 0o777)
            written.append(pure.as_posix())
    return written


def archive_root_for(extracted: pathlib.Path, platform: str) -> pathlib.Path:
    """Find the directory that holds the packaged runners.

    The published archives wrap their members in a single top-level prefix
    directory; the release-shaped self-test archive does not. Accept either.
    """
    marker = HEADLESS_MEMBER if platform == "macos" else MODULE_MEMBER
    candidates = [extracted]
    candidates.extend(sorted(path for path in extracted.iterdir() if path.is_dir()))
    for candidate in candidates:
        if (candidate / marker).is_file():
            return candidate
    raise AdoptionError("archive-layout-unexpected")


# --------------------------------------------------------------------------
# Twin checkpoint and optional routes
# --------------------------------------------------------------------------


def run_process(command, environment=None, timeout=HOST_TIMEOUT_SECONDS):
    env = dict(os.environ)
    if environment:
        env.update(environment)
    try:
        return subprocess.run([str(item) for item in command],
                              capture_output=True, text=True, timeout=timeout, env=env)
    except (OSError, subprocess.SubprocessError) as error:
        raise AdoptionError(f"route-invocation-failed:{error}") from None


def run_headless(headless: pathlib.Path, rom: pathlib.Path, save: pathlib.Path) -> dict:
    command = [headless, rom, "--fields", str(FIELDS), "--save-profile", SAVE_PROFILE,
               "--save", save, "--print-image-info"]
    result = run_process(command)
    return {"exit": result.returncode, "stdout": result.stdout,
            "stderr": result.stderr, "image": image_line(result.stdout),
            "fields": field_hashes(result.stdout),
            "final": final_record(result.stdout)}


def compare_twins(raw: dict, smd: dict) -> None:
    require(raw["image"] is not None, "missing-image-line:raw")
    require(smd["image"] is not None, "missing-image-line:smd")
    for field, token in (("rom_size", "twin-identity-mismatch:rom_size"),
                         ("rom_digest", "twin-identity-mismatch:rom_digest"),
                         ("header_flags", "twin-identity-mismatch:header_flags")):
        if raw["image"].get(field) != smd["image"].get(field):
            raise AdoptionError(token)
    require(raw["image"].get("input_digest") != smd["image"].get("input_digest"),
            "twin-container-digest-equal")
    require(raw["fields"] == smd["fields"], "twin-checkpoint-mismatch:field_hashes")
    require(raw["final"].get("ram_fnv1a64") == smd["final"].get("ram_fnv1a64"),
            "twin-checkpoint-mismatch:ram_fnv1a64")


def run_host(host: pathlib.Path, library: pathlib.Path, rom: pathlib.Path) -> dict:
    result = run_process([host, "image-parity", library, rom])
    line = image_line(result.stdout)
    require(line is not None, "missing-image-line:libretro")
    return line


def run_desktop(desktop: pathlib.Path, rom: pathlib.Path, save: pathlib.Path) -> dict:
    command = [desktop, rom, "--fields", "1", "--save-profile", SAVE_PROFILE,
               "--save", save, "--print-image-info"]
    result = run_process(command, DESKTOP_ENVIRONMENT)
    line = image_line(result.stdout)
    require(line is not None, "missing-image-line:desktop")
    require(result.returncode == 0, "desktop-route-exit-nonzero")
    return line


def compare_route(route: str, raw: dict, smd: dict, expected_raw_digest) -> None:
    for field in ("rom_size", "rom_digest", "header_flags"):
        require(raw.get(field) == smd.get(field),
                f"route-mismatch:{route}:{field}")
    require(raw.get("input_digest") != smd.get("input_digest"),
            f"route-container-digest-equal:{route}")
    require(raw.get("rom_digest") == expected_raw_digest,
            f"route-decoded-identity-mismatch:{route}")


def checkpoint_record(raw_run: dict, smd_run: dict, containers: dict) -> dict:
    hashes = raw_run["fields"]
    sequence_digest = sha256_bytes(
        json.dumps(hashes, separators=(",", ":")).encode("utf-8"))
    return {
        "fields": FIELDS,
        "field_hashes": hashes,
        "sequence_digest": sequence_digest,
        "final_ram_fnv1a64": raw_run["final"].get("ram_fnv1a64"),
        "final_fields": raw_run["final"].get("fields"),
        "save_words": {
            "raw_fresh": containers["raw_word"],
            "smd_fresh": containers["smd_word"],
            "smd_continued": containers["continued_word"],
        },
    }


def run_twin_checkpoint(args, scratch: pathlib.Path, root: pathlib.Path, *,
                        headless: pathlib.Path | None = None,
                        fixtures_root: pathlib.Path | None = None,
                        desktop_path: pathlib.Path | None = None,
                        control: str | None = None) -> dict:
    """Run the .bin/.smd/.mdx twin checkpoint over an extracted archive root."""
    root = pathlib.Path(root)
    headless = pathlib.Path(headless) if headless is not None else root / HEADLESS_MEMBER
    fixtures = (pathlib.Path(fixtures_root) if fixtures_root is not None
                else root / FIXTURE_MEMBER_DIR)
    raw_rom = fixtures / RAW_NAME
    smd_rom = fixtures / SMD_NAME
    mdx_rom = fixtures / MDX_NAME
    for label, path in (("raw", raw_rom), ("smd", smd_rom), ("mdx", mdx_rom),
                        ("headless", headless)):
        require(path.is_file(), f"extracted-member-missing:{label}")
    require(os.access(headless, os.X_OK), "extracted-headless-not-executable")

    if control == "twin-identity-mismatch:rom_digest":
        data = bytearray(smd_rom.read_bytes())
        require(len(data) > CONTAINER_OFFSET_FLIP, "control-container-too-small")
        data[CONTAINER_OFFSET_FLIP] ^= 0xFF
        smd_rom.write_bytes(bytes(data))

    runs = scratch / "runs"
    runs.mkdir()
    container_a = runs / "raw-fresh.gwsave"
    container_b = runs / "smd-fresh.gwsave"
    container_c = runs / "smd-continued.gwsave"
    raw_run = run_headless(headless, raw_rom, container_a)
    smd_run = run_headless(headless, smd_rom, container_b)

    # The named twin identity check runs before any field or exit check so a
    # flipped decoded body reports its own token even if the run then stops.
    compare_twins(raw_run, smd_run)
    require(raw_run["exit"] == 0 and smd_run["exit"] == 0,
            "headless-exit-nonzero")
    require(len(raw_run["fields"]) == FIELDS, "checkpoint-field-count")
    require(len(smd_run["fields"]) == FIELDS, "checkpoint-field-count")
    require((raw_run["image"]["header_flags"] & SRAM_HEADER_FLAG) == SRAM_HEADER_FLAG,
            "checkpoint-sram-profile-missing")

    shutil.copyfile(container_a, container_c)
    continued = run_headless(headless, smd_rom, container_c)
    require(continued["exit"] == 0, "continuation-exit-nonzero")
    require("SAVE: reject identity" not in continued["stderr"],
            "continuation-identity-rejected")

    raw_word = sram_word(container_a)
    smd_word = sram_word(container_b)
    continued_word = sram_word(container_c)
    require(raw_word == 1 and smd_word == 1, "save-word-fresh")
    require(continued_word == 2, "save-word-transition")

    routes = {"headless": "pass"}
    if args.host is not None and args.library is not None:
        host = pathlib.Path(args.host)
        library = pathlib.Path(args.library)
        require(host.is_file(), "missing-host-binary")
        require(library.is_file(), "missing-library")
        raw_host = run_host(host, library, raw_rom)
        smd_host = run_host(host, library, smd_rom)
        compare_route("libretro", raw_host, smd_host,
                      raw_run["image"]["rom_digest"])
        routes["libretro"] = "pass"
    else:
        routes["libretro"] = "skipped"
    if desktop_path is not None:
        desktop = pathlib.Path(desktop_path)
        require(desktop.is_file(), "missing-desktop-binary")
        raw_desktop = run_desktop(desktop, raw_rom, runs / "desktop-raw.gwsave")
        smd_desktop = run_desktop(desktop, smd_rom, runs / "desktop-smd.gwsave")
        compare_route("desktop", raw_desktop, smd_desktop,
                      raw_run["image"]["rom_digest"])
        routes["desktop"] = "pass"
    else:
        routes["desktop"] = "skipped"

    return {
        "twins": {
            "raw": twin_record(raw_rom, raw_run["image"]),
            "smd": twin_record(smd_rom, smd_run["image"]),
            "mdx": {"member": f"{FIXTURE_MEMBER_DIR}/{MDX_NAME}",
                    "container_sha256": sha256_file(mdx_rom)},
        },
        "checkpoint": checkpoint_record(raw_run, smd_run, {
            "raw_word": raw_word, "smd_word": smd_word,
            "continued_word": continued_word,
        }),
        "save": {
            "continuation_seed": "raw-fresh-container",
            "rejection": None,
        },
        "routes": routes,
    }


def twin_record(path: pathlib.Path, image: dict) -> dict:
    return {
        "member": f"{FIXTURE_MEMBER_DIR}/{path.name}",
        "container_sha256": sha256_file(path),
        "input_size": image.get("input_size"),
        "input_digest": image.get("input_digest"),
        "rom_size": image.get("rom_size"),
        "rom_digest": image.get("rom_digest"),
        "header_flags": image.get("header_flags"),
    }


def parse_sidecar(path: pathlib.Path) -> str:
    text = path.read_text(encoding="utf-8").strip()
    match = SIDECAR_LINE.match(text)
    require(match is not None, "archive-digest-mismatch")
    return match.group(1)


def assert_privacy(record) -> None:
    text = json.dumps(record, sort_keys=True)
    for token in PRIVATE_PATTERNS:
        require(token not in text, f"record-leaks-private-token:{token!r}")


def write_record(path: pathlib.Path, record) -> None:
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def host_record() -> dict:
    return {"system": host_platform.system(),
            "release": host_platform.release(),
            "machine": host_platform.machine()}


# --------------------------------------------------------------------------
# The release-shaped lane
# --------------------------------------------------------------------------


def run_lane(args, *, byte_source: str, control: str | None,
             keep_archive: pathlib.Path | None = None):
    platform = resolve_platform(args)
    source_sha = args.source_sha or git_head()
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="genewhip-image-adoption-"))
    server = thread = None
    try:
        endpoint = scratch / "endpoint"
        endpoint.mkdir()
        members = stage_members(args, platform,
                                use_release_tooling=control is None)
        if control == "archive-member-unsafe":
            members["../escape"] = (b"escape\n", 0o644)

        archive_name = f"genewhip-{args.version}-{platform}-{byte_source}.tar.gz"
        archive_bytes = tar_bytes(members)
        archive_path = endpoint / archive_name
        archive_path.write_bytes(archive_bytes)
        digest = sha256_bytes(archive_bytes)
        sidecar_text = f"{digest}  {archive_name}\n"
        if control == "archive-digest-mismatch":
            sidecar_text = f"{'0' * 64}  {archive_name}\n"
        (endpoint / (archive_name + ".sha256")).write_text(sidecar_text,
                                                           encoding="utf-8")

        server, thread = start_server(endpoint)
        port = server.server_address[1]
        download = scratch / "download"
        download.mkdir()
        fetched = download / archive_name
        quoted = urllib.parse.quote(archive_name)
        fetch(f"http://127.0.0.1:{port}/{quoted}", fetched)
        fetched_sidecar = download / (archive_name + ".sha256")
        fetch(f"http://127.0.0.1:{port}/{quoted}.sha256", fetched_sidecar)
        stop_server(server, thread)
        server = thread = None

        expected = parse_sidecar(fetched_sidecar)
        require(expected == sha256_file(fetched), "archive-digest-mismatch")
        require(fetched.stat().st_size == len(archive_bytes),
                "archive-digest-mismatch")

        if keep_archive is not None:
            pathlib.Path(keep_archive).write_bytes(archive_bytes)

        extracted = scratch / "extracted"
        safe_extract(fetched, extracted)

        result = run_twin_checkpoint(args, scratch, extracted, control=control)
        member_rows = [{"name": name, "size": len(data), "sha256": sha256_bytes(data)}
                       for name, (data, _mode) in sorted(members.items())]
        record = {
            "schema": SCHEMA,
            "platform": platform,
            "byte_source": byte_source,
            "source_sha": source_sha,
            "host": host_record(),
            "archive": {
                "name": archive_name,
                "sha256": digest,
                "sidecar_sha256": sha256_file(fetched_sidecar),
                "members": member_rows,
            },
            "twins": result["twins"],
            "checkpoint": result["checkpoint"],
            "save": result["save"],
            "routes": result["routes"],
            "outcome": "pass",
        }
        assert_privacy(record)
        return record
    finally:
        if server is not None and thread is not None:
            stop_server(server, thread)
        shutil.rmtree(scratch, ignore_errors=True)


# --------------------------------------------------------------------------
# The downloaded-byte lane
# --------------------------------------------------------------------------


def validate_delivery_record(record, version) -> None:
    """Validate the verified delivery record before any extraction."""
    require(isinstance(record, dict), "release-record-schema-invalid")
    require(record.get("schema") == delivery_schema(version), "release-record-schema-invalid")
    require(record.get("outcome") == "qualified",
            "release-record-outcome-not-qualified")
    require(record.get("version") == version, "release-record-version-invalid")
    require(record.get("release_tag") == release_tag(version),
            "release-record-release-tag-invalid")
    require(record.get("downloaded_bytes") == "verified",
            "release-record-downloaded-bytes-not-verified")
    require(record.get("release_signature_status") == "unsigned_and_unnotarized",
            "release-record-signature-status-invalid")
    release = record.get("release")
    require(isinstance(release, dict) and release.get("tag") == release_tag(version),
            "release-record-release-tag-invalid")
    require(isinstance(record.get("source_sha"), str)
            and re.fullmatch(r"[0-9a-f]{40}", record["source_sha"]) is not None,
            "release-record-source-invalid")
    digests = record.get("asset_digests")
    require(isinstance(digests, dict), "release-record-asset-roster-invalid")
    require(all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                for value in digests.values()),
            "release-record-asset-digest-invalid")


def run_downloaded_lane(args) -> dict:
    """Run the twin checkpoint over the published, digest-verified bytes."""
    platform = resolve_platform(args)
    record = read_json(args.release_evidence)
    validate_delivery_record(record, args.version)
    if args.release_tag is not None:
        require(args.release_tag == record["release_tag"], "release-tag-mismatch")

    archive_name = (desktop_archive(args.version) if platform == "macos"
                    else package_archive(args.version))
    digests = record["asset_digests"]
    required = {archive_name, archive_name + ".sha256",
                archive_name + ".qualification.json", "inventory.json",
                "SHA256SUMS"}
    missing = sorted(required - set(digests))
    if missing:
        raise AdoptionError(f"release-record-missing-asset:{missing[0]}")

    archive = pathlib.Path(args.download_dir) / archive_name
    require(archive.is_file() and not archive.is_symlink(),
            f"downloaded-asset-missing:{archive_name}")
    require(archive.stat().st_size <= MAX_ARCHIVE_BYTES, "archive-size-limit")
    digest = sha256_file(archive)
    require(digest == digests[archive_name], "archive-digest-mismatch")

    if platform == "linux":
        require(args.headless is not None, "missing-headless-binary")
        require(args.host is not None, "missing-host-binary")
        require(args.library is not None, "missing-library")
        require(args.fixtures_dir is not None and args.fixtures_dir.is_dir(),
                "missing-fixtures-dir")
        fixture_source = FIXTURE_SOURCE_COMMITTED_AUTHORED
    else:
        fixture_source = FIXTURE_SOURCE_DOWNLOADED_ARCHIVE

    scratch = pathlib.Path(tempfile.mkdtemp(
        prefix="genewhip-image-adoption-downloaded-"))
    try:
        extracted = scratch / "extracted"
        written = safe_extract(archive, extracted)
        root = archive_root_for(extracted, platform)
        member_rows = []
        for name in sorted(written):
            path = extracted / name
            if not path.is_file():
                continue
            member_rows.append({
                "name": path.relative_to(root).as_posix(),
                "size": path.stat().st_size,
                "sha256": sha256_file(path),
            })

        if platform == "linux":
            module = root / MODULE_MEMBER
            require(module.is_file(), "downloaded-module-missing")
            require(sha256_file(module) == sha256_file(args.library),
                    "module-digest-mismatch")
            result = run_twin_checkpoint(args, scratch, root,
                                         headless=args.headless,
                                         fixtures_root=args.fixtures_dir)
        else:
            desktop_path = (root / DESKTOP_MEMBER
                            if args.desktop is not None else None)
            if desktop_path is not None:
                require(desktop_path.is_file(), "extracted-member-missing:desktop")
            result = run_twin_checkpoint(args, scratch, root,
                                         desktop_path=desktop_path)

        downloaded = {
            "schema": SCHEMA,
            "platform": platform,
            "byte_source": BYTE_SOURCE_DOWNLOADED_RELEASE,
            "fixture_source": fixture_source,
            "release_tag": record["release_tag"],
            "source_sha": record["source_sha"],
            "asset_digest": digest,
            "host": host_record(),
            "archive": {
                "name": archive_name,
                "sha256": digest,
                "members": member_rows,
            },
            "twins": result["twins"],
            "checkpoint": result["checkpoint"],
            "save": result["save"],
            "routes": result["routes"],
            "outcome": "pass",
        }
        assert_privacy(downloaded)
        return downloaded
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


# --------------------------------------------------------------------------
# Self-test controls
# --------------------------------------------------------------------------


def control_command(args, name: str):
    command = [sys.executable, "-I", str(pathlib.Path(__file__).resolve()),
               "--control", name,
               "--headless", str(args.headless),
               "--fixtures-dir", str(args.fixtures_dir),
               "--platform", resolve_platform(args)]
    if args.host is not None:
        command += ["--host", str(args.host), "--library", str(args.library)]
    if args.desktop is not None:
        command += ["--desktop", str(args.desktop)]
    if args.source_sha is not None:
        command += ["--source-sha", args.source_sha]
    return command


def run_control(args, name: str) -> int:
    if name not in CONTROLS:
        print(f"REJECT: unknown-control:{name}", file=sys.stderr)
        return 2
    try:
        run_lane(args, byte_source=BYTE_SOURCE_RELEASE_SHAPED, control=name)
    except AdoptionError as error:
        if name in str(error):
            print(name)
            return 0
        print(f"REJECT: control-wrong-refusal:{error}", file=sys.stderr)
        return 1
    print(f"REJECT: control-did-not-fire:{name}", file=sys.stderr)
    return 1


def synthetic_delivery(archive_digest: str, source_sha: str, version: str) -> dict:
    """A shape-valid delivery record for the self-test download directory."""
    archive = desktop_archive(version)
    return {
        "schema": delivery_schema(version),
        "outcome": "qualified",
        "repository": "szTheory/genewhip",
        "version": version,
        "release_tag": release_tag(version),
        "source_sha": source_sha,
        "downloaded_bytes": "verified",
        "release_signature_status": "unsigned_and_unnotarized",
        "release": {"tag": release_tag(version), "version": version,
                    "source_sha": source_sha},
        "asset_digests": {
            archive: archive_digest,
            archive + ".sha256": "0" * 64,
            archive + ".qualification.json": "0" * 64,
            "inventory.json": "0" * 64,
            "SHA256SUMS": "0" * 64,
        },
    }


def downloaded_controls(version):
    def flip_downloaded_bytes(record):
        record["downloaded_bytes"] = "not_verified"

    def flip_release_tag(record):
        record["release_tag"] = "v0.7.0"
        record["release"]["tag"] = "v0.7.0"

    def flip_archive_digest(record):
        record["asset_digests"][desktop_archive(version)] = "0" * 64

    return (
        ("downloaded-bytes-not-verified", flip_downloaded_bytes,
         "release-record-downloaded-bytes-not-verified"),
        ("release-tag-mismatch", flip_release_tag,
         "release-record-release-tag-invalid"),
        ("archive-digest-mismatch", flip_archive_digest,
         "archive-digest-mismatch"),
    )


def compare_downloaded_identity(positive: dict, downloaded: dict) -> None:
    for twin in ("raw", "smd"):
        for field in ("rom_size", "rom_digest", "header_flags"):
            require(positive["twins"][twin].get(field)
                    == downloaded["twins"][twin].get(field),
                    f"self-test-downloaded-identity-mismatch:{twin}:{field}")
        require(positive["twins"][twin].get("container_sha256")
                == downloaded["twins"][twin].get("container_sha256"),
                f"self-test-downloaded-container-mismatch:{twin}")
    require(positive["checkpoint"]["field_hashes"]
            == downloaded["checkpoint"]["field_hashes"],
            "self-test-downloaded-checkpoint-mismatch:field_hashes")
    require(positive["checkpoint"]["final_ram_fnv1a64"]
            == downloaded["checkpoint"]["final_ram_fnv1a64"],
            "self-test-downloaded-checkpoint-mismatch:ram_fnv1a64")
    require(positive["checkpoint"]["save_words"]
            == downloaded["checkpoint"]["save_words"],
            "self-test-downloaded-save-word-mismatch")


def run_downloaded_self_test(args, positive: dict, download_dir: pathlib.Path,
                             staged: pathlib.Path) -> dict:
    archive_digest = sha256_file(staged)
    evidence = download_dir / "delivery.json"
    write_record(evidence, synthetic_delivery(archive_digest,
                                              positive["source_sha"], args.version))
    downloaded_args = argparse.Namespace(**vars(args))
    downloaded_args.platform = "macos"
    downloaded_args.release_evidence = evidence
    downloaded_args.download_dir = download_dir
    downloaded_args.release_tag = None
    downloaded_args.desktop = None
    downloaded_args.host = None
    downloaded_args.library = None

    downloaded = run_downloaded_lane(downloaded_args)
    require(downloaded["byte_source"] == BYTE_SOURCE_DOWNLOADED_RELEASE,
            "self-test-downloaded-byte-source")
    require(downloaded["fixture_source"] == FIXTURE_SOURCE_DOWNLOADED_ARCHIVE,
            "self-test-downloaded-fixture-source")
    compare_downloaded_identity(positive, downloaded)

    controls = []
    for name, mutate, token in downloaded_controls(args.version):
        mutated = synthetic_delivery(archive_digest, positive["source_sha"], args.version)
        mutate(mutated)
        mutated_evidence = download_dir / f"delivery-{name}.json"
        write_record(mutated_evidence, mutated)
        control_args = argparse.Namespace(**vars(downloaded_args))
        control_args.release_evidence = mutated_evidence
        try:
            run_downloaded_lane(control_args)
        except AdoptionError as error:
            fired = token in str(error)
        else:
            fired = False
        controls.append({"name": name, "fired": fired})
        require(fired, f"self-test-downloaded-control-did-not-fire:{name}")

    return {"record": downloaded, "controls": controls}


def self_test(args) -> dict:
    download_dir = pathlib.Path(tempfile.mkdtemp(
        prefix="genewhip-image-adoption-downloaded-selftest-"))
    try:
        staged = download_dir / desktop_archive(args.version)
        positive = run_lane(args, byte_source=BYTE_SOURCE_RELEASE_SHAPED,
                            control=None, keep_archive=staged)
        controls = []
        for name in CONTROLS:
            result = subprocess.run(control_command(args, name), capture_output=True,
                                    text=True, timeout=PACKAGE_TIMEOUT_SECONDS)
            output = result.stdout + result.stderr
            fired = result.returncode == 0 and name in output
            controls.append({"name": name, "exit": result.returncode, "fired": fired})
            if not fired:
                raise AdoptionError(f"self-test-control-did-not-fire:{name}")
        downloaded = run_downloaded_self_test(args, positive, download_dir, staged)
        record = {
            "schema": SELF_TEST_SCHEMA,
            "mode": "self-test",
            "platform": resolve_platform(args),
            "positive": positive,
            "controls": controls,
            "downloaded": downloaded["record"],
            "downloaded_controls": downloaded["controls"],
            "outcome": "pass",
        }
        assert_privacy(record)
        return record
    finally:
        shutil.rmtree(download_dir, ignore_errors=True)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-shaped-archive", type=pathlib.Path)
    parser.add_argument("--headless", type=pathlib.Path)
    parser.add_argument("--host", type=pathlib.Path)
    parser.add_argument("--library", type=pathlib.Path)
    parser.add_argument("--desktop", type=pathlib.Path)
    parser.add_argument("--fixtures-dir", type=pathlib.Path)
    parser.add_argument("--platform", choices=("macos", "linux"))
    parser.add_argument("--version", default=LIVE_VERSION,
                        choices=tuple(release_spec.RELEASE_SPECS))
    parser.add_argument("--source-sha")
    parser.add_argument("--out", type=pathlib.Path)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--control", choices=CONTROLS)
    parser.add_argument("--downloaded", action="store_true")
    parser.add_argument("--release-tag")
    parser.add_argument("--release-evidence", type=pathlib.Path)
    parser.add_argument("--download-dir", type=pathlib.Path)
    return parser


def validate_arguments(parser, args) -> None:
    if args.version != LIVE_VERSION and not args.downloaded:
        parser.error("--version other than the live version requires --downloaded")
    if args.host is not None and args.library is None:
        parser.error("--host requires --library")
    if args.library is not None and args.host is None:
        parser.error("--library requires --host")
    if args.downloaded:
        if args.self_test or args.control is not None:
            parser.error("--downloaded cannot be combined with --self-test or --control")
        if args.release_evidence is None:
            parser.error("--downloaded requires --release-evidence")
        if args.download_dir is None:
            parser.error("--downloaded requires --download-dir")
        return
    if args.self_test or args.control is not None:
        if args.headless is None:
            parser.error("--headless is required")
        if args.fixtures_dir is None or not args.fixtures_dir.is_dir():
            parser.error("--fixtures-dir must name an existing directory")
        if resolve_platform(args) == "linux" and not args.control and args.library is None:
            parser.error("--library is required on Linux")
        return
    if args.release_shaped_archive is None:
        parser.error("--release-shaped-archive is required")
    if args.headless is None:
        parser.error("--headless is required")
    if args.fixtures_dir is None or not args.fixtures_dir.is_dir():
        parser.error("--fixtures-dir must name an existing directory")
    if resolve_platform(args) == "linux" and args.library is None:
        parser.error("--library is required on Linux")
    root = args.release_shaped_archive
    for label, path in (("headless", args.headless), ("desktop", args.desktop),
                        ("host", args.host), ("library", args.library)):
        if path is not None:
            require_inside(path, root, label)


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        validate_arguments(parser, args)
        if args.control is not None:
            return run_control(args, args.control)
        if args.self_test:
            record = self_test(args)
        elif args.downloaded:
            record = run_downloaded_lane(args)
        else:
            record = run_lane(args, byte_source=BYTE_SOURCE_RELEASE_SHAPED, control=None)
        if args.out is not None:
            write_record(args.out, record)
        if args.self_test:
            print(f"PASS: self-test (positive + {len(record['controls'])} controls + "
                  f"{len(record['downloaded_controls'])} downloaded controls)")
        else:
            print(f"PASS: {record['byte_source']} adoption lane")
        return 0
    except AdoptionError as error:
        print(f"REJECT: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
