#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v0.12.0 version identity, registry, roster, publisher and packager contract.

The live version literals and the packager choices must all name the release
this tree builds, so no packager can label this source as an earlier release.

The release body is published verbatim, so each statement a user relies on when
upgrading from v0.9.1 is asserted here by phrase. The roster is the reviewed
v0.9.1 member set: the release adds no packaged file.

A command documented in a packaged page, or in the SDK build guide, runs against
this release's files, so it may not name another version.

The contract holds no downstream consumer name. Writing one into a tracked file
would publish it, so the scan for it stays outside the public tree.
"""
from __future__ import annotations

import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.ci import verify_attestation_inputs as attestation  # noqa: E402
from scripts.release import promote  # noqa: E402
from scripts.release import spec as release_spec  # noqa: E402

VERSION = "0.12.0"
INVENTORY_SCHEMA = "genewhip.release-inventory.v10"
ROSTER = ROOT / "packaging/v12-members.json"
ROSTER_SCHEMA = "genewhip-v12-package-members-v1"
ROSTER_SELF_MEMBER = "share/genewhip/v12-members.json"
ROSTER_PLACEHOLDER = "<roster-self-member>"
PREVIOUS_ROSTER = ROOT / "packaging/v091-members.json"
REQUIRED_JOBS = frozenset({"required-ci", "v09-package", "release-source", "libretro",
                           "attestation", "safety", "safety-linux"})

OPENING = ("Qualified Genewhip v0.12.0 preview artifacts; see the attached package "
           "inventory and checksums.\n\n")

# Lower-case phrases, matched after whitespace is collapsed.
BODY_STATEMENTS = (
    # What changed.
    "selects the cartridge region automatically (u, j or e)",
    "313 lines",
    # The saved-state rule and the upgrade steps.
    "back up your save states before updating",
    "automatic save can overwrite a state that this release refuses to load is unverified",
    "v0.9.1 ran every title as ntsc-u, so its save states restore under region u",
    "a title whose header selects j or e refuses them",
    "genewhip_region (auto, u, j or e; default auto)",
    "applied when content loads, not on reset",
    "--region auto|u|j|e",
    # The limits.
    "240-line (v30) video mode is not implemented and stops the machine, including in pal",
    "if a pal game freezes, set region u",
    "a region header that holds only 0, 2, 8 or a (either case) is refused",
    "save-state revisions are per region profile",
    "input logs do not record the region",
    "pal performance is unmeasured",
    # What stays unknown.
    "313-line count has not been measured on hardware",
    "region option in a real frontend is unverified",
    "physical hardware behaviour remains unknown",
    # Carried forward from the earlier releases.
    "unsigned and unnotarized",
    "whole-game compatibility",
    "latency and unmeasured platforms remain unproven",
    "43 private commercial named rows remain unknown",
    "no cycle-accuracy claim is made",
    "write-completion question remains unknown",
    "owner-deferred human items",
    "not proven against a real mdx file",
    "measured-secondary and declared approximate",
    "never compatibility passes",
    "rewind and run-ahead remain deferred",
)

# Nothing in the body may call PAL unmodelled, claim publication or accuracy,
# or carry a local path or an address.
BODY_FORBIDDEN = ("unmodel", "not modeled", "not modelled", "published",
                  "hardware-accurate", "cycle-accurate", "/users/", "/home/", "@")


# Statements that are false in a shipped v0.12.0 Desktop archive.
README_FORBIDDEN = ("not a published release", "development-only", "remains pending",
                    "preserved published", "version 4")


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")


def _load_module(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def release_version_choices(relative: str) -> tuple:
    """Return the `--release-version` choices tuple declared by a packager."""
    tree = ast.parse((ROOT / relative).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "add_argument" and node.args
                and isinstance(node.args[0], ast.Constant)
                and node.args[0].value == "--release-version"):
            for keyword in node.keywords:
                if keyword.arg == "choices":
                    return tuple(ast.literal_eval(keyword.value))
    raise SystemExit(f"FAIL: {relative} declares no --release-version choices")


def check_version_literals() -> None:
    literals = (
        ("CMakeLists.txt", r"project\(Genewhip VERSION ([0-9]+\.[0-9]+\.[0-9]+)"),
        ("src/libretro/adapter.c", r'library_version = "([0-9]+\.[0-9]+\.[0-9]+)"'),
        ("packaging/libretro/genewhip_libretro.info", r'(?m)^version = "([0-9]+\.[0-9]+\.[0-9]+)"'),
    )
    for relative, pattern in literals:
        found = re.findall(pattern, (ROOT / relative).read_text(encoding="utf-8"))
        check(found == [VERSION], f"{relative} version literal is {found}, expected {VERSION!r}")


def _dispatched_spec(module, builder: str, version: str) -> dict:
    """Run a packager CLI with its build step replaced and return the selected spec."""
    argv = ["package", "--release-version", version, "--source-sha", "a" * 40,
            "--output-dir", "unused"]
    with mock.patch.object(module, builder) as build, mock.patch.object(sys, "argv", argv):
        module.main()
    check(build.call_count == 1, f"{module.__name__} did not build {version}")
    return build.call_args.args[1]


def check_packagers() -> None:
    sdk = _load_module("gw_v12_package_sdk", "scripts/package_sdk.py")
    desktop = _load_module("gw_v12_package_desktop", "scripts/package_desktop.py")
    libretro = _load_module("gw_v12_package_libretro", "scripts/package_libretro.py")

    check(sdk.V12_SPEC == {
        "version": VERSION, "roster": "packaging/v12-members.json",
        "schema": ROSTER_SCHEMA, "schema_version": 12,
        "sdk_name": "genewhip-0.12.0-sdk-diagnostic-darwin-arm64",
        "desktop_name": "genewhip-0.12.0-playable-preview-macos-arm64"},
        f"SDK V12_SPEC is {sdk.V12_SPEC}")
    registry = release_spec.RELEASE_SPECS[VERSION]
    check(registry.archives[release_spec.V04_KIND_SDK] == sdk.V12_SPEC["sdk_name"] + ".tar.gz"
          and registry.archives[release_spec.V04_KIND_DESKTOP]
          == sdk.V12_SPEC["desktop_name"] + ".tar.gz",
          "the packager archive names differ from the publisher's")
    sdk._load_release_roster(sdk.V12_SPEC)

    for module, relative, builder in (
            (sdk, "scripts/package_sdk.py", "_build_release"),
            (desktop, "scripts/package_desktop.py", "_build_release_desktop")):
        choices = release_version_choices(relative)
        check(VERSION in choices, f"{relative} does not offer a live {VERSION} build")
        check(not {"0.9.0", "0.9.1"} & set(choices),
              f"{relative} still offers a live 0.9.x build of this source: {choices}")
        check(_dispatched_spec(module, builder, VERSION) == sdk.V12_SPEC,
              f"{relative} does not build {VERSION} from V12_SPEC")
        rejected = False
        with contextlib.redirect_stderr(io.StringIO()):
            try:
                _dispatched_spec(module, builder, "0.9.1")
            except SystemExit as error:
                rejected = error.code == 2
        check(rejected, f"{relative} accepted --release-version 0.9.1")

    check(libretro.VERSIONS == (VERSION,),
          f"package_libretro.VERSIONS is {libretro.VERSIONS!r}, expected {(VERSION,)!r}")
    with tempfile.TemporaryDirectory(prefix="gw-v12-libretro-") as directory:
        try:
            libretro.build(pathlib.Path(directory) / "absent.so", pathlib.Path(directory),
                           "a" * 40, "0.9.1", "1", "1")
        except ValueError as error:
            check("identity" in str(error),
                  f"a 0.9.1 libretro build was rejected for the wrong reason: {error}")
        else:
            raise SystemExit("FAIL: package_libretro accepted a 0.9.1 build request")

    with tempfile.TemporaryDirectory(prefix="gw-v12-consumer-") as directory:
        consumer = pathlib.Path(directory) / "consumer"
        sdk._stage_consumer(ROOT / "tests/consumer", consumer, sdk.V12_SPEC["version"])
        staged = (consumer / "CMakeLists.txt").read_text(encoding="utf-8")
    check("find_package(Genewhip 0.12.0 EXACT" in staged,
          "the staged consumer does not request find_package(Genewhip 0.12.0 EXACT)")


def _derived_readme(desktop) -> None:
    """Assert the text the packaged Desktop README states."""
    readme = desktop._release_readme(ROOT, VERSION)
    header = (ROOT / "include/genewhip/genewhip.h").read_text(encoding="utf-8")
    api = re.search(r"#define GW_API_VERSION UINT32_C\((\d+)\)", header)
    check(api is not None, "the public header has no GW_API_VERSION")
    lowered = " ".join(readme.lower().split())
    check(f"\n# Playable v{VERSION} desktop preview\n" in readme,
          f"the derived Desktop README has no v{VERSION} title")
    check(f"package version is {VERSION} and the core api is version {api.group(1)}" in lowered,
          f"the derived Desktop README does not state API version {api.group(1)}")
    for phrase in README_FORBIDDEN:
        check(phrase not in lowered, f"the derived Desktop README still says {phrase!r}")
    check(f"--release-version {VERSION} " in readme,
          f"the derived Desktop README does not build a {VERSION} archive")

    with tempfile.TemporaryDirectory(prefix="gw-v12-readme-") as directory:
        source = pathlib.Path(directory)
        (source / "packaging/desktop").mkdir(parents=True)
        (source / "packaging/desktop/README.md").write_text(
            (ROOT / "packaging/desktop/README.md").read_text(encoding="utf-8")
            + "\nUpgraded from v0.3.0.\n", encoding="utf-8")
        try:
            desktop._release_readme(source, VERSION)
        except ValueError as error:
            check("version-mismatch" in str(error),
                  f"a stale README literal was rejected for the wrong reason: {error}")
        else:
            raise SystemExit("FAIL: the derived Desktop README accepted a stale version literal")


def _synthetic_desktop_archive(directory: pathlib.Path, omitted: str = "") -> str:
    """Write a locally built v0.12.0 Desktop archive made of placeholder members.

    The member set is the reviewed roster and the runner is a stub that accepts
    only the documented arguments and an existing cartridge.
    """
    name = release_spec.RELEASE_SPECS[VERSION].archives[release_spec.V04_KIND_DESKTOP]
    root = name.removesuffix(".tar.gz")
    revision = "a" * 40
    stub = b'#!/bin/sh\ntest "$1 $2" = "--fields 120" && test -f "$3"\n'
    metadata = json.dumps({"version": VERSION, "release_version": VERSION,
                           "source_revision": revision}).encode()
    archive = directory / name
    with tarfile.open(archive, "w:gz") as package:
        for row in json.loads(ROSTER.read_text(encoding="utf-8"))["desktop"]["members"]:
            path = row["path"]
            if path == omitted:
                continue
            data = (stub if path == "bin/genewhip-desktop"
                    else metadata if path == "metadata.json" else b"placeholder\n")
            member = tarfile.TarInfo(root + "/" + path)
            member.size = len(data)
            member.mode = 0o755 if path.startswith("bin/") else 0o644
            package.addfile(member, io.BytesIO(data))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (directory / (name + ".sha256")).write_text(f"{digest}  {name}\n", encoding="utf-8")
    (directory / (name + ".qualification.json")).write_text(json.dumps({
        "schema": "genewhip-local-package-qualification", "version": 2,
        "release_version": VERSION, "outcome": "pass", "source_revision": revision,
        "source_state": "clean", "archive": name, "archive_sha256": digest,
        "publication": f"not published; local exact-byte {VERSION} qualification"}),
        encoding="utf-8")
    return name


def _documented_blocks(desktop) -> None:
    """Run the derived README's shell blocks exactly as an adopter would."""
    docs = _load_module("gw_v12_docs_commands", "tests/package/docs_commands.py")
    cartridge = "share/genewhip/fixtures/state-stress/state-stress.bin"

    with tempfile.TemporaryDirectory(prefix="gw-v12-blocks-") as directory:
        scratch = pathlib.Path(directory)
        readme = scratch / "README.md"
        readme.write_text(desktop._release_readme(ROOT, VERSION), encoding="utf-8")

        def run(label: str, anchor: str, omitted: str = "", tamper: bool = False) -> None:
            artifacts = scratch / label
            artifacts.mkdir()
            name = _synthetic_desktop_archive(artifacts, omitted)
            if tamper:
                with (artifacts / name).open("ab") as stream:
                    stream.write(b"changed after qualification")
            docs.run_documented_shell(readme, anchor, {
                "CHECKOUT": str(ROOT), "ARTIFACT_DIR": str(artifacts),
                "DESKTOP_ARCHIVE": name, "EXTRACT_DIR": str(artifacts / "extract"),
                "CARTRIDGE": ""}, timeout=60)

        def rejected(label: str, anchor: str, **fault) -> bool:
            try:
                run(label, anchor, **fault)
            except RuntimeError:
                return True
            return False

        for index, anchor in enumerate(("v02-play", "desktop-local-verify-extract-run")):
            try:
                run(f"pass-{index}", anchor)
            except RuntimeError as error:
                raise SystemExit(f"FAIL: derived Desktop README block: {error}") from error
            check(rejected(f"missing-{index}", anchor, omitted=cartridge),
                  f"{anchor} passed without its packaged cartridge")
            check(rejected(f"tampered-{index}", anchor, tamper=True),
                  f"{anchor} passed with changed archive bytes")


def check_desktop_readme() -> None:
    desktop = _load_module("gw_v12_readme_desktop", "scripts/package_desktop.py")
    _derived_readme(desktop)
    _documented_blocks(desktop)


# Lower-case phrases each upgrade page must state, matched after whitespace is
# collapsed.
DOC_STATEMENTS = {
    "docs/libretro.md": (
        "back up your save states before updating",
        "v0.9.1 ran every title as ntsc-u",
        "`genewhip_region` takes `auto`, `u`, `j` or `e`, and defaults to `auto`",
        "reads it when content loads",
        "pressing reset does not apply it",
        "unknown or unavailable value means `auto`",
        "per-game override",
        "240-line (v30) video mode is not implemented and stops the machine, including in pal",
        "if a pal game freezes, set region `u`",
        "region header that holds only `0`, `2`, `8` or `a` (either case) is refused",
        "pal performance is unmeasured",
        "input logs do not record the region",
        "real frontend is unverified",
    ),
    "docs/state.md": (
        "back up save states before updating",
        "v0.9.1 ran every title as ntsc-u",
        "`behaviour_revision` is a per-profile number",
    ),
}

# Public text must not say PAL is unmodelled, nor present the former flag name
# as current. These sentences record earlier releases. Each is excused once, by
# its exact text, so a new occurrence still fails.
HISTORICAL_SENTENCES = {
    "docs/delivery.md": (
        "Rewind, run-ahead and PAL/SECAM automatic region selection remain deferred and "
        "unmodeled, and the adapter savestate level stays `basic`.",
        "v0.9.1 ships the same three package kinds and eleven assets under the "
        "`genewhip-0.9.1-` archive names and carries the identical limitation set: it is "
        "unsigned and unnotarized, PAL/SECAM automatic region selection remains deferred and "
        "unmodeled, save states are implemented for the admitted MIT fixtures while rewind "
        "and run-ahead remain deferred and unmodeled, every deferred VDP depth item remains "
        "unknown, and whole-game compatibility, physical display and audio quality, latency "
        "and unmeasured platforms remain unproven.",
    ),
    "docs/policy/rejection-taxonomy.md": (
        "The historical RT-7 claim that PAL timing remained unmodeled records the earlier "
        "API 13 baseline; it is superseded by the profile-specific raster contract in "
        "[video.md](../video.md).",
    ),
}
# Records of earlier releases and their tests. The release registry is scanned
# through its v0.12.0 body only.
SCAN_SKIPPED_PREFIXES = ("evidence/", "tests/")
SCAN_SKIPPED_FILES = ("scripts/release/spec.py",)


ALIAS_DEFINITION = ("include/genewhip/genewhip.h",
                    "#define GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED GW_LOAD_FLAG_REGION_PAL_NOTICE")
# Matches both the flag identifier and the hyphenated manifest label.
OLD_NAME = re.compile(r"pal[_-]timing[_-]unmodell?ed", re.IGNORECASE)
PAL_WORD = re.compile(r"\b(?:pal|secam)\b", re.IGNORECASE)
UNMODELLED = re.compile(r"\bunmodell?ed\b|\bnot modell?ed\b", re.IGNORECASE)


def _prose_sentences(text: str):
    """Yield `(line, sentence)` with line wrapping and comment markers removed.

    A blank line, a list item and a table row each end a sentence, as does
    closing punctuation.
    """
    words, start = [], 0
    for number, raw in enumerate(text.splitlines() + [""], 1):
        body = re.sub(r"^\s*(?://+|/\*+|\*+/?|#+|>+)", " ", raw)
        body = body.replace("\\n", " ").replace('"', " ").strip()
        if words and (not body or body.startswith(("- ", "|"))):
            yield start, " ".join(words)
            words = []
        for word in body.split():
            if not words:
                start = number
            words.append(word)
            if word.rstrip(")]*_`'").endswith((".", "!", "?")):
                yield start, " ".join(words)
                words = []


def pal_wording_problems(label: str, text: str) -> list:
    """Return one `label:line: reason` entry for each stale PAL statement."""
    problems = []
    for number, raw in enumerate(text.splitlines(), 1):
        if (OLD_NAME.search(raw) and "deprecated" not in raw.lower()
                and (label, " ".join(raw.split())) != ALIAS_DEFINITION):
            problems.append(f"{label}:{number}: names the former flag as current")
    excused = list(HISTORICAL_SENTENCES.get(label, ()))
    for number, sentence in _prose_sentences(text):
        if sentence in excused:
            excused.remove(sentence)
            continue
        # The former name is judged above; do not count it as prose here.
        prose = " ".join(word for word in sentence.split() if not OLD_NAME.search(word))
        if PAL_WORD.search(prose) and UNMODELLED.search(prose):
            problems.append(f"{label}:{number}: says PAL or SECAM is unmodelled")
    return problems


def check_pal_wording_controls() -> None:
    old = "GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED"
    header = "include/genewhip/genewhip.h"
    taxonomy = "docs/policy/rejection-taxonomy.md"
    historical = HISTORICAL_SENTENCES[taxonomy][0]

    rejected = (
        ("an injected bad sentence", "docs/x.md", "Fine.\n\nPAL timing is unmodeled.\n", 3),
        ("a wrapped bad sentence", "docs/x.md", "SECAM and pal\ntiming are Not\nModelled.\n", 1),
        ("a wrapped bad comment", "src/x.c", "/* The PAL raster is not\n * modeled. */\n", 1),
        ("a split string literal", "scripts/x.py", '("PAL timing stays "\n "unmodelled.")\n', 1),
        ("a wrapped bad quotation", "docs/x.md", "> PAL is not\n> modeled.\n", 1),
        ("a bare old identifier", "docs/x.md", f"Test {old.lower()} after loading.\n", 1),
        ("the old manifest label", "packaging/x.json", '"region-pal-timing-unmodeled"\n', 1),
        ("the alias outside the header", "src/x.h",
         f"#define {old} GW_LOAD_FLAG_REGION_PAL_NOTICE\n", 1),
        ("a second copy of a historical sentence", taxonomy, f"{historical}\n\n{historical}\n", 3),
        ("a historical sentence in another file", "docs/x.md", historical + "\n", 1),
    )
    for name, label, text, line in rejected:
        problems = pal_wording_problems(label, text)
        check(len(problems) == 1 and problems[0].startswith(f"{label}:{line}: "),
              f"the public-text scan did not report {name} at {label}:{line}: {problems}")

    accepted = (
        ("the alias definition", header,
         f"#define {old} GW_LOAD_FLAG_REGION_PAL_NOTICE\n"),
        ("a line that marks the old name deprecated", "docs/x.md",
         f"`{old}` is a deprecated alias of the PAL notice.\n"),
        ("an unrelated neighbouring sentence", "docs/x.md",
         "PAL runs at 313 lines. Rewind is unmodeled.\n"),
        ("a neighbouring list item", "docs/x.md", "- PAL timing\n- rewind is unmodeled\n"),
        ("one historical sentence", taxonomy, historical + "\n"),
    )
    for name, label, text in accepted:
        problems = pal_wording_problems(label, text)
        check(not problems, f"the public-text scan rejected {name}: {problems}")


def check_public_pal_wording() -> None:
    """Scan every tracked public text file and the two derived release texts."""
    listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], check=False,
                            capture_output=True, timeout=60)
    check(listed.returncode == 0, "git ls-files failed, so tracked public text was not scanned")
    tracked = [name for name in listed.stdout.decode("utf-8").split("\0") if name]
    for required in ("include/genewhip/genewhip.h", "docs/libretro.md"):
        check(required in tracked, f"git ls-files does not list {required}")

    texts = []
    for relative in tracked:
        if relative.startswith(SCAN_SKIPPED_PREFIXES) or relative in SCAN_SKIPPED_FILES:
            continue
        try:
            texts.append((relative, (ROOT / relative).read_bytes().decode("utf-8")))
        except UnicodeDecodeError:
            continue
    desktop = _load_module("gw_v12_wording_desktop", "scripts/package_desktop.py")
    texts.append(("derived Desktop README", desktop._release_readme(ROOT, VERSION)))
    texts.append(("v0.12.0 release body", release_spec.V12_RELEASE_BODY))

    problems = [problem for label, text in texts for problem in pal_wording_problems(label, text)]
    check(not problems, "stale PAL wording in public text\n  " + "\n  ".join(problems))


# The SDK build guide is not packaged; the repository README sends users to it.
BUILD_GUIDE = "packaging/README.md"
DESKTOP_README_SOURCE = "packaging/desktop/README.md"

# Commands that fetch an earlier release on purpose, under a historical heading.
# Each is excused once, by its exact line.
HISTORICAL_COMMANDS = {
    BUILD_GUIDE: (
        'gh release download v0.1.0 --repo szTheory/genewhip --dir "$ARTIFACT_DIR"',
    ),
}

SHELL_FENCES = ("", "sh", "bash", "shell", "console", "zsh")
# Genewhip versions are 0.x.y. The pinned SDL3 version is not.
COMMAND_VERSION = re.compile(r"(?<![\d.])0\.\d+\.\d+(?![\d.])")
# A packager run without a version labels this source as an earlier release.
PACKAGER = re.compile(r"package_(?:sdk|desktop|libretro)\.py|package-(?:sdk|desktop)\.sh"
                      r"|package_smoke\.cmake")


def documented_commands(text: str):
    """Yield each command a page gives.

    These are the lines of shell fences, with continuations joined, and inline
    code that starts with a command word.
    """
    prose, block, shell = [], None, False
    for line in text.splitlines():
        fence = re.match(r"\s*```(\S*)", line)
        if fence is None:
            (prose if block is None else block).append(line)
        elif block is None:
            block, shell = [], fence.group(1) in SHELL_FENCES
        else:
            if shell:
                for command in "\n".join(block).replace("\\\n", " ").splitlines():
                    if command.strip():
                        yield " ".join(command.split())
            block = None
    check(block is None, "a documented code fence is not closed")
    for span in re.findall(r"`([^`]+)`", "\n".join(prose)):
        command = " ".join(span.split())
        if re.match(r"(?:python3|bash|cmake|ctest|gh) ", command):
            yield command


def command_version_problems(label: str, text: str) -> list:
    """Return one entry for each command that does not name this release."""
    problems = []
    excused = list(HISTORICAL_COMMANDS.get(label, ()))
    for command in documented_commands(text):
        if command in excused:
            excused.remove(command)
            continue
        versions = set(COMMAND_VERSION.findall(command))
        if versions - {VERSION}:
            problems.append(f"{label}: names {sorted(versions - {VERSION})}: {command}")
        elif PACKAGER.search(command) and VERSION not in versions:
            problems.append(f"{label}: runs a packager without {VERSION}: {command}")
    return problems


def check_command_version_controls() -> None:
    historical = HISTORICAL_COMMANDS[BUILD_GUIDE][0]
    rejected = (
        ("an earlier --version", "docs/x.md",
         "```sh\nverify --role sdk \\\n  --version 0.2.0\n```\n"),
        ("an earlier archive name", "docs/x.md",
         "```sh\ntar -xzf genewhip-0.4.0-sdk.tar.gz\n```\n"),
        ("an earlier download in an unlabelled fence", "docs/x.md",
         "```\ngh release download v0.9.1\n```\n"),
        ("an unversioned packager", "docs/x.md",
         "```sh\ncmake -P tests/package/package_smoke.cmake\n```\n"),
        ("a wrapped inline command", "docs/x.md",
         "Run `bash\nscripts/package-desktop.sh` here.\n"),
        ("a second copy of a historical command", BUILD_GUIDE,
         f"```sh\n{historical}\n{historical}\n```\n"),
        ("a historical command in another file", "docs/x.md",
         f"```sh\n{historical}\n```\n"),
    )
    for name, label, text in rejected:
        problems = command_version_problems(label, text)
        check(len(problems) == 1, f"the command scan did not report {name}: {problems}")

    accepted = (
        ("this release", "docs/x.md", f"```sh\nverify --version {VERSION}\n```\n"),
        ("this release's packager", "docs/x.md",
         f"```sh\npython3 scripts/package_sdk.py --release-version {VERSION}\n```\n"),
        ("the SDL3 pin", "docs/x.md", "```sh\nfetch SDL3-3.4.18.tar.gz\n```\n"),
        ("an earlier version in prose", "docs/x.md", "The `v0.9.1` archive used API 12.\n"),
        ("one historical command", BUILD_GUIDE, f"```sh\n{historical}\n```\n"),
    )
    for name, label, text in accepted:
        problems = command_version_problems(label, text)
        check(not problems, f"the command scan rejected {name}: {problems}")


def check_documented_command_versions() -> None:
    """Scan every packaged Markdown page, as shipped, and the SDK build guide."""
    desktop = _load_module("gw_v12_command_desktop", "scripts/package_desktop.py")
    roster = json.loads(ROSTER.read_text(encoding="utf-8"))
    sources = {row["source"] for kind in ("sdk", "desktop") for row in roster[kind]["members"]
               if row["source"].endswith(".md")}
    for required in ("docs/core.md", "docs/desktop.md", DESKTOP_README_SOURCE):
        check(required in sources, f"the v0.12 roster no longer ships {required}")
    pages = {source: (desktop._release_readme(ROOT, VERSION) if source == DESKTOP_README_SOURCE
                      else (ROOT / source).read_text(encoding="utf-8"))
             for source in sorted(sources | {BUILD_GUIDE})}
    problems = [problem for label, text in pages.items()
                for problem in command_version_problems(label, text)]
    check(not problems,
          "documented command for another version\n  " + "\n  ".join(problems))

    # The two documented SDK builds must keep verifying this release.
    docs = _load_module("gw_v12_command_docs", "tests/package/docs_commands.py")
    for source, anchor in (("docs/core.md", "v02-embed"), (BUILD_GUIDE, "v02-build-core")):
        block = docs.anchored_shell_block(pages[source], anchor)
        check(f"--role sdk --version {VERSION}" in block,
              f"{source} {anchor} does not verify a {VERSION} SDK archive")


def check_upgrade_docs() -> None:
    for relative, phrases in DOC_STATEMENTS.items():
        lowered = " ".join((ROOT / relative).read_text(encoding="utf-8").lower().split())
        for phrase in phrases:
            check(phrase in lowered, f"{relative} does not state {phrase!r}")


def check_registry() -> None:
    spec = release_spec.RELEASE_SPECS.get(VERSION)
    check(spec is not None, "RELEASE_SPECS has no 0.12.0 entry")
    check(spec.version == VERSION, "v0.12.0 spec version is not 0.12.0")
    check(spec.release_tag == "v0.12.0", "v0.12.0 release tag is not v0.12.0")
    check(spec.inventory_schema == INVENTORY_SCHEMA, "v0.12.0 inventory schema is wrong")
    check(spec.roster_path == "packaging/v12-members.json", "v0.12.0 roster path is wrong")
    check(spec.roster_schema == ROSTER_SCHEMA, "v0.12.0 roster schema is wrong")
    check(spec.required_jobs == REQUIRED_JOBS,
          f"v0.12.0 required job set is {sorted(spec.required_jobs)}")
    check(spec.delivery_schema == "genewhip-v12-delivery-v1",
          "v0.12.0 delivery schema is wrong")
    check(spec.adoption_schemas == {
        "macos": "genewhip-v12-adoption-macos-v1",
        "linux": "genewhip-v12-adoption-linux-v1",
        "combined": "genewhip-v12-adoption-v1"},
        "v0.12.0 adoption schemas are wrong")
    check(spec.blocker_prefix == "v12", "v0.12.0 blocker prefix is wrong")
    check(spec.release_body == release_spec.V12_RELEASE_BODY,
          "v0.12.0 does not select V12_RELEASE_BODY")
    check(spec.archives == {
        release_spec.V04_KIND_SDK: "genewhip-0.12.0-sdk-diagnostic-darwin-arm64.tar.gz",
        release_spec.V04_KIND_DESKTOP: "genewhip-0.12.0-playable-preview-macos-arm64.tar.gz",
        release_spec.V04_KIND_LINUX: "genewhip-0.12.0-linux-x86_64-libretro.tar.gz"},
        "v0.12.0 archive names are wrong")
    check(release_spec.RELEASE_VERSIONS.count(VERSION) == 1,
          "RELEASE_VERSIONS does not list 0.12.0 exactly once")

    def schemas(row) -> set:
        return {row.inventory_schema, row.roster_schema, row.delivery_schema,
                *row.adoption_schemas.values()}

    for version, other in release_spec.RELEASE_SPECS.items():
        if version != VERSION:
            check(not schemas(spec) & schemas(other),
                  f"v0.12.0 reuses a v{version} schema name")


def check_roster() -> None:
    roster = json.loads(ROSTER.read_text(encoding="utf-8"))
    previous = json.loads(PREVIOUS_ROSTER.read_text(encoding="utf-8"))
    check(roster.get("schema") == ROSTER_SCHEMA, "v0.12 roster schema is wrong")
    check(roster.get("release_version") == VERSION, "v0.12 roster release_version is wrong")
    check(set(roster) == set(previous), "v0.12 roster top-level keys differ from v0.9.1")
    for key in ("api_version_source", "input_log_version_source", "rights"):
        check(roster[key] == previous[key], f"v0.12 roster {key} differs from v0.9.1")

    def normalized(section: dict) -> dict:
        members = []
        for row in section["members"]:
            if row["path"].endswith("-members.json"):
                row = {**row, "path": ROSTER_PLACEHOLDER, "source": ROSTER_PLACEHOLDER}
            members.append(row)
        return {**section, "members": members}

    for kind in ("sdk", "desktop"):
        own = [(row["path"], row["source"]) for row in roster[kind]["members"]
               if row["path"].endswith("-members.json")]
        check(own == [(ROSTER_SELF_MEMBER, "packaging/v12-members.json")],
              f"v0.12 {kind} roster ships {own}")
        check(normalized(roster[kind]) == normalized(previous[kind]),
              f"v0.12 {kind} roster differs from the reviewed v0.9.1 member set")


def check_promote_aliases() -> None:
    check(promote.V12_SPEC is release_spec.RELEASE_SPECS[VERSION],
          "promote.V12_SPEC is not the registry entry")
    check(promote.V12_RELEASE_VERSION == VERSION, "promote.V12_RELEASE_VERSION is wrong")
    check(promote.V12_INVENTORY_SCHEMA == INVENTORY_SCHEMA,
          "promote.V12_INVENTORY_SCHEMA is wrong")
    check(promote.V12_ARCHIVES == release_spec.RELEASE_SPECS[VERSION].archives,
          "promote.V12_ARCHIVES drifted from the registry")
    check(promote.V12_RELEASE_BODY is release_spec.V12_RELEASE_BODY,
          "promote.V12_RELEASE_BODY is not the registry body")
    check(promote.V12_UNKNOWNS is release_spec.V12_UNKNOWNS,
          "promote.V12_UNKNOWNS is not the registry unknowns")
    check(promote.V12_UNPROVEN_CLAIMS is release_spec.V12_UNPROVEN_CLAIMS,
          "promote.V12_UNPROVEN_CLAIMS is not the registry claims")
    check(promote.release_body_for(VERSION) == release_spec.V12_RELEASE_BODY,
          "the publisher does not select the v0.12.0 body")


def check_publisher_sites() -> None:
    """Drive the publisher with a synthetic v0.12.0 asset set."""
    path = ROOT / "tests/evidence/v06_inventory_contract.py"
    module_spec = importlib.util.spec_from_file_location("gw_v12_package_fixtures", path)
    fixtures = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(fixtures)
    source = fixtures.SOURCE

    with tempfile.TemporaryDirectory(prefix="gw-v12-assets-") as directory:
        inputs, outputs = fixtures.fresh(pathlib.Path(directory))
        fixtures.populate(inputs, promote.V12_SPEC)
        inventory = promote.prepare_assets(inputs, outputs, source, VERSION)
        check(inventory["schema"] == INVENTORY_SCHEMA, "prepared inventory schema is wrong")
        check(promote.validate_qualified_inventory(outputs, inventory, source) == [],
              "the publisher rejected its own v0.12.0 set")
        check(promote.validate_v12_inventory(outputs, inventory, source) == [],
              "the v0.12.0 entry point rejected the prepared set")

        # The standalone Linux bundle check must know the module version.
        probe = {"schema": "genewhip.release-inventory.v3", "version": VERSION,
                 "source_revision": source, "module_version": VERSION,
                 "run_id": "1", "run_attempt": "1", "assets": {}}
        check(promote.validate_v03_libretro_inventory(outputs, probe, source)
              == ["inventory-package-roster-incomplete"],
              "the Linux bundle check does not know 0.12.0")

        check_attestation_inputs(fixtures, pathlib.Path(directory), outputs)

        # A checksum sidecar keeps the small size limit of the combined releases.
        sidecar = outputs / (promote.V12_SPEC.archives[release_spec.V04_KIND_SDK] + ".sha256")
        sidecar.write_bytes(b"0" * 4097)
        check(promote.validate_release_inventory(outputs, inventory)[1]
              == ["inventory-file-type-or-size-invalid"],
              "an oversized v0.12.0 sidecar passed the size limit")


def check_attestation_inputs(fixtures, root: pathlib.Path, assets: pathlib.Path) -> None:
    """Run the hosted verify step over the prepared set before it is attested."""
    identity = root / "identity"
    environment = {"GITHUB_REPOSITORY": "example/genewhip", "GITHUB_SHA": fixtures.SOURCE,
                   "GITHUB_RUN_ID": fixtures.RUN_ID,
                   "GITHUB_RUN_ATTEMPT": fixtures.RUN_ATTEMPT,
                   "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main",
                   "GITHUB_WORKFLOW": "Required preview checks"}

    def verify(directory: pathlib.Path, **overrides) -> tuple:
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, {**environment, **overrides}), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
            attestation.main(["write-identity", "--directory", str(identity)])
            try:
                code = attestation.main(["verify", "--version", VERSION,
                                         "--directory", str(directory),
                                         "--identity-directory", str(identity)])
            except SystemExit as error:  # argparse refuses an unlisted version
                code = error.code
        return code, stderr.getvalue().replace("REJECT: ", "").split()

    def case(name: str) -> pathlib.Path:
        return pathlib.Path(shutil.copytree(assets, root / name))

    result = verify(assets)
    check(result == (0, []), f"attestation rejected the exact v0.12.0 set: {result}")
    result = verify(assets, GITHUB_RUN_ATTEMPT=fixtures.RUN_ATTEMPT + "1")
    check(result == (1, ["attestation-input-run-identity-mismatch"]),
          f"attestation accepted another run attempt: {result}")
    incomplete = case("incomplete")
    fixtures.rewrite_inventory(incomplete, lambda value: value["packages"].pop())
    result = verify(incomplete)
    check(result == (1, ["attestation-input-v12-inventory-package-roster-incomplete"]),
          f"attestation accepted a missing package kind: {result}")
    tampered = case("tampered")
    (tampered / promote.V12_SPEC.archives[release_spec.V04_KIND_SDK]).write_bytes(b"tampered")
    result = verify(tampered)
    check(result == (1, ["attestation-input-inventory-invalid"]),
          f"attestation accepted changed archive bytes: {result}")


def check_release_body() -> None:
    body = release_spec.V12_RELEASE_BODY
    lowered = " ".join(body.lower().split())
    check(body.startswith(OPENING), "v0.12.0 release body opening sentence is wrong")
    for heading in ("\n\nUpgrading from v0.9.1:\n- ", "\n\nDocumented limitations:\n- "):
        check(heading in body, f"v0.12.0 release body has no {heading.strip()!r} list")
    for phrase in BODY_STATEMENTS:
        check(phrase in lowered, f"v0.12.0 release body does not state {phrase!r}")
    for token in BODY_FORBIDDEN:
        check(token not in lowered, f"v0.12.0 release body contains {token!r}")
    check(re.search(r"[0-9a-f]{64}", lowered) is None,
          "v0.12.0 release body carries an asset digest")

    unknowns = release_spec.V12_UNKNOWNS
    for item in unknowns["deferred_vdp_depth"]:
        check(item.lower() in lowered,
              f"v0.12.0 release body dropped the deferred VDP unknown {item!r}")
    check(set(release_spec.V091_UNKNOWNS) < set(unknowns),
          "v0.12.0 unknowns do not extend the v0.9.1 set")
    check("deferred" not in unknowns["pal_secam_region_selection"],
          "v0.12.0 unknowns still call region selection deferred")
    for key in ("pal_line_count", "region_option_in_real_frontends"):
        check("unknown" in unknowns.get(key, ""), f"v0.12.0 unknowns do not record {key}")
    check(set(release_spec.V091_UNPROVEN_CLAIMS) < set(release_spec.V12_UNPROVEN_CLAIMS),
          "v0.12.0 unproven claims do not extend the v0.9.1 set")


def main() -> int:
    check_version_literals()
    check_registry()
    check_roster()
    check_promote_aliases()
    check_publisher_sites()
    check_release_body()
    check_packagers()
    check_desktop_readme()
    check_pal_wording_controls()
    check_public_pal_wording()
    check_command_version_controls()
    check_documented_command_versions()
    check_upgrade_docs()

    print("PASS: v12_package_contract (version identity, registry, roster, publisher sites, "
          "release body, packagers, derived Desktop README, upgrade docs, documented command "
          "versions and public PAL wording)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
