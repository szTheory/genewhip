#!/usr/bin/env python3
"""Portable contracts for the Steam Deck setup instructions and ES-DE XML."""

from pathlib import Path
import re
import shlex
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs/steam-deck.md"
XML = ROOT / "packaging/libretro/es_systems.xml"


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def valid_selected_readonly_directory(path):
    if not re.fullmatch(r"/(?:[^/\x00]+/)*[^/\x00]+", path):
        return False
    return all(part not in (".", "..") for part in path.split("/")[1:])


def contains_personal_absolute_path(doc):
    return bool(re.search(r"(?:^|[\s\"'(=])/(?:Users|home)/[^/\s]+/", doc))


def main():
    doc = DOC.read_text(encoding="utf-8")
    libretro_doc = (ROOT / "docs/libretro.md").read_text(encoding="utf-8")
    tree = ET.parse(XML)
    system = tree.getroot().find("system")
    check(system is not None, "custom system is missing")
    check(system.findtext("name") == "genewhip", "system name must be unique and stable")
    check(system.findtext("extension") == ".bin .BIN .gen .GEN .md .MD .smd .SMD .mdx .MDX",
          "extensions must match the core info")
    command = system.findtext("command") or ""
    check(command == "%EMULATOR_RETROARCH% -L %CORE_RETROARCH%/genewhip_libretro.so %ROM%",
          "command must use supported ES-DE variables and the configured core lookup")
    check("%ROMPATH%" in (system.findtext("path") or ""), "system path must use ES-DE's ROMPATH variable")
    check("steam-deck.md" in libretro_doc, "libretro documentation must link to Steam Deck setup")
    for phrase in ("macOS RetroArch desktop app", "GUI route loaded the exact local module and fixture",
                   "expected Right-driven green marker was not observed",
                   "`DECK-01` is deferred beyond v0.4.0", "physical controls", "clean close/relaunch",
                   "not a published release", "do not establish device behavior"):
        check(phrase.lower() in doc.lower(), f"missing current desktop scope/deferred outcome: {phrase}")
    for phrase in ("actual RetroArch route", "frontend audio output remain `unknown`", "stereo audio frame accounting",
                   "audible physical output", "controller-I/O", "SRAM, mapper"):
        check(phrase.lower() in libretro_doc.lower(), f"missing libretro evidence boundary: {phrase}")
    for phrase in ("Settings → Directory → Cores", "Settings → Directory → Core Info",
                   "sha256sum --check", "gh attestation verify", "byte consistency",
                   "origin", "custom_systems", "flatpak run org.libretro.RetroArch -L",
                   "--filesystem=", "--nofilesystem=", "RECURSION94", "no-SRAM",
                   "controls", "progress", "audio", "unknown", "no physical observation"):
        check(phrase.lower() in doc.lower(), f"missing required setup/privacy/evidence text: {phrase}")
    visible_content = doc.index("Keep the game in a directory RetroArch can already access")
    fallback_access = doc.index("If it cannot see the selected game, grant access only to that directory")
    check(visible_content < fallback_access, "app-visible content must be the first choice before a permission fallback")
    fallback_start = doc.index("```sh", fallback_access)
    fallback_end = doc.index("```", fallback_start + 5)
    fallback_block = doc[fallback_start:fallback_end]
    permission_commands = [line.strip() for line in fallback_block.splitlines()
                           if line.strip().startswith("flatpak override")]
    check(len(permission_commands) == 2, "fallback must grant and remove exactly one selected-directory override")
    grant, removal = permission_commands
    match = re.search(r'--filesystem="([^"]+:ro)"\s+org\.libretro\.RetroArch$', grant)
    check(match is not None, "fallback grant must select one directory with read-only access")
    selected_access = match.group(1)
    check(valid_selected_readonly_directory(selected_access[:-3]),
          "fallback grant must select one non-root absolute directory")
    check("--nofilesystem=\"" + selected_access[:-3] + "\" org.libretro.RetroArch" in removal,
          "fallback must remove only the matching selected-directory override")
    check(":rw" not in fallback_block and "--filesystem=host" not in fallback_block and
          "--filesystem=home" not in fallback_block and "--filesystem=/" not in fallback_block,
          "fallback must not grant writable or broad filesystem access")
    check("do not modify SteamOS's read-only system image" in doc,
          "guide must explicitly prohibit system-image modification")
    check(not re.search(r"(?:^|\n)\s*(?:remount|disable|write|modify)\b[^\n]*system image", doc, re.IGNORECASE),
          "guide must not instruct users to alter the system image")
    check(not contains_personal_absolute_path(doc),
          "documentation must not contain personal absolute paths")
    check("--filesystem=host" not in doc and "--filesystem=home" not in doc,
          "documentation must not recommend broad filesystem access")

    # Ensure direct-launch arguments survive shell tokenization with paths that
    # include whitespace, metacharacters, and Unicode, without launching apps.
    core = "/configured cores/Genewhip & β/genewhip_libretro.so"
    content = "/accessible games/Zoë (test) & demo.bin"
    command_line = "flatpak run org.libretro.RetroArch -L " + shlex.quote(core) + " " + shlex.quote(content)
    args = shlex.split(command_line)
    check(args == ["flatpak", "run", "org.libretro.RetroArch", "-L", core, content],
          "quoted direct-launch arguments must preserve unusual path characters")
    print("Steam Deck docs and ES-DE XML contracts passed")


if __name__ == "__main__":
    check(not valid_selected_readonly_directory("/"), "root filesystem grant must be rejected")
    check(valid_selected_readonly_directory("/" + "home" + "/deck/Games"),
          "selected directory grant should be accepted")
    check(contains_personal_absolute_path("/" + "home" + "/jane.doe/roms/game.bin"),
          "dotted Linux home username must be detected")
    main()
