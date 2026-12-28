## Playable desktop preview

The desktop archive is built from exact clean source. It contains the SDL3 and
headless runners plus the admitted `genewhip-battery-save-v1` and
`genewhip-sega-mapper-v1` fixtures, their notices, source/build recipes and the
Phase 10/11 checkpoint records. It is native macOS arm64, unsigned and
unnotarized. Physical Steam Deck, Sega CD/32X, whole-game and
commercial compatibility, and unmeasured platforms remain unproven.

# Playable v0.2.0 desktop preview

The package version on this page is filled in by the packager; the copy in the source repository shows a placeholder. An archive's adjacent `.qualification.json` receipt records its version (`release_version`), source revision, source state, SHA-256 and measured smoke results. Its `publication` field describes the bytes at build time and does not change if the same bytes are released, so it does not tell you whether a version is published. The [releases page](https://github.com/szTheory/genewhip/releases) does.

<a id="v02-play"></a>

## Play from an exact archive

Use the SDK/desktop archive names, SHA-256 values, and receipt from one current inventory. Before running any bundled executable from a downloaded archive, verify the trusted provenance and subject digest for that exact archive against its expected source, workflow, ref, run, attempt, and inventory. Do not treat a self-hash, checksum sidecar, or source checkout download as trusted provenance. For an archive you built yourself, use the trusted checkout's package consumer instead.

Prerequisites: macOS arm64, `shasum`, `tar`, and a desktop archive with its exact receipt and checksum file. Earlier releases were exercised on macOS 26.6.2 arm64. This archive's `metadata.json` records the deployment target and the macOS version that built and smoke-tested it (`tested_os`); neither is evidence for support on an older macOS. The package is unsigned and unnotarized. If Gatekeeper blocks an archive you have independently verified and trust, try opening the app once, then use **System Settings → Privacy & Security → Open Anyway** for that app and confirm. This creates an app-specific exception; never disable Gatekeeper globally. See [Apple's current steps](https://support.apple.com/en-us/102445).

For a locally built archive, `CHECKOUT` names the trusted checkout it was built from and `ARTIFACT_DIR`, `DESKTOP_ARCHIVE`, and `EXTRACT_DIR` name the exact staged package inputs and a fresh scratch destination. The trusted checkout checks the receipt, archive digest and member list before extraction or execution. The command runs the packaged state-stress fixture; set `CARTRIDGE` to another path inside the package to run that instead:

```sh
python3 -I "$CHECKOUT/tests/package/docs_commands.py" --verify-local \
  --local-artifacts "$ARTIFACT_DIR" --archive "$DESKTOP_ARCHIVE" --role desktop --version 0.2.0
cd "$ARTIFACT_DIR"
shasum -a 256 -c "$ARTIFACT_DIR/$DESKTOP_ARCHIVE.sha256"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARTIFACT_DIR/$DESKTOP_ARCHIVE" -C "$EXTRACT_DIR"
PACKAGE_DIR="$EXTRACT_DIR/${DESKTOP_ARCHIVE%.tar.gz}"
CARTRIDGE="${CARTRIDGE:-share/genewhip/fixtures/state-stress/state-stress.bin}"
"$PACKAGE_DIR/bin/genewhip-desktop" --fields 120 \
  "$PACKAGE_DIR/$CARTRIDGE"
```

For a downloaded release archive, check its provenance before running anything from it, for example with `gh attestation verify "$ARTIFACT_DIR/$DESKTOP_ARCHIVE" --repo szTheory/genewhip`, and compare its SHA-256 with the release inventory. A separate source download is not needed for those checks. Read the adjacent receipt for the filename, source revision, checksum and measured scenario results.

Keyboard: arrows move; Z is A, X is B, C is C, and Return is Start. On a gamepad, use the D-pad, west face button for A, south for B, east for C, and Start. P or Space pauses/resumes, R requests a console reset, M toggles mute, and Escape exits. Dragging a ROM onto the window loads it; a rejected drop keeps the current session. If audio startup fails, video continues and `audio=off` is reported; that fallback does not qualify an audio route.

The package version is 0.2.0 and the core API is version 13. The packaged fixtures are original diagnostic programs, not games; running them does not establish game compatibility or hardware accuracy. FM comparator deviations and exact VA3 reset wiring remain documented unknowns.

`metadata.json` also records the compiler and SDL3 identity of the build. The tested OS does not establish a minimum supported macOS version. The checksum identifies bytes, not publisher identity.

Once this version appears on the releases page, download its complete asset set and select the desktop archive by its inventory entry:

```sh
gh release download v0.2.0 --repo szTheory/genewhip --dir "$ARTIFACT_DIR"
DESKTOP_ARCHIVE="$(python3 -c 'import json,os; d=json.load(open(os.path.join(os.environ["ARTIFACT_DIR"],"inventory.json"))); print(next(n for n in d["assets"] if "playable-preview" in n and n.endswith(".tar.gz")))')"
```

The commands below check the checksum, extract and run that exact archive.

<a id="desktop-local-verify-extract-run"></a>

```sh
cd "$ARTIFACT_DIR"
shasum -a 256 -c "$DESKTOP_ARCHIVE.sha256"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARTIFACT_DIR/$DESKTOP_ARCHIVE" -C "$EXTRACT_DIR"
PACKAGE_DIR="$EXTRACT_DIR/${DESKTOP_ARCHIVE%.tar.gz}"
CARTRIDGE="${CARTRIDGE:-share/genewhip/fixtures/state-stress/state-stress.bin}"
"$PACKAGE_DIR/bin/genewhip-desktop" --fields 120 \
  "$PACKAGE_DIR/$CARTRIDGE"
```

Keyboard controls use arrows and Z/X/C for directions and A/B/C; Return maps to Start. A connected gamepad uses its D-pad, west/south/east face buttons, and Start. P pauses/resumes, R resets, M toggles mute, and Escape quits. Dragging a cartridge onto the window loads it; a failed drop prints a sanitized `REJECT:` reason and keeps the current session. With no usable audio device the runner continues video-only and reports that audio is unavailable. The runner does not claim physical scanout, achieved vsync, acoustic quality, or latency.

The extracted package includes the fixture manifest, the fixtures and their notices, the battery-save and mapper sources and build recipes, checkpoint and performance records, SDL3 and ymfm notices, metadata, and the member inventory. Preserve upstream notices in any copy or redistribution. The build's smoke test checks the exact inventory and source identity and runs the battery-save and mapper fixtures through both runners.

<a id="desktop-package-smoke"></a>

To build a fresh archive of this version from a clean, committed checkout of its source, set `ARTIFACT_DIR` to the output directory and `GENEWHIP_SDL3_ARCHIVE` to a local copy of the SDL3 source archive pinned in `packaging/dependencies/sdl3.json`:

```sh
python3 -I scripts/package_desktop.py --release-version 0.2.0 \
  --source-sha "$(git rev-parse HEAD)" --output-dir "$ARTIFACT_DIR"
```

The build runs on macOS arm64 and needs CMake 3.27+, C17/C++11 compilers, Python 3.8+, and Git. It writes new local bytes and does not change a published release. See [desktop runner details](../../docs/desktop.md) (`desktop.md` beside this file in an extracted package) and [fixture evidence](../../fixtures/README.md) in the source repository.
