# Genewhip

Genewhip is a portable C17 Sega Genesis / Mega Drive emulator core with a small SDL3 desktop runner. **v0.9.1 is the current published prerelease** ([release](https://github.com/szTheory/genewhip/releases/tag/v0.9.1)), published from exact source with exact downloaded-byte adoption on macOS 26.6.2 arm64 and hosted Ubuntu 24.04 x86_64; the exact source commit, CI run, publisher identity and asset digests are recorded in [delivery status](docs/delivery.md). It ships the macOS arm64 SDK and Desktop archives and the Linux x86_64 Libretro core; the Desktop archive carries the admitted battery-save and Sega mapper fixtures, the `save.smd` and `save.mdx` container twins, the admitted state-stress fixture, the `state.md` format page and the adopter-facing `image.md` page. It is unsigned and unnotarized; no older deployment target or other host has been runtime-qualified. Evidence covers the full 127-file 68000 vector lane (317,500 records, zero failures), per-form timing calibration, the three-title playable corpus with named checkpoints and a real-time factor gate, plus the admitted save, mapper and state checkpoints; whole-game, commercial and general hardware compatibility remain unproven, and no cycle-accuracy claim is made. The published [0.9.0](https://github.com/szTheory/genewhip/releases/tag/v0.9.0), [0.8.0](https://github.com/szTheory/genewhip/releases/tag/v0.8.0), [0.7.0](https://github.com/szTheory/genewhip/releases/tag/v0.7.0), [0.6.0](https://github.com/szTheory/genewhip/releases/tag/v0.6.0), [0.5.0](https://github.com/szTheory/genewhip/releases/tag/v0.5.0), [0.4.0](https://github.com/szTheory/genewhip/releases/tag/v0.4.0), [0.2.0](https://github.com/szTheory/genewhip/releases/tag/v0.2.0) and [0.1.0](https://github.com/szTheory/genewhip/releases/tag/v0.1.0) releases remain available.

Start with one of these task paths:

- [Play](packaging/desktop/README.md) from an exact qualified desktop archive.
- [Build](packaging/README.md#v02-build-core) the SDL-free core offline or follow the optional desktop-tooling path.
- [Embed](docs/core.md#v02-embed) the installed SDK from an external C or C++ consumer.

## Tested scope

| Area | Current evidence |
|---|---|
| Console profile | Model 1 VA3, NTSC-U, pre-TMSS; deterministic Genewhip reset policy |
| Cartridges | Copied linear ROMs up to 4 MiB, or one opt-in bank-switched profile `GW_MAPPER_PROFILE_SEGA_512K_8BANK` for 1/2/4 MiB images; one linear 8 KiB 16-bit save profile at 0x00200000..0x00201fff enabled by a 0xA130F1 byte of 1; SSF2, 32X, other mappers, other save devices, TMSS and firmware remain unproven |
| Video | Bounded progressive VDP subset, 256/320 by 224 fields; unsupported modes stop explicitly; no interlace or mid-line effects |
| Input | Two configurable three-button ports; keyboard/gamepad and scripted replay in the desktop runner |
| Sound | Connected Z80 sound path, PSG, discrete YM2612 FM/timers/status/DAC, deterministic PCM; exact VA3 FM reset wiring and broad game audio remain unknown |
| Game evidence | v0.1 independent MIT game v2: 6 source-derived cases, 840 requested fields, plus a 720-field sustained case. v0.4.0 exact-download adoption: Tank Battle and RECURSION94 full routes plus an independent-game-v2 720-field sustained route, each checked with software and native SDL (six bounded objective routes), plus the admitted battery-save continuation and Sega mapper page holds on macOS arm64 and hosted Linux. Whole-game compatibility and completion remain unknown |
| Desktop host | Native SDL3 video/input/audio exercised on macOS 26.6.2 arm64; six bounded software/native SDL objective routes and three Cocoa/CoreAudio clients passed. The v0.4.0 Desktop archive was adopted from its published bytes. Renderer readback, physical scanout, achieved vsync, acoustic quality, and latency remain unknown |
| Distribution | Published receipt-backed v0.1.0 preview and v0.2.0, v0.4.0, v0.5.0, v0.6.0, v0.7.0, v0.8.0, v0.9.0 and v0.9.1 prereleases; exact downloads passed external adoption for the macOS SDK/Desktop archives and the Linux core. The v0.9.1 prerelease is the current published prerelease documented in [delivery status](docs/delivery.md); the v0.9.0 and earlier prereleases remain documented there. All releases are unsigned and unnotarized; runtime evidence is macOS 26.6.2 arm64 and hosted Ubuntu 24.04 x86_64 only |

The independent fixture has two separate histories: v1 is retained as a historical bounded MAME admission, while corrected v2 is the currently admitted source/reference fixture. Neither admission alone demonstrates Genewhip compatibility. Genewhip's separate v2 gameplay result is limited to the scenarios and denominators above. The original raster toy is a deterministic PSG/FM/DAC diagnostic, not game-audio evidence. FM comparator differences, the approved reset exception, and the unresolved BUSREQ source conflict are recorded in [audio evidence](docs/audio.md). Optional subjective listening remains unknown by the settled Phase 3 disposition; it is not a release gate.

## Release task paths

Use the published v0.8.0 archives and their adjacent qualification receipts. Before running any bundled verifier, executable, or build script, verify trusted source/workflow/run/attempt provenance and subject digests for the exact download. Those checks and the independent downloaded-byte adoption passed for v0.4.0, v0.5.0, v0.6.0 and v0.7.0 on macOS arm64 and hosted Linux. The v0.8.0 prerelease passed the same independent downloaded-byte adoption on macOS arm64 and hosted Linux. The v0.9.0 and v0.9.1 prereleases passed the same independent downloaded-byte adoption on macOS arm64 and hosted Linux. A checksum proves byte identity, not publisher identity.

## Build and embed from source

The core is SDL-free and builds offline. CMake 3.27+, Ninja, a C17 compiler, and a C++11 compiler are needed for the consumer smoke. This source path installs the core and exercises a relocated external C/C++ consumer:

<a id="source-build"></a>

```sh
cmake -S . -B "$BUILD_DIR" -G Ninja -DGENEWHIP_TEST_HOOKS=OFF
cmake --build "$BUILD_DIR"
ctest --test-dir "$BUILD_DIR" -R '^installed_consumer$' --output-on-failure --no-tests=error
```

For a clean checkout's full local gate, use `bash scripts/ci/required-gate.sh`. API 13 is the current source/structure version; the published package version is 0.9.1 and its release facts remain tied to the released bytes. This is a pre-1.0 project: recompile consumers for an API version change, and do not assume a stable cross-compiler binary ABI. Input logs have their own `genewhip-input-log 1` format version; changing that header is independent of either version number.

For no-emulator contract feedback and the SDL-free core build, see the [local testing guide](docs/local-testing.md).

The C API documents ownership, sizes, units, lifetimes, errors, serialization, and allocation behavior in [`include/genewhip/genewhip.h`](include/genewhip/genewhip.h) and [the core contract](docs/core.md). `Genewhip::core` is SDL-free. ROM bytes are copied on load. Instances are single-thread-at-a-time; independent instances may run concurrently. Create/load allocate; ordinary run/query/output calls are bounded and allocation-free. Only the pixel pointer returned by `gw_get_video_field` is borrowed, read-only, and valid until the next run/load/cold-init/console-reset/destroy on that machine. Other outputs are copied.

## Obtainable packages

The [v0.9.1 release page](https://github.com/szTheory/genewhip/releases/tag/v0.9.1) lists the macOS SDK, macOS Desktop and Linux core archive names and their SHA-256 values, including the Desktop archive's `save.smd`, `save.mdx`, state-stress fixture, `state.md` and `image.md` members; each asset also has a checksum sidecar, qualification receipt, and source-bound inventory. The [v0.9.0 release page](https://github.com/szTheory/genewhip/releases/tag/v0.9.0) remains exactly as published, and the [v0.8.0 release page](https://github.com/szTheory/genewhip/releases/tag/v0.8.0) and the [v0.7.0 release page](https://github.com/szTheory/genewhip/releases/tag/v0.7.0) list the same three archive names for their versions and remain as history. Follow the tested download, checksum, extraction and consumer steps in the [SDL-free SDK guide](packaging/README.md) and [desktop guide](packaging/desktop/README.md). The documented play/build/embed/error commands and the save and mapper adoption passed against exact downloaded bytes; the local documentation contract is also exercised by `python3 tests/package/docs_commands.py --local-artifacts artifacts`. A checksum identifies bytes and does not authenticate the publisher. Game cases, field denominators, archive controls, diagnostic/audio checks, load/drop/reload behavior, save/mapper checkpoints and native host sessions are recorded in each exact package receipt. Evidence does not establish two-clean-build byte reproducibility, other operating systems/architectures, broader compatibility, whole-game completion, or physical audio/display quality.

## Fixtures, rights, and limits

The [fixture manifest guide](fixtures/README.md) identifies the original diagnostic and game sources, revisions, MIT notices, ROM identities, and bounded evidence. Pong remains rejected because generated-byte rights, reproducible build, and runtime/SRAM evidence are unresolved. Preserve the project MIT license and all SDL3, ymfm, and fixture notices in copied or redistributed packages.

See [core limits](docs/core.md), [video](docs/video.md), [input](docs/input.md), and [audio](docs/audio.md) for unsupported hardware, model-scoped assumptions, and remaining unknowns. Phase 12 publishes a three-title playable corpus (Tank Battle, RECURSION94 and independent-game-v2) with named visible checkpoints and a real-time factor table protected by a fail-closed regression gate; battery-save and mapper fixtures are supplementary rows excluded from that three-title denominator. v0.4.0 ships that corpus and the admitted save and mapper fixtures in the published archives; the exact source, qualification, publisher and adoption identities are in [delivery](docs/delivery.md). See [performance](docs/performance.md) and [compatibility](docs/compatibility.md). The named host remains macOS 26.6.2 arm64; the gate records a visible skip rather than a pass on other hosts. Battery-backed save support is limited to one linear 8 KiB 16-bit profile at 0x00200000..0x00201fff enabled by a 0xA130F1 byte of 1. Unproven cases include odd-lane boards, other save sizes, write-protect bit 1, EEPROM or FRAM, SSF2, 32X, other mapper banking beyond the one documented Sega profile, lock-on, region variants, and commercial saves. State snapshots are proven only for the admitted MIT fixtures, not for commercial boards. The project does not claim cycle-accurate 68000 timing, complete VDP/VDP modes, broad save-device support, general cartridge support, broad game compatibility, whole-game completion, physical display/audio quality, latency, or universal host support.
