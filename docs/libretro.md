# Libretro core

For the downloaded Steam Deck Flatpak and ES-DE setup path, see
[Steam Deck setup](steam-deck.md). That guide documents configured RetroArch
directories and does not claim physical-device qualification.

## Desktop RetroArch evidence scope

Phase 9 uses the installed macOS RetroArch application as a software proxy
while a Steam Deck is unavailable. The admitted project-authored MIT fixture
and the macOS module are bound to the qualified v0.3.0 source revision. The
current record validates those identities and the separate companion-host
callback route, including stereo audio frame accounting. It does **not** pass
the actual RetroArch route. Later private-copy attempts launched the owned
application but did not produce complete fixture-progress or normal-close/relaunch
receipts. The exact owned apps were separately closed and observed absent;
those cleanup observations do not complete the missing acceptance proof.
Input-driven visible progress, clean close/relaunch, and frontend audio output remain `unknown`.

The local module is a development build, not a published macOS release. The
Linux release checksum and attestation remain separate evidence. Companion
callbacks establish core behavior under that host only; they do not establish
RetroArch audio consumption, audible physical output, Steam Deck behavior,
latency, or whole-game compatibility. The synthetic fixture route also does
not close CPU, controller-I/O, VDP, SRAM, mapper, or lock-on compatibility
gaps. Image loading or decoding alone is not emulation compatibility.

Plan 09-23's successor admission query could not establish the current
RetroArch executable path, so it stopped before a fixture launch. It retained
no app, key, capture, permission-query, or termination activity for that query;
the earlier consumed claim and its unknown launch/cleanup history remain
unchanged. See the [historical admission result](../.planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-23-RESULT.json)
and the [current private-route result](../.planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-26-RESULT.json).
Native acceptance testing is paused while the capture-setup hang and failed deadline
unwind are unresolved.

Genewhip provides an optional, private Libretro API-version-1 shared core. It
uses the existing C17 machine API; it does not add Libretro symbols to the
public Genewhip SDK.

## Build and test

The shared core is off by default and has no package-manager or network build
dependency:

```sh
cmake -S . -B build/libretro \
  -DBUILD_TESTING=ON \
  -DGENEWHIP_BUILD_LIBRETRO=ON \
  -DGENEWHIP_BUILD_DESKTOP=OFF
cmake --build build/libretro --target genewhip_libretro libretro_host --parallel 2
ctest --test-dir build/libretro -R '^libretro_(host_smoke|host_contract|callbacks|pixels_stop|admission|fixture_route|route_contract)$' \
  --output-on-failure --no-tests=error
```

The Linux x86_64 CI lane loads the just-built shared object through
`dlopen`/`dlsym`, supplies the diagnostic ROM from memory, and runs the lifecycle
and callback contracts. The macOS build is useful for local development but
does not establish Linux support. The private ABI header and adapter are not
installed with the public core SDK.

## Local Linux package tracer

On macOS arm64 or another host without Linux x86_64, run the complete production
package and recorded publisher-closure tracer in Docker:

```sh
python3 -I scripts/ci/run_libretro_tracer_container.py
```

The host needs only its existing Python standard library and a running Docker
Engine that can run `linux/amd64` containers. Docker image preparation downloads
the pinned public inputs when they are not cached; the tracer container itself
has no network. Its build context is restricted to
`tools/containers/libretro-tracer`, and it mounts the checkout read-only at
`/work/source`. The container writes build output and caches only to its
disposable `/tmp`; it receives no Docker socket, host home, credentials, SSH
agent, or forwarded environment secrets.

The toolchain uses `gcc@sha256:435c3cbc2ad1c25fbc1684c367808ff0ca2035a1bed56734a40165ab5cd7e3bd`
for Linux amd64, Debian snapshot `20261020T213255Z`, and CMake package
`3.31.6-2`. Snapshot Release signatures remain checked; only the historical
`Valid-Until` freshness check is disabled. To update a pin, review the official
base image digest and a specific Debian snapshot, confirm the exact CMake
package version there, then update the Dockerfile, launcher contract and this
documentation together. Rebuild and run the portable contracts and the real
tracer before accepting the update. These fixed inputs make the recipe
repeatable; they do not claim byte-identical OCI image layers.

The runner uses a non-root host UID/GID, a read-only root filesystem, no network,
dropped capabilities and `no-new-privileges`. It limits the tracer to 2 CPUs,
2 GiB memory with no extra swap, 256 PIDs, and an executable 2 GiB `/tmp`
tmpfs. Image build and tracer run each have separate deadlines of 900 seconds.
Docker engine prerequisites and each cleanup command have a 15-second deadline.
Interruption stops only the runner's Docker CLI process group and
removes only its uniquely named container and image tag; it never prunes other
Docker resources.

On a native Linux x86_64 CI runner, use the already-tested Release module
directly, without another CMake build:

```sh
python3 -I scripts/package_libretro.py --self-test --tracer --library build/libretro/genewhip_libretro.so
```

Both local paths exercise the production package validators and recorded
publisher closure without publishing. They do not establish hosted exact-source
release qualification, Steam Deck behavior, or physical display/audio quality;
matching checksums alone do not prove build origin.

`fixtures/independent-game-v2/build.sh --validate-only` checks the admitted
fixture and pinned toolchain lock without depending on an existing diagnostic
ROM build. CTest's production-consumer check receives the diagnostic ROM from
the active CMake build directory.

The admitted v2 fixture route runs through the built module, not through an
adapter-internal test. The host receives the source scenario's Start/Right
schedule and records the actual pitched video, stereo batch, and input
callbacks. It checks title-no-start and start-idle controls against the
40-field start-move marker checkpoint, then replays each route and compares
ordered video and PCM digests. Raw callback frames and audio are held only in
temporary scratch files and removed after the report is built. The report binds
the current admission-evidence digest to its manifest row, along with the ROM,
source, scenario, oracle, controls, workflow, module, run, and input identities.

CTest writes `build/libretro/libretro-route.json`. Validate it independently
with:

```sh
python3 -I scripts/evidence/libretro_route.py \
  --validate build/libretro/libretro-route.json \
  --library build/libretro/genewhip_libretro.so
```

On a local non-Linux build, the report records the route observations but has
`status: unknown` because it lacks a clean Linux x86_64 workflow run identity.
Only the hosted normal CI lane can produce a route pass. The evidence supports
the named source-defined checkpoint and controls; it does not establish
whole-game compatibility or physical display/audio quality.

## Content and lifecycle

The core requests memory-backed content (`need_fullpath = false`) and never
opens `retro_game_info.path`. A successful load copies bytes into a newly
created Genewhip machine before replacing the active machine. A failed load
returns false, destroys any candidate, unloads the current game, and clears
owned frame and audio state. Frontend callback registrations remain available
across unload and reinitialization. Load, unload, reset, init, and deinit are
synchronous and safe to repeat.

One Libretro core instance owns one Genewhip machine. Calls and callbacks are
synchronous on the frontend's calling thread. Callback reentrancy is not
supported. ROM and save paths are not opened, retained, or read from host
environment settings.

## Input, video, audio, and timing

Each loaded `retro_run` polls the frontend and schedules complete pad states at
the machine's current master tick. The supported digital mapping is:

| RetroPad | Genewhip pad |
| --- | --- |
| D-pad directions | Matching directions |
| B | B |
| Y | A |
| A | C |
| Start | Start |

Only the current three-button pad is supported on ports 0 and 1. Other device
types and unsupported controls are neutral; analog input is not interpreted.
The adapter polls once on every run, then queries only the eight supported
RetroPad IDs for selected joypad ports. A run that first encounters an
unsupported CPU operation has already sampled input; later sticky-stop runs
poll but do not sample controls or advance the machine.

Each successful run advances to one completed field using integer core ticks.
Video reports the actual 256- or 320-pixel width and 224-pixel height. With
XRGB8888 accepted, the callback receives the core's actual byte pitch. If the
frontend rejects that format or has no environment callback, the adapter
converts bounded rows to Libretro's default 0RGB1555 format and reports a
packed `width * 2` byte pitch. Pixel buffers passed to callbacks are borrowed
for the duration of the callback. The adapter copies each completed image into
owned storage before the core can mutate it.

An unsupported CPU stop does not complete a field. If it occurs partway
through a run, the adapter discards the partial field's queued PCM and keeps
its sample indices consistent; that audio is not replayed after reset. Each
later sticky-stop run repeats the last complete image (or a deterministic
320-by-224 blank image before the first field), with packed rows and no new
audio or emulated progress. A reset or successful game load clears the cached
image and allows execution to recover. Video callbacks remain synchronous and
must not reenter the core. Repeated-image pitch is `width * 4` for XRGB8888 or
`width * 2` for 0RGB1555.

Before a game is loaded, after unload, and after a rejected content candidate,
the AV query reports the NTSC-U default. A successful content load requests
`GW_PROFILE_AUTO`, unless the `genewhip_region` option names a region, then
adopts the candidate's ready `gw_get_timing` tuple with the machine. The first AV
query after admission therefore reports that selected profile's
`master_hz / field_ticks` cadence, before the first `retro_run`; later queries
and field targets use the same tuple. U and J report NTSC, while E
reports PAL. The typed E advisory remains load metadata and does not select the
Libretro region or cadence. Blank declarations use the core's U fallback, and
malformed declarations are rejected and clear the active game's timing and
state mirrors. Geometry stays 320 by 224 at the maximum and 48,000 Hz audio is
unchanged across profiles.

Stereo audio is drained in bounded frame batches through the
batch callback, with ordered left/right pairs. The sample counts follow the
core's integer ticks, independently of host callback delay. If the frontend
accepts only part of a batch, the unaccepted frames are discarded once; this
does not spin or change emulated time. If no batch callback is registered, the
per-sample callback receives the same ordered pairs. If neither audio callback
exists, the bounded queue is drained and discarded.

## Region, and upgrading from v0.9.1

Back up your save states before updating. Whether a frontend's automatic save can
overwrite a state that this release refuses to load is unverified.

v0.9.1 ran every title as NTSC-U. This release selects the region from the
cartridge header. Under `auto`, a title whose header selects J or E therefore
refuses its v0.9.1 save states and logs `reason=config-identity` (J) or
`reason=behaviour-revision` (E). To restore them, set `genewhip_region` to `U` and
load the content again. A title whose header selects U, or is blank, still runs
as U.

The core option `genewhip_region` takes `auto`, `U`, `J` or `E`, and defaults to
`auto`. The core reads it when content loads: changing it during a session or
pressing reset does not apply it, so load the content again. An unknown or
unavailable value means `auto`. `U`, `J` and `E` replace the header's choice, so
prefer a per-game override to a global setting.

Limits:

- 240-line (V30) video mode is not implemented and stops the machine, including
  in PAL. The adapter then repeats the last completed image. If a PAL game
  freezes, set region `U` and load it again.
- A region header that holds only `0`, `2`, `8` or `A` (either case) is refused,
  and choosing a region does not override this.
- PAL performance is unmeasured.
- The desktop and headless tools' input logs do not record the region. Replay a
  log under the region it was recorded with.
- The behaviour of this option in a real frontend is unverified; the tests drive
  the adapter with a stub host.

## Content-load rejection log

A failed `retro_load_game` still returns `false` and adds no second validation
pass: the adapter reports the typed stage and reason the core already produced.
On each failed load it emits exactly one line through `RETRO_LOG_ERROR` and
writes the same line to stderr:

```
genewhip load-rejected stage=<stage> reason=<reason> size=<n> ssp=<hex8> pc=<hex8>
```

`stage` is a core stage (`none`, `config`, `cartridge` or `image`) or the
host-only literal `host`; `reason` is one of the typed
`GW_LOAD_REASON_*` names such as `input-too-small`, `input-too-large`,
`odd-size`, `invalid-reset-vector`, `invalid-stack-vector`,
`mapper-size-unsupported`, or an `image-*` reason (`image-truncated`,
`image-ambiguous`, `image-encoding-unsupported`,
`image-decoded-size-unsupported`, `image-split-unsupported`,
`image-save-ram-unsupported`, `image-type-unsupported`,
`image-header-inconsistent`). `size` is the observed input length in decimal and
`ssp`/`pc` are eight lowercase hex digits. A null game or null content pointer
is reported as `stage=none reason=no-content`; that is a host-only literal for
the absent-content branch, not a core reason and not a taxonomy entry. A
`gw_get_save_info` failure after the content loaded is not a content rejection
and is reported separately as `stage=host reason=save-identity-unavailable`. A
content load that fails after the bytes were accepted but before the machine is
ready (for example a cold-init failure) is reported as
`stage=host reason=init-failed`, and a `gw_create` allocation failure is
reported as `stage=host reason=create-failed`. A machine whose state size cannot
be queried after a successful load is reported as
`stage=host reason=state-size-unavailable`. A candidate without a usable
selected timing tuple reports `stage=host reason=timing-unavailable` before
the adapter publishes the machine. These `stage=host` pairs are
host-only presentation outcomes: they are not core rejection reasons and are
not entries in the published rejection taxonomy.

The line contains only closed enum names and numeric fields; it never contains
ROM bytes, cartridge titles, file paths or free-form input. The core remains
the only validation source. A frontend that refuses
`RETRO_ENVIRONMENT_GET_LOG_INTERFACE`, or provides no environment callback,
still receives the identical line on stderr, and its log callback is not called.

A successful load emits one bounded `genewhip-image-v1` line through
`RETRO_LOG_INFO` instead:

```
{"schema":"genewhip-image-v1","route":"libretro","status":0,"stage":"cartridge","reason":"none","format":<u32>,"input_size":<u64>,"input_digest":"<hex16>","rom_size":<u32>,"rom_digest":"<hex16>","header_flags":<u32>}
```

`format` is the core `GW_IMAGE_FORMAT_*` value, `input_size` and
`input_digest` describe the exact bytes the frontend passed, and `rom_size` and
`rom_digest` describe the decoded image and its machine identity. The line
carries no path, ROM byte or free-form input, and truncated output is dropped.

## Save-state log lines

A restore the core refuses returns `false`, leaves the machine and adapter
emulation state untouched, and emits exactly one line through `RETRO_LOG_ERROR` and the
same line to stderr:

```
genewhip state-rejected reason=<name> size=<n> expected=<n>
```

`reason` is one of the typed `GW_STATE_REASON_*` names (`not-loaded`,
`capacity`, `input-too-small`, `magic`, `header-size`, `format-version`,
`total-size`, `checksum`, `behaviour-revision`, `rom-identity`,
`config-identity`, `flags`, `reserved`, `range` or `none`), or one of the
host-only literals `no-content` and `save-mirror-unavailable`. `size` is the
caller's buffer length and `expected` is the adapter's cached state size, both
in decimal. `no-content` is the absent-content branch and
`save-mirror-unavailable` is a post-restore host-side failure; neither is a core
reason or a taxonomy entry.

When the frontend supplies a logging interface, a successful restore emits one
bounded line through `RETRO_LOG_INFO`. If a metadata probe temporarily suppressed
the interface query, the adapter asks the current environment again at restore:

```
genewhip state-restored tick=<n>
```

`tick` is the restored emulated tick in decimal. Both lines contain only closed
typed names and numeric fields; they never contain state bytes, cartridge
titles, file paths or free-form input, and truncated output is dropped. The
shipped `.info` declares `savestate_features = "basic"`, so a 1.10.1-or-later
frontend reads save states as manual save and load only.

## Reported capabilities and limits

The adapter requests `GW_PROFILE_AUTO`, or the region `genewhip_region` names;
after image admission it obtains and stores the successful candidate's
API 13 `gw_get_timing` tuple. The core can
execute the selected PAL V28 profile at all supported audio rates.
`retro_get_region` reports `RETRO_REGION_NTSC` before any load, after
`retro_unload_game`, and for U or J selections; it reports `RETRO_REGION_PAL`
when the selected profile is E. The E advisory flag is kept separate from this
selection. `valid_extensions` is
`bin|gen|md|smd|mdx`: the adapter loads through the core image path with
`GW_IMAGE_FORMAT_AUTO`, and `need_fullpath = false` plus
`block_extract = false` delegate archive extraction to the frontend, so the core
and the desktop runner gain no archive dependency. The adapter pre-classifies
the bytes once with `gw_classify_image` and reads the decoded block-0 header
facts in `gw_image_info.header_flags`; it never reads a raw container offset as
a cartridge header. Save
memory is exposed only through `RETRO_MEMORY_SAVE_RAM`, and only when those
decoded facts carry `GW_IMAGE_HEADER_SRAM_PROFILE`, which selects
`GW_SAVE_PROFILE_SRAM_8K_16BIT`. In that case `retro_get_memory_data` returns one
stable, never-reallocated 8 KiB adapter mirror and `retro_get_memory_size` returns
8192; every other memory ID remains `NULL`/0, and content without that flag
keeps the existing no-SRAM behavior. The mirror is pushed into the core with
`gw_set_save_data` before each run and pulled back with `gw_get_save_data` after
every successful run, including a run that stops on an unsupported CPU
operation before completing a field. There is no second pull on unload, so a
frontend write made into the mirror after its final run is not overwritten
before unload; the frontend observes the same buffer it owns. The adapter selects the one documented mapper profile,
`GW_MAPPER_PROFILE_SEGA_512K_8BANK`, only from the decoded
`GW_IMAGE_HEADER_SEGA_MAPPER` fact; no other decoded fact infers a mapper, an
unsupported size declared by that header fails the load, and other mappers
remain unsupported.
The adapter does not support other memory regions, special or subsystem
loads, cheats, filesystem/VFS content, no-game operation, hardware rendering,
analog/six-button input, region profiles beyond NTSC-U, NTSC-J and PAL-E, or
unsupported mappers.
The adapter supports single-slot save and load of the whole machine state:
`retro_serialize_size` returns the cached state size after a successful load and
0 before one, `retro_serialize` writes exactly that state and zeroes any tail
beyond it, and `retro_unserialize` loads exactly the cached size from a longer
buffer and ignores the tail. A state the core accepts is applied and reported as
loaded even if the post-restore save-mirror pull then fails; that host-side
failure emits `genewhip state-rejected reason=save-mirror-unavailable size=<n>
expected=<n>` and freezes the next run, because the applied state cannot be
undone. Rewind, run-ahead and netplay remain explicitly
unsupported — the `.info` declares `savestate_features = "basic"`, which a
1.10.1-or-later frontend reads as manual save and load only. The corresponding
mandatory ABI entry points otherwise return null, zero, or false, or remain
inert as appropriate.

The core-info savestate pair is gated from RetroArch 1.10.1: `core_info.h` at tag
`v1.10.0` defines no `CORE_INFO_SAVESTATE_*` levels, while `core_info.c` at tag
`v1.10.1` defaults an absent `savestate` key to `deterministic` and lowers the
level for `savestate_features` values `basic` and `serialized` and for
`savestate = "false"`, which maps to `CORE_INFO_SAVESTATE_DISABLED`. The shipped
`.info` therefore declares `savestate = "true"` with `savestate_features =
"basic"`, and 1.10.1 is the minimum RetroArch version for that pair to gate
rewind, run-ahead and netplay off.

The accepted content containers are raw `.bin`/`.gen`/`.md` and the SMD and MDX
container forms `.smd`/`.mdx`; a zipped `.smd` is extracted by the frontend, and
only the extracted bytes reach the core. Phase 40 proves the downloaded-byte
adoption lane on a release-shaped local archive: the archive is built with the
release tooling from the tested binaries and the committed twins, served from a
loopback endpoint, digest-verified and safely extracted, and the downloaded
`.smd` must reach the same decoded identity, field-hash checkpoint and save word
as its `.bin` twin. That archive is release-shaped, not a public release. The
live `.info` version is `0.12.0`. The Phase 42 downloaded-release lane is
the public v0.8.0 leg: it verifies the published archive and the downloaded
`.smd` reached the same decoded identity, field-hash checkpoint and save word
as its `.bin` twin on macOS arm64 and hosted Linux. The lanes are recorded
separately in `evidence/phase42-image-adoption-macos.json` and
`evidence/phase42-image-adoption-linux.json`. On hosted Linux this lane and the
v0.9.0 and v0.9.1 lanes used the committed twins, not downloaded ones, and took
the checkpoint and save word from a `gw_headless` built from source. None of
these lanes ran the `.mdx` twin.

The Phase 48 downloaded-release lane is the public v0.9.0 leg: it verifies the
published archive, the downloaded `.smd` reached the same decoded identity,
field-hash checkpoint and save word as its `.bin` twin on macOS arm64 and
hosted Linux, and the adapter state lane ran against the `state-stress` fixture
on the downloaded bytes on hosted Linux. The macOS state lane is recorded as an
explicit `unknown` because the downloaded macOS Desktop archive ships no
`libretro_host`. The lanes are recorded separately in
`evidence/phase48-image-adoption-macos.json`,
`evidence/phase48-image-adoption-linux.json` and
`evidence/phase48-adoption.json`.

The corrective v0.9.1 downloaded-release lane repeats the same checks against
the v0.9.1 bytes: the Linux adapter state lane passed on the downloaded
`state-stress` fixture, and the macOS state lane remains an explicit `unknown`.
v0.9.0 remains exactly as published.

The v0.12.0 downloaded-release result: on hosted Ubuntu 24.04 x86_64 the
downloaded Linux core passed the smoke, save-memory, mapper, state,
region-notice and region-state lanes through `libretro_host`, built from the
exact release source. The same downloaded core reported the same decoded
identity for the committed `save.bin` and `save.smd` twins; `save.mdx` was
hashed, not run. The region lanes used committed authored fixtures and cover the
U-E-U region sequence and a region-E state restore. The macOS state lane remains
an explicit `unknown`. These lanes drive the adapter with a stub host, so behaviour in a
real frontend stays unverified. The records are
`evidence/v12-adoption-linux.json`, `evidence/v12-image-adoption-linux.json`
and `evidence/v12-adoption.json`.

These statements describe the implemented adapter contract. They do not claim
whole-game compatibility, broad hardware correctness, physical video/audio
quality, latency, or support on platforms that have not been tested.

## ABI header provenance

`src/libretro/vendor/libretro.h` is based on the canonical header from
`libretro-common` commit
[`d9597c359a5ca8399a4e244f816e7e975a92a2aa`](https://github.com/libretro/libretro-common/blob/d9597c359a5ca8399a4e244f816e7e975a92a2aa/include/libretro.h).
One trailing space was removed to keep the vendored source whitespace-clean.
Its SHA-256 is
`70b56ff4550e6085f72027b45372bf5d87804cf495764a10c50d7c1b831491a1`.
The file retains its own MIT copyright and permission notice; that notice
applies to the ABI header.

To update the pin, review the canonical upstream ABI and its license at an
immutable revision, retain the header content and notice, record the vendored
SHA-256, inspect
the mandatory export roster, and run the actual-library and lifecycle tests.
Do not fetch the header during normal configuration or build.
