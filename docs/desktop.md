# Desktop runner

`genewhip-desktop` is an opt-in SDL3 runner. The core never depends on it: a default configure, build
and install stays offline and SDL-free. The v0.12.0 playable preview is a native macOS arm64 archive,
unsigned and unnotarized; no other OS/architecture or older deployment target is qualified. It bundles
the admitted battery-save, Sega mapper, triage-control and state-stress fixtures with their notices.
These are authored diagnostic programs, not games. The bounded independent-game-v2 result, six
source-derived cases/840 fields plus a 720-field scenario, is historical: the v0.12.0 archive does not
bundle that game, and the result does not establish broad game or game-audio compatibility. Physical
scanout, actual vsync, acoustic quality, and latency remain unknown. Run instructions are in
[`packaging/desktop/README.md`](../packaging/desktop/README.md) (`README.md` beside this file in an
extracted package); the published source, run and adoption identities of earlier releases are in
[delivery](delivery.md).

<a id="phase12-corpus"></a>

## Phase 12 corpus checkpoint and real-time factor

The Phase 12 playable corpus names one visible checkpoint per title for this runner: Tank Battle at field 120, RECURSION94 at attempt 4, terminal field 3602, and independent-game-v2 at the moved-marker field 20. The combined checkpoint route, the field dumps and the pending phase-exit session are recorded in `evidence/phase12-corpus-checkpoint.json`. The published real-time factor table and its fail-closed regression gate are described in [performance](performance.md); the named host remains macOS 26.6.2 arm64.

<a id="v02-errors"></a>

## Startup and cartridge recovery

For a downloaded unsigned and unnotarized app, first verify its provenance and archive subject digest. If macOS blocks a trusted app, open it once, then use **System Settings → Privacy & Security → Open Anyway** and confirm for that app. Apple documents this app-specific exception; do not disable Gatekeeper globally. Native host execution is qualified on macOS 26.6.2 arm64 only; the deployment target does not establish support for older macOS versions.

The desktop runner reports missing files as `REJECT: missing`, malformed or truncated cartridge bytes with the core's typed `REJECT: <stage>/<reason>`, and unsupported input-log headers as `REJECT: input-log ...`. An invalid dropped cartridge prints a sanitized reason and leaves the current session running. A successful drop prints `LOADED:` and replaces the cartridge. If SDL audio cannot initialize, the runner prints `audio: disabled (<reason>)`, continues video-only, and reports `audio=off`; this is not evidence for an audio-qualified route. Use the exact messages and retained-session behavior described here when diagnosing startup; core rejection and host device failures are separate outcomes.

To check these messages against an extracted archive, set `CHECKOUT`, `ARTIFACT_DIR`, `DESKTOP_ARCHIVE`, `PACKAGE_DIR`, `ROM`, `MISSING_ROM`, `TRUNCATED_ROM`, `UNSUPPORTED_LOG`, `DROP_SCRIPT`, and `ERROR_LOG` to the trusted checkout, exact extracted package and test fixtures. The runner performs these input checks before starting SDL for command-line load errors:

```sh
if "$PACKAGE_DIR/bin/genewhip-desktop" "$MISSING_ROM" >"$ERROR_LOG" 2>&1; then
  exit 1
fi
grep -q '^REJECT: missing ' "$ERROR_LOG"
if "$PACKAGE_DIR/bin/genewhip-desktop" --replay "$UNSUPPORTED_LOG" --fields 1 "$ROM" >"$ERROR_LOG" 2>&1; then
  exit 1
fi
grep -q '^REJECT: input-log ' "$ERROR_LOG"
if "$PACKAGE_DIR/bin/genewhip-desktop" --fields 1 "$TRUNCATED_ROM" >"$ERROR_LOG" 2>&1; then
  exit 1
fi
grep -q '^REJECT: cartridge/' "$ERROR_LOG"
"$PACKAGE_DIR/bin/genewhip-desktop" --fields 30 --host-script "$DROP_SCRIPT" "$ROM" >"$ERROR_LOG" 2>&1
grep -q '^REJECT: cartridge/' "$ERROR_LOG"
grep -q '^fields=30 ' "$ERROR_LOG"
```

The drop script contains a frame-1 drop of the truncated input followed by a frame-30 quit. The final field count proves the active cartridge session continued after the failed replacement. Input-log format version 1 is independent of the package version (0.12.0) and of API 13; do not change an API version just because the package version changed.

## Build

```sh
cmake -S . -B build/desktop -DGENEWHIP_BUILD_DESKTOP=ON
cmake --build build/desktop
SDL_VIDEODRIVER=dummy ctest --test-dir build/desktop -R 'runner_|session_contract'
GENEWHIP_LIVE_DISPLAY=1 ctest --test-dir build/desktop -L live-display  # opens a real window
GENEWHIP_LIVE_AUDIO=1 ctest --test-dir build/desktop -L live-audio      # opens a real audio device
build/desktop/tools/desktop/genewhip-desktop path/to/cartridge.bin
```

The option downloads `SDL3-3.4.18.tar.gz` from the SDL GitHub release and builds it static.
CMake rejects any archive whose SHA-256 is not
`9c75cf16330322c217dedd2e0609f1124f1b54b8633e763467b4684d0f4334a3`.
`-DGENEWHIP_SDL3_ARCHIVE=/path/to/SDL3-3.4.18.tar.gz` substitutes a local copy of the same tarball;
the digest is still enforced, so only the pinned bytes are accepted. There is no system-SDL path.
The pin and its identity evidence are recorded in `packaging/dependencies/sdl3.json`.

## Command line

```text
genewhip-desktop [--fields N] [--scale N] [--host-script FILE] [--record LOG | --replay LOG]
                 [--dump-audio FILE] [--print-field-hashes] [--stats FILE] [--stats-interval N]
                 [--region auto|U|J|E] [--print-timing]
                 [--port1 SRC] [--port2 SRC] ROM
```

The desktop runner defaults to `--region auto`. `--region U`, `J` or `E` forces the
corresponding profile; `--region auto` uses the decoded cartridge declaration and the
documented blank fallback. `--print-timing` emits the same `genewhip-timing-v1` JSON
record as the headless runner before the first emulated step. Its `profile` and `reason`
describe selection; `load_flags` separately reports advisory admission notices.
The desktop host schedules against `floor(field_ticks * 1,000,000,000 / master_hz)`
from the admitted timing tuple. A successfully dropped cartridge refreshes that host
period and starts a new host deadline; a rejected drop keeps the current period and
deadline. This pacing changes only host waiting. Core field targets remain integer
master ticks and are independent of SDL clock delays, catch-up and pause behavior.

`--fields N` exits after N emulated fields. `--scale N` sets the initial window scale (default 3).
`--host-script` replays host controls at pacing-frame numbers, one command per line:
`<frame> pause|resume|reset|quit|mute|unmute`, `<frame> press <port 1|2> <mask-hex>` (the full
logical button state of that port, OR-ed with real keyboard or gamepad state) and
`<frame> drop <path>`. It drives the same handlers as real events and exists so tests run without a
display.
The runner opens a separate 48 kHz, stereo, signed 16-bit SDL audio stream when available. After
each successful field step it pulls that field's PCM from `gw_session` and queues it, including each
catch-up field. Audio queue depth never gates stepping and never enters core state or field hashes.
`--dump-audio FILE` writes those unmodified core samples as interleaved little-endian signed 16-bit
stereo frames before runner drift correction, in bounded synchronous chunks. A failed open, write or
close reports `ERROR: could not write audio dump` or `ERROR: could not finish audio dump` and exits
nonzero. The capture is diagnostic output; it does not change playback or machine state.
On exit the runner prints `fields=N paused_fields=M resets=K` followed by audio counters. A pacing
frame is one field period: `fields` counts stepped fields, `paused_fields` counts frames spent paused.

SDL's stream ratio follows `ratio = 1 + clamp(k * (depth - target) / target, -0.005, +0.005)`,
where `depth` and `target` are queued source frames, `target` is 2403 frames (about three fields),
`k` is 0.1 (`GW_RATE_K_PPM=100000`), and the ratio is updated once after each field. SDL's device
sample-frame hint is 800 and the queue cap is 9612 frames (four times the target); above the cap,
the oldest frames are drained and counted as overruns and dropped frames. The controller is pure
integer C in `tools/session/rate_ctl.c`; only the runner converts its ppm output to SDL's float
ratio. This controls drift without host time entering the core.

The exit line includes legacy `queued_frames`, `underruns`, `overruns`, `dropped_frames`,
`produced_frames`, `consumed_frames`, `core_frames`, `core_lost` and `core_clipped`, plus the
versioned source-queue and loss counters described below. Host timing counters vary with the driver
and are checked through
`produced_frames = consumed_frames + queued_frames + dropped_frames` and the ratio bound, not
compared between runs. Core counters and field hashes are replay-stable. Queue accounting uses
SDL's queued input bytes, which are the exact data put into the stream in its input format; they are
not device-converted output bytes. In this runner the stream input is stereo signed 16-bit PCM, so
one source frame is four bytes. Each observation reconciles the expected source-frame depth with the
observed depth; after enqueue, the expectation includes the newly submitted source frames so
backend drain during that interval is counted. The desktop contract injects a drain between those
observations by calling `runner_audio_put_field` with a fake SDL stream, and a negative control
using the former post-enqueue snapshot behavior fails the counter assertion. See SDL's
[`SDL_GetAudioStreamQueued`](https://wiki.libsdl.org/SDL3/SDL_GetAudioStreamQueued) documentation.
Overrun removal and stream clearing serialize their queue observation and removal with
[`SDL_LockAudioStream`](https://wiki.libsdl.org/SDL3/SDL_LockAudioStream), so frames intentionally
discarded by those operations remain distinct from frames drained by the playback backend.
If SDL audio initialization or stream startup fails, the runner prints exactly one
`audio: disabled (<sanitized reason>)` stderr line, reports `audio=off` and continues video-only;
the core remains configured at 48 kHz, so machine results remain the same.

Audio statistics identify `queue_source_unit` as SDL input bytes and stereo source frames. The
current/min/max depth is reported as both `queue_source_bytes` and `queue_source_frames`; six bounded
histogram buckets cover zero, one, up to one target, up to two targets, up to the four-target cap,
and over-cap depth. `queue_samples` is the number of producer or serialized queue observations, and
`queue_exposure_ns` is the monotonic interval from the first to last observation. This describes
software queue depth over exposure, not device consumption, acoustic output, or latency.

`underruns` remains compatible and equals `producer_starvation_observations`: the producer observed
zero queued source frames after priming while neither paused nor intentionally priming. It is not a
physical playback-gap count. `core_lost_frames` and `core_clipped_frames` are the core-reported
cumulative totals. `host_cap_overruns` and `host_cap_dropped_frames` count oldest source frames
removed above the queue cap. `intentional_clear_frames` partitions into `pause_clear_frames` and
`reprime_clear_frames`; stream shutdown/failure discards are separately recorded as
`stream_failure_dropped_frames`. These drop categories sum to `dropped_frames`, the conservation
term. `pause_ramp_frames`, `reprime_silence_frames`, `audio_paused`, `audio_muted` and
`mute_transitions` expose host control behavior; silence and ramp frames are submitted source frames,
not core-produced audio. If audio is unavailable, `audio_available` is zero and `queue_samples` is
zero. A required audio qualification must reject that row; video-only fallback is not an audio pass.

`--stats FILE` writes one JSON object at exit. Schema version 2 adds host-only scheduler and
presentation observations to the audio counters. `scheduled_deadlines` and `lateness_samples` count
each due scheduler slot; lateness is `max(observed_monotonic_ns - scheduled_deadline_ns, 0)`, with
total, maximum and eight bounded buckets (exactly zero, then upper bounds of 100/250/500 us and 1/2/4
ms, then greater than 4 ms). `clock_exposure_ns` is monotonic wall-clock time from runner start to
stats capture. Counters saturate at `UINT64_MAX`; `stats_saturated` makes that visible.

`emulated_fields` counts successful core field steps. `catchup_fields` counts steps after the first
due slot in a scheduler pump. `discarded_wall_ns` is wall-clock debt discarded after the four-field
catch-up cap; it does not represent skipped machine time or monitor frames. `present_calls` counts
attempts for a non-empty core field, `present_successes` counts successful SDL texture/render/present
calls, and `present_errors` counts failed attempts. `last_presented_field_id` is the latest successful
core field sequence. `superseded_fields` counts an unpresented identity displaced by a newer core
field; `repeated_field_ids` counts consecutive attempts with the same identity. Pixel equality is
not used. `last_present_error` retains the most recent SDL failure detail and `presentation_error`
signals whether such a detail is present. These are software observations, not scanout or physical
display evidence.

`--stats-interval N` writes the same numeric `key=value` fields to stderr every N pacing frames;
stdout remains available for hashes and the exit summary. Reports contain counters and sanitized
SDL error text, never file paths or environment values. The title appends `A:{depth}ms`, where depth
is the current queued audio converted at 48 kHz.

## Controls

| Key | Action |
|---|---|
| M | Toggle runner-only mute with a 240-frame linear ramp |
| P or Space | Pause or resume; pause fades and clears queued audio, resume re-primes with silence and ramps in |
| R | Console reset, scheduled as `GW_EVENT_CONSOLE_RESET` at the current machine tick; audio re-primes |
| Esc, Cmd-Q, window close | Exit |

A reset after a sticky unsupported stop resets the machine directly, because a queued event cannot
clear that stop. Pausing stops calling the core and does not change machine state. Mute changes only
the samples submitted to SDL: the core continues running, PCM is still read, and input logs and field
hashes do not include mute state. A successful ROM drop also clears and re-primes the host stream.

## Input

The runner samples its sources once per emulated field and passes logical masks to
`gw_session_set_input`; the session stamps each change as a `GW_EVENT_PAD_STATE` at the next field
start tick (decision D-38). No host clock value ever reaches the machine, so presentation cadence,
pauses and catch-up cannot change machine results (`session_cadence` checks this).

| Host input | Genesis button |
|---|---|
| Arrow keys | D-pad |
| Z, X, C | A, B, C |
| Enter | Start |
| Gamepad D-pad | D-pad |
| Gamepad West, South, East | A, B, C |
| Gamepad Start | Start |

`--port1` and `--port2` take `keyboard`, `gamepad` or `none`. Defaults: port 1 reads the keyboard
and the first gamepad, port 2 reads the next gamepad. `none` attaches no controller to that port
(`GW_DEVICE_NONE`, reads pull-ups, presses are ignored). Gamepads are opened when connected; with
`gamepad` on both ports they are assigned in connection order.

Dropping a cartridge file on the window loads it through the same bounded reader as the command line
and `gw_session_replace_rom`: the new session starts at tick zero with the same port configuration.
A failed drop prints `REJECT: <reason> <name>` on stderr and keeps the current session. A successful
one prints `LOADED: <name>` and updates the title. An attached record log is cleared by a drop, so a
recorded log always describes one cartridge from tick zero.

### Record and replay

`--record LOG` writes the stamped pad changes and resets at exit; `--replay LOG` feeds them back
(host input and the reset key are ignored). The format (`genewhip-input-log 1`, then `<tick> pad
<port> <mask-hex>` or `<tick> reset`) holds only ticks, ports and masks. A `reset` line carries the target tick of the field step it precedes: the session
resets the machine immediately before that step, in recording and in replay, including after an unsupported stop. `--print-field-hashes` prints
one JSON line per field and a final `{fields, ram_fnv1a64}` line in the format of `gw_headless`:

```sh
build/desktop/tools/desktop/genewhip-desktop --record run.log --print-field-hashes game.bin > run.txt
build/desktop/tools/session/gw_headless game.bin --fields N --replay run.log   # same lines
```

`gw_headless ROM --fields N [--replay LOG] [--record LOG] [--port-device P1 P2]` (`pad3` or `none`)
runs the session without SDL. `runner_input_replay` compares a runner session with its headless
replay field by field. Logs are bounded to 65536 entries and are rejected with `header`, `syntax`,
`order`, `port`, `mask`, `capacity` or `io` before any event is scheduled. The runner and headless
client must use the same port devices as the recording.

For bounded source-step integration contracts, both clients also accept
`--route-plan FILE --route-report FILE`. GWRP v1 supports the original tracer;
GWRC v1 executes the frozen field/source controllers produced by
`python3 -I scripts/evidence/phase6_routes.py --compile DIRECTORY`. Both are tool-private binary formats;
its bounds, instruction-boundary dispatch semantics, report stages and frozen
route validator are documented in [core.md](core.md#bounded-source-step-route-tracer).
The SDL route path uses the same keyboard/gamepad action handlers as
`--host-script`, then samples the resulting port mask. It still drains real
field and audio output; reports distinguish host capability failures from guest
outcomes.

The Phase6 test route uses an SDL virtual joystick with an explicit GUID
mapping for directional hats and face/start buttons. The no-ROM contract
`python3 -I tests/desktop/phase6_routes.py --mode input-contract --build
build/phase6 --delivery-map fixtures/phase6/recursion94-consumed-map-v1.json
--output evidence/phase6-sdl-virtual-input-contract.json` checks each of the
nineteen mapped masks through `SDL_Gamepad`, the normal event pump and
`sample_port`. It validates the controller seam only. The earlier full software
route diagnostic retained a D-pad mismatch and therefore remains failed; its
real renderer/audio observations are diagnostic data, not HOST-04 acceptance.

Whether input feels immediate on a real display and a physical gamepad is a named human check:
automation establishes event chronology and reproducibility, not perceived responsiveness.

## Pacing, scaling and vsync

The runner owns the window, integer-scaled nearest-neighbour presentation and vsync. The session
module (`tools/session`) is SDL-free, reads no host clock and runs the core only to field-start
targets, `(n+1) * field_ticks`, with `GW_RUN_CONTINUE_PAST_FIELD`. The runner paces from the
emulated field period, `field_ticks / master_hz` seconds from `gw_get_timing` (about 16.688 ms
for U and J, 20.120 ms for E), using the host monotonic clock. When the host falls behind it steps at most 4 fields per presented frame
(`GW_SESSION_CATCHUP_FIELDS`) and discards the remaining debt, so emulated time slows and is never
skipped. Host timing never changes machine results.

## Errors

A file that cannot be a cartridge is refused before any window opens: stderr gets
`REJECT: <reason> <name>` for a host I/O failure or `REJECT: <stage>/<reason> <name>`
for a core rejection, and the exit status is 1. Host reasons: `missing`,
`not-regular-file`, `too-large` (over `GW_MAX_IMAGE_SIZE`, the 4 MiB raw bound plus
the 512-byte container overhead), `read-error`, and `host-script`. A core rejection
names its typed stage and reason, for example `REJECT: cartridge/invalid-reset-vector`.
Only the final path component is printed, with every byte outside
printable ASCII replaced by `?`. The file is checked on the opened descriptor and read within the
size cap. `--print-image-info` emits one `genewhip-image-v1` line after a successful
load; a rejected image reports the same typed stage and reason as the core. The
Phase 42 downloaded-release image lane runs the shipped `gw_headless` against
the published v0.8.0 Desktop archive and requires the downloaded `.smd` twin to
reach the same decoded identity, typed-reason behavior and save word as its
`.bin` twin. A fatal SDL startup failure prints `ERROR:` and shows a modal message box. A guest
instruction or address the core does not support stops the machine; the title and stderr name the
opcode and address and the last field stays on screen.

## Dependency record and notice

`packaging/dependencies/sdl3.json` records SDL3 3.4.18: release URL and tag, archive size and SHA-256,
signature URL and SHA-256, the two signer fingerprints, `key_authenticity`, license (zlib), the SHA-256
of the archive's `LICENSE.txt`, build options and `fetch_evidence`. The verbatim zlib notice is
committed at `packaging/notices/SDL3-LICENSE.txt`. The signers' public keys are not committed (they
carry personal user IDs); the record keeps only their fingerprints and `signer_keys_sha256`, the digest
of the key block published on SDL's signing-keys page.

`bash scripts/deps/verify-sdl3.sh` re-downloads the tarball and signature and prints
`sdl3 verify: PASS` or `BLOCKED: <reason>`. It checks size and SHA-256 against the record, builds a
keyring only from the key block it fetches from that page into the ignored `build/deps/` cache
(or `SDL3_KEY_CACHE`), which must match `signer_keys_sha256` and the recorded fingerprints, requires `GOODSIG` plus `VALIDSIG` for a recorded fingerprint
(any expired, revoked, bad or missing-key status blocks), and compares the archive's `LICENSE.txt`
with the record and the committed notice. With no network and no matching cached key it prints
`BLOCKED:` and exits nonzero; it is not part of the offline required gate. It needs network access, `curl`, `gpg` and `gpgv`.

Key authenticity, as observed on 2026-10-19: both fingerprints match the key blocks on
`https://www.libsdl.org/signing-keys.php`, and the same tarball and signature bytes are served from
`libsdl.org/release/` and from GitHub. That page belongs to the SDL project, so this is a consistency
check, not an independent attestation; no web-of-trust path was evaluated.

Two tests run in the default build without SDL or network: `dependency_record` (record fields, the
CMake URL and `URL_HASH` equal the record, the notice digest equals `license_file_sha256`) and
`default_configure_offline` (a fresh default configure creates no `_deps`, no `FETCHCONTENT_BASE_DIR`
cache entry and no SDL source directory).

## Archive override

`-DGENEWHIP_SDL3_ARCHIVE=/path/to/SDL3-3.4.18.tar.gz` replaces only the download location. `URL_HASH`
still applies, so any other bytes are rejected. The override does not skip signature checking in
`verify-sdl3.sh`, which always fetches from the recorded URLs.

## CI lane

The `desktop` job in `.github/workflows/ci.yml` configures with `-DGENEWHIP_BUILD_DESKTOP=ON`,
runs the CTest suite without `runner_live_display`, `runner_live_audio` and `phase4_host_live`,
then runs `tests/desktop/phase4_sessions.py live` with `GENEWHIP_LIVE_DISPLAY=1` and
`GENEWHIP_LIVE_AUDIO=1`. The opt-in `runner_live_display` case opens a real Cocoa window, replays a
scripted two-port session with pause, resume and reset, and requires the same per-field hashes as the
dummy driver within a real-time pacing bound. Without the variable or a window server it reports
Skipped, not Passed. The job is dispatch-only and is not a required check. It is not part of
`scripts/ci/required-gate.sh`, which stays SDL-free and offline. The macOS arm64 Desktop archive is
built by the `v09-package` lane on pushes to `main` and attested by the `attestation` job.

## Historical Phase 3 audio desktop archive

This section records the Phase 3 archive and is not a build instruction for this release; the current
build command is in the package README. In Phase 3, `scripts/package-desktop.sh` built
`artifacts/genewhip-0.1.0-desktop-audio-preview-darwin-arm64-<rev12>.tar.gz` and a `.sha256` sidecar
from a clean checkout.
That historical archive contains `bin/genewhip-desktop`, `bin/gw_headless`, the original raster toy
and a recorded A/B/C input log, the Phase 3 evidence report, and MIT, SDL3 zlib, ymfm BSD-3-Clause
and fixture notices. It did not contain the independent game. It was unsigned and unnotarized and
was not a published release. The current archive identity and use instructions are in
[`packaging/desktop/README.md`](../packaging/desktop/README.md).

That script built in fresh temporary directories, then ran `tests/package/desktop_smoke.py` on the
exact archive bytes before copying anything to `artifacts/`. The smoke checked the archive SHA-256,
full inventory, named tamper rejection and label, then relocated the extracted prefix and ran it
under SDL dummy drivers. It played the toy for 60 fields, replayed the bundled A/B/C schedule for 240
fields with audio on, checked `produced_frames = consumed_frames + queued_frames + dropped_frames`
and `core_lost=0`, and required field hashes to match `gw_headless` replaying the same log. It also
checked a missing ROM and the host-control script. SDK and desktop archive listings and contents were
scanned for LGPL reference material. Those checks exercised the delivered bytes, not a prior build
directory.

FM uses the attributed ymfm port. The Phase 3 report records 54,925 of 54,991 FM samples and 87 of
239 DAC samples differing from an alternate reference model, plus 22 FM and 34 DAC status-reading
differences. These are model comparisons and do not establish hardware truth. Reset assertion
follows the approved model amendment; exact VA3 reset wiring remains unknown. See `docs/audio.md`
and `03-FM-RESET-AMENDMENT.md` for the bounded evidence and assumptions.

Subjective listening of the toy's PSG/FM/DAC sound and audible pop/click quality remain optional
unknown observations under the settled Phase 3 UAT disposition. They are not mandatory phase or
release acceptance checks. Counters and captured PCM establish bounded automated behavior, not
listener preference or physical output quality.

## Limitations

- No file dialog. Audio uses the runner's 48 kHz SDL stream with host-only mute and observable stats.
  Both pads are three-button pads; keyboard, gamepad and drag-and-drop
  paths are covered by script tests. The display path is also checked on a real Cocoa window
  (`runner_live_display`, local macOS arm64), but no physical keyboard or gamepad is exercised.
- The pinned SDL3 source archive was downloaded and its digest/notices verified during the local
  build. The published v0.4.0 Desktop archive passed the save and mapper adoption checks on its
  downloaded bytes; that is not a v0.12.0 result. Physical scanout, achieved vsync, acoustic quality
  and latency remain unknown.
- A rejected file never opens a window, so the error appears only on stderr.

## Phase 6 SDL host qualification

The Phase 6 host qualification drives the admitted Recursion 94 and Tank Battle
cases through two independent SDL virtual gamepads, the normal event pump and
`sample_port`. It compares guest progress and source samples with the retained
headless evidence, reads the selected full frame from the SDL renderer target,
and compares complete PCM separately from SDL audio submission and observed
queue consumption. Software qualification uses SDL dummy video/software
rendering and the disk audio driver. The local macOS native qualification uses
Cocoa, Metal and CoreAudio. These runs establish those bounded paths on this
machine; they do not establish physical scanout, acoustic quality or latency.

Native route checks request background gamepad events and raise the Cocoa
window before input. They report focus and raw virtual joystick state, and
retain a structured exit-77 capability result if native video or audio cannot
start. The route-only hint and window request do not change ordinary runner
defaults. The dedicated host checks are registered as `phase6_host_routes`,
`phase6_host_native` and `phase6_host_contract` in the desktop CTest suite.
