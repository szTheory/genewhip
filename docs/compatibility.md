# Compatibility evidence

Genewhip publishes scoped evidence for three named titles: the independently authored Genewhip control, Tank Battle, and RECURSION94. Each title is tied to its admitted source revision, fixture, VA3-NTSC-U profile, scenario, route oracle, input program and build identity. Shared Genewhip runtime and CMake/toolchain ancestry is disclosed; it does not merge the games' author lineages.

An earlier result is not restated as a v0.12.0 result.

The generated v0.2 matrix separates the `core`, `software-sdl`, and `native-sdl` clients and reports `load`, `boot`, `interaction`, `sustained`, and `completion` stages. Every cell has one of six outcomes: `pass`, `fail`, `unsupported`, `skipped`, `unknown`, or `infrastructure-error`, together with a reason, whether the stage was reached, and its evidence dependencies. A pass requires source-derived progress observations and bound evidence identities. A status string alone cannot qualify a row.

## Boot-check record contract

Every machine-checkable outcome is a `genewhip-bootcheck-v1` record validated by the standard-library `-I` validator at [scripts/evidence/bootcheck.py](../scripts/evidence/bootcheck.py) against the closed schema [evidence/genewhip-bootcheck-v1.schema.json](../evidence/genewhip-bootcheck-v1.schema.json). The outcome vocabulary is exactly `pass`, `fail`, `unsupported`, `skipped`, `unknown`, and `infrastructure-error`. The reached-stage vocabulary is exactly `load`, `boot`, `interaction`, `sustained`, and `completion`. An explicit `visibility` field distinguishes `public` from `private` records, and the validator's `--require-public` mode rejects any private record. A status string alone never qualifies a record: every record binds its fixture identity and digest, source revision and state, build identity, profile, input program and digest, settings, host identity, and the source/candidate digests. Records carry repository-relative identifiers and digests only, and private observations never enter the public denominator.

## Phase 15 re-baseline scope

Phase 15 re-baselines the private 2026-12-10 smoke observations against the exact v0.5 candidate. The private commercial ROMs are absent from this workspace by an explicit decision, so every named row is recorded as `unknown` with reason `private-rom-not-available`; no row is fabricated as `reproduced`, `resolved`, `changed-cause` or `not-reproduced`. The per-title ledger stays private under `.planning/playtest/`; the public artifact [evidence/phase15-rebaseline-summary.json](../evidence/phase15-rebaseline-summary.json) carries only aggregate counts and sanitized case IDs.

43 of 43 named cases are unknown (reason: private-rom-not-available); the authored-fixture denominator is 43 and is separate and public.

The private re-run is a named human-only handoff: an operator supplies a private ROM directory, runs the bounded harness, observes the named visible checkpoint, and assigns a disposition privately. A successful load is not a boot-check pass. No per-title compatibility claim exists, and no commercial ROM bytes, saves, screenshots or digests are committed. These limits follow the visibility and separation rules in [docs/policy/evidence-separation.md](policy/evidence-separation.md) ES-1 through ES-5.

## Advisory header classifier

The header classifier [scripts/evidence/header_classify.py](../scripts/evidence/header_classify.py) is advisory host tooling, not part of the SDK or the core. It reads at most the first 512 (`0x200`) bytes of a regular file and parses only the documented header spans: the system-name span at `0x100`, the extra-memory span at `0x1b0` and the region span at `0x1f0`. It emits one closed `genewhip-header-labels-v1` object with a stable label list, one primary label and `advisory: true`, and it never asserts a load outcome.

The label set is closed: `header-missing`, `mapper-declared-sega-ssf`, `region-japan-ntsc`, `region-americas-ntsc`, `region-europe-ambiguous` and `region-advisory-unknown`. Only the first legacy region byte at `0x1f0` is read, so an authored `JUE` header is labelled `region-japan-ntsc`; Europe is recorded as ambiguous rather than silently labelled PAL. The classifier emits no `region-not-supported` or `mapper-policy-unsupported` label, because its vocabulary stays closed and advisory while the core's bounded region gate is the authoritative rejection. The classifier reads only the first legacy byte at `0x1f0` while the core decodes all three bytes, and that asymmetry is why agreement is one-directional. That narrowing is a deliberate, research-backed scope decision.

Agreement with the core is one-directional: the core's typed load reason is authoritative, the classifier may add advisory labels, and it must never contradict an accepted or rejected load. It never selects a profile or mapper, never re-checks size, oddness or vectors, and is proven against the core by the agreement test with deliberate mutant classifiers that must fail.

## Phase 15 rejection taxonomy

The rejection taxonomy in [docs/policy/rejection-taxonomy.md](policy/rejection-taxonomy.md) is a static contract over the core's closed `GW_LOAD_REASON_*` enum, with the machine-readable table in [evidence/rejection-taxonomy.json](../evidence/rejection-taxonomy.json). Every typed reason maps to exactly one class and has a recorded disposition. A reason may be reachable at more than one load stage: `region-profile-unsupported` is recorded at `config` with `cartridge` as an additional stage, and the policy clause RT-7 documents both. The public artifact carries aggregate classes and dispositions only; per-title observations stay private. The advisory classifier is not a second source of truth, and no per-title compatibility claim or commercial digest is published. A successful load, a typed refusal or a recorded disposition is not a boot-check pass.

The core image entry point classifies SMD and MDX on positive content evidence. An SMD container is decoded byte-exactly and loaded through the same cartridge gates as its raw twin; an MDX container is decoded by the skip-4/XOR-`0x40` transform with the largest-even-body rule and loaded through the same gates. The MDX transform is `emulator-derived` and declared-approximate, and is not proven against a real MDX file. The serial and Z80 word lanes are `measured-secondary` and declared-approximate. The raw path is unchanged. The Phase 42 downloaded-release lane is the public
v0.8.0 image-adoption leg: the digest-verified published archive was downloaded
and its `.smd` twin reached the same decoded identity, field-hash checkpoint and
save word as its `.bin` twin on macOS arm64 and hosted Linux. The macOS lane
used the archive's own twin members and the hosted Linux lane used the committed
twins. Downloaded-byte adoption passed for v0.8.0 on macOS arm64 and hosted
Linux. Each lane is recorded separately in
`evidence/phase42-image-adoption-macos.json` and
`evidence/phase42-image-adoption-linux.json`, and neither is promoted from the
other.

Downloaded-byte adoption passed for v0.9.0 on macOS arm64 and hosted Linux. The
In both v0.9.0 downloaded-image lanes the `.smd` twin reached the same decoded
identity, field-hash checkpoint and save transition as its `.bin` twin; neither
lane ran the `.mdx` twin. The macOS lane used the archive's own twin members and
the hosted Linux lane used the committed twins.
The adapter state lane is proven on hosted Linux on downloaded bytes, and the
macOS state lane is recorded as an explicit `unknown` because the downloaded
macOS Desktop archive ships no `libretro_host`. Each lane is recorded separately
in `evidence/phase48-image-adoption-macos.json`,
`evidence/phase48-image-adoption-linux.json` and
`evidence/phase48-adoption.json`, and neither is promoted from the other.

The corrective v0.9.1 release carries the same code and limitation set as
v0.9.0 and ships the corrected Desktop README. Downloaded-byte adoption passed
for v0.9.1 on macOS arm64 and hosted Linux with the same lane separation: the
macOS state lane is an explicit `unknown`, and the Linux adapter state lane
passed on downloaded bytes.

v0.12.0 adds U, J and E region selection and PAL timing. Downloaded-byte
adoption passed for v0.12.0 on macOS arm64 and hosted Linux. Each lane is
recorded separately and neither is promoted from the other. The macOS libretro
state lane is an explicit `unknown`; state restore on macOS arm64 was checked
through the downloaded SDK on three authored fixtures and is recorded on its
own in `evidence/v12-sdk-restore-macos.json`. This result covers the authored
fixtures and named checks only. It is not a per-title compatibility claim, and
PAL behaviour on physical hardware and PAL performance remain unknown. The
identities and digests are in [delivery status](delivery.md).

## Phase 12 playable corpus and visible checkpoints

Phase 12 publishes a three-title playable corpus with named visible checkpoints in the SDL3 desktop runner. The desktop stock RetroArch lane is recorded separately: all three automated lanes are `unknown` boot/title screenshots with a reason and a human check, and none is counted as a pass.

| Title | Fixture | Named visible checkpoint |
|---|---|---|
| Tank Battle | `genewhip-phase5-a` | field 120, `p1_score_one` reached at `0x00FF0433` |
| RECURSION94 | `genewhip-phase5-b` | attempt 4, tick 690, terminal field 3602, `late_program_stable` at `0x00FF150B` |
| independent-game-v2 | `genewhip-independent-game-v2` | moved-marker field 20 after the field-4 P1 Right hold |

The battery-save (`genewhip-battery-save-v1`) and Sega mapper (`genewhip-sega-mapper-v1`) fixtures are supplementary capability rows. They are excluded from the three-title playable denominator and keep their Phase 10 and Phase 11 reviews; they are not re-reviewed in the Phase 12 phase-exit session.

The combined record `evidence/phase12-corpus-checkpoint.json` binds every newly admitted fixture's exact source, core, fixture, input and host identity by SHA-256. The record keeps `visible_review.status: pending`; the automated stock RetroArch lanes are `unknown` with a reason and a human check, and a skip or human-only lane is never promoted to `pass`. The owner deferred the phase-exit human session on 2026-12-10, so the desktop stock RetroArch half remains unverified and is carried as a documented limitation. Named checkpoints remain bounded routes and markers; they do not establish whole-game completion, physical display or audio quality, latency, or unmeasured-platform support.

## v0.4.0 shipped scope

The v0.4.0 prerelease ships three package kinds from exact source `089ee7caddb5231df26bae07ba3a0513c9785652`: the macOS arm64 SDL-free SDK/diagnostic archive, the macOS arm64 SDL3 Desktop playable-preview archive, and the Linux x86_64 Libretro core. The Desktop archive carries the admitted battery-save and Sega mapper fixtures, their sources, notices and Phase 10/11 checkpoint records. The Linux core exposes the same admitted save and mapper profiles through `RETRO_MEMORY_SAVE_RAM` and the exact Sega SSF header, and refuses unsupported content precisely. The eleven published assets, their digests, the qualification and publisher runs, and the macOS and Linux adoption lanes are recorded in `evidence/phase13-release.json` and `evidence/phase13-adoption.json`; the combined milestone checkpoint is `evidence/phase13-milestone-checkpoint.json`.

## v0.4.0 limitations

The following remain unproven or explicitly out of scope; no row above converts them to a pass:

- Physical Steam Deck, SteamOS, Flatpak, ES-DE, controls, display, audible output, latency and clean close/relaunch.
- Sega CD and 32X, and the associated firmware and integration work.
- Machine state snapshots and complete serialization were out of scope; the v0.4.0 core had no serialize size. v0.9.0 implements state serialization for the admitted MIT fixtures.
- Whole-game completion and commercial-game compatibility beyond the named bounded routes and fixtures.
- Host platforms and architectures that were not measured; the named runtime evidence is macOS 26.6.2 arm64 and hosted Ubuntu 24.04 x86_64.
- The v0.4.0 prerelease is unsigned and unnotarized and should be treated as mutable unless GitHub reports otherwise.

These are explicit scope limits, not unfulfilled v0.4 requirements.

## Battery-backed save scope

Genewhip supports exactly one battery-backed save profile: a linear 16-bit 8 KiB window at `0x00200000..0x00201fff` enabled by a `0xA130F1` byte of 1. The only admitted fixture is the authored `genewhip-battery-save-v1` ROM with its source-derived three-state oracle. Unproven cases include odd-lane boards, other save sizes, write-protect bit 1, EEPROM or FRAM, mapper banking beyond the one documented Sega profile, and commercial saves. State snapshots are proven only for the admitted MIT fixtures, not for commercial boards. A successful continuation on the authored fixture is not a retail-board or broad save-compatibility claim.

## Cartridge mapper scope

Genewhip supports one documented Sega mapper profile, `GW_MAPPER_PROFILE_SEGA_512K_8BANK`: eight 512 KiB slots over `0x000000..0x3FFFFF` with slot 0 fixed to page 0 and `0xA130F3..0xFF` page selectors for slots 1..7, for exactly 1/2/4 MiB power-of-two images. The only admitted fixture is the authored `genewhip-sega-mapper-v1` ROM with its source-derived page-table oracle. The private stock RetroArch lane remains unknown or human-only until it is actually run and observed. SSF2, 32X, lock-on, other mappers, region variants and commercial titles remain unproven. A page-0/page-1 difference on the authored fixture is not a retail-cartridge or broad mapper-compatibility claim.

## Denominators and limits

The declared core roster contains 24 fresh executions: six control cases repeated twice, plus three source-derived cases for each of the two newly admitted games, also repeated twice. Five stage cells are recorded for every execution, for 120 core stage cells. The separate software-SDL and native-SDL rosters each contain six title cases across Tank Battle and RECURSION94. Their cases do not inherit the core repetition count. The original control-session host roster remains separate from these two-title host denominators.

These counts describe the declared matrix. They are not a compatibility percentage or a claim that a stage passed. Until a current v0.2 observation is generated and its public closure verifies, its matrix cells remain `unknown`; retained Phase 5/6 records are historical context and do not qualify those cells. Completion stays `unknown` unless a separate source-backed completion oracle is admitted and observed. Existing bounded route evidence does not establish whole-game completion, all Genesis software compatibility, physical audio/display quality, or unmeasured platform support.

Phase 5 baselines, failed attempts, excluded candidates and unattempted rows remain retained as separate historical records. The roster keeps the baseline and failure-inventory digests, dispositions, reasons and lineages; the generated matrix marks those historical details as not independently re-verified. See [Phase 5 evidence](phase5-evidence.md) for the full historical record. Equality and content hashes establish byte identity; they do not establish hardware truth, rights or authorship on their own.

## Generate and verify a v0.2 public closure

These commands run from a source checkout on the v0.2 matrix; they do not check a v0.12.0 archive.

Real process contract controls require a host context that can signal and reap
their owned process groups. Local contract invocations opt in with
`--host-process-context` on `v02_qualification_contract.py` or
`v02_matrix_contract.py`; the fast gate accepts the explicit caller marker
`GENEWHIP_PROCESS_CONTEXT=host-cleanup-v1`. Hosted CI declares that marker.
Missing admission fails with `process-host-admission-required`, before process
creation, and is non-qualifying. It is never a successful skip. The marker
records admission, not an OS capability or security guarantee. Use an authorized
host execution context for these controls; a sandbox with denied group signals
does not qualify. The independent no-child regression is
`python3 -I tests/evidence/phase7_process_admission_contract.py`.

Production evidence, benchmark, packaging and adoption executable entry points
declare their host context internally, preserving their normal interfaces.
Importing those modules grants no admission. Pure and mocked tests remain usable
without starting children; fake-launch tests scope the marker while independently
denying OS process creation. Ordinary core builds and the isolated public matrix
verifier do not require this tooling marker.

Given a validated `roster.json` and complete `observations.json` in the input directory, generate the allowlisted public closure:

```sh
python3 -I scripts/evidence/v02_matrix.py project \
  --records-root build/v02/public-input \
  --out build/v02/public
```

The output contains the schema, roster, sanitized observations, isolated verifier, deterministic Markdown and a manifest that binds each member. Copy that directory to an independent location and verify it there:

```sh
python3 -I build/v02/public/verifier.py verify \
  --root build/v02/public \
  --independent-roster evidence/v02-roster.json
```

The verifier reads only the listed closure members, rejects missing, changed, private or unexpected files, validates every matrix key and observation, and regenerates the Markdown for a byte comparison. Historical dispositions are disclosed as digest-only context, not independently verified claims. The closure does not require repository paths or private launch records.
