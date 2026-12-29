# Performance observations

The figures on this page belong to the release or phase that each section names; PAL performance is unmeasured. The development batch is one bounded v0.2 measurement on macOS arm64. Its results are descriptive: they establish that the measured inputs completed with equivalent outputs under the stated runner; they do not establish broad compatibility, a speed guarantee, or release qualification. The report binds the runtime input identity, build, fixture inputs, host, every run, and cleanup receipts. The runtime source revision is recorded separately from the source identity and is not a public-source SHA.

## Reproduce the v0.2 development batch

These commands run from a source checkout against the v0.2 execution scope; they do not check a v0.12.0 archive.

Use macOS with CMake 3.27+, Ninja, Python 3, and the project fixtures. The bounded scope is `evidence/v02-execution.json`: serial children, at most 600 seconds per child, 4 GiB process RSS, 2 GiB capture, finite output, and a 12-hour measurement sub-batch.

```sh
cmake -S . -B build/v02/performance -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DGENEWHIP_BUILD_TOOLS=ON -DGENEWHIP_TEST_HOOKS=ON
cmake --build build/v02/performance --target gw_core_benchmark --parallel 2
python3 -I tools/evidence/core_benchmark.py \
  --build build/v02/performance --workload all \
  --scope evidence/v02-execution.json \
  --out build/v02/performance/full.json
python3 -I tools/evidence/core_benchmark.py \
  --validate-v02 build/v02/performance/full.json
python3 -I tools/evidence/core_benchmark.py \
  --validate-v02 build/v02/performance/full.json --report-only
```

`--report-only` revalidates the retained report and writes a sanitized descriptive summary to `build/v02/performance/public/performance.json`; it does not launch benchmark children. The raw report and attempt journals stay in the ignored build tree. For the same source and scope, validation fails closed when source, inputs, roster, output equivalence, process identities, resource receipts, or sample counts differ.

## Phase 12 real-time factor and regression gate

The v0.5.0 prerelease re-measures this Phase 12 three-title real-time factor
baseline, because the scoped measured-input set changed after the v0.4.0
measurement. The published v0.4.0 core was built from exact source
`089ee7caddb5231df26bae07ba3a0513c9785652`; the v0.4.0 adoption lanes exercise
the save and mapper checkpoints and did not re-measure RTF. The required gate
stays deterministic, and the live `--measure` refresh stays an advisory lane.

The re-measurement was taken on a GitHub-hosted macOS arm64 runner of the named
host class, from the sanitized release snapshot. That runner has fewer, shared
vCPUs than a developer Mac, so the medians below are lower than a local
measurement of the same tree; the gate compares only against these recorded
values and the absolute 1.0 floor, so the recorded floor is conservative rather
than optimistic.

The Phase 12 corpus adds a published real-time factor (RTF) and a fail-closed
regression gate over the three-title playable corpus. RTF is emulated video time
divided by wall seconds:

```text
RTF = (measured_fields / 59.94) / elapsed_seconds
```

One untimed correctness reference plus five timed fresh-process samples are run
per row. Rows are never pooled across hosts or methods. The 1.0 absolute floor
and the 10 percent relative-drop threshold are enforced by
`tools/evidence/performance_gate.py` in CTest and the required CI lane.

Table: the Phase 12 historical record; the active baseline is the Phase 27 pair named below.

| Fixture | Role | Method | Measured fields | Samples | Median RTF | Observed min | Observed max | Spread |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| independent-game-v2 | playable | control window | 600 | 5 | 7.294x | 7.041x | 7.700x | 0.659x |
| Tank Battle | playable | full route | 4,196 | 5 | 8.005x | 7.199x | 8.370x | 1.170x |
| RECURSION94 | playable | full route | 3,631 | 5 | 6.316x | 4.767x | 7.353x | 2.586x |
| Battery Save v1 | supplementary | headless direct | 600 | 5 | 7.131x | 7.093x | 7.793x | 0.700x |
| Sega Mapper v1 | supplementary | headless direct | 600 | 5 | 7.953x | 7.010x | 9.597x | 2.587x |

The three playable rows form the denominator. The battery-save and mapper rows
are supplementary capability measurements and are excluded from it. An
unmeasured, skipped or failed row stays visible in the committed report;
it is never dropped or relabelled, and an unmeasured playable row makes the
baseline publish fail closed.

The active binding is `evidence/phase27-rtf-baseline.json` with its matching
`evidence/phase27-rtf-report.json`. The baseline binds the three playable
medians to the scoped measured core/fixture identity
`measurement_identity_sha256`, the measured source revisions, the public build
identity and the host identity. That scoped measured identity is recorded in
the baseline JSON rather than transcribed here. The Phase 27 measurement was
taken on the named macOS arm64 host class (Darwin 25.6.0 arm64) from a
`Release` build with private test hooks enabled, the same configuration the
live `--measure` lane builds. The Phase 12
baseline and report remain the unedited historical record. The content check is
the scoped measured identity plus the host class; `CMakeLists.txt`, test
registration and tooling edits do not stale it, while a changed measured source
or fixture does. `fixtures/manifest.json` is excluded from the measured set: it
is the fixture index, and every measured fixture directory is bound directly
instead — `fixtures/phase5-a`, `fixtures/phase5-b`,
`fixtures/independent-game-v2`, `fixtures/battery-save-v1` and
`fixtures/sega-mapper-v1`. Editing provenance metadata (a rightsholder
backfill, or the release exporter re-pinning public revisions) therefore does
not stale a performance baseline it cannot affect, while changing any measured
fixture still does. The libretro adapter under `src/libretro` is outside the
measured set because `gw_core_benchmark` links the core and session modules
only, so its version string and other frontend edits cannot stale the baseline.
The baseline is re-published after the plan's own tracked-source edits so it
validates its own final tree, with `review_by: 2027-06-30`.

A changed measured input still changes `measurement_identity_sha256`, but the
deterministic `--validate-only` and `--check-report` checks print a stable
`performance-gate: FINDING: baseline-stale: ...` line while still enforcing
every structural check, instead of failing the required lane on freshness alone.
`--check-freshness` fails closed on the same staleness for release qualification
and human review. The reason for the split is that the identity binds exact
`src/` and fixture bytes, so an ordinary phase edit would otherwise block the
required lane until a contended macOS CI measurement is rerun; the named finding
keeps the mismatch visible without pretending the baseline is current.

`evidence/phase27-rtf-rebaseline.json` preserves the Phase 12 measured identity
and medians beside the Phase 27 ones. Every playable row measured above its
Phase 12 median and none is a named finding; no allowance was added. The two
baselines declare the same macOS arm64 host class but were measured on
different host instances — the Phase 12 baseline on a GitHub-hosted runner, the
Phase 27 baseline on a quiet local Mac — so `relative_change` reflects the host
instance as well as the build and is not a like-for-like speed claim.

A baseline is published only from a build the live `--measure` lane produces —
`CMAKE_BUILD_TYPE=Release` with `GENEWHIP_TEST_HOOKS=ON` — and both publishing
and validating a baseline from any other build fail closed. A slower unoptimized
tree would otherwise sit below the lane it is compared against and make the
relative-drop check permissive. The live lane is also skipped visibly, rather
than failed, when the 1-minute load average exceeds half the core count:
unrelated work on the same machine moved the same source and build by more than
20 percent on 2026-12-16, which is larger than the 10 percent threshold the lane
enforces. The deterministic `--validate-only` and `--check-report` checks are
the required gate; the live measurement is advisory. A drop beyond the
threshold remains a named finding rather than a silent acceptance.

A missing, malformed or review-expired baseline fails closed in every mode. A
well-formed identity that is merely older than the tree is the exception
described above: `--validate-only` and `--check-report` print the
`performance-gate: FINDING: baseline-stale: ...` line while every other
structural check keeps blocking, and `--check-freshness` fails closed on it.
The 1.0 floor cannot be waived. An allowance may relax only the 10 percent
relative-drop check for its named row, and only when it carries a reason and an
expiry or review condition; every applied allowance is printed and recorded as
`allowance_applied`. An allowance can never waive the floor, a missing row, an
unmeasured row, a host mismatch, a missing baseline or a stale measurement
identity. On a host outside
the named macOS arm64 class the measurement lane records a visible
`skipped: host-not-measured` rather than a false pass.

The required automated gate is deterministic: `performance_gate --validate-only`
plus `--check-report` on the committed report. The live `--measure` refresh is
registered in CTest as `performance_baseline_contract` (labels
`performance;performance-live`); it is load-sensitive — a busy host can fail its
relative-drop check without any measured-source change — so it is excluded from
the required CTest run and run as an advisory lane with a recorded 10 percent
relative-drop tolerance that logs the result without blocking the gate. Re-run it
on an idle named host to refresh the committed report and baseline. A changed
`measurement_identity_sha256` prints the named
`performance-gate: FINDING: baseline-stale: ...` finding in the deterministic
checks and fails closed under `--check-freshness`.

Publication adds one more gate. `release.yml` refuses to publish when the
baseline's measurement identity does not match the release source commit, or when
its `review_by` date has passed. It runs `--check-release-source`, which reads
that commit as data and measures nothing. The full `--check-freshness` runs
locally on macOS arm64.

## v0.6.0 timing and resource evidence

The v0.6.0 release re-measures the same three-title playable corpus on the exact
source. The three RTF medians are 10.698x for the Tank Battle route, 10.022x for
the RECURSION94 route and 16.160x for the independent-game-v2 control, each
from five fresh-process samples and all above the 1.0 absolute floor. The full
127-file vector lane measured 84.64 MiB peak RSS and 5.43 s wall against the
declared 256 MiB and 120 s maxima. The four timing classes are exact 54 unique
sub-form names, approximate 54, unmodeled 0 and excluded 3. The committed
values come from the frozen `evidence/phase28-rtf-report.json` and
`tests/vectors/bounds.json`; `tests/evidence/phase28_release_docs_contract.py`
recomputes the medians, sample counts and bounds from those records.

## v0.7.0 baseline refresh

The v0.7.0 release refreshes the Phase 27 three-title playable baseline on the
exact final source, closing the `baseline-stale` finding Phase 34 recorded. The
three RTF medians are 12.953x for the Tank Battle route, 12.085x for the
RECURSION94 route and 19.913x for the independent-game-v2 control, each from
five fresh-process samples and all above the 1.0 absolute floor. The refreshed
baseline binds the scoped measured-input identity `a253eda6c5b6` and the
`Release` build with `GENEWHIP_TEST_HOOKS=ON`; `performance_gate.py
--validate-only` reports it valid with no `baseline-stale` finding. Every
playable median is above the frozen pre-refresh baseline, so no allowance was
added.

The pre-refresh baseline and report are frozen as
`evidence/phase27-rtf-baseline-v1.json` and `evidence/phase28-rtf-report.json`,
so the Phase 27 rebaseline record and the v0.6.0 section above keep their
historical binding. `evidence/phase35-rtf-rebaseline.json` records the old and
new measurement identities and the per-fixture medians and relative changes.
The refresh was taken on the named macOS arm64 host class: two bounded attempts
skipped at load averages 14.39 and 10.84 on 18 cores against the 9.00 budget,
and the third measured at load 6.72. The medians are a fresh local measurement
and are not a like-for-like speed claim against the earlier host instance.

## v0.8.0 baseline refresh

The v0.8.0 milestone exit re-checks the Phase 27 three-title playable baseline
against the final source. The baseline remains stale (reason: host-busy): the
committed identity `a253eda6c5b6` does not match the current measured-input set
`5fd99d5ccdb3`, and two bounded refresh attempts were refused before measuring.
Attempt 1 read a 1-minute load average of 34.85 and attempt 2 read 19.55 on 18
cores against the 9.00 measurement budget. No new medians exist, so the v0.7.0
report and baseline stay unchanged and `performance_gate.py --validate-only`
keeps reporting the `baseline-stale` finding; the deterministic
`--check-report` corpus gate stays green. `evidence/phase42-rtf-rebaseline.json`
records the skipped outcome, the attempted load values and the unchanged
identity, and the re-measurement belongs to a future quiet-window refresh on a
quiet macOS arm64 host.

## Measured v0.2 development batch

The completed batch ran 60 timed children: five fresh processes in each combination of diagnostics disabled/enabled and sampled/aggregate observation for each workload. It also ran one untimed correctness reference per workload. All 63 process starts were serial, exited successfully, and had confirmed process-group cleanup. No timed-out, cancelled, or failed child counted toward the roster.

| Workload | Window | Untimed output identity (SHA-256) | Timed samples |
| --- | --- | --- | --- |
| Control | 120 warmup + 600 measured fields | `86c18b198c6c7a8ce828c5a52df949abb3748791e459c05c91413932f6579f57` | 20 |
| Recursion94 | 0 warmup + 3,631 completed fields | `3c6a8677c6497e031925ff3c1e5c584176262f4adfab4332c17189b06495667c` | 20 |
| Tank Battle | 0 warmup + 4,196 completed fields | `e8ee5ff9a29bddefa8010927e081de963aa95e1d78c13c7a5a4524abcfdeceec` | 20 |

Elapsed time is in milliseconds. Each row reports five runs for one workload, diagnostics setting, and observer; no workloads or hosts are pooled. The p95 and maximum are the observed values among those five runs. Per-run samples remain in the raw report.

| Workload | Diagnostics | Observer | Median | p95 | Observed maximum |
| --- | --- | --- | ---: | ---: | ---: |
| Control | Off | Sampled | 385.599 | 399.380 | 399.380 |
| Control | Off | Aggregate | 385.969 | 391.130 | 391.130 |
| Control | On | Sampled | 398.880 | 404.790 | 404.790 |
| Control | On | Aggregate | 388.185 | 399.932 | 399.932 |
| Recursion94 | Off | Sampled | 3,905.528 | 3,965.433 | 3,965.433 |
| Recursion94 | Off | Aggregate | 3,804.602 | 5,370.156 | 5,370.156 |
| Recursion94 | On | Sampled | 4,824.668 | 4,982.032 | 4,982.032 |
| Recursion94 | On | Aggregate | 4,768.494 | 4,829.456 | 4,829.456 |
| Tank Battle | Off | Sampled | 4,409.624 | 4,562.772 | 4,562.772 |
| Tank Battle | Off | Aggregate | 4,066.926 | 4,326.034 | 4,326.034 |
| Tank Battle | On | Sampled | 4,116.086 | 4,158.810 | 4,158.810 |
| Tank Battle | On | Aggregate | 4,253.157 | 5,414.251 | 5,414.251 |

Comparable field latency has more than 1,000 samples per workload and diagnostics setting, so field p99 is reported. Control has 3,000 samples per setting; Recursion94 has 18,155; Tank Battle has 20,980. Five whole-run repetitions are not enough for a run-latency p99, which is omitted. Field latency includes the configured observation path; compare only the same workload, host, and diagnostics setting. Observer and diagnostics cost pairs are retained in the generated summary rather than treated as a performance guarantee.

## Build and host

- Host: Darwin 25.6.0, macOS 26.6.2, arm64. The benchmark process could not identify the host model.
- Compiler: Apple clang 21.0.0 (`clang-2100.1.1.101`); Release `-O3 -DNDEBUG`; Ninja.
- `GENEWHIP_TEST_HOOKS=ON`; desktop target off. Core-owned allocation counters are test-hook observations, not whole-process memory.
- Build configuration SHA-256: `cea97caaf6fda70a97a2552538d4b8bedb8de82f031e0897081dfa37622611d5`.
- Benchmark executable SHA-256: `5c10cd233b132fff7d39788ed3f03c80baf8ea40ac59bfdee43b3930620cc81b`.
- Runtime input source identity SHA-256: `7e8ab096db6da5f8e6ffc87256ce66c5c7db45badfd5cd1e479fa4f6079c1731`.
- Runtime input revision: `2a7a019fea81421c86a15c846865ef41dde7fcf4`; this is local provenance metadata, not a public-source SHA.

Darwin `getrusage(2)` `ru_maxrss` is recorded in bytes and covers the whole benchmark process, including the harness. Maximum observed process RSS was 168.47 MiB for Control, 1,009.23 MiB for Recursion94, and 1,164.52 MiB for Tank Battle. Maximum core-owned peak allocation was 0.91 MiB, 1.89 MiB, and 1.39 MiB respectively. The 4 GiB RSS and 2 GiB capture figures are configured ceilings, not observations or guarantees.

## Retained attempts and limits

The completed report is `build/v02/performance/full.json`; its receipt journal is `build/v02/performance/attempt-03.json`. Two earlier full batches are retained separately as non-qualifying evidence. Attempt 01 launched 63 children, all of which exited successfully, but rejected the final control reference for missing RSS-unit provenance; its runner did not retain the raw outputs or child receipts, so those rows are not reconstructed or accepted. A first control diagnostic had no journal; its start count is unknown. A later bounded control diagnostic is retained separately with one start and a confirmed receipt. Attempt 02 recorded 63 confirmed starts and complete receipts, then rejected its final report because the legacy control rows had no explicit repetition indices and qualification was set after validation. The complete Attempt 03 fixed those report-contract issues and passed validation. Failed attempt exposure is disclosed and is not combined with the accepted 63-child batch.

This measurement is specific to these source inputs, build, runner, and host. It does not measure other host systems, physical display or audio output, public game compatibility, or future source revisions. Any source or fixture change that affects runtime input identity requires a new complete bounded measurement; do not edit a report identity by hand.
