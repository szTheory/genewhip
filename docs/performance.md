# Performance observations

These are descriptive results from one bounded development measurement on macOS arm64. They establish that the measured inputs completed with equivalent outputs under the stated runner; they do not establish broad compatibility, a speed guarantee, or release qualification. The report binds the runtime input identity, build, fixture inputs, host, every run, and cleanup receipts. The runtime source revision is recorded separately from the source identity and is not a public-source SHA.

## Reproduce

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

| Fixture | Role | Method | Measured fields | Samples | Median RTF | Observed min | Observed max | Spread |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| independent-game-v2 | playable | control window | 600 | 5 | 6.089x | 5.593x | 6.713x | 1.120x |
| Tank Battle | playable | full route | 4,196 | 5 | 4.754x | 4.386x | 4.914x | 0.528x |
| RECURSION94 | playable | full route | 3,631 | 5 | 4.375x | 3.675x | 5.459x | 1.783x |
| Battery Save v1 | supplementary | headless direct | 600 | 5 | 6.364x | 5.622x | 7.325x | 1.703x |
| Sega Mapper v1 | supplementary | headless direct | 600 | 5 | 6.182x | 4.338x | 7.985x | 3.647x |

The three playable rows form the denominator. The battery-save and mapper rows
are supplementary capability measurements and are excluded from it. An
unmeasured, skipped or failed row stays visible in `evidence/phase12-rtf.json`;
it is never dropped or relabelled, and an unmeasured playable row makes the
baseline publish fail closed.

`evidence/phase12-rtf-baseline.json` binds the three playable medians to the
scoped measured core/fixture identity `measurement_identity_sha256`
(`7fc65152ea895e37daae40068e48c3159c7ea77914d8ce0b4fcaff96a3ac7da6`), the
measured source revisions, the public build identity
(`d7329a33599062d94ec7e5dd4a082a3485f08839bc9486e0b5e0c4b918baa2a3`) and the
host identity (Darwin 25.6.0 arm64). The content check is the scoped measured
identity plus the host class; `CMakeLists.txt`, test registration and tooling
edits do not stale it, while a changed measured source or fixture does.
`fixtures/manifest.json` is excluded from the measured set: it is the fixture
index, and the fixture bytes it describes are measured directly, so editing
provenance metadata (a rightsholder backfill, or the release exporter re-pinning
public revisions) does not stale a performance baseline it cannot affect. The
libretro adapter under `src/libretro` is outside the measured set because
`gw_core_benchmark` links the core and session modules only, so its version
string and other frontend edits cannot stale the baseline. The baseline is
re-published after the plan's own tracked-source edits so it
validates its own final tree, with `review_by: 2027-06-30`.

A missing, malformed, stale or review-expired baseline fails closed. The
1.0 floor cannot be waived. An allowance may relax only the 10 percent
relative-drop check for its named row, and only when it carries a reason and an
expiry or review condition; every applied allowance is printed and recorded as
`allowance_applied`. An allowance can never waive the floor, a missing row, an
unmeasured row, a host mismatch or a missing/stale baseline. On a host outside
the named macOS arm64 class the measurement lane records a visible
`skipped: host-not-measured` rather than a false pass.

The required automated gate is deterministic: `performance_gate --validate-only`
plus `--check-report` on the committed report. The live `--measure` refresh is
load-sensitive — a busy host can fail its relative-drop check without any
measured-source change — so it is labelled `performance-live`, excluded from the
required CTest run, and run as an advisory lane that logs the result without
blocking the gate. Re-run it on an idle named host to refresh the committed
report and baseline; a changed `measurement_identity_sha256` still fails closed.

## Measured development batch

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
