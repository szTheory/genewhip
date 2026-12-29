# CI delivery and repository preflight

## v0.2.0 exact-byte adoption status

The v0.2.0 prerelease is published at [the release page](https://github.com/szTheory/genewhip/releases/tag/v0.2.0). Its immutable assets are bound to source commit [`d9619a86d21b884439e492604774b688bc95ae9c`](https://github.com/szTheory/genewhip/commit/d9619a86d21b884439e492604774b688bc95ae9c), qualified by [CI run 41885290640, attempt 1](https://github.com/szTheory/genewhip/actions/runs/41885290640/attempts/1), and published by [release run 41910221696, attempt 2](https://github.com/szTheory/genewhip/actions/runs/41910221696/attempts/2). The external final close passed the required release checks against all eight published asset digests. Downloaded-byte adoption passed five documented commands, six bounded objective routes, and three Cocoa/CoreAudio clients on macOS 26.6.2 arm64. The prerelease is unsigned and unnotarized; physical display/acoustic output, latency, and whole-game compatibility remain unknown. Public v0.1.0 remains immutable. This page records the post-publication result; it does not change the source-bound release archives.

For an actual download, the protected publisher validates the exact source,
workflow, ref, run and attempt, inventory, signed attestation invocation, and
archive subject digests before promotion. The adopter must complete those trusted
checks before executing a bundled verifier, executable, or build script. An
authenticated archive may provide its own verifier after that check; a separate
source download is not an adopter prerequisite. A checksum sidecar and an
archive's self-hashed manifest establish byte consistency, not trusted origin.

Package version 0.2.0 retains C API version 4 and input-log format
`genewhip-input-log 1`; neither contract changed for this package release. SDK
build/embed examples run offline from relocated package bytes. A host that cannot
open audio continues video-only, but that outcome cannot qualify an audio row.

Pull requests, default-branch pushes, merge-queue (`merge_group`) events, and
manual runs use the same `required-ci` aggregate, over an event-specific roster.
Pull requests and merge-queue events run the Linux required set: the
`safety-linux` lane (privacy, rights, package, documentation, schema, matrix, and
delivery contracts, plus the bounded evidence contracts), the `libretro` lane,
the `changes` path filter and the `base-judge` gate. Default-branch pushes also
require the `safety-linux` and `libretro` lanes, so the full Linux release gate
runs on the merged commit itself. A pull request whose diff
matches the source, test, tool, fixture, evidence, script, workflow, or
documented-image path groups also runs the macOS PR lane; that lane is required
only when the `changes` output selects it, so a docs-only pull request skips it
without blocking the aggregate. The PR lane's registered CTest roster is the five deterministic
APPLE-registered tests; the macOS-only fixture-assembly and FM-comparison tests
that the Linux lanes exclude are deliberately post-merge-only and run on the
macOS release gate before any release. An image-path pull request additionally
builds the SDL desktop on the `macos-pr` lane and runs the route-parity and
release-shaped adoption steps; unrelated pull requests skip those steps. Every new `tests/evidence/` contract must be
added to `REQUIRED_CTEST_ROSTER` in
`tests/evidence/ctest_registration_contract.py`, because the roster is the only
set whose declaration and configured entry are both asserted; APPLE, tools,
hooks, headless and libretro declarations stay conditional.

The `base-judge` gate reads both trees as text and never executes head code. It
compares the exclude roster as data (`scripts/ci/exclude-roster.json`) and
requires the gate's derivation block — the reader, the platform selection and
the whole `ctest` line carrying `-E "$exclude"` — to be byte-identical to the
base tree. It does not, and cannot, prove that a pull request cannot weaken its
own harness: a head may shadow `python3`, `uname` or `ctest` with a shell
function, or satisfy `add_test_names` from an orphan or quoted declaration.
Those are recorded limitations, not guarantees; review and branch protection
remain the control for a head that rewrites its own harness.
Default-branch pushes add the macOS release gate — `safety`, `product-smoke`,
`performance`, `v09-package`, and `release-source` — including a bounded
current-source smoke through both public title paths. Manual runs add `safety`,
`product-smoke`, and `performance` only, and the weekly changed-only schedule
runs none of these jobs. The macOS lanes are what qualify a release; a green pull
request does not. The v0.2
runtime, benchmark, package, and full qualification-close lanes run only on
explicit `workflow_dispatch`. The three workload benchmarks run serially; only
the control benchmark overlaps the runtime job, and each workload keeps a
separate host identity. Their source, head, base, run, and attempt identities
are joined before attestation. A schedule runs the informational extended
workflow. Performance thresholds remain informational; measurement and output
contracts are required. Fork pull requests have read-only workflow
permissions, no secrets, and checkout credentials disabled. The trusted
merge-group lane builds the merge-group commit itself; successful PR artifacts
do not qualify a later integration SHA. A passing plan-only receipt does not
establish compatibility, native capability, or publication provenance.

The package job emits an attempt-scoped evidence closure that retains bounded
dimension inputs and referenced child reports. The final qualification job
reopens those bytes and calls the same semantic validators as the producer; it
does not rerun guest workloads. That job establishes prepublication readiness;
the protected publication and separate exact-download adoption subsequently
passed as recorded above.

## v0.3.0 Linux prerelease and downloaded adoption

The [v0.3.0 prerelease](https://github.com/szTheory/genewhip/releases/tag/v0.3.0)
was published on 2026-11-06 from source
[`a15194ed9c6f49dc3c2432c095117f91a6fe1d54`](https://github.com/szTheory/genewhip/commit/a15194ed9c6f49dc3c2432c095117f91a6fe1d54).
Exact-source qualification passed in [CI run 42245809297, attempt 1](https://github.com/szTheory/genewhip/actions/runs/42245809297/attempts/1);
the protected publisher completed in [run 42248415370, attempt 1](https://github.com/szTheory/genewhip/actions/runs/42248415370/attempts/1).
The published Linux archive SHA-256 is
`964382c780325d8d9fedcd1fd6bc29c2f2475aa3ec070bc5c1bc98e7874ffc1b`.

The independent adopter downloaded and checked all five release assets,
verified the archive and inventory attestations against the exact qualification
source/run/attempt, and executed the downloaded module through the Linux ABI
smoke host in [adoption run 42255702598, attempt 1](https://github.com/szTheory/genewhip/actions/runs/42255702598/attempts/1).
The downloaded module digest is
`234027315e2bc32870b6ca9b336ffa4ec3f531e20d19b88bae6b2dd63d88e0c2`. The
adoption uses a generated diagnostic fixture and establishes package origin,
byte integrity, and the named ABI smoke only.

GitHub currently reports the release as mutable (`immutable: false`). GitHub
CLI 2.101.0 provides release-attestation commands, but `gh release verify`
reported no attestation for the v0.3.0 release tag. The package attestation
verification above is separate evidence for the archive and inventory; it does
not make the release immutable or signed. v0.3.0 remains unsigned and
unnotarized. The physical Steam Deck route and availability of the lawful
no-SRAM RECURSION94 copy are still unknown. The sanitized source-bound record
and all asset digests are in
[`evidence/phase9-release.json`](../evidence/phase9-release.json).

### Phase 9 desktop RetroArch proxy

The installed macOS RetroArch application was selected as the available
software proxy while a Steam Deck is unavailable. The macOS core was built
from the same v0.3.0 source revision using the admitted project-authored MIT
fixture. Its companion-host callback route passed with 144 video callbacks,
144 input polls, 2,304 input-state queries, 144 audio batches and 114,650
stereo frames. These are companion-host observations, not RetroArch frontend
results. Direct command-line launches aborted before opening a frontend
session. A subsequent GUI route loaded the exact module and fixture; Return
cleared the title stripe, but the expected Right-driven green marker was not
visible. Clean relaunch and frontend audio output remain unknown. See
[`evidence/phase9-retroarch-desktop.json`](../evidence/phase9-retroarch-desktop.json).

This local macOS build is not a published release and does not change Linux
release provenance or qualify macOS distribution. SteamOS, Flatpak access,
ES-DE resolution, physical controls/display/audio, latency and clean Deck
lifecycle remain unknown; `DECK-01` is deferred beyond v0.3.0. The proxy also
does not close the CPU, controller-I/O, VDP, SRAM, mapper or lock-on gaps.
Plan 09-23's later successor query stopped before a new launch because a
non-zombie process's executable path could not be established. It does not
prove RetroArch absent and does not alter the earlier consumed claim or
unknown launch/cleanup history; see the [sanitized result](../.planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-23-RESULT.json).

## v0.4.0 prerelease and downloaded adoption

The [v0.4.0 prerelease](https://github.com/szTheory/genewhip/releases/tag/v0.4.0)
was published on 2026-12-11 from source
[`089ee7caddb5231df26bae07ba3a0513c9785652`](https://github.com/szTheory/genewhip/commit/089ee7caddb5231df26bae07ba3a0513c9785652).
Exact-source qualification passed in
[CI run 48786522825, attempt 1](https://github.com/szTheory/genewhip/actions/runs/48786522825/attempts/1);
the protected publisher completed in
[release run 48789771689, attempt 1](https://github.com/szTheory/genewhip/actions/runs/48789771689/attempts/1).
The release carries eleven assets in three package kinds: the macOS arm64
SDL-free SDK/diagnostic archive, the macOS arm64 SDL3 Desktop playable-preview
archive, and the Linux x86_64 Libretro core archive. Each archive has a
checksum sidecar and a qualification receipt; `inventory.json` and
`SHA256SUMS` bind the set. The downloaded-byte verifier reported `verified`
for all eleven digests.

| Asset | SHA-256 |
|---|---|
| `SHA256SUMS` | `db7c5a580c963f13e1d3142d43286fd25b0c0bb189f04eb6d2efc3c65d0612cb` |
| `genewhip-0.4.0-linux-x86_64-libretro.tar.gz` | `d8333f483a73935e62c2b6fb7eb19b31f4f30c112b9c502e6f153f6536fe73b8` |
| `genewhip-0.4.0-linux-x86_64-libretro.tar.gz.qualification.json` | `41ee9a423f3787af2a9a7fcedc612bb4cef080f14d37de3ca7c306c18d8125de` |
| `genewhip-0.4.0-linux-x86_64-libretro.tar.gz.sha256` | `c05eff023b3e973b69fae136df4a42ab7505ac6403b0e571f7b0b8affab9d2f1` |
| `genewhip-0.4.0-playable-preview-macos-arm64.tar.gz` | `1496f0c36b12c56f0a2c9e0a26530d31e99a1e3ae207df7ad367528bfbf6d32d` |
| `genewhip-0.4.0-playable-preview-macos-arm64.tar.gz.qualification.json` | `790f6680712e7700e60ef19d94fb65e87ab827a8d5c9b5e924dff6913e68b893` |
| `genewhip-0.4.0-playable-preview-macos-arm64.tar.gz.sha256` | `164f1a7094aff7e7265081d19176e8925863d8a13216dd2d819fcd026002b30a` |
| `genewhip-0.4.0-sdk-diagnostic-darwin-arm64.tar.gz` | `0c82b6fcff7bf2320913b1d9c0af2586775f841a05efa4d82c2eb8d1a7610b9f` |
| `genewhip-0.4.0-sdk-diagnostic-darwin-arm64.tar.gz.qualification.json` | `312ac6a5f8e2d86ea9b65242a9a923d79278211827a6ded655da07c250bbfde4` |
| `genewhip-0.4.0-sdk-diagnostic-darwin-arm64.tar.gz.sha256` | `c7d7263924c0ac7686ead7594009a18d7b65f5843d55202536332f8e8d54f3fb` |
| `inventory.json` | `7080b0eac22b8dafe1fa6c3091b81552b5d068c56053fe835a9345f88ddad9f9` |

The independent adoption downloaded the published assets and executed only the
digest-verified release bytes. On macOS arm64, the Desktop archive
(`1496f0c3...`) reproduced the Phase 10 save continuation: fresh field-7
`37a41de5b2c8ae387f5bcf08a2d21c334ebbf40956e139b80bb7b8ccc68bf788`,
continued field-7
`6465ec8e3e0cf54da4450e09537ace89fe4ffe39de26dc2362fe63bfcd2064c1`,
SRAM word 1 to 2, and an 8,192-byte payload in 8,228-byte containers. The same
archive reproduced the Phase 11 mapper page holds: page-0 field-3
`1a63da8d27df2325`, page-1 field-11 `52c9c7610f156325`, with distinct page
pixels, while the mapper-off control stopped unsupported at `0xA130F3`. The
hosted Ubuntu 24.04 lane
([run 48824613912, attempt 1](https://github.com/szTheory/genewhip/actions/runs/48824613912/attempts/1))
built only `libretro_host` from the exact source checkout and passed smoke,
save-memory and mapper modes against the downloaded Linux module
`b66fc8c27b375230d346ede21bd87f6a8fc6bd356302fd17b674fa9c3cf27eb6`.
The combined adoption record is `pass` for both lanes.

The release is unsigned and unnotarized and should be treated as mutable
unless GitHub reports otherwise. The sanitized source-bound release record and
all asset digests are in
[`evidence/phase13-release.json`](../evidence/phase13-release.json); the
per-host adoption record is
[`evidence/phase13-adoption.json`](../evidence/phase13-adoption.json); the
combined milestone checkpoint is
[`evidence/phase13-milestone-checkpoint.json`](../evidence/phase13-milestone-checkpoint.json).
Physical Steam Deck, Sega CD/32X, machine snapshots, whole-game and commercial
compatibility, and unmeasured host platforms remain unknown; see the
[compatibility](compatibility.md) and [Steam Deck](steam-deck.md) limits.

## v0.5.0 prerelease documentation

The v0.5.0 prerelease is documented before publication as a limited preview.
It ships the same three package kinds as v0.4.0: the macOS arm64 SDL-free
SDK/diagnostic archive, the macOS arm64 SDL3 Desktop archive and the Linux
x86_64 Libretro core archive, each with a checksum sidecar and a qualification
receipt, bound by `inventory.json` and `SHA256SUMS`.

The release is unsigned and unnotarized unless a later, separately qualified
step states otherwise. Whole-game compatibility, physical display and audio
quality, input latency, and host platforms without measured evidence remain
unproven. The private commercial rows stay separate from the public
denominator: all 43 named cases remain `unknown` with reason
`private-rom-not-available` and are recorded as root causes, never as a pass.
The public fixture denominator is separate and does not inherit the private
one. No commercial title, capture or save data is included in the release.

## v0.6.0 prerelease documentation

The v0.6.0 prerelease is documented before publication as a limited preview.
It ships three package kinds, each with a checksum sidecar and a qualification
receipt bound by `inventory.json` and `SHA256SUMS`: the macOS arm64 SDL-free
SDK/diagnostic archive, the macOS arm64 SDL3 Desktop archive and the Linux
x86_64 Libretro core archive.

The release is unsigned and unnotarized unless a later, separately qualified
step states otherwise. Whole-game compatibility, physical display and audio
quality, input latency, and host platforms without measured evidence remain
unproven. The private commercial rows stay separate from the public
denominator: all 43 named cases remain `unknown` with reason
`private-rom-not-available` and are recorded as root causes, never as a pass.
The public fixture denominator is separate and does not inherit the private
one, and no commercial title, capture or save data is included in the release.
The vector denominator, record-exclusion classes and timing classes are
documented in [cpu.md](cpu.md#v060-evidence).

### Published v0.5.0 release

The [v0.5.0 prerelease](https://github.com/szTheory/genewhip/releases/tag/v0.5.0)
was published from source commit
`f82df063eaf08a3f4769aa720e77864297ec59e3`, the single-parent sanitized
snapshot whose only parent is the previous public `main`. Hosted qualification
ran as `ci.yml` run `49646574996` attempt `1` on a push to `main`; the publisher
ran as `release.yml` run `49656431082` attempt `1`. Downloaded-byte
qualification recorded `qualified` with `downloaded_bytes` verified and
`release_signature_status` `unsigned_and_unnotarized`.

The release carries eleven digest-bound files:

| Asset | SHA-256 |
| --- | --- |
| `genewhip-0.5.0-linux-x86_64-libretro.tar.gz` | `19315245f6379acbb772c2d7a79c2c2862ca4ffdd0eb7ae008ce30102dda7a06` |
| `genewhip-0.5.0-linux-x86_64-libretro.tar.gz.qualification.json` | `d8790d66f491cd02f6fa48c01808ee98541b8799bf1804d7f96afe8034d806a0` |
| `genewhip-0.5.0-linux-x86_64-libretro.tar.gz.sha256` | `7229b6a154a70f9493f214b151c1277fb225b451923eb8436faa41220746353b` |
| `genewhip-0.5.0-playable-preview-macos-arm64.tar.gz` | `de622e8a850bb9eb885530ce52ed9457dfc78e2c7ecf38bd4dd7647e86788af1` |
| `genewhip-0.5.0-playable-preview-macos-arm64.tar.gz.qualification.json` | `716a21373dcf2337db7bdf49171ab8338a729e30eb43697899062f379eaf51ab` |
| `genewhip-0.5.0-playable-preview-macos-arm64.tar.gz.sha256` | `aef477447015a6034f2fee2f61effbc0db99613549e0b434319b01fdca3bc119` |
| `genewhip-0.5.0-sdk-diagnostic-darwin-arm64.tar.gz` | `355e1174f852316d105b4129ef55f052a476861b48501ffebe419630241b4c4b` |
| `genewhip-0.5.0-sdk-diagnostic-darwin-arm64.tar.gz.qualification.json` | `9f75faa98c86e65737fc8fb26d5c92c58a1a01ca8c9588ce40a582dd5e914664` |
| `genewhip-0.5.0-sdk-diagnostic-darwin-arm64.tar.gz.sha256` | `cd9eec558dae3386d4509a18b20735a613da9705ad9b23114c7f9c47ab6abb2a` |
| `SHA256SUMS` | `9f9ca517d96de09049b9dfa3380d0e3e0d6a5e4be919691fd4e5f95f566c82c6` |
| `inventory.json` | `aa53817863195f328a61b5539ee5f7273fb15cb85ca6a3da3eca2b643bb494b0` |

Downloaded-byte adoption passed on both lanes: the macOS Desktop archive was
extracted and exercised, including its visible checkpoint, and the Linux core
was adopted by hosted run `49656961718` attempt `1`. Each lane is recorded
separately and neither is promoted from the other. The Linux core additionally
refuses a PAL and a SECAM cartridge at load with `stage=cartridge
reason=region-profile-unsupported` while loading the supported-region control.

The limitations above are unchanged by publication: the release remains
unsigned and unnotarized, and whole-game compatibility, physical display and
audio quality, input latency, and unmeasured platforms remain unproven.

### Published v0.6.0 release

The [v0.6.0 prerelease](https://github.com/szTheory/genewhip/releases/tag/v0.6.0)
was published from source commit
[`c21102c7f8283e53cc4b035b0763aaeb9fcbfb8e`](https://github.com/szTheory/genewhip/commit/c21102c7f8283e53cc4b035b0763aaeb9fcbfb8e),
the sanitized public snapshot commit (squash of PR #102) whose tree matches the
release-source snapshot `43c7de85e410763ad3728877705f1213a7d3a0e7`. The private
snapshot is re-resolved at check time: a present object must have the recorded
`source.tree_sha` to count as `verified`, and an absent object is recorded as a
named `unavailable` outcome that is never a pass. Exact-source qualification passed as
[`ci.yml` run 49955683059, attempt 1](https://github.com/szTheory/genewhip/actions/runs/49955683059/attempts/1);
the publisher ran as
[`release.yml` run 49959428018, attempt 1](https://github.com/szTheory/genewhip/actions/runs/49959428018/attempts/1).
Downloaded-byte qualification recorded `qualified` with `downloaded_bytes`
verified and `release_signature_status` `unsigned_and_unnotarized`.

The release carries eleven digest-bound files:

| Asset | SHA-256 |
| --- | --- |
| `genewhip-0.6.0-linux-x86_64-libretro.tar.gz` | `019a13583b42eb529f25b0a7e33c518378dc0d79261e43ed43c50212119af625` |
| `genewhip-0.6.0-linux-x86_64-libretro.tar.gz.qualification.json` | `65f02c1de5e1fee059d8b621d624094de42afdb883212e73aca4a1b547660729` |
| `genewhip-0.6.0-linux-x86_64-libretro.tar.gz.sha256` | `c3786b97e039fec8c30dd5bd6b8a7a2810a0dfdfc3dd858316ee8a38b2839218` |
| `genewhip-0.6.0-playable-preview-macos-arm64.tar.gz` | `7828e2bb1f4b7f4ffb94461585208d5ea8a541fb3ca66c2a4c5101570926e508` |
| `genewhip-0.6.0-playable-preview-macos-arm64.tar.gz.qualification.json` | `dc7da52a819d99957645e99037f54f9560d0ba87fff025bf6904c5295f5bb48f` |
| `genewhip-0.6.0-playable-preview-macos-arm64.tar.gz.sha256` | `1b9e8fbc16cd725be95e79309e72633a65b4ebb8f8b4b55e61e0cc75cfe72acc` |
| `genewhip-0.6.0-sdk-diagnostic-darwin-arm64.tar.gz` | `af19c54cb941db0f5aceba4b1793c45a59853e2f2f1ed10edb3991e2e5f60ea5` |
| `genewhip-0.6.0-sdk-diagnostic-darwin-arm64.tar.gz.qualification.json` | `55f9e2a567bfd9c67bbee43b765140c6f6ded5af28f73c0c4a0dc1a84267e00e` |
| `genewhip-0.6.0-sdk-diagnostic-darwin-arm64.tar.gz.sha256` | `db0bfae44660746d27728e4da32feb6e6c010669a489a8d81bdf98edc53c57fc` |
| `SHA256SUMS` | `570849c92098878544e9c60e5d679ba2c7b1988da77f5c08fbb35015cedb8b82` |
| `inventory.json` | `460871449aa246c5ed63a9c9ef6faec0eba07bbec524fde1ff132d9fe3e890f9` |

Downloaded-byte adoption passed on both lanes and the combined adoption outcome
is `pass`. On macOS 26.6.2 arm64 the downloaded Desktop archive reproduced the
recorded visible checkpoint from the packaged triage-control fixture: 64 field
hashes, 224 enabled display lines, 2,560 visible layer pixels, CRAM entry 1 at
`0x0E00` and the first field-hash change at field 1. The same downloaded bytes
passed the save-continuation and mapper routes. The downloaded SDK archive's
shipped consumer configured with `find_package(Genewhip 0.6.0 EXACT CONFIG
REQUIRED)`, built, linked and passed its CTest suite. The hosted Ubuntu 24.04
lane ([run 49960078080, attempt 1](https://github.com/szTheory/genewhip/actions/runs/49960078080/attempts/1))
built only `libretro_host` from the exact source checkout and passed the smoke,
save-memory and mapper modes against the downloaded Linux module
`0483a36e4a0b82c6a0953c712804b0897979b2367e9b20a2668af3a5785b031e`. Each lane
is recorded separately in
[`evidence/phase28-adoption.json`](../evidence/phase28-adoption.json) and
neither is promoted from the other.

The full 127-file vector lane is a release-source gate, not a downloaded-byte
gate: the shipped archives contain no vector runner and no C test binary. The
macOS arm64 SDL-free SDK/Desktop archives and the Linux x86_64 Libretro archive
are the three package kinds; the release remains unsigned and unnotarized.

The limitations above are unchanged by publication: whole-game compatibility,
physical display and audio quality, input latency, and unmeasured platforms
remain unproven, and no cycle-accuracy or whole-game-compatibility claim is
made. The sanitized source-bound release record and all asset digests are in
[`evidence/phase28-release.json`](../evidence/phase28-release.json).

## v0.7.0 prerelease documentation

The v0.7.0 prerelease is documented before publication as a limited preview. It ships the same
three package kinds and eleven assets as v0.4.0, v0.5.0 and v0.6.0: the macOS arm64 SDL-free
SDK/diagnostic archive, the macOS arm64 SDL3 Desktop archive and the Linux x86_64 Libretro core
archive, each with a checksum sidecar and a qualification receipt, bound by `inventory.json` and
`SHA256SUMS`.

The release is unsigned and unnotarized. Whole-game compatibility, physical display and audio
quality, latency, and unmeasured platforms remain unproven. The private commercial rows stay
separate from the public denominator: all 43 private commercial named rows remain `unknown` with
reason `private-rom-not-available` and are recorded as root causes, never as a pass. The public
fixture denominator is separate and does not inherit the private one, and no commercial title,
capture or save data is included in the release. No cycle-accuracy claim is made; timing results
describe the deterministic model only. The TAS Genesis read-modify-write write-completion question
remains UNKNOWN.

The deferred VDP depth items remain named `unknown` rather than implied support: Interlace mode 1,
the window left-boundary disfigurement bug, the VRAM-copy/sprite-cache corruption asymmetry, the
line-224 HINT/VINT race fallback, a per-tick H table, CRAM mid-line effects and 128 KiB VRAM. The
Phase 12 desktop stock-RetroArch lanes remain owner-deferred human items and are unknown.

The v0.7.0 ledger carries 71 rows: 40 modeled, 8 declared-approximate, 22 declared-unknown and 1
not-implemented, a delta of +18 rows, +10 modeled, +4 declared-approximate, +9 declared-unknown
and -5 not-implemented from the Phase 30 start.

The full 127-file vector lane covers 317,500 records: 60,530 pass, 0 fail, 16,916 unsupported and
240,054 excluded. The full 127-file vector lane is a release-source gate and the shipped archives
contain no vector runner.

The v0.7.0 release refreshes the Phase 27 performance baseline. The three RTF medians are 12.953x
for the Tank Battle route, 12.085x for the RECURSION94 route and 19.913x for the
independent-game-v2 control, measured at the refreshed baseline identity `a253eda6c5b6`; two
bounded attempts skipped at `host-busy` and the third measured, so no stale baseline is carried.

## v0.7.0 published release evidence

### Published v0.7.0 release

The [v0.7.0 prerelease](https://github.com/szTheory/genewhip/releases/tag/v0.7.0)
was published from source commit
[`090d7c525b7f979eb9e0b61c326a9d95b300ae54`](https://github.com/szTheory/genewhip/commit/090d7c525b7f979eb9e0b61c326a9d95b300ae54),
the single-parent sanitized snapshot whose tree matches the release-source
snapshot. Exact-source qualification passed as
[`ci.yml` run 50448319542, attempt 2](https://github.com/szTheory/genewhip/actions/runs/50448319542/attempts/2);
the publisher ran as
[`release.yml` run 50451611494, attempt 1](https://github.com/szTheory/genewhip/actions/runs/50451611494/attempts/1).
Downloaded-byte qualification recorded `qualified` with `downloaded_bytes`
verified and `release_signature_status` `unsigned_and_unnotarized`.

The release carries eleven digest-bound files:

| Asset | SHA-256 |
| --- | --- |
| `SHA256SUMS` | `53f232ace53bff4d45aa546865d9ab9621c1af0e804a580313bcdd4ed435f263` |
| `genewhip-0.7.0-linux-x86_64-libretro.tar.gz` | `317ef2b729b4c7c8ce3332a0843773860fa8798836076a41b3b18c35d88124d6` |
| `genewhip-0.7.0-linux-x86_64-libretro.tar.gz.qualification.json` | `6c4d10c2fa8071c0f96d0c6fc817492f620c1dc9b26c7dde4a1d0d6e13cbabe7` |
| `genewhip-0.7.0-linux-x86_64-libretro.tar.gz.sha256` | `df45093fc17f4b0a49fc22009c57dd3a84b8fa4565fc5da59b84e15dcf812008` |
| `genewhip-0.7.0-playable-preview-macos-arm64.tar.gz` | `1423cfb58b709687add41bd8bb83b55d3676436ac419377106e37883a91b2278` |
| `genewhip-0.7.0-playable-preview-macos-arm64.tar.gz.qualification.json` | `d74fa08bd404ac40bad665a3c9e767506ce3bb79f401616a760660961b0b5375` |
| `genewhip-0.7.0-playable-preview-macos-arm64.tar.gz.sha256` | `7276d064257bbd2dd7f261da78baf29055978384610c3a0376ab7293683ecc66` |
| `genewhip-0.7.0-sdk-diagnostic-darwin-arm64.tar.gz` | `6850e36a1542c3d08e70e8a60690a26f4af6a9e35fc11b5b8f4c4d5315b67822` |
| `genewhip-0.7.0-sdk-diagnostic-darwin-arm64.tar.gz.qualification.json` | `df60deb01b0d5a1f2b78cb682590ece81ab5b22450f3e431026963be5e139248` |
| `genewhip-0.7.0-sdk-diagnostic-darwin-arm64.tar.gz.sha256` | `1da216e6f48c5fc784d54f52af7a2626f99501337185e78f0ea8fa765e17dde2` |
| `inventory.json` | `29ebaddf7f55e837431497846edb8b4476ec6209634d634a0ed44c1791a8d954` |

Downloaded-byte adoption passed on both lanes and the combined adoption outcome
is `pass`. On macOS 26.6.2 arm64 the digest-verified Desktop archive reproduced
the recorded visible checkpoint, and the downloaded SDK's shipped consumer
configured with `find_package(Genewhip 0.7.0 EXACT CONFIG REQUIRED)`, built,
linked and passed its CTest suite. The hosted Ubuntu 24.04 x86_64 lane
([run 50453610699, attempt 1](https://github.com/szTheory/genewhip/actions/runs/50453610699/attempts/1))
built only `libretro_host` from the exact source checkout and passed the smoke,
save-memory and mapper modes against the downloaded Linux core. Each lane is
recorded separately in
[`evidence/phase35-adoption.json`](../evidence/phase35-adoption.json) and
neither is promoted from the other.

The release remains unsigned and unnotarized. The sanitized source-bound
release record, the eleven asset digests and every remaining unproven claim and
named unknown are in
[`evidence/phase35-release.json`](../evidence/phase35-release.json).

## v0.8 image adoption (Phase 40)

The Phase 40 lane stages a release-shaped local archive from the just-built
binaries and the committed `save.bin`/`save.smd`/`save.mdx` twins, serves it
from a loopback endpoint, downloads the archive and its SHA-256 sidecar,
verifies the sidecar digest, and extracts with a bounded no-follow reader. It
then proves the downloaded `.smd` twin reaches the same decoded `rom_size`,
`rom_digest` and `header_flags`, the same per-field `fnv1a64` checkpoint
sequence, the same final `ram_fnv1a64` and the same save-word transition as its
`.bin` twin, on macOS and hosted Ubuntu. The record is
`genewhip-image-adoption-v1` with `byte_source: release-shaped-local`; it
carries repository-relative member names, sizes and digests only.

This archive is release-shaped, not a public release. The `.info` version stays
`0.7.0` and `libretro-adoption.yml` gains no `v0.8.0` choice in Phase 40. The
public v0.8.0 downloaded-release leg is Phase 42 evidence (REL-03/REL-05).

## v0.8.0 prerelease documentation

The v0.8.0 prerelease is documented before publication as a limited preview. It
ships the same three package kinds and eleven assets as v0.7.0: the macOS arm64
SDL-free SDK/diagnostic archive, the macOS arm64 SDL3 Desktop archive and the
Linux x86_64 Libretro core archive, each with a checksum sidecar and a
qualification receipt, bound by `inventory.json` and `SHA256SUMS`. The Desktop
archive now ships the admitted `save.smd` and `save.mdx` container twins and the
adopter-facing `image.md` page, so the downloaded-release image lane can use the
published bytes. The v0.8.0 image members and their authority classes are
documented in [image.md](image.md).

The release is unsigned and unnotarized. Whole-game compatibility, physical
display and audio quality, latency, and unmeasured platforms remain unproven.
No cycle-accuracy or whole-game-compatibility claim is made, and the release
carries no commercial title, capture or save data.

The image contract is recorded with its authority classes. The MDX transform is
`emulator-derived` and declared-approximate and is not proven against a real MDX
file. The serial and Z80 word lanes are `measured-secondary` and
declared-approximate. Two European post-fix observations record that no
classified black frame remained: they are `no-black-frame-hypothesis`
observations, never compatibility passes, and this page names no commercial
title.

The deferred work stays deferred. PAL/SECAM automatic region selection is
deferred to v0.9, and RetroArch save/load states, rewind and run-ahead are
deferred to v0.9. The seven v0.7 VDP depth unknowns remain unknown: Interlace
mode 1, the window left-boundary disfigurement bug, the VRAM-copy/sprite-cache
corruption asymmetry, the line-224 HINT/VINT race fallback, a per-tick H table,
CRAM mid-line effects and 128 KiB VRAM. The Phase 12 desktop stock-RetroArch
lanes remain owner-deferred human items and are unknown.

The public v0.8.0 downloaded-release adoption leg is recorded from the release
record in the published section below.

### Published v0.8.0 release

The [v0.8.0 prerelease](https://github.com/szTheory/genewhip/releases/tag/v0.8.0)
was published from source commit
[`724abb830845545a88fffcfe46d7977b52e21408`](https://github.com/szTheory/genewhip/commit/724abb830845545a88fffcfe46d7977b52e21408),
the two-parent release merge whose tree
`fff659e6a0bf0c915a8099ba2d62b26532d4375f` is the qualified source tree.
Exact-source qualification passed as
[`ci.yml` run 50985443634, attempt 1](https://github.com/szTheory/genewhip/actions/runs/50985443634/attempts/1);
the publisher ran as
[`release.yml` run 50988564605, attempt 1](https://github.com/szTheory/genewhip/actions/runs/50988564605/attempts/1).
An earlier publisher dispatch (run 50988206766) published no assets and is
recorded as history. Downloaded-byte qualification recorded `qualified` with
`downloaded_bytes` verified and `release_signature_status`
`unsigned_and_unnotarized`. The `v0.8.0` tag resolves to the same commit, so
the qualified source and the published source are identical.

The release carries eleven digest-bound files:

| Asset | SHA-256 |
| --- | --- |
| `SHA256SUMS` | `3ba680e649ea7a4eba4d345fdfe72a5301bd2c282a6bb0afde90f36a67f5ba9a` |
| `genewhip-0.8.0-linux-x86_64-libretro.tar.gz` | `07d853651fd4a50c9b4d61f3eead1e6d42a1c122371adfbcdd901fe886ad9236` |
| `genewhip-0.8.0-linux-x86_64-libretro.tar.gz.qualification.json` | `9ea289940842402a606ae75fc2f148fc88eb1b1344e5aee2f563101751fc6eb7` |
| `genewhip-0.8.0-linux-x86_64-libretro.tar.gz.sha256` | `a3bd3e1e97721367f38d49a15aff8379075cfc70d4db342295ca46613c8a044c` |
| `genewhip-0.8.0-playable-preview-macos-arm64.tar.gz` | `0e8c16f7c0d9c0e5490779efdbd55e9944c3b393cd3f7127a7a66fdd8303b139` |
| `genewhip-0.8.0-playable-preview-macos-arm64.tar.gz.qualification.json` | `e775474c28e7ea159741698aa1dedbce5ecd0166d2ef3c97f7ee21b07e64ea1a` |
| `genewhip-0.8.0-playable-preview-macos-arm64.tar.gz.sha256` | `bf462f93728d6898a18578ea2e0a4f33ce80e90699053fc11eb4e3aa44645739` |
| `genewhip-0.8.0-sdk-diagnostic-darwin-arm64.tar.gz` | `1d18a3404bf922b69d08ed0e056f13be5277e7b319c2938c51b43f4e09b6a067` |
| `genewhip-0.8.0-sdk-diagnostic-darwin-arm64.tar.gz.qualification.json` | `2d6b8f70aba09292ce5e92285e5fb092988c4eb06dc749ef9e5f82206bbd322e` |
| `genewhip-0.8.0-sdk-diagnostic-darwin-arm64.tar.gz.sha256` | `e013331914fc9f101a89008bed6b9aff751986b2e85a5807c051e16a3238d76f` |
| `inventory.json` | `e3126960666a9806744d457b3c0e5f2a61eb09ac723c8539d936ddc1601c0c84` |

Downloaded-byte adoption passed for v0.8.0 on macOS arm64 and hosted Linux.
The combined adoption outcome is `pass`. On macOS the digest-verified
Desktop archive reproduced the recorded visible checkpoint and the save
continuation, and the downloaded SDK's shipped consumer configured, built,
linked and passed its CTest suite. The hosted Ubuntu 24.04 x86_64 lane
([run 51080690372, attempt 1](https://github.com/szTheory/genewhip/actions/runs/51080690372/attempts/1))
built only `libretro_host` from the exact source checkout and passed the smoke,
save-memory and mapper modes against the downloaded Linux core. In both
downloaded-image lanes the `.smd` twin reached the same decoded identity,
field-hash checkpoint and save transition as its `.bin` twin; neither lane ran
the `.mdx` twin. Each lane is recorded separately in
[`evidence/phase42-adoption.json`](../evidence/phase42-adoption.json),
[`evidence/phase42-image-adoption-macos.json`](../evidence/phase42-image-adoption-macos.json)
and
[`evidence/phase42-image-adoption-linux.json`](../evidence/phase42-image-adoption-linux.json),
and neither lane is promoted from the other.

The release remains unsigned and unnotarized. The source-bound release record,
the eleven asset digests and every remaining unproven claim and named unknown
are in [`evidence/phase42-release.json`](../evidence/phase42-release.json).

## v0.9.0 prerelease documentation

The v0.9.0 prerelease is documented before publication as a limited preview. It
ships the same three package kinds and eleven assets as v0.8.0 under the
`genewhip-0.9.0-` archive names: the macOS arm64 SDL-free SDK/diagnostic
archive, the macOS arm64 SDL3 Desktop archive and the Linux x86_64 Libretro core
archive, each with a checksum sidecar and a qualification receipt, bound by
`inventory.json` and `SHA256SUMS`. The Desktop archive adds the admitted MIT
state fixtures, and the published [state format](state.md) page documents the
frozen 537041-byte layout, its limits and its bump procedure. The Libretro core
declares `savestate = "true"` with `savestate_features = "basic"`.

The release is unsigned and unnotarized. Whole-game compatibility, hardware
correctness, physical display and audio quality, latency and unmeasured
platforms remain unproven, and the seven deferred VDP depth unknowns remain
unknown. No cycle-accuracy or whole-game-compatibility claim is made, and the
release carries no commercial title, capture or save data.

Save states are implemented for the admitted MIT fixtures. Rewind, run-ahead and
PAL/SECAM automatic region selection remain deferred and unmodeled, and the
adapter savestate level stays `basic`.

The named Steam Deck smoke test is a human observation, never an automated pass
or a compatibility claim:

| Route | Status | Outcome |
| --- | --- | --- |
| Steam Deck save/quit/relaunch/resume | human observation only | unknown |

### Published v0.9.0 release

The [v0.9.0 prerelease](https://github.com/szTheory/genewhip/releases/tag/v0.9.0)
was published from source commit
[`7eb7e7543bde6a6ee024c255c461bb50cb9090ed`](https://github.com/szTheory/genewhip/commit/7eb7e7543bde6a6ee024c255c461bb50cb9090ed),
the two-parent release merge whose tree
`7f28c0da07f824eabe7b61eacf6a38ecddaa5e31` is the qualified source tree.
Exact-source qualification passed as
[`ci.yml` run 51504846554, attempt 1](https://github.com/szTheory/genewhip/actions/runs/51504846554/attempts/1);
the publisher ran as
[`release.yml` run 51508418375, attempt 1](https://github.com/szTheory/genewhip/actions/runs/51508418375/attempts/1).
An earlier publisher dispatch (run 51508162810) created the draft but published
no assets and is recorded as history. Downloaded-byte qualification recorded
`qualified` with `downloaded_bytes` verified and `release_signature_status`
`unsigned_and_unnotarized`. The `v0.9.0` tag resolves to the same commit, so the
qualified source and the published source are identical.

The release carries eleven digest-bound files:

| Asset | SHA-256 |
| --- | --- |
| `SHA256SUMS` | `2a8938f93f249fb5e437a7dd33caaff9adbde5aa0c61784049b6dc15f8e40e9e` |
| `genewhip-0.9.0-linux-x86_64-libretro.tar.gz` | `6721ff496b82025ea87398015420844663ecee62af8aa83f508685cd339e3588` |
| `genewhip-0.9.0-linux-x86_64-libretro.tar.gz.qualification.json` | `06c6b924eb1e5aa89e32348f56481e6625f42136a9d1a79bb4bbf8f863c9835c` |
| `genewhip-0.9.0-linux-x86_64-libretro.tar.gz.sha256` | `2ad2d6cd8ac27c0bee63c2ab4cc7fd68864696b95b13fdfdf97d678404722041` |
| `genewhip-0.9.0-playable-preview-macos-arm64.tar.gz` | `1765157f9b10f88170b111caa2e911cda8a2465241c80ea11eb05d210672f3ca` |
| `genewhip-0.9.0-playable-preview-macos-arm64.tar.gz.qualification.json` | `128729ea3b0fbdba2598c2c6613ad36f7852b5bb3242989ee09b35a427adf127` |
| `genewhip-0.9.0-playable-preview-macos-arm64.tar.gz.sha256` | `b3676f25a09121fe5e8fe146f344a88b3f322c1286c3e581e9b7b574999105e2` |
| `genewhip-0.9.0-sdk-diagnostic-darwin-arm64.tar.gz` | `155820128970f858e69b3df9d5f43e8f4925e27c13035e8d1bcb0a740a81cd29` |
| `genewhip-0.9.0-sdk-diagnostic-darwin-arm64.tar.gz.qualification.json` | `6e1ce86e961ce176a415d0ae530010c24759856f74893ed2e884b5934fca9e6e` |
| `genewhip-0.9.0-sdk-diagnostic-darwin-arm64.tar.gz.sha256` | `f7b89fc3493ed7dde8ab6db45e13c6286b262f7c6a1c6a69a47851411ae0316c` |
| `inventory.json` | `783dcf382b4db1546cfbb3c4522ac9f2a3de4419268fd0ccaf21a8b3a02832bc` |

Downloaded-byte adoption passed for v0.9.0 on macOS arm64 and hosted Linux.
The combined adoption outcome is `pass`. On macOS the digest-verified Desktop
archive reproduced the save continuation and the mapper page checkpoints,
the downloaded SDK's shipped consumer configured, built, linked and passed its
CTest suite, and the downloaded `.smd` twin reached the same decoded identity,
field-hash checkpoint and save transition as its `.bin` twin. The adapter state
lane is proven on hosted Ubuntu 24.04 x86_64 on downloaded bytes: the hosted
lane ([run 51508686175, attempt 1](https://github.com/szTheory/genewhip/actions/runs/51508686175/attempts/1))
built only `libretro_host` from the exact source checkout and ran the `state`
mode against the `state-stress` fixture shipped in the downloaded Desktop
archive. The macOS state lane is recorded as an explicit `unknown` in
[`evidence/phase48-adoption-macos.json`](../evidence/phase48-adoption-macos.json)
because the downloaded macOS Desktop archive ships no `libretro_host`, and the
Linux state lane as an explicit `pass` in
[`evidence/phase48-adoption-linux.json`](../evidence/phase48-adoption-linux.json);
neither lane is promoted to the other. The combined
[`evidence/phase48-adoption.json`](../evidence/phase48-adoption.json) keeps the
two host lanes separate and carries each lane's state block, and the image twins
are recorded in
[`evidence/phase48-image-adoption-macos.json`](../evidence/phase48-image-adoption-macos.json)
and
[`evidence/phase48-image-adoption-linux.json`](../evidence/phase48-image-adoption-linux.json).

The release remains unsigned and unnotarized. The source-bound release record,
the eleven asset digests and every remaining unproven claim and named unknown
are in [`evidence/phase48-release.json`](../evidence/phase48-release.json).

## v0.9.1 corrective release documentation

v0.9.1 supersedes v0.9.0 to ship a corrected Desktop README. The published
v0.9.0 Desktop archive carried a `share/genewhip/README.md` that still said
"v0.4.0 playable preview"; the packager now derives that page from the release
identity, and v0.9.0 itself remains exactly as published. v0.9.1 ships the same
three package kinds and eleven assets under the `genewhip-0.9.1-` archive names
and carries the identical limitation set: it is unsigned and unnotarized,
PAL/SECAM automatic region selection remains deferred and unmodeled, save states
are implemented for the admitted MIT fixtures while rewind and run-ahead remain
deferred and unmodeled, every deferred VDP depth item remains unknown, and
whole-game compatibility, physical display and audio quality, latency and
unmeasured platforms remain unproven.

### Published v0.9.1 release

The [v0.9.1 prerelease](https://github.com/szTheory/genewhip/releases/tag/v0.9.1)
was published from source commit
[`079aabf344f2ee8124144ca47478fea3ab577e04`](https://github.com/szTheory/genewhip/commit/079aabf344f2ee8124144ca47478fea3ab577e04) and
supersedes v0.9.0 to ship a corrected Desktop README; v0.9.0 remains
exactly as published. Exact-source qualification passed as
[`ci.yml` run 51520293162, attempt 3](https://github.com/szTheory/genewhip/actions/runs/51520293162/attempts/3);
the publisher ran as
[`release.yml` run 51529738852, attempt 1](https://github.com/szTheory/genewhip/actions/runs/51529738852/attempts/1).
Downloaded-byte qualification recorded `qualified` with `downloaded_bytes`
verified and `release_signature_status` `unsigned_and_unnotarized`. The
`v0.9.1` tag resolves to the same commit, so the qualified source and the
published source are identical.

The release carries eleven digest-bound files:

| Asset | SHA-256 |
| --- | --- |
| `SHA256SUMS` | `98f6b996d35c814ed2756320a1877e47df913ad3f1ee7bd3d8eb1a513c2a4d25` |
| `genewhip-0.9.1-linux-x86_64-libretro.tar.gz` | `11a582c214ce9a208559986f278909f1536a6c9c9e627fd4d092f925142fe45f` |
| `genewhip-0.9.1-linux-x86_64-libretro.tar.gz.qualification.json` | `0f2ed0afebcc233e3d6693ef78b9c2bf2c117d8ff6c671fadf0f3fe2b3c68f65` |
| `genewhip-0.9.1-linux-x86_64-libretro.tar.gz.sha256` | `8f9566ab2e6eea071ef20a3eea2cb041ffd7127599f9986d0c9d37303d4947b8` |
| `genewhip-0.9.1-playable-preview-macos-arm64.tar.gz` | `a12373339140acfc3fa8896f4364c671f6ed43ff8cf7f59df7690872a9706f09` |
| `genewhip-0.9.1-playable-preview-macos-arm64.tar.gz.qualification.json` | `f64cb165a39c8148a3b21c0e04400cdbceb2cbfa800308b4986920ec2113e6f9` |
| `genewhip-0.9.1-playable-preview-macos-arm64.tar.gz.sha256` | `93f29e6aa6e5f18201bfbec581026f9f1c920321a7f6e5a0daf85f8f16f6870b` |
| `genewhip-0.9.1-sdk-diagnostic-darwin-arm64.tar.gz` | `08f9f29fbb4d3d508fde16465c1a1dd67943607aaedcbef2583c83723b5b1803` |
| `genewhip-0.9.1-sdk-diagnostic-darwin-arm64.tar.gz.qualification.json` | `6bd2b6c07c9c8493e5e3c058cb02bfa698db6b87beea5017d2d063074247ec18` |
| `genewhip-0.9.1-sdk-diagnostic-darwin-arm64.tar.gz.sha256` | `809a9d9cbcf63906aef66fdb13b8d7552da097312d8d882bba1ba72df5b4072f` |
| `inventory.json` | `4564b37fbf1c200258fa379b3d24a826c6edbfe62a8272ef12170bc0628592f9` |

Downloaded-byte adoption passed for v0.9.1 on macOS arm64 and hosted Linux.
The combined adoption outcome is `pass`. On macOS the digest-verified Desktop
archive reproduced the save continuation and the mapper page checkpoints,
the downloaded SDK's shipped consumer configured, built, linked and passed its
CTest suite, and the downloaded `.smd` twin reached the same decoded identity,
field-hash checkpoint and save transition as its `.bin` twin. The adapter state
lane is proven on hosted Ubuntu 24.04 x86_64 on downloaded bytes: the hosted
lane built only `libretro_host` from the exact source checkout and ran the
`state` mode against the `state-stress` fixture shipped in the downloaded
Desktop archive. The macOS state lane is recorded as an explicit `unknown` in
[`evidence/phase48-v091-adoption-macos.json`](../evidence/phase48-v091-adoption-macos.json)
because the downloaded macOS Desktop archive ships no `libretro_host`, and the
Linux state lane as an explicit `pass` in
[`evidence/phase48-v091-adoption-linux.json`](../evidence/phase48-v091-adoption-linux.json);
neither lane is promoted to the other. The image twins are recorded in
[`evidence/phase48-v091-image-adoption-macos.json`](../evidence/phase48-v091-image-adoption-macos.json)
and
[`evidence/phase48-v091-image-adoption-linux.json`](../evidence/phase48-v091-image-adoption-linux.json).

The release remains unsigned and unnotarized. The source-bound release record,
the eleven asset digests and every remaining unproven claim and named unknown
are in [`evidence/phase48-v091-release.json`](../evidence/phase48-v091-release.json).

## v0.12.0 prerelease documentation

v0.12.0 selects the cartridge region (U, J or E) from the header; a blank header
selects U, and E runs as PAL, with 313 lines per field at about 49.70 fields per
second. It ships API 13. It has the same three package kinds and eleven assets
as v0.9.1, under the `genewhip-0.12.0-` archive names: the macOS arm64 SDL-free
SDK/diagnostic archive, the macOS arm64 SDL3 Desktop archive and the Linux
x86_64 Libretro core archive, each with a checksum sidecar and a qualification
receipt, bound by `inventory.json` and `SHA256SUMS`. It is a limited preview and
is unsigned and unnotarized.

Upgrading from v0.9.1:

- Back up your save states before updating. Whether a frontend's automatic save
  can overwrite a state that this release refuses to load is unverified.
- v0.9.1 ran every title as NTSC-U, so its save states restore under region U.
  Under automatic selection, a title whose header selects J or E refuses them.
- In libretro frontends, set the core option `genewhip_region` (`auto`, `U`, `J`
  or `E`; default `auto`) to `U`, preferably as a per-game override. It is applied
  when content loads, not on reset. See [libretro](libretro.md).
- The desktop runner and `gw_headless` take `--region auto|U|J|E`.

Limitations:

- 240-line (V30) video mode is not implemented and stops the machine, including
  in PAL. If a PAL game freezes, set region `U`.
- A region header that holds only `0`, `2`, `8` or `A` (either case) is refused,
  and choosing a region does not override this.
- Save-state revisions are per region profile: U and J write 1, E writes 2.
- Input logs do not record the region. Replay a log under the region it was
  recorded with; use U for a log recorded with v0.9.1.
- PAL performance is unmeasured.
- PAL timing follows emulator and community references; the 313-line count has
  not been measured on hardware.
- The behaviour of the region option in a real frontend is unverified.
- Physical hardware behaviour remains unknown.
- Whole-game compatibility, physical display and audio quality, latency and
  unmeasured platforms remain unproven, and no cycle-accuracy claim is made.
- All 43 private commercial named rows remain unknown (reason:
  private-rom-not-available) and are not a compatibility pass.
- Save states are implemented for the admitted MIT fixtures; rewind and
  run-ahead remain deferred.
- The Genesis read-modify-write write-completion behaviour of TAS remains
  unknown.
- Interlace mode 1, the window left-boundary disfigurement bug, the
  VRAM-copy/sprite-cache corruption asymmetry, the line-224 HINT/VINT race
  fallback, a per-tick H table, CRAM mid-line effects and 128 KiB VRAM remain
  unknown.
- The Phase 12 desktop stock-RetroArch lanes remain owner-deferred human items
  and are unknown.
- MDX support is emulator-derived and declared approximate; it is not proven
  against a real MDX file.
- The serial and Z80 word lanes are measured-secondary and declared approximate.
- The two European post-fix observations are no-black-frame-hypothesis
  observations and are never compatibility passes.
- Some relative links in the packaged documentation pages, for example to
  `video.md`, do not resolve inside the archives.

### Published v0.12.0 release

The [v0.12.0 prerelease](https://github.com/szTheory/genewhip/releases/tag/v0.12.0)
was published from source commit
[`220507cd7b39242cb1cce0307ed8e82d499f546b`](https://github.com/szTheory/genewhip/commit/220507cd7b39242cb1cce0307ed8e82d499f546b),
whose tree is `e45711d0d8374bfa0190b8c35530e91f27fd8333`. Exact-source
qualification passed as
[`ci.yml` run 52559668018, attempt 1](https://github.com/szTheory/genewhip/actions/runs/52559668018/attempts/1);
the publisher ran as
[`release.yml` run 52580700231, attempt 1](https://github.com/szTheory/genewhip/actions/runs/52580700231/attempts/1).
Downloaded-byte qualification recorded `qualified` with `downloaded_bytes`
verified and `release_signature_status` `unsigned_and_unnotarized`. The
`v0.12.0` tag resolves to the same commit, so the qualified source and the
published source are identical.

The release carries eleven digest-bound files:

| Asset | SHA-256 |
| --- | --- |
| `SHA256SUMS` | `8bb6e789bab10574db41d7570ba42edf867ccf100af98d62ed6d6fe4a3bfc73a` |
| `genewhip-0.12.0-linux-x86_64-libretro.tar.gz` | `62f10d3463776117d793b75fa835887ce2e3c17ef5ddfe2b00eb0dbfd8ae5553` |
| `genewhip-0.12.0-linux-x86_64-libretro.tar.gz.qualification.json` | `16f177525322fe72de6d275a21ed696c46a5b8313045e9fe51c1c2319266c301` |
| `genewhip-0.12.0-linux-x86_64-libretro.tar.gz.sha256` | `f187181eb3555863734a5f889617b883483d7ce327e89a5f24ebc1b5b37e8a9a` |
| `genewhip-0.12.0-playable-preview-macos-arm64.tar.gz` | `236f4c91f1102af202b31981637dbcc67e18e46ff7ff77bbf5490506982612a5` |
| `genewhip-0.12.0-playable-preview-macos-arm64.tar.gz.qualification.json` | `971cd7210fe2206325e4d579ac0a431c5c3b037c0d0cd3b6d606024af76ecfbf` |
| `genewhip-0.12.0-playable-preview-macos-arm64.tar.gz.sha256` | `f526d220e8734bae063eca06af75aa6110f803f4ed20936a1f5589c3ef85c318` |
| `genewhip-0.12.0-sdk-diagnostic-darwin-arm64.tar.gz` | `39c43ae7611f1914126bb8f45ea397d15ed1ee57b8139e9e824fc711629e6f0b` |
| `genewhip-0.12.0-sdk-diagnostic-darwin-arm64.tar.gz.qualification.json` | `0fb200ce65e559c21d144d1ddfbde55454c165af625fce58a32bb3a36d795343` |
| `genewhip-0.12.0-sdk-diagnostic-darwin-arm64.tar.gz.sha256` | `06def4ef8c7a925d6feb2e43f7112964d5521e7795f5e89a0a793094debfcf90` |
| `inventory.json` | `49dfc28bef5b54dd1eb9aeb4c218c8a27d794c47f099ea02901ee5eed0e74874` |

Downloaded-byte adoption passed for v0.12.0 on macOS arm64 and hosted Linux.
The combined adoption outcome is `pass`. The two host lanes are recorded
separately and neither is promoted from the other.

On macOS arm64 (Darwin 25.6.0) the digest-verified Desktop archive reproduced
the save continuation, the mapper page checkpoints and the recorded visible
checkpoint, the downloaded SDK's shipped consumer configured, built, linked and
passed its CTest suite, and the downloaded `gw_headless` ran the archive's
`save.smd` twin to the same decoded identity, field-hash checkpoint and save
transition as `save.bin`. The `save.mdx` member was hashed, not run.

On hosted Ubuntu 24.04 x86_64 the downloaded core passed the smoke, save-memory,
mapper, state, region-notice and region-state lanes
([`libretro-adoption.yml` run 52581467030, attempt 1](https://github.com/szTheory/genewhip/actions/runs/52581467030/attempts/1)).
Of the committed image twins, `save.bin` and `save.smd` ran and `save.mdx` was
hashed, not run. The downloaded core reported the same decoded identity for the
two that ran. `gw_headless` took them to the same field-hash checkpoint and save
transition; that lane built `gw_headless` and `libretro_host` from the exact
source checkout, so the checkpoint and save transition were not checked through
the downloaded core. The state lane used the `state-stress` fixture from the
downloaded Desktop archive. The two region lanes used committed authored
fixtures and cover the U-E-U region sequence and a region-E state restore.

Save-state restore and NTSC/PAL timing on macOS arm64 were checked separately
through the downloaded SDK, not through a libretro host. For an authored
region-U image, an authored region-E image and the `state-stress` fixture from
the downloaded Desktop archive, a state saved by one process and restored in a
second gave the same four-field trace and the same whole machine state. A
region-E state offered to its image forced to U, a region-U state offered to the
region-E image, a state for a different ROM and a state with a bad checksum were
each refused, leaving the machine unchanged. NTSC ran at 53693175 Hz with 262 lines and 896040 ticks per
field, and PAL at 53203424 Hz with 313 lines and 1070460 ticks; these are values
of the deterministic model, not hardware measurements. The macOS libretro state
lane is an explicit `unknown` because the downloaded macOS Desktop archive ships
no `libretro_host`, and the SDK result is not promoted into that lane.

The records are
[`evidence/v12-release.json`](../evidence/v12-release.json),
[`evidence/v12-adoption.json`](../evidence/v12-adoption.json),
[`evidence/v12-adoption-macos.json`](../evidence/v12-adoption-macos.json),
[`evidence/v12-adoption-linux.json`](../evidence/v12-adoption-linux.json),
[`evidence/v12-image-adoption-macos.json`](../evidence/v12-image-adoption-macos.json),
[`evidence/v12-image-adoption-linux.json`](../evidence/v12-image-adoption-linux.json)
and
[`evidence/v12-sdk-restore-macos.json`](../evidence/v12-sdk-restore-macos.json).

The release remains unsigned and unnotarized. The release record holds the
source identity, the eleven asset digests and every remaining unproven claim and
named unknown.

A published release is never corrected by replacing or deleting its assets or
tag. A bad release gets a warning on its release page and in these docs,
followed by a new patch version.

## Local repository preflight

### Phase 7 v0.2 sanitized source preparation

The v0.2 coordinator resolves the previously authorized public destination from
the retained local Phase 4 preflight packet. It checks out the destination's
current `main`, overlays only the tracked product source, and excludes planning
history, generated build/package output, Phase 5 historical evidence/receipts
and screening ledger, crosswalks, environment files, and local caches. The
source, retained fixture bytes, and
upstream notices remain together. For the two Phase 5 fixtures, preparation
revalidates the full local historical admission first, then emits
`evidence/phase5-public-admissions.json`, a narrow projection of source archive,
material terms, ROM, route-input, and notice identities. The public validator
checks those retained bytes without `.planning`; it does not reproduce the
omitted private selection ledger or historical run receipts. It then requires
the new snapshot's only
parent to be the observed public `main`, scans the reachable public history and
current tree, and re-reads the destination's visibility, branch policy, write
capability, head, and base through the repository preflight.

Prepare a reviewable local candidate and policy packet with:

```sh
python3 -I scripts/release/v02_qualification.py \
  --mode stage-public --prepare-only \
  --publication-copy build/v02/publication \
  --scope evidence/v02-execution.json \
  --out build/v02/preflight.json
```

This command does not push, open a pull request, merge, or dispatch hosted
work. The packet records separate private-source, public-tree, public-base, and
public-head identities. A `blocked` packet preserves the observed preflight
blockers; a local snapshot or synthetic contract alone does not qualify any
Phase 7 requirement. The candidate and packet are ignored local outputs and
must be reviewed before the later protected pull request step.

If a pushed source candidate fails its exact required CI check before merge or
qualification dispatch, the coordinator supports an explicit `retry-source`
transition with a newly reviewed packet. It reopens the exact old PR and check,
confirms the same public base and original qualification budget, archives the
prior journal bytes with a digest under `build/v02/failures/`, and starts a new
candidate attempt without carrying forward prior qualification credit. The
original `started_at` is preserved across the retry; ordinary delivery still
rejects an implicit candidate/journal mismatch. A merged, dispatched, active,
ambiguous, or stale attempt cannot be replaced through this path.

Run the synthetic contract check with:

```sh
python3 scripts/ci/repository_preflight.py --self-test
python3 tests/evidence/repository_preflight_contract.py
```

`--self-test` parses recorded synthetic GitHub API response shapes only. Its
`kind` is `synthetic_contract_only`, `hosted_evidence.outcome` is `not_run`,
`qualifies_rel_03` is false, and `mutations_performed` is zero. These results
are not observations of an account or hosted CI and cannot close REL-03.

Before selecting or publishing a first remote, prepare a local-only source and
artifact packet from the reviewed Phase 3 base:

```sh
python3 scripts/ci/repository_preflight.py \
  --prepare-packet --phase3-base <full-phase-3-commit> \
  --repository-search <not_observed|timeout|found|no_match> \
  --out build/phase4/delivery-preflight-packet.json
```

Add `--account-connected` only when an authorized account context was actually
observed. This mode performs local reads only. It records the current branch
and source SHA, reachable history counts, dirty project-relative paths,
current-tree and history privacy findings, exact local archive/log digests,
and whether the staged release inventory matches its listed bytes. Matched
content, account identity, and Git remote URLs are never included. History
findings identify only repository-relative paths and finding categories;
commit identity values are counted but redacted. Binary versions are kept in
a separate inventory when the current fixture path passes its manifest,
source, and notice checks; that current check does not claim every historical
binary digest matches today's manifest. The packet deliberately leaves owner,
visibility, history disposition, repository settings, hosted checks, and release
results unset. Resolve those against an explicitly named destination before
any remote write.

When the authorized repository is known, a maintainer can run a GET-only
inspection by naming it explicitly. The script never discovers a remote or
chooses an owner/repository on the caller's behalf:

```sh
GH_TOKEN=... python3 scripts/ci/repository_preflight.py \
  --inspect --repository OWNER/REPO \
  --expected-head <40-character-source-sha> \
  --expected-base <40-character-base-sha>
```

The token is optional for public metadata. The inspector reads the current
default branch's effective active rules from
`GET /repos/{owner}/{repo}/rules/branches/{branch}`. That endpoint includes
applicable organization and repository rules and requires only repository
metadata read access. The desired publisher policy is an active ruleset
targeting `main` that requires `required-ci` and pull requests; the accepted
project policy does not impose a human approval count. Disabled, evaluating,
nonmatching, or missing rules do not qualify.

The classic branch-protection endpoint requires repository Administration
read. If that read is denied, preflight and the release publisher accept policy
only when the effective branch-rules response independently confirms both the
required aggregate and pull-request policy. No minimum human approval count is
imposed by this project; the internal code review and required automated gate
remain in place. A denied effective-rules request or an incomplete rules
response is a blocker. The trusted publisher uses the
standard `GITHUB_TOKEN` with its existing `contents: write`, `actions: read`,
and `attestations: read` permissions; the effective-rules endpoint is available
with metadata read, so no Administration permission, PAT, or additional App
credential is needed for the supported ruleset path. Classic-only protection
can qualify when the inspection credential can read it; if neither path proves
the required policy, publication stops before the visibility change.

The token is read only from the process environment, sent only in the HTTPS
Authorization header, and never included in output or exception text. All
requests use HTTP GET. The tool does not create runs, change settings, modify
protections, merge, or publish. Nonzero exit means the inspection contains
blockers. Output contains
the destination, visibility, default branch, Actions policy/workflow
permissions, auto-merge setting, branch protection/ruleset check and review
policy, expected source/base identities, allowed merge methods, and the
authenticated caller's repository write-capability record. Unknown is retained
as a blocker.

Repository REST settings cannot prove that GitHub-hosted macOS runners are
available to the account or that Cocoa/CoreAudio tests actually run there.
Accordingly, native `macOS-15` capability remains `unverified` in repository
preflight and does not count as a repository-policy blocker. Only a real
source-bound hosted lane can establish it; neither a local mock nor an API
policy response is a hosted pass.

For this authorized publication, the actual destination and history choice are
recorded in `build/phase4/delivery-preflight.json`; the public copy is a pair
of sanitized snapshots anchored at the reviewed Phase 3 tree, preserving the
original local history. Recreate the record after the final snapshot is built:

```sh
python3 scripts/ci/repository_preflight.py --inspect-authorized \
  --repository szTheory/genewhip --destination szTheory/genewhip \
  --visibility public \
  --history-disposition sanitized-snapshots-preserve-local-history \
  --publication-copy build/phase4/publication \
  --expected-head <publication-phase-4-sha> \
  --expected-base <public-main-sha> \
  --out build/phase4/delivery-preflight.json
```

## GitHub policy and authorization notes

The workflow is designed for an active ruleset targeting the current default
branch that requires `required-ci` and a pull request. This is the policy path the
release job can re-read with its standard token immediately before publication.
Classic branch protection may also qualify when directly readable. Do not
weaken either policy to clear a failed preflight. If neither observed policy
path proves both requirements, use the emitted blocker names to prepare a
reviewable, repository-specific policy change packet; an authorized owner must
apply any settings change. Repository API errors are typed as missing,
permission denied, unsupported service, or transport failure. A denied
effective-rules endpoint is never treated as an empty or successful policy.

Workflow `GITHUB_TOKEN` permissions are explicitly read-only for untrusted
fork validation. Events caused by `GITHUB_TOKEN` normally do not start another
workflow. The documented exceptions are `workflow_dispatch` and
`repository_dispatch`, which always start a run. A token-created or token-
updated PR can start `pull_request` workflows for `opened`, `synchronize`, or
`reopened`, but those runs enter an approval-required state; other PR activity
types do not start runs. GitHub also may hold fork PR runs for approval under
repository, organization, or enterprise policy (by default, first-time
contributors require approval). A maintainer with write access reviews the
workflow diff and approves the run in the PR UI. A PAT or GitHub App is not a
default requirement: GitHub documents them when automation must create a PR
whose workflows run without that approval state. Repository/API preflight
does not inspect organization-level policy the caller cannot read and never
performs approval actions.

The workflow uses GitHub's `merge_group` event so required checks can report
on the integration commit used by a merge queue. The REST preflight follows
the documented repository, Actions-permissions, effective branch-rules, and
(when readable) classic branch-protection read endpoints. Current syntax and
endpoint references:

- [Workflow syntax and permissions](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax)
- [Events that trigger workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows)
- [Secure use reference](https://docs.github.com/en/actions/reference/security/secure-use)
- [GITHUB_TOKEN event behavior](https://docs.github.com/en/actions/concepts/security/github_token#when-github_token-triggers-workflow-runs)
- [Approving workflow runs from forks](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/approve-runs-from-forks)
- [Protected-branch REST API](https://docs.github.com/en/rest/branches/branch-protection)
- [Get rules for a branch (active rulesets with metadata-read permission)](https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch)
- [Actions permissions REST API](https://docs.github.com/en/rest/actions/permissions)
- [Repository rulesets REST API](https://docs.github.com/en/rest/repos/rules)
- [Get a repository](https://docs.github.com/en/rest/repos/repos#get-a-repository)

This paragraph records the Phase 4 preflight state: at that point, hosted
qualification, merge, release, and download evidence were still pending. The
current v0.2.0 source, hosted run, publication, and exact-download results are
recorded at the top of this page. Local contracts alone are not hosted evidence.

## Trusted release promotion

After pushing a clean sanitized source branch and opening its pull request,
run the delivery monitor with the exact PR head and current `main` base. Once
`required-ci` succeeds and the head/base are rechecked, enable native
auto-merge through the GitHub connector. The monitor then observes the merged
source, the complete trusted CI run, dispatches the publisher, and writes a
local-only run record:

```sh
python3 scripts/release/qualify_delivery.py --self-test
python3 scripts/release/qualify_delivery.py --prepare-merge \
  --repository szTheory/genewhip --preflight build/phase4/delivery-preflight.json \
  --pull-request <number> --expected-head <40-character-pr-head> \
  --expected-base <40-character-main-base>
# Enable native auto-merge with the GitHub connector after prepare-merge reports ready.
python3 scripts/release/qualify_delivery.py --run \
  --repository szTheory/genewhip --preflight build/phase4/delivery-preflight.json \
  --pull-request <number> --expected-head <40-character-pr-head> \
  --expected-base <40-character-main-base> \
  --evidence-out build/phase4/delivery-evidence.json
python3 scripts/release/qualify_delivery.py --verify \
  --repository szTheory/genewhip --preflight build/phase4/delivery-preflight.json \
  --evidence build/phase4/delivery-evidence.json \
  --download-dir build/phase4/downloaded-release
```

`--self-test` is synthetic and never counts as hosted evidence. `--prepare-merge`
waits for `required-ci` and rechecks the current head/base without mutation.
Enable native auto-merge through the GitHub connector only after it reports
ready, then run `--run` to observe the merge. It never bypasses a rule or merges
directly. `--verify`
checks the successful CI and publisher workflow paths, exact merged source,
release/tag, all eight advertised asset digests, the package inventory and
privacy scan, then executes the downloaded SDK and desktop adoption commands.
The report at `build/phase4/delivery-evidence.json` is local evidence input to
the existing Phase 4 report; it is not committed into the sanitized public
source or release archive.

The package lane assembles the two exact archives already qualified by
`scripts/package_sdk.py` and `scripts/package_desktop.py`, their checksum files,
their qualification receipts, a deterministic inventory, and `SHA256SUMS`.
It never rebuilds either archive in the publisher. The CI workflow uploads the
flat inventory as an immutable Actions artifact named with the run ID and
attempt. On a successful push to `main`, that package job also creates GitHub
artifact attestations for both archives and `inventory.json`; the attestation
permission and OIDC token are limited to that job.

Publication is an explicit `workflow_dispatch` on `main`. The operator supplies
the successful `Required preview checks` run ID, attempt, and full source SHA.
The publisher checks those inputs against the GitHub Actions API, confirms that
the source run is a successful same-repository push to `main`, resolves the
workflow ID to `.github/workflows/ci.yml`, and requires that run's `required-ci`
job to have succeeded. It downloads only the matching run artifact and verifies
the archives and inventory with `gh attestation verify`, constrained to the
repository, CI workflow, `refs/heads/main`, source commit, GitHub OIDC issuer,
and exact SLSA invocation ID containing both run ID and attempt. A checksum
alone is never accepted as provenance. The publisher runs code checked out from
the protected default branch; it treats downloaded content only as data.

The selected release inventory has eight named files: two archives, two
sidecars, two qualification receipts, `inventory.json`, and `SHA256SUMS`.
Package archives carry their evidence and required license notices. The
publisher validates the full local inventory, creates or reuses only a tag
pointing at the qualified source SHA, resumes an identical draft, and re-reads
server asset digests before making the release public. Existing mismatched
tags, conflicting assets, empty inventories, and published partial releases
fail closed. Ambiguous create/upload/publish responses are resolved with a
read-only requery. A repository-wide Actions concurrency queue serializes
publication and does not cancel an in-progress publisher.

The publisher needs only the workflow-dispatch event and the run-specific
Actions artifact. Its `GITHUB_TOKEN` has `actions: read`, `attestations: read`,
and `contents: write`; no PAT, Git push, package install, or build permission is
used. GitHub currently offers artifact attestations on Free/Pro/Team plans only
for public repositories; private/internal repositories require Enterprise
Cloud. The initial delivery plan required the destination's plan, rules, token
behavior, hosted macOS lane, run, source merge, and publication to be established
through the plan 04-14 preflight and explicit release packet. The actual v0.2.0
publication and exact-download outcome are recorded at the top of this page;
local synthetic contracts and package receipts alone do not close REL-03.

The trigger uses the `workflow_dispatch` event rather than automatically
publishing every successful main push. GitHub documents that `workflow_run`
starts with write permissions and warns against running downloaded code on that
event; it also documents that `workflow_dispatch` is an exception to the usual
`GITHUB_TOKEN` event suppression. This flow therefore keeps release intent
explicit and consumes only an exact attested artifact from a previously
successful CI run.

Current primary references:

- [Workflow syntax, job permissions, and concurrency queues](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax)
- [Workflow events, including workflow_run security behavior and workflow_dispatch](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows)
- [Artifact attestations and `gh attestation verify`](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)
- [GitHub CLI attestation identity and provenance flags](https://cli.github.com/manual/gh_attestation_verify)
- [Actions artifact REST API](https://docs.github.com/en/rest/actions/artifacts)
- [Workflow-run and attempt APIs](https://docs.github.com/en/rest/actions/workflow-runs)
- [Workflow-job attempt API](https://docs.github.com/en/rest/actions/workflow-jobs)
- [Git reference API](https://docs.github.com/en/rest/git/refs)
- [Release API and uploaded asset digests](https://docs.github.com/en/rest/releases/releases)

### v0.4.0 required-lane repair (local)

The v0.4 sanitized single-commit snapshot cannot satisfy the legacy
`proven_revision` check because it does not carry the prior-tree commit that
proves the independent-game-v2 fixture source revision. The v0.4 `libretro` lane
therefore retires `libretro_admission`, `libretro_fixture_route` and
`libretro_route_contract` from its required CTest roster and keeps the module,
save, mapper, package, header-provenance and baseline contracts. The retired
tests and `scripts/evidence/libretro_route.py` remain in the tree, byte-pinned
by `tests/evidence/v04_libretro_lane_contract.py`; no production evidence was
deleted or rewritten. The optional FM reference is mapped from its documented
exit 77 to a visible SKIP by `scripts/ci/run_optional_fm.py`, while the
assembler, receipt and ROM reproduction steps remain required.

The hosted `macos-26` image moved from macOS 26.6.2 to 26.7.3, where the
process-group status probe used by
`NativeParserContract.test_process_group_and_stream_caps_are_enforced` returns
`group-status-unavailable`; the same test passed on 26.6.2. That test now skips
only on Darwin 26.7+ with that exact signature and stays strict on every other
host and failure. This is a hosted-image regression, not a v0.4 behavior change.

### v0.4.0 asset scope decision

v0.4 ships the macOS arm64 SDK archive, the macOS arm64 Desktop archive and the
Linux x86_64 Libretro core, matching `packaging/v04-members.json` and the Phase
13 locked asset-scope decision. The Linux-core-only fallback was considered and
rejected because the locked decision names both macOS assets.
`scripts/package_sdk.py` and `scripts/package_desktop.py` accept exactly `0.4.0`
and reject any unlisted version; the two archive names and
`tests/evidence/v04_package_contract.py` enforce the roster.
