# Genewhip agent guide

Start with `.planning/STATE.md`, then the current phase in `.planning/ROADMAP.md`. The accepted scope is `.planning/PROJECT.md` and `.planning/REQUIREMENTS.md`. Read [.planning/context/OPERATING.md](.planning/context/OPERATING.md) for persistent workflow/delivery rules and [.planning/research/README.md](.planning/research/README.md) for focused research retrieval.

**Rolling roadmap and milestone selection:** At every new-milestone step, refresh [.planning/ROLLING-ROADMAP.md](.planning/ROLLING-ROADMAP.md) across near/mid/long horizons before selecting the next milestone. Never ask the user what to build next; present a ranked, evidence-backed suggestion with alternatives considered. Then fan out upstream scoping (research → requirements → roadmap) as far as possible without pre-empting phase planning or implementation.

**Phase and milestone progression.** An autonomous run (`$gsd-autonomous`) chains phases and, at milestone exit, the milestone lifecycle without stopping for approval between them. Each phase still ends with verification, code review and a green required gate before the next phase begins, and every phase boundary remains a review point for the user to interrupt at will. A standalone phase command (`$gsd-plan-phase`, `$gsd-execute-phase`) never starts the next phase on its own; only an autonomous run or the user's direct instruction does. Both auto-advance flags stay false. Routine decisions, automated verification and ordinary green-check PR merge/release are authorized. Use the runtime and Adaptive model profile selected in `.planning/config.json`. Verification is automation-first with a zero-human-UAT goal: plan every check as an automated test or CI lane and hand off only named human-only items (see OPERATING.md § Automation-first verification).

**OpenGSD handoffs:** At the bottom of every major discussion, research, planning, execution, verification, review, phase or milestone handoff, give the exact next `$gsd-*` command with required arguments and its concrete purpose. Name who acts next and say whether authorized work is continuing or waiting for the user. Choose the command from current project state so it remains actionable after context is cleared, and state any blocker or prerequisite before it. Naming a command does not authorize starting work across a phase or milestone boundary on its own; an autonomous run or the user's direct instruction does.

**Standing authorization for iteration:** The user authorizes routine fixes, local tests, CI and evidence-supported retests within the active phase without per-task or per-attempt approval. This prospectively replaces the earlier single-retest approval restriction; preserve consumed claims and historical records rather than replaying them. Keep each run bounded and honor concrete resource limits and unresolved cleanup stops. If repeated attempts stop producing useful evidence, reassess and change the approach autonomously. Ask only for a materially new scope, risk, cost, irreversible action or phase/milestone boundary—not another ordinary iteration or a bookkeeping requirement created by the agent.

**Phase 7 budget approval correction (November 3):** The user explicitly replaced recurring cumulative execution-window approvals with standing authorization through Phase 7. There is no new cumulative wall-clock expiration to renew. Use bounded commands/jobs and automatically managed batches, preserve historical deadlines and consumed claims as history, and reassess repeated failures when they stop producing new evidence. An internal batch timeout does not create another user approval gate. Continue authorized work; ask only for meaningful new cost, destructive actions, or the required phase/milestone boundary. Keep updates brief, state the practical next action, and say whether the agent is continuing or the user must act. See `.planning/phases/GW-07-consolidated-compatibility-matrix-and-exact-byte-delivery/07-10-STANDING-PHASE-AUTHORIZATION.md`.

**Background automation:** Launch automated apps and tests in the background by default so the user can keep working on the shared computer. Use foreground only when the specific check genuinely requires it; explain the need before activation and bound the foreground interval. Diagnose background failures within existing limits; a timeout alone is not a reason to take focus.

**Local process tests:** On macOS, process-enabled lifecycle tests require actual host access (`exec_command` with `require_escalated`) and `GENEWHIP_PROCESS_CONTEXT=host-cleanup-v1` together. The environment marker alone does not establish OS permission. Use a recorder that passes the production `process_receipt_stream` and ownership callback through unchanged, so PID/PGID and cleanup records survive a failing test's temporary-directory cleanup. Preserve wrong-context failures; reconcile only attributable finite commands before a fresh recorded host-context rerun. Do not turn a test harness mistake into a machine restart or another budget approval.

**Current maturity:** The v0.7.0 prerelease is published from exact source `090d7c52` with eleven digest-bound assets and downloaded-byte adoption on macOS 26.6.2 arm64 and hosted Ubuntu 24.04. Evidence covers the documented VDP timing and display contract (a 71-row ledger with every bound row enforced by a registered control), observation API 8, the full 127-file / 317,500-record vector lane with zero failures, the three-title playable corpus with a refreshed performance baseline, and the named Tank Battle and RECURSION94 routes. The release is unsigned and unnotarized. Whole-game compatibility, hardware correctness, physical display/audio quality, latency and unmeasured platforms remain unproven; the seven deferred VDP depth items stay unknown. See `.planning/milestones/v0.7-MILESTONE-AUDIT.md` and `docs/delivery.md` for exact scope and source identities. Preserve upstream notices and source provenance; avoid personal paths, secrets and private ROM/save data in public artifacts. Local tooling secrets use ignored `.env.local`; CI uses GitHub secrets. The core requires neither.

<!-- GSD:project-start source:PROJECT.md -->

## Project

**Genewhip**

Genewhip is a portable Sega Genesis / Mega Drive emulator written in C. It is a reusable core for emulator frontends, including eventual Playstead integration, with a small desktop runner so people can play and evaluate it independently on macOS. Its development prioritizes documented hardware behavior, deterministic execution, efficient operation, readable code, and repeatable evidence of correctness.

**Core Value:** Run Genesis / Mega Drive software faithfully and efficiently through a small, dependable C interface that frontend developers can trust.

### Constraints

- **Phase boundaries:** An autonomous run chains phases and milestones without stopping between them; a standalone phase command never starts the next phase on its own. Each phase still ends with verification, review and a green required gate before the next begins, and every boundary stays a review point the user can interrupt.
- **Language:** C for the core. Select a conservative portable standard and document integer, endian, alignment, memory, and threading assumptions.
- **Timing:** Emulated time must be independent of host clocks, display refresh, threads, and filesystem behavior.
- **Evidence:** Compatibility and performance claims require identified fixtures, versions, inputs, settings, denominators, and reproducible results. Unknown and skipped outcomes must remain visible.
- **Delivery:** Prefer short PRs, green main, reproducible release artifacts and automatic merge/release when required checks pass. New repository publication and remote infrastructure belong to an implementation phase.
- **Privacy:** Public files must omit personal names, emails, absolute home paths, secrets, private dumps, and unrelated project data. Describe local source provenance with project name, relative path, and revision only.
- **Secrets:** Local tooling may use ignored `.env.local`; CI credentials use GitHub secrets. The emulator core requires no credentials and never reads environment configuration implicitly.
- **Verification:** Automate unit, seam, integration, packaging, and smoke evidence whenever useful. Reserve human checks for physical-device or subjective observations that automation cannot establish.
- **Simplicity:** One coherent hardware model first; measurable improvements justify optional fast paths. Avoid redundant abstraction layers, speculative frameworks, and low-value gates.
- **Models:** Use the active runtime and Adaptive tiers in `.planning/config.json`. Claude resolves model aliases through its project-local settings. Change model routing at a phase stop.

<!-- GSD:project-end -->

<!-- GSD:stack-start source:research/STACK.md; condensed at initialization -->

## Technology stack

- Original C17 core, explicit integer/endian rules, no compiler extensions in the portable path.
- CMake 3.24+ for core-only builds; evidence tools require 3.27+ with single-config Make or Ninja. Offline core build/install without SDL; CTest for verification.
- Separate SDL3 desktop runner; pin reviewed dependencies during implementation.
- Small C tests, sanitizer lanes and bounded fuzz/property checks at meaningful seams.
- MIT for original work; exact component/fixture license and source records before admission.
- Toolchain, OS and architecture support require actual build/execution evidence.

See [.planning/research/STACK.md](.planning/research/STACK.md); source recommendations remain distinct from tested support.

<!-- GSD:stack-end -->

<!-- GSD:conventions-start source:CONVENTIONS.md -->

## Conventions

Use plain C modules with explicit ownership, bounded work and cohesive hardware concepts. Avoid hidden mutable globals, undefined arithmetic, raw-struct serialization and speculative frameworks. Behavior changes update tests, public contracts, examples and limitations together. Detailed code conventions are established in Phase 1.
<!-- GSD:conventions-end -->
VDP evidence rows follow [docs/policy/evidence-authority.md](docs/policy/evidence-authority.md) (EA-1..EA-6): every modeled or declared-approximate row names its constant, authority class, repository-relative fixture with its 64-hex digest, and a paired failing-before/passing-after control; the policy states the `declared-unknown`/`not-implemented` exemption.

<!-- GSD:architecture-start source:ARCHITECTURE.md -->

## Architecture

The instance-owned CPU subset, ROM/RAM bus and integer master-tick model are implemented; current contracts and limitations are in [docs/core.md](docs/core.md). Future device work follows [.planning/research/ARCHITECTURE.md](.planning/research/ARCHITECTURE.md), refined by [the accepted synthesis](.planning/research/SUMMARY.md). Deterministic chip-to-PCM conversion may live in a core output module; device drift correction and display pacing belong to the host. Inventory future-affecting state as each device is added.
<!-- GSD:architecture-end -->

<!-- GSD:skills-start source:skills/ -->

## Project Skills

No project skills found. Add skills to any of: `.claude/skills/`, `.agents/skills/`, `.cursor/skills/`, `.github/skills/`, or `.codex/skills/` with a `SKILL.md` index file.
<!-- GSD:skills-end -->

Before asking the user to retrieve routine evidence or perform busywork, inspect authorized project-local records and already known, owned evidence locations. Keep retrieval bounded, preserve privacy and source bytes, and ask only when missing information or authority genuinely requires user action.

<!-- GSD:workflow-start source:GSD defaults -->

## Planning repository

`.planning/` is a private nested git repository. The public source ignores it and never commits it; the public remote is only the source tree. GSD reads and writes `.planning/` normally.

- Sync planning changes: `scripts/planning/sync.sh` commits and pushes the nested repository.
- Install the hooks once per checkout: `scripts/planning/install-hooks.sh`. The `post-commit` hook commits planning changes locally; the `pre-push` hook commits and pushes them before a public push.
- Never `git add .planning/` in the public repository. The nested remote is private and separate.

## GSD Workflow Enforcement

Before using Edit, Write, or other file-changing tools, start work through a GSD command so planning artifacts and execution context stay in sync.

Use these entry points:

- `$gsd-quick` for small fixes, doc updates, and ad-hoc tasks
- `$gsd-debug` for investigation and bug fixing
- `$gsd-execute-phase` for planned phase work

Do not make direct repo edits outside a GSD workflow unless the user explicitly asks to bypass it.
<!-- GSD:workflow-end -->

**Generated output cleanup:** Put disposable output in a per-task temporary directory. Before pausing or finishing, close task-owned test processes, keep required evidence, remove obsolete task scratch, reports, traces, caches, and disposable resources, then verify cleanup. Preserve user files, active services, and shared caches. Do not leave task output in the repository root or shared build locations.

<!-- GSD:profile-start -->

## Developer Profile

> Profile not yet configured. Run `$gsd-profile-user` to generate your developer profile.
> This section is managed by `generate-claude-profile` -- do not edit manually.
<!-- GSD:profile-end -->
