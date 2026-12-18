# CPU contract

This page owns the Motorola 68000 instruction subset the core executes. Timing,
the bus and the public API are in [core.md](core.md); video is in [video.md](video.md).

## Instruction subset

| Instruction | Implemented forms |
|---|---|
| MOVE | Byte/word/long; all twelve source modes and every data-alterable destination (see the table below) |
| MOVEQ | All data registers and signed 8-bit immediates |
| BRA | 8-bit and 16-bit displacement; original 68000 interpretation (see Bcc/BSR below) |
| NOP, RESET | Supervisor execution; RESET continues and records external reset when counters enabled |
| TRAP | Vectors 32–47, six-byte SR/PC supervisor stack frame |
| TRAPV | V clear retires in four clocks; V set is a non-mutating stop (see Exception-path families) |
| CHK.W | Signed compare of Dn against a word bound; in range retires, out of range is a non-mutating stop |
| RTE | Six-byte frame, supervisor non-trace return only; an odd stacked return PC stops as an unsupported address |
| STOP | Supervisor non-trace state; console reset or an accepted interrupt above the SR mask resumes (see STOP wake) |
| PEA | Long effective address to the active stack; 68000 control addressing modes |

Other encodings, including legal instructions outside the tables on this page, return
`GW_STOP_UNSUPPORTED_INSTRUCTION` with the opcode and instruction address.
They do not become guest illegal-instruction exceptions. Unsupported user/trace
state has its own stop. Odd word/long accesses and unmapped addresses stop as
unsupported addresses; address-error/bus-error exception frames are not modeled.
Autovectored level-4 (HINT) and level-6 (VINT) interrupt recognition is implemented (see Interrupts); no prefetch pipeline, privilege exception or user-stack switching is implemented. Do not infer
general 68000 completeness from this table.

## Families added in GW-02-02

All of the following share one effective-address helper (`ea_address`, `ea_read`,
`ea_write` in `src/cpu68000.c`) covering all twelve 68000 addressing modes: Dn, An,
(An), (An)+, -(An), d16(An), d8(An,Xn) with word or long index, absolute word,
absolute long, d16(PC), d8(PC,Xn) and immediate. Increments, decrements and
extension words are applied in instruction-stream order, so
`MOVE.w (A5)+,(A5)` writes through the updated register. A byte access through A7
steps by two. Legality is checked before any operand side effect; an illegal mode
returns `GW_STOP_UNSUPPORTED_INSTRUCTION`.

| Instruction | Sizes | Source / destination modes | Flags |
|---|---|---|---|
| MOVE | b/w/l | any source (An for w/l only); data-alterable destination | N,Z set; V,C clear; X kept |
| MOVEA | w/l | any source; An destination; word sources sign-extend | none |
| LEA | l | control modes only: (An), d16(An), d8(An,Xn), abs.w, abs.l, d16(PC), d8(PC,Xn) | none |
| CLR | b/w/l | data-alterable destination | N=0, Z=1, V=0, C=0; X kept |
| TST | b/w/l | data-alterable operand | N,Z set; V,C clear; X kept |
| ADD, SUB | b/w/l | `<ea>,Dn` (An source for w/l) and `Dn,<ea>` (memory-alterable) | X,N,Z,V,C |
| ADDX | b/w/l | `Dy,Dx` only; old X is an additional carry input; byte/word preserve upper destination bits | X,N,V,C; Z stays set only while every result is zero |
| ADDA, SUBA | w/l | any source; word sources sign-extend; full address register | none |
| ADDI, SUBI | b/w/l | immediate to data-alterable destination | X,N,Z,V,C |
| ADDQ, SUBQ | b/w/l | data 0 encodes 8; data-alterable or An (w/l, full register, no flags) | X,N,Z,V,C (none for An) |
| CMP, CMPI | b/w/l | `<ea>,Dn`; immediate to data-alterable operand | N,Z,V,C; X kept |
| CMPA | w/l | any source; compares the full 32-bit register | N,Z,V,C; X kept |

Memory ADDX/SUBX and ABCD/SBCD predecrement pairs, CMPM and MOVEP word/long are
implemented (Phase 25). Register SUBX (`Dx,Dy`) and every other encoding still
stop as unsupported instructions with the opcode and address. The `ADD` and `SUB`
encodings with modes 0-1 on the `Dn,<ea>` side belong to ADDX/SUBX and retain
that distinction; memory ADDX/SUBX use the `-(Ay),-(Ax)` predecrement pair
encoding.

Register ADDX follows [M68000PRM pp4-13–4-14](https://www.nxp.com/docs/en/reference-manual/M68000PRM.pdf):
both operands and X are sampled before writing, so a self-alias such as
`ADDX.B D3,D3` doubles the old low byte and adds old X. X follows carry;
N/V/C describe the result, and a zero result preserves old Z. Its original
MC68000 register totals are four clocks byte/word and eight long, including
opcode fetch ([MC68000UM §8.10, table8-11](https://www.nxp.com/docs/en/reference-manual/MC68000UM.pdf)).
Memory ADDX/SUBX use `-(Ay),-(Ax)`: the source predecrement is resolved and read
before the destination predecrement, and only the destination is written. When
`Ay` equals `Ax` the one address register supplies both operands through two
sequential predecrements — source at `A-step`, destination at `A-2*step`, write
at `A-2*step` — so the result is deterministic without a shared read. The A7 byte
step is two for both operands, and the pair totals are 18 clocks byte/word and 30
long ([MC68000UM §8.10, table8-11](https://www.nxp.com/docs/en/reference-manual/MC68000UM.pdf)).
Register SUBX (`Dx,Dy`) remains unsupported. Size11 in the neighboring encoding
belongs to ADDA.L and retains its existing behavior.

CMPM uses `(Ay)+,(Ax)+`: the source postincrement is resolved and read before the
destination postincrement, both address registers advance by the operand size (a
byte step through A7 is two), and the comparison is destination minus source. It
writes nothing — the ordered trace records exactly the operand reads (four word
transfers for long) and no write — keeps X, and derives N/Z/V/C from the
comparison. When `Ay` equals `Ax` the two postincrements are sequential, so the
source and destination are consecutive addresses. The totals are 12 clocks
byte/word and 20 long ([MC68000UM §8.10, table8-11](https://www.nxp.com/docs/en/reference-manual/MC68000UM.pdf)).

MOVEP word and long move alternating bytes in ascending address order, MSB
first: the 16-bit displacement is fetched once, the base is `A[reg] + d16`, and
the bytes are accessed at `base`, `base+2`, and for the long form `base+4` and
`base+6`. Each access is a single byte, so **both even and odd base addresses
are legal** — no parity rejection exists, and the pinned corpus exercises both
parities about evenly with clean even-base records that must pass. Memory to
register assembles the bytes MSB-first and writes the register once (the word
form replaces the low 16 bits and preserves the upper 16; the long form replaces
all 32), while register to memory writes the register bytes MSB-first. No
address register is updated, and every CCR bit is unchanged. The totals are 16
clocks word and 24 long ([MC68000UM §8.10, table8-13](https://www.nxp.com/docs/en/reference-manual/MC68000UM.pdf)).

## Families added in GW-02-06

Control flow, bit, logic, shift/rotate and status-register families, on the same
effective-address helper. Cycle timing for these is approximate (idle ticks follow
the BRA precedent; shifts add `2n` ticks) and unchecked.

| Instruction | Sizes | Forms | Flags |
|---|---|---|---|
| Bcc, BRA | 8-bit and 16-bit displacement | all sixteen condition codes (`condition_true`); BRA is condition 0 | none |
| BSR | 8-bit and 16-bit displacement | pushes the return address (`push32`) | none |
| DBcc | word | counter decrement in the low word of Dn; branch while the condition is false and the counter is not -1 | none |
| Scc | byte | Dn, and byte memory forms `(An)`, `(An)+`, `-(An)`, `d16(An)`, `d8(An,Xn)`, abs.w and abs.l; all sixteen conditions resolve the effective address once, read the destination byte, then write `0xff` or `0x00` | none |
| JMP, JSR | none | control modes: (An), d16(An), d8(An,Xn), abs.w, abs.l, d16(PC), d8(PC,Xn) | none |
| RTS | none | pops the return address (`pop32`) | none |
| LINK, UNLK | LINK word displacement; long frame save/restore | A0–A7; active supervisor stack | none |
| BTST, BSET, BCLR, BCHG | byte (memory, bit mod 8), long (Dn, bit mod 32) | bit number in Dn or an immediate word; BTST also allows PC-relative and immediate (register form) sources | Z = tested bit clear; others kept |
| AND, OR | b/w/l | `<ea>,Dn` (data modes) and `Dn,<ea>` (memory-alterable) | N,Z set; V,C clear; X kept |
| EOR | b/w/l | `Dn,<ea>` (data-alterable) | N,Z set; V,C clear; X kept |
| ANDI, ORI, EORI | b/w/l | immediate to data-alterable destination | N,Z set; V,C clear; X kept |
| NOT | b/w/l | data-alterable operand | N,Z set; V,C clear; X kept |
| NEG | b/w/l | data-alterable operand | X,N,Z,V,C |
| EXT | w, l | data register | N,Z set; V,C clear; X kept |
| SWAP | w | data register | N,Z set on the 32-bit result; V,C clear; X kept |
| ASL, ASR, LSL, LSR, ROL, ROR | b/w/l register; word memory (count 1) | count 1-8 immediate or Dn modulo 64 (bounded loop of at most 63 steps) | X follows C for shifts (kept for rotates and count 0); N,Z; V only for ASL (set when the sign changes); C is the last bit out, 0 for count 0 |
| MOVE from SR | w | data-alterable destination (supervisor; the read-before-write cycle is not modeled) | none |
| MOVE to SR | w | data source; writes the implemented bits `0xA71F` | all |
| MOVE to CCR | w | data source; low five bits | X,N,Z,V,C |
| ANDI, ORI, EORI to SR | w | immediate; result masked to `0xA71F` | all |
| ANDI, ORI, EORI to CCR | b | immediate (carried in a word); low five bits | X,N,Z,V,C |

## PEA

PEA resolves a control effective address and pushes that 32-bit address in
big-endian order. It does not read the operand stored at that address, and it
does not change condition codes. Supported modes are `(An)`, `d16(An)`,
`d8(An,Xn)`, absolute word and long, `d16(PC)`, and `d8(PC,Xn)`. Address-register,
postincrement, predecrement, and immediate forms stop as unsupported
instructions before consuming extension words or changing the stack.
The data-register encodings `0x4840`–`0x4847` execute the existing SWAP
instruction; the PEA dispatch excludes them.

The instruction contract follows NXP's [M68000 Family Programmer's Reference
Manual, PEA, p. 4-159](https://www.nxp.com/docs/en/reference-manual/M68000PRM.pdf):
`SP - 4 -> SP`, `<ea> -> (SP)`, long size, unchanged condition codes, and the
control-mode restriction. The successful clock totals follow [MC68000 User's
Manual, §8.9, Table 8-10, p. 8-8](https://www.nxp.com/docs/en/reference-manual/MC68000UM.pdf):
12 clocks for `(An)`, 16 for displacement/absolute-word/PC-displacement forms,
and 20 for indexed/absolute-long forms. Section 8 describes the MC68000's
16-bit bus; section 7's 8-bit-bus totals do not apply. Tests compare these totals in
the current integer-tick model. The model fills internal clocks but does not
claim the manual's physical bus-cycle sequence.

Stack writes use the current 24-bit bus mapping while A7 retains its full
32-bit value. A failed stack write leaves the decremented A7 visible and stops
with the current unsupported-address result. This partial fault state is the
core's explicit model behavior; address-error/bus-error frames and physical
68000 exception ordering remain unimplemented. The original guest and public
headless-client regressions cover effective-address calculation, stack byte
order, flags, illegal modes, high A7 bits, bus wrapping, and stack faults.

Notes: a branch, jump, JSR or RTS to an odd target stops with
`GW_STOP_UNSUPPORTED_ADDRESS` (the address-error frame is not modeled). `sr_write`
masks to the implemented SR bits and then applies the same check as exception
return: a write that clears S (user mode) or sets T (trace) stops with
`GW_STOP_UNSUPPORTED_STATE` and leaves SR unchanged, so a guest never silently
switches stacks. All of this is supervisor-only, as is the rest of the subset.

Scc Dn follows [M68000PRM pp4-172–4-173](https://www.nxp.com/docs/en/reference-manual/M68000PRM.pdf)
and [MC68000UM section8, table8-6](https://www.nxp.com/docs/en/reference-manual/MC68000UM.pdf):
four clocks for false, six for true, including opcode fetch. Its flags are
unchanged. Byte memory Scc forms are implemented as an ordered read-then-write: the
destination byte is read through the effective address resolved once, then `0xff`
(true) or `0x00` (false) is written back at the same address, with every CCR bit
unchanged. The model total is `8+EA`; the manifest records the measured timing class.
The adjacent mode001
encodings remain DBcc. The authored regression covers the entire register
condition truth table, byte preservation, timing, reset and split execution.

LINK.W saves the old full32 An at SP−4, copies that stack address into An,
then adds the sign-extended16 displacement to SP. UNLK copies An to SP,
reads the saved longword, advances SP by four, and restores An. Both preserve
all condition codes. All eight address registers are supported (A0–A7), with A7
denoting the active supervisor stack. For the LINK A7 alias the old A7 is
captured before the stack pre-decrement: A7 is decremented by four, the captured
pre-decrement value is written at the new A7, A7 stays at old−4, and the
sign-extended displacement is then added to A7. UNLK A7 is the documented
move-then-pop: copying A7 to A7 is a no-op, the longword at A7 is read, A7
advances by four, and A7 is then set to the popped value, so the final A7 is the
saved frame pointer; a LINK A7 #0 followed by UNLK A7 round trip restores the
original A7. LINK.L, introduced after the original68000, remains unsupported.
The contract follows
[M68000PRM LINK4-111 and UNLK4-194](https://www.nxp.com/docs/en/reference-manual/M68000PRM.pdf);
successful totals are16/12 CPU clocks respectively, including opcode fetch
([MC68000UM section8, table8-12](https://www.nxp.com/docs/en/reference-manual/MC68000UM.pdf)).
The existing bus transfers supply those totals without extra idle clocks. The
manifest records the measured timing class for LINK.A7 and UNLINK.A7, which
mirrors corpus agreement rather than claiming hardware cycle accuracy.

Frame addresses retain full32 arithmetic while bus accesses mask to24 bits.
In this diagnostic model, a LINK stack fault leaves SP decremented but An
unchanged; an UNLK read fault leaves SP equal to the frame address and An
unchanged. For the A7 alias, where An and A7 are the same register, a LINK A7
write fault leaves A7 decremented and an UNLK A7 read fault leaves A7 unchanged;
neither rolls back the resolution-time update. A completed first word transfer
remains visible if the second fails. These are explicit partial-state policies,
not physical68000 exception ordering claims; exception frames and prefetch
remain unmodeled. The original regression covers signed displacement boundaries,
saved bytes, flags, timing, the still-rejected LINK.L and RTD encodings, fault
states, reset and split execution.

## Register-result families (Phase 23)

These families retire the register-result arithmetic and status restores the core
previously stopped on. Each handler samples every operand before writing, applies
its documented total through `instruction_clocks`, and lands a dispatch intercept
ahead of the broad group catch; a removed-branch control restores
`GW_STOP_UNSUPPORTED_INSTRUCTION` and fails the authored contract, proving the
intercept is the only thing making the family retire.

| Instruction | Forms | Semantics | Flags |
|---|---|---|---|
| NEGX | byte/word/long data-alterable | `0 - operand - X` through the shared X-aware ALU path; register and memory | X=C=borrow, Z sticky, N/V from the result |
| ABCD, SBCD | register (`Dx,Dy`) and byte predecrement pair `-(Ay),-(Ax)` | Packed-BCD add/subtract with the old X carry; both operands sampled before the destination is written; the pair resolves and reads the source predecrement before the destination predecrement | X=C=decimal carry/borrow, sticky Z; N/V from the capture below |
| NBCD | register and unary memory, byte | Packed-BCD negation of the operand plus X (`0 - operand - X`), same core as SBCD | As ABCD/SBCD |
| EXG | `Dx,Dy`, `Ax,Ay`, `Dx,Ay` | Full 32-bit exchange; no other state changes | None |
| ROXL, ROXR | register byte/word/long; word memory (count 1) | Rotate through X. At count 0, C = X, X unchanged, V cleared and N/Z from the unchanged operand; the plain shift count-0 clear-C path is not reused | X follows C for count > 0; N/Z from the result; V cleared |
| DIVS.W | `<ea>,Dn`, word source | Signed 32-by-16 divide widened to int64; remainder in the upper word, quotient in the lower; an out-of-range quotient sets V and leaves the destination unchanged | X kept; N/Z from the quotient on success; V on overflow; C cleared |
| RTR | none | Pops a CCR word and a long return address; restores CCR only through `ccr_write`, never the full SR | X,N,Z,V,C from the stacked word; S/T unchanged |

NEGX totals are four clocks byte/word and six long for a register operand, and
`8+EA` byte/word or `12+EA+4` long for memory. ABCD/SBCD register and NBCD
register retire in six clocks; NBCD memory is `8+EA`. EXG is six clocks, ROX
register is `6+2n` byte/word and `8+2n` long with `8+EA` for word memory, DIVS
charges the manual maximum `158+EA`, and RTR is 20 clocks. The authorities are
MC68000UM §8 Tables 8-6 (NEGX, NBCD), 8-7 (ROX), 8-11 (BCD register) and 8-12
(EXG, RTR); DIVS used Table 8-4 and is classed `approximate` because the maximum
does not describe an operand-dependent algorithm.

### Packed-BCD N and V: hardware-captured, not manual-defined

The manual leaves N and V undefined after ABCD, SBCD and NBCD. The core implements
the hardware-captured rule from
[flamewing/68k-bcd-verifier](https://github.com/flamewing/68k-bcd-verifier),
commit `39a01be` (2018-08-31): hardware-captured evidence recorded on a Sega
Genesis Model 1 and replicated on a Model 3 VA2. N is bit 7 of the corrected
result. ABCD sets V when bit 7 of the uncorrected binary sum was 0 and bit 7 of
the corrected result is 1; SBCD and NBCD set V on the inverse 1 to 0 transition.
The capture's data is GPL-3.0; only the rule is cited here, the implementation is
original C, and no table, corpus bytes or GPL code is copied. The pinned corpus
agrees with the implemented result, X, Z and C on every applicable ABCD, SBCD and
NBCD record. N and V are masked to `0xFFF5` because the manual leaves them
undefined, so they are compared only through the mask and are not independently
re-verified against the corpus; the rule itself stays labelled hardware-captured
second-hand.

### Undefined-bit comparison policy

Undefined bits are compared only through each family's `defined_ccr` mask:
`0xFFF5` for the packed-BCD forms (X, Z and C defined; N and V masked), `0xFFF3` for
DIVS and DIVU (X, V and C defined; N and Z masked on overflow, re-enabled to
`0xFFFF` when the expected V is clear) and `0xFFF8` for CHK (X and N defined; Z, V
and C masked). The upper SR bits are always defined. An
undefined-bit difference is reported in its own counted class and never changes a
pass/fail status; a difference in a defined bit is a mismatch. The mask is
generated family metadata checked against the family table, so it cannot be
widened to hide a defined-bit failure, and the negative control does not use it.

## Exception-path families (Phase 24)

These families retire through a dispatch intercept ahead of the broad group catch;
a removed-branch control restores `GW_STOP_UNSUPPORTED_INSTRUCTION` and fails the
authored contract, proving the intercept is the only thing making them retire.
Every would-be group-2 exception path shares one helper, `exception_unavailable`:
it stops with `GW_STOP_UNSUPPORTED_STATE` **before** any result, flag, memory-write
or instruction-total clock mutation, so the attempted instruction stays identifiable
from its opcode and instruction address. Opcode and operand bus reads have already
advanced the clock before the stop, and a CHK `(An)+`/`-(An)` source keeps its
documented EA address-register update (as DIVS/DIVU already did); neither is a write
to a result, flag or destination memory. There is **no group-2 exception frame**: the
stop is a refusal, not a state transition.

| Instruction | Forms | Semantics | Flags |
|---|---|---|---|
| CHK.W | `<ea>,Dn`, word bound over the data source modes | Signed compare of the low word of Dn against the sign-extended bound. In range (`0 <= Dn <= bound`) it retires in `10+EA` clocks and leaves Dn untouched, clearing N and updating no other flag; out of range is a non-mutating trap stop (no result, flag or memory write; any EA address-register update precedes the stop) | X and N defined; Z, V and C architecturally undefined and masked (`0xFFF8`) |
| TRAPV | none | V clear retires in exactly four clocks with every flag unchanged; V set is a non-mutating trap stop | Unchanged in both paths |
| DIVU.W divide-by-zero | word source | A zero divisor stops through the same helper before any destination or SR mutation; a nonzero divisor keeps the admitted word operation below | The stop changes no flag |
| RTE odd stacked return PC | six-byte frame | Checked after the supervisor check and before any A7, SR or PC mutation; stops with `GW_STOP_UNSUPPORTED_ADDRESS` | The stop changes no flag |

The CHK trap path, the TRAPV V-set path, the DIVS/DIVU divide-by-zero path and the
line A/line F records are classified `exception-frame`: visible in the denominator,
never counted as a pass. RTE's odd stacked return PC is classified
`address-error-frame`, because those measured records expect a group-0 14-byte
address-error frame; RTE variants beyond the six-byte frame remain unmodeled and are
classified the same way. In every case the record is classified, never passed.

CHK's `10+EA` total follows MC68000UM Table 8-12 and M68000PRM 4-69/4-70; TRAPV's
four-clock retirement is M68000PRM p. 4-191. Neither adds a public cycle API,
and neither changes `GW_API_VERSION` or the stop enum.

## Memory and read-modify-write families (Phase 25)

These families retire the memory-operand instructions the core previously stopped
on. Every handler resolves each effective address exactly once, reads every
operand before writing, and applies one documented total through
`instruction_clocks`. The read-before-write claim is proven, not asserted: each
family gets an authored control over the hooks-only ordered access trace that pins
the exact `r`/`w` transaction sequence, so a write-only or read-after-write
implementation fails the contract. A copied-tree clean-rebuild control removes the
dispatch intercept and must fail with the family named.

| Instruction | Forms | Semantics | Flags |
|---|---|---|---|
| Scc | byte memory | Resolve the effective address once, read the destination byte, then write `0xff` when the condition is true and `0x00` when it is false at the same address; the A7 byte step is two | None; every CCR bit unchanged |
| TAS | Dn and byte memory | Read the byte, derive N and Z from that old byte, write `old \| 0x80` at the same address (or into the low byte of Dn with the upper 24 bits preserved); the A7 byte step is two; 4 clocks register, `10+EA` memory | X kept; N from bit 7 of the old byte; Z set when the old byte was zero; V and C cleared |
| ADDX | byte/word/long memory `-(Ay),-(Ax)` | Resolve and read the source predecrement before the destination predecrement, then write only the destination; when `Ay == Ax` the two predecrements are sequential, source at `A-step` and destination at `A-2*step`; the A7 byte step is two for both operands; 18 clocks byte/word, 30 long | X is an input; X and C both take the carry; N and V from the result; Z stays set only when the old Z was set and the result is zero |
| SUBX | byte/word/long memory `-(Ay),-(Ax)` | The same ordered pair with subtraction; register SUBX (`Dx,Dy`) remains unsupported | X is an input; X and C both take the borrow; N and V from the result; Z cumulative as for ADDX |
| CMPM | byte/word/long memory `(Ay)+,(Ax)+` | Resolve and read the source postincrement before the destination postincrement, compare destination minus source and write nothing; when `Ay == Ax` the two postincrements are sequential, so the operands are consecutive addresses; the A7 byte step is two for both operands; 12 clocks byte/word, 20 long | X kept; N/Z/V/C from destination minus source |
| MOVEP | word/long, `(d16,Ay),Dx` and `Dx,(d16,Ay)` | Fetch the displacement once, then transfer alternating bytes MSB-first at ascending addresses `base`, `base+2`, … ; the register is written only after every byte is read (word preserves the upper 16 bits, long replaces all 32); no address register is updated and both even and odd bases are legal; 16 clocks word, 24 long | None; every CCR bit unchanged |
| ABCD, SBCD | byte memory `-(Ay),-(Ax)` | Resolve and read the source predecrement before the destination predecrement, reuse the packed-BCD core with the old X and Z, and write only the destination; when `Ay == Ax` the two predecrements are sequential (source at `A-step`, destination at `A-2*step`); the A7 byte step is two for both operands; 18 clocks | X is an input; X and C both take the decimal carry/borrow; N is `bcd_n(result)`, V follows the captured transition, Z stays set only when the old Z was set and the result is zero; upper SR bits 5-15 unchanged (defined mask 0xFFF5) |

The measured in-phase full lane (127 files, 317,500 records) classes eight of the
nine target forms `exact`: Scc.mem, ADDX.mem, SUBX.mem, CMPM, MOVEP.w, MOVEP.l,
ABCD.mem and SBCD.mem were each compared over every applicable clean record with
zero short or long deviation, and each carries its MC68000UM Table 8-6, 8-11 or
8-13 citation below. TAS is `approximate` regardless of measurement, because the
Genesis read-modify-write write completion UNKNOWN is unresolved; its measured
model total also had zero deviation, but the class is fixed by that open hardware
question, not by the measurement.

The TAS timing class stays `approximate` and no completion claim is made: the
Genesis read-modify-write write completion UNKNOWN stands. The
semantics are implemented and proven by the ordered trace; only the write
completion timing is unclaimed.

The access rules are shared across the phase's families:

- **Effective address once.** The address is resolved before the first access and
  never re-resolved for the write; a second resolution would double-apply
  `(An)+`/`-(An)` and break same-register aliasing.
- **Read before write.** The read is the first operand access in the trace. For
  Scc the result does not depend on the destination's old value, so only the trace
  can distinguish a correct read-then-write from a write-only operation.
- **A7 byte step.** A byte-sized access through A7 advances or decrements A7 by
  two, not one, exactly as the shared effective-address helper already does.
- **Fault partial state.** A bus fault follows the existing model policy: the
  effective address is resolved once, any address-register update already applied
  stays visible, no result is rolled back, and no operand write is recorded. The
  fault stops with `GW_STOP_UNSUPPORTED_ADDRESS` and the fault address; no new
  stop reason, cycle API or `GW_API_VERSION` change accompanies it. MOVEP updates
  no address register: a memory-to-register fault leaves Dx unchanged because the
  register is written only after every byte is read, while a register-to-memory
  fault leaves earlier bytes written and Dx unchanged.

Scc's `8+EA` total follows MC68000UM Table 8-6; the ADDX/SUBX pair totals of 18
clocks byte/word and 30 long and CMPM's 12 clocks byte/word and 20 long follow
MC68000UM Table 8-11; MOVEP's 16 clocks word and 24 long follow MC68000UM
Table 8-13 (the 16-bit-bus section; the §7 8-bit-bus values do not apply). Each
class is a measurement result recorded in `tests/vectors/manifest.json`; this
prose state only mirrors that measured class, which remains a model claim rather
than hardware cycle accuracy. Register SUBX (`Dx,Dy`) is a legal 68000 form that
remains unsupported: CPU-11 scopes this phase to the memory pair forms, so the
remaining gap is named here rather than silently carried.

## Still unsupported

Stopping with `GW_STOP_UNSUPPORTED_INSTRUCTION`: MULS.L, register SUBX,
LINK.L, RTD, RTE variants beyond the six-byte frame, and the
bitfield-style shift encodings. Register SUBX (`Dx,Dy`) is the only remaining
legal 68000 form gap; LINK.L is a 68020+ form, while MOVEC, MOVES and RTD are
MC68010 instructions, so neither group belongs to the 68000 model. The ABCD/SBCD register and predecrement
pair forms and the EXG opcodes are implemented (Phases 23 and 25). DIVU is admitted:
its word operation and its `0xFFF3` overflow mask count in the vector lane, so
there is no remaining lane-claim gap for it. CHK, TRAPV and RTE are likewise
admitted for their implemented forms; their trap and frame paths stay classified
as described above.

## MOVEM (GW-06-03)

Word and long transfers implement six register-to-memory modes: `(An)`,
`-(An)`, `d16(An)`, brief `d8(An,Xn)`, absolute word and absolute long.
Memory-to-register implements eight: `(An)`, `(An)+`, `d16(An)`, brief
`d8(An,Xn)`, absolute word/long and the two PC-relative control modes.
The denominator is **28 direction/size/EA forms**, exercised by
`tests/api/movem_contract.c`. Register-direct encodings retain EXT where
applicable; illegal MOVEM directions/modes reject before fetching the mask or
applying an EA side effect. Later-CPU full extensions and byte MOVEM are not
advertised.

The independent semantics authority is [NXP M68000PRM](https://www.nxp.com/docs/en/reference-manual/M68000PRM.pdf),
PDF pages231–233 (4-128–130). Normal masks transfer D0 through A7; predecrement
reverses both the mask correspondence and register order. An included base
register stores its **original MC68000 value**. Word loads sign-extend both
register types; a postincrement base in the list retains the final EA. Empty
lists transfer nothing and leave the base unchanged. Flags remain unchanged.
PC-relative extensions use the PC after the register mask.

Successful instruction totals follow [NXP MC68000UM](https://www.nxp.com/docs/en/reference-manual/MC68000UM.pdf),
section8.9/table8-10: stores `8+4n` word or `8+8n` long clocks, loads
`12+4n` or `12+8n`, plus EA additions0 for indirect/update,4 for displacement
or absolute word,6 for brief index,8 for absolute long. One CPU clock is seven
master ticks. Fetches and successful bus words charge four clocks each; loads
add four idle clocks and indexed forms another two before transfers.

The tested **current model** performs ascending high-word/low-word bus accesses
within each long, including predecrement MOVEM. Register transfer order and total
clocks have manufacturer authority; these word-access timestamps and partial
fault effects are explicit model contracts, **not independently established
physical MC68000 micro-order or bus-error exception state**. Prefetch/dummy reads,
wait states and exception frames remain unmodeled. Completed words and registers
survive a sticky address fault; a failing predecrement remains visible, while
postincrement advances only after a whole operand completes. A failed long load
leaves that destination register unchanged. Tests inspect these boundaries via
public load/run/peek and existing private state/write observations; no new API.

The bounded production GWRC probe passes RECURSION's original0x1822/0x48e7
stop and records its next unsupported instruction0xc0fc at0x2528,
tick12993862, after14 completed video fields and0 active route ticks.
This is an instruction-repair result; interaction, sustained play, PCM and
performance remain unqualified. The pre-repair observer directly recorded
tick8529990 and9 completed fields; the older Phase5 receipt remains unchanged
and originally established only its final tick. See `evidence/phase6-repairs.json`.

## Observed instruction repairs (GW-06-04)

Supervisor `MOVE An,USP` and `MOVE USP,An` transfer all32 bits, preserving CCR
and unrelated registers. All eight address registers work in both directions;
explicit A7 still denotes the supervisor stack. Total execution is four CPU
clocks. The independent authority is [NXP M68000PRM](https://www.nxp.com/docs/en/reference-manual/M68000PRM.pdf),
PDF p474 (6-21), and [MC68000UM](https://www.nxp.com/docs/en/reference-manual/MC68000UM.pdf),
table8-12. User/trace state and privilege exception frames remain unsupported.
No user-mode stack bank switching is implied.

USP is instance-owned future-affecting CPU state. Load, cold initialization and
console reset set it to zero under the deterministic emulator policy; this does
not claim physical reset initializes USP. Guest RESET leaves it unchanged.
The private state digest appends the tagged little-endian `USP,version1,value`
extension only for nonzero USP. Zero retains the previous digest domain and
frozen control values; nonzero USP must discriminate future read behavior.
Original guests test zero and every individual bit with normalized visible
registers. No fixture oracle or historical digest was changed.

`MULU.W <ea>,Dn` accepts all11 data source addressing forms, multiplies the
unsigned low16 bits of each operand and replaces the complete destination with
the32-bit product. X remains unchanged; N/Z reflect that product; V/C clear.
NXP M68000PRM PDF pp241-242 (4-138–139) defines the semantics;
MC68000UM section8.3/table8-4 specifies `38+2*popcount(source)` CPU clocks
plus word EA time. Bus transfers already charge their clocks; predecrement
and indexed EA forms add two idle clocks. Illegal modes reject before extensions;
operand address faults preserve destination and flags. Full prefetch and
physical fault micro-order remain outside the model.

`MULS.W <ea>,Dn` accepts the same11 data source forms and multiplies signed
low16 operands to replace the full32 destination. X is preserved; N/Z describe
the product; V/C clear. An-direct sources and later-CPU long multiply encodings
remain unsupported. Signed semantics and allowed modes follow
[M68000PRM4-135–136](https://www.nxp.com/docs/en/reference-manual/M68000PRM.pdf).
The original68000 timing is38+2n CPU clocks plus word EA time, where n counts
adjacent01/10 patterns in the17-bit source formed by appending a zero LSB
([MC68000UM8.3/table8-4](https://www.nxp.com/docs/en/reference-manual/MC68000UM.pdf)).
This differs from unsigned multiply's source popcount. Original regressions
cover signed boundaries, alternating source bits, upper-word exclusion, every
destination register, source/destination aliasing, both X states, data EAs,
unsupported encodings, operand faults, instance isolation, reset and split runs.
Operand-read failure retains the existing EA side effects and fetched-word time
without changing the result register or flags; physical exception sequencing
remains unmodeled.

`tests/api/phase6_repairs_contract.c` exercises these forms through original
public load/run guests, supplemented by private state observations. Truncated
USP and truncated-product mutants fail the named value assertions; removing
each dispatch restores its original unsupported symptom. Exact production
receipts in `evidence/phase6-repairs.json` show Tank passing0x0204/0x4e67 to
the I/O address stop0x021a/0x4ab9 at tick616, and RECURSION passing
0x2528/0xc0fc to0x7f3c/0x80fc at tick20824748 after23 completed fields.
Both routes remain blocked; these are bounded instruction results.

`DIVU.W <ea>,Dn` now supports the observed nonzero-divisor word operation
through the same11 data-source EA forms. It divides the full unsigned32-bit
dividend by the unsigned16-bit source, packs remainder in the upper word and
quotient in the lower word. X is kept; N/Z describe the16-bit quotient; V/C
clear. A quotient larger than65535 sets V and clears C without changing the
destination; undefined N/Z are preserved as model policy. Division by zero
stops with `GW_STOP_UNSUPPORTED_STATE` through the same non-mutating
`exception_unavailable` helper as CHK, TRAPV and DIVS, before any destination, SR
or retirement mutation; the hardware's divide-zero exception frame is not
implemented. The authority is NXP M68000PRM PDF pp199-200
(4-96–97); its p200 signed-overflow note conflicts with the unsigned operation
description, so the unsigned16-bit range is used and boundary-tested.

DIVU timing is explicitly **approximate**: MC68000UM section8.3/table8-4
gives140 as a maximum basic clock count with operand-dependent variation.
The model charges that maximum plus word EA time; it does not claim an exact
operand-dependent microalgorithm. No primary source for that microalgorithm
was established. The opcode/value correction does not establish cycle accuracy.
Swapped quotient/remainder, truncated dividend and removed-dispatch controls
fail independent assertions. Source-route progress uses completed source writes,
not elapsed-cycle estimates.

The current bounded closeout leaves Tank at unsupported PEA0x4879/PC0xEC32,
tick8718556 after9 completed fields. RECURSION reaches all four source
predicates but becomes terminal after3599 completed steps, short of3600,
and reaches the frozen7200-field cap. The old native status0 report remains
historical rejected evidence; the tool now fails an incomplete field cap.
The [binding halt disposition](../.planning/phases/GW-06-shared-repairs-and-two-playable-routes/06-04-HALT-DISPOSITION.md)
records the reference-host delivery dependency and required replanning. No
input retiming, synthesized step or PEA correction was applied after that halt.

## Interrupts

Added in plan GW-02-10 (D-22). The run loop advances the VDP, then, before each
instruction fetch, asks `gw_vdp_irq_level` for the request level. Acceptance happens only at
an instruction boundary and only when the level exceeds the SR interrupt mask
(`(SR >> 8) & 7`); a level equal to or below the mask is postponed and the CPU steps
normally (MC68000UM: pending interrupts are detected between instruction executions).
Lowering the mask by MOVE to SR, ANDI to SR or RTE, or enabling a pending source, therefore
lets it in at the next boundary. Level 7 is not produced.

`gw_cpu_accept_interrupt(m, level)` (levels 4 and 6 only) mirrors `trap()` ordering:

1. push the PC (the address of the next instruction, long) and then the SR (word) on the
   supervisor stack through `gw_bus_write` (SR at A7, PC at A7 + 2); a failing write stops
   with the usual sticky unsupported-address stop and nothing is half-applied to A7;
2. read the autovector `(24 + level) * 4` through `gw_bus_read`: `0x70` for level 4 (vector
   28) and `0x78` for level 6 (vector 30), per MC68000UM;
3. set S, clear T, raise the mask to the level, keep the CCR, jump to the vector contents
   (an odd target stops as an unsupported address);
4. acknowledge the taken source with `gw_vdp_irq_ack`;
5. charge `GW_INTERRUPT_TICKS` = 44 clocks * 7 = 308 ticks in total, bus ticks included
   (MC68000UM "Interrupt 44(5/3)" with a 4-clock acknowledge cycle). It counts as one
   exception, not an instruction.

Limitation (A11): acknowledge-cycle variability is not modeled; the 44-clock total is fixed.
The saved SR keeps only the implemented bits.

STOP wake (plan 02-18, MC68000UM STOP): `stop #imm` loads SR and stops. While stopped, the
run loop advances time and the VDP in steps of at most one line (never past the next queued
event, a scheduled VINT or HINT or the target). An interrupt above the SR mask is accepted through
`gw_cpu_accept_interrupt` and the stacked PC is the instruction after STOP, so RTE continues
there. With no wake source the run returns `GW_STOP_CPU_STOPPED` at the target. Console
reset also wakes it. Evidence: irq seam case `stop-wake-vint` and `cpu_interrupt`.
Evidence: `cpu_interrupt` (authored from MC68000UM text, hooks builds) and the
`vdp_irq_seam` ROM described in [video.md](video.md).

## Evidence

Each family is checked against pinned SingleStepTests vectors through a private
sparse-memory overlay (see `tests/vectors/README.md`). Sub-form denominators:

| Source file | Sub-form: records |
|---|---|
| `v1/NOP.json.bin` | NOP: 2500 |
| `v1/MOVE.q.json.bin` | MOVEQ: 2500 |
| `v1/MOVE.w.json.bin` | MOVE: 2500 |
| `v1/MOVE.b.json.bin` | MOVE: 2500 |
| `v1/MOVE.l.json.bin` | MOVE: 2500 |
| `v1/MOVEA.w.json.bin` | MOVEA: 2500 |
| `v1/MOVEA.l.json.bin` | MOVEA: 2500 |
| `v1/LEA.json.bin` | LEA: 2500 |
| `v1/CLR.b.json.bin` | CLR: 2500 |
| `v1/CLR.w.json.bin` | CLR: 2500 |
| `v1/CLR.l.json.bin` | CLR: 2500 |
| `v1/TST.b.json.bin` | TST: 2500 |
| `v1/TST.w.json.bin` | TST: 2500 |
| `v1/TST.l.json.bin` | TST: 2500 |
| `v1/ADD.b.json.bin` | ADD: 1561, ADDI: 116, ADDQ: 823 |
| `v1/ADD.w.json.bin` | ADD: 1538, ADDI: 91, ADDQ: 871 |
| `v1/ADD.l.json.bin` | ADD: 1538, ADDI: 90, ADDQ: 872 |
| `v1/ADDA.w.json.bin` | ADDA: 2500 |
| `v1/ADDA.l.json.bin` | ADDA: 2500 |
| `v1/SUB.b.json.bin` | SUB: 1567, SUBI: 122, SUBQ: 811 |
| `v1/SUB.w.json.bin` | SUB: 1514, SUBI: 100, SUBQ: 886 |
| `v1/SUB.l.json.bin` | SUB: 1527, SUBI: 115, SUBQ: 858 |
| `v1/SUBA.w.json.bin` | SUBA: 2500 |
| `v1/SUBA.l.json.bin` | SUBA: 2500 |
| `v1/CMP.b.json.bin` | CMP: 1991, CMPI: 233, CMPM: 276 |
| `v1/CMP.w.json.bin` | CMP: 2032, CMPI: 207, CMPM: 261 |
| `v1/CMP.l.json.bin` | CMP: 2063, CMPI: 190, CMPM: 247 |
| `v1/CMPA.w.json.bin` | CMPA: 2500 |
| `v1/CMPA.l.json.bin` | CMPA: 2500 |
| `v1/Bcc.json.bin` | Bcc: 2334, BRA: 166 |
| `v1/DBcc.json.bin` | DBcc: 2500 |
| `v1/BSR.json.bin` | BSR: 2500 |
| `v1/JSR.json.bin` | JSR: 2500 |
| `v1/JMP.json.bin` | JMP: 2500 |
| `v1/RTS.json.bin` | RTS: 2500 |
| `v1/BTST.json.bin` | BTST.reg: 2240, BTST.imm: 260 |
| `v1/BSET.json.bin` | BSET.reg: 2219, BSET.imm: 281 |
| `v1/BCLR.json.bin` | BCLR.reg: 2204, BCLR.imm: 296 |
| `v1/BCHG.json.bin` | BCHG.reg: 2225, BCHG.imm: 275 |
| `v1/AND.b.json.bin` | AND: 2324, ANDI: 176 |
| `v1/AND.w.json.bin` | AND: 2342, ANDI: 158 |
| `v1/AND.l.json.bin` | AND: 2371, ANDI: 129 |
| `v1/OR.b.json.bin` | OR: 2339, ORI: 161 |
| `v1/OR.w.json.bin` | OR: 2351, ORI: 149 |
| `v1/OR.l.json.bin` | OR: 2340, ORI: 160 |
| `v1/EOR.b.json.bin` | EOR: 2233, EORI: 267 |
| `v1/EOR.w.json.bin` | EOR: 2237, EORI: 263 |
| `v1/EOR.l.json.bin` | EOR: 2238, EORI: 262 |
| `v1/NOT.b.json.bin` | NOT: 2500 |
| `v1/NOT.w.json.bin` | NOT: 2500 |
| `v1/NOT.l.json.bin` | NOT: 2500 |
| `v1/NEG.b.json.bin` | NEG: 2500 |
| `v1/NEG.w.json.bin` | NEG: 2500 |
| `v1/NEG.l.json.bin` | NEG: 2500 |
| `v1/EXT.w.json.bin` | EXT: 2500 |
| `v1/EXT.l.json.bin` | EXT: 2500 |
| `v1/SWAP.json.bin` | SWAP: 2500 |
| `v1/ASL.b.json.bin` | ASL: 2500 |
| `v1/ASL.w.json.bin` | ASL: 1890, ASL.mem: 610 |
| `v1/ASL.l.json.bin` | ASL: 2500 |
| `v1/ASR.b.json.bin` | ASR: 2500 |
| `v1/ASR.w.json.bin` | ASR: 1903, ASR.mem: 597 |
| `v1/ASR.l.json.bin` | ASR: 2500 |
| `v1/LSL.b.json.bin` | LSL: 2500 |
| `v1/LSL.w.json.bin` | LSL: 1888, LSL.mem: 612 |
| `v1/LSL.l.json.bin` | LSL: 2500 |
| `v1/LSR.b.json.bin` | LSR: 2500 |
| `v1/LSR.w.json.bin` | LSR: 1875, LSR.mem: 625 |
| `v1/LSR.l.json.bin` | LSR: 2500 |
| `v1/ROL.b.json.bin` | ROL: 2500 |
| `v1/ROL.w.json.bin` | ROL: 1902, ROL.mem: 598 |
| `v1/ROL.l.json.bin` | ROL: 2500 |
| `v1/ROR.b.json.bin` | ROR: 2500 |
| `v1/ROR.w.json.bin` | ROR: 1866, ROR.mem: 634 |
| `v1/ROR.l.json.bin` | ROR: 2500 |
| `v1/MOVEtoSR.json.bin` | MOVEtoSR: 2500 |
| `v1/MOVEfromSR.json.bin` | MOVEfromSR: 2500 |
| `v1/MOVEtoCCR.json.bin` | MOVEtoCCR: 2500 |
| `v1/ANDItoSR.json.bin` | ANDItoSR: 2500 |
| `v1/ORItoSR.json.bin` | ORItoSR: 2500 |
| `v1/EORItoSR.json.bin` | EORItoSR: 2500 |
| `v1/ANDItoCCR.json.bin` | ANDItoCCR: 2500 |
| `v1/ORItoCCR.json.bin` | ORItoCCR: 2500 |
| `v1/EORItoCCR.json.bin` | EORItoCCR: 2500 |

The `CMP.*` files also hold 784 CMPM records (184 apply); CMPM is implemented
with the `(Ay)+,(Ax)+` operand order, two operand reads and no write, and its
measured timing class is `exact` (MC68000UM Table 8-11, zero short or long
deviation across every applicable full-lane record), recorded in
`tests/vectors/manifest.json`. Per-sub-form
pass/unsupported counts are in `tests/vectors/README.md`.
Only supervisor, non-trace vectors apply; user/trace states and address-error
vectors are counted as unsupported with their reason and never as passes.
Hardware cycle timing, the prefetch queue and bus-cycle order remain unchecked.
The Genesis read-modify-write write completion question remains UNKNOWN: TAS is
implemented for its semantics with an `approximate` timing class, never as a
write-completion claim.
The vector lane's separate `timing` object compares observed clocks with the
MAME-derived test `length` only for sub-forms the manifest classes `exact`; the
five excluded families (CLR, MOVEfromSR, TAS, DIVS, DIVU) record a reason and
report `not_compared` instead (see Timing model and authority). CLR does not
model the 68000's read-before-write cycle, long writes to `-(An)` store the high
word first, and an odd word or long access stops with
`GW_STOP_UNSUPPORTED_ADDRESS` instead of raising the address-error frame.

## Timing model and authority

`exact` is a claim about the deterministic model, not hardware cycle accuracy:
an observed clock is the model's tick delta and the test length it is compared
with is MAME-derived agreement, not a hardware measurement. Every sub-form
carries exactly one class from the closed set `exact`, `approximate`,
`unmodeled` and `excluded`, and only `exact` sub-forms are compared at all. CLR,
MOVEfromSR, TAS, DIVS and DIVU are approximately timed, each with its reason in
`tests/vectors/manifest.json`: CLR and MOVEfromSR omit the read-before-write bus
cycle, TAS timing is disputed between authorities, and DIVS/DIVU charge the
manual's maximum basic clock count rather than an operand-dependent
microalgorithm. Nothing in this table promotes a family to `exact`, and no
public cycle API or `GW_API_VERSION` change accompanies it.

Phase 27 re-ran the full 127-file / 317,500-record lane on the exact phase
source and re-calibrated every `exact` sub-form with zero short or long deviation,
each keeping its cited MC68000UM table in the committed per-form record
`tests/vectors/timing_calibration.json`. The same run measured 84.64 MiB peak
RSS and 5.43 s wall against the declared 256 MiB and 120 s maxima in
`tests/vectors/bounds.json`; those maxima bound the lane's resources, not a
hardware-clock claim. This is a model result on the exact source, not a
hardware-cycle measurement.

Where the manual and the errata disagree, the manual total is the primary claim
and the errata is recorded beside it. Where errata contradicts the manual's read
count (RTR), only the clock total is asserted.

| Family | Manual / primary | Errata / secondary | Recorded choice |
|---|---|---|---|
| TAS | MC68000UM Table 8-6: `4(1/0)` register, `14(2/1)+` memory; §4.1.3/5.1.3 indivisible 10-clock read-modify-write | Yacht: `10(1/1)+EA`, 10-clock read-modify-write; the upstream README notes the five-cycle read-modify-write is not modeled | Semantics only; timing class `approximate`; no exact TAS total is claimed and no five-cycle number is used; Genesis write completion remains UNKNOWN |
| RTR | MC68000UM Table 8-12: `20(2/0)` | Yacht: `20(5/0)`, with the manual's read count wrong | The 20-clock total only; never a read count |
| MOVEP | §7: 24 clocks word, 32 long (8-bit-bus section) | §8/Table 8-13 and Yacht: 16 clocks word, 24 long on a 16-bit bus | The §8 16-bit-bus values; the section difference is recorded. Both even and odd base addresses are legal, and the model accesses ascending addresses `base+2*i` with the register written once. Measured class `exact` (zero deviation, Table 8-13) |
| ADDQ.W to An | MC68000UM Table 8-12: `4(1/0)` | Yacht uses 8; disputed | The dispute is recorded; the current model total is unchanged and the sub-form is `approximate` |
| NEGX | MC68000UM Table 8-6: `4(1/0)` byte/word and `6(1/0)` long register; `8(1/1)+EA` byte/word and `12(1/2)+EA` long memory | — | Totals applied through `instruction_clocks`; the long-memory model target is `12+EA+4`, four clocks above the table total, recorded as a known model deviation (the zero-deviation timing class is corpus agreement, not manual equality) |
| ABCD, SBCD, NBCD | MC68000UM Table 8-11 register `6(1/0)`; Table 8-6 NBCD register `6(1/0)` and memory `8(1/1)+EA` | Hardware capture for N/V (see above) | Register six clocks, NBCD memory `8+EA`; N/V are hardware-captured and compared only through the mask. The predecrement pair forms charge 18 clocks with measured class `exact` (zero deviation, Table 8-11) |
| EXG | MC68000UM Table 8-12: `6(1/0)` | — | Six clocks, no flags |
| ROXL, ROXR | MC68000UM Table 8-7: `6+2n` byte/word, `8+2n` long register, `8(1/1)+EA` word memory | — | Totals applied through `instruction_clocks` |
| DIVS | MC68000UM Table 8-4: `158(1/0)+*` maximum | — | Class `approximate`; maximum plus EA time, never exact |

The authoritative machine-readable form of these choices is the manifest's
`timing_class`/`timing_reason` pair; the vector lane's `timing` object reports
`exact`, `short`, `long` or `not_compared` per sub-form, and a timing deviation
never changes a semantic pass or fail.

## v0.6.0 evidence

The v0.6.0 evidence denominator is 127 upstream files and 317,500 records: 60,530 pass, 0 fail, 16,916 unsupported and 240,054 excluded.

The exclusion classes are state-user-trace 237,898, address-error-frame 13,949, state-supervisor-write 2,312, exception-frame 1,891 and instruction-form 920.

The four timing classes are exact 54 unique sub-form names across 79 (file, sub-form) pairs, approximate 54 across 96 pairs, unmodeled 0 and excluded 3 across 5 pairs.

3 sub-form names carry timing class excluded: LINEA, LINEF and SUBX.reg.

Five families (CLR, MOVEfromSR, TAS, DIVS and DIVU) are excluded from timing comparison and report not_compared.

The authored per-form contract tests/api/cpu_timing_contract.c carries 54 exact sub-forms across 40 family tokens.

The Genesis read-modify-write write-completion behaviour of TAS remains UNKNOWN.

No cycle-accuracy or whole-game-compatibility claim is made.

The timing class `exact` is a model claim rather than hardware cycle accuracy:
an observed clock is the deterministic model's tick delta, and the compared
test length is MAME-derived agreement, not a hardware measurement. The two
`excluded` vocabularies stay distinct and must not be conflated. The three
sub-form names above carry timing class `excluded`; the five families listed
separately are approximately timed and excluded only from comparison, report
`not_compared`, and are never counted as `excluded` records. Every count in
this section is recomputed from committed evidence by
`tests/evidence/phase28_release_docs_contract.py`.
