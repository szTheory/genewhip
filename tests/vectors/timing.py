#!/usr/bin/env python3
"""The one timing classification rule for the vector lane; standard library only.

A sub-form's class is derived from a measured full-lane authoring run, never
hand-listed. `exact` is a claim about the deterministic model, not hardware
cycle accuracy: it requires a manual total citation and zero measured short or
long records across every applicable full-lane record.
"""

TIMING_CLASSES = ("exact", "approximate", "unmodeled", "excluded")

# The five families the exact set excludes (TIME-04), each with its recorded
# reason. These are approximate even when the form is not dispatched, because
# the class records the timing claim, not the dispatch status.
NON_EXACT = {
    "CLR": "model omits the documented read-before-write; measured 2-10 clocks short",
    "MOVEfromSR": "model omits the documented read-before-write; measured 4 clocks short",
    "TAS": "Genesis read-modify-write write completion UNKNOWN; upstream five-cycle RMW "
           "caveat; manual 14 vs Yacht 10 disputed; approximate only",
    "DIVS": "model charges the manual maximum, not the operand-dependent algorithm",
    "DIVU": "model charges the manual maximum; measured 12-130 clocks long",
}

# Manual-total citations for every dispatched sub-form except the five locked
# exclusions. This is a citation table, not a class list: a form absent
# from it can never be `exact`, which enforces TIME-04's "manual total the core
# implements literally". The table names the MC68000UM section 8 execution-time
# table for the family that table lists; standard single-EA ALU, move, bit,
# conditional and frame instructions cite the effective-address table, since
# their totals are the base time plus that table's EA time.
MANUAL_TOTAL = {
    # Table 8-1: effective-address calculation times (base + EA families).
    "ADD": "MC68000UM Table 8-1",
    "ADDA": "MC68000UM Table 8-1",
    "ADDI": "MC68000UM Table 8-1",
    "ADDQ": "MC68000UM Table 8-1",
    "AND": "MC68000UM Table 8-1",
    "ANDI": "MC68000UM Table 8-1",
    "ANDItoCCR": "MC68000UM Table 8-1",
    "ANDItoSR": "MC68000UM Table 8-1",
    "BCHG.imm": "MC68000UM Table 8-1",
    "BCHG.reg": "MC68000UM Table 8-1",
    "BCLR.imm": "MC68000UM Table 8-1",
    "BCLR.reg": "MC68000UM Table 8-1",
    "BRA": "MC68000UM Table 8-1",
    "BSET.imm": "MC68000UM Table 8-1",
    "BSET.reg": "MC68000UM Table 8-1",
    "BSR": "MC68000UM Table 8-1",
    "BTST.imm": "MC68000UM Table 8-1",
    "BTST.reg": "MC68000UM Table 8-1",
    "Bcc": "MC68000UM Table 8-1",
    "CMP": "MC68000UM Table 8-1",
    "CMPA": "MC68000UM Table 8-1",
    "CMPI": "MC68000UM Table 8-1",
    "DBcc": "MC68000UM Table 8-1",
    "EOR": "MC68000UM Table 8-1",
    "EORI": "MC68000UM Table 8-1",
    "EORItoCCR": "MC68000UM Table 8-1",
    "EORItoSR": "MC68000UM Table 8-1",
    "EXT": "MC68000UM Table 8-1",
    "MOVE": "MC68000UM Table 8-1",
    "MOVEA": "MC68000UM Table 8-1",
    "MOVEQ": "MC68000UM Table 8-1",
    "MOVEtoCCR": "MC68000UM Table 8-1",
    "NEG": "MC68000UM Table 8-1",
    "NOP": "MC68000UM Table 8-1",
    "NOT": "MC68000UM Table 8-1",
    "OR": "MC68000UM Table 8-1",
    "ORI": "MC68000UM Table 8-1",
    "ORItoCCR": "MC68000UM Table 8-1",
    "ORItoSR": "MC68000UM Table 8-1",
    "RTS": "MC68000UM Table 8-1",
    "SUB": "MC68000UM Table 8-1",
    "SUBA": "MC68000UM Table 8-1",
    "SUBI": "MC68000UM Table 8-1",
    "SUBQ": "MC68000UM Table 8-1",
    "SWAP": "MC68000UM Table 8-1",
    "TST": "MC68000UM Table 8-1",
    # Table 8-4: multiply and divide (MULS/MULU; DIVS/DIVU are locked non-exact).
    "MULS": "MC68000UM Table 8-4",
    "MULU": "MC68000UM Table 8-4",
    # Table 8-6: the standard instruction group (Scc, NBCD, NEGX; CLR/TAS locked out).
    "Scc.reg": "MC68000UM Table 8-6",
    "NBCD": "MC68000UM Table 8-6",
    "NEGX.b": "MC68000UM Table 8-6",
    "NEGX.w": "MC68000UM Table 8-6",
    "NEGX.l": "MC68000UM Table 8-6",
    # Table 8-7: shift and rotate.
    "ASL": "MC68000UM Table 8-7",
    "ASL.mem": "MC68000UM Table 8-7",
    "ASR": "MC68000UM Table 8-7",
    "ASR.mem": "MC68000UM Table 8-7",
    "LSL": "MC68000UM Table 8-7",
    "LSL.mem": "MC68000UM Table 8-7",
    "LSR": "MC68000UM Table 8-7",
    "LSR.mem": "MC68000UM Table 8-7",
    "ROL": "MC68000UM Table 8-7",
    "ROL.mem": "MC68000UM Table 8-7",
    "ROR": "MC68000UM Table 8-7",
    "ROR.mem": "MC68000UM Table 8-7",
    "ROXL": "MC68000UM Table 8-7",
    "ROXL.mem": "MC68000UM Table 8-7",
    "ROXR": "MC68000UM Table 8-7",
    "ROXR.mem": "MC68000UM Table 8-7",
    # Table 8-10: JMP, JSR, LEA, PEA and MOVEM.
    "JMP": "MC68000UM Table 8-10",
    "JSR": "MC68000UM Table 8-10",
    "LEA": "MC68000UM Table 8-10",
    "MOVEM.l": "MC68000UM Table 8-10",
    "MOVEM.w": "MC68000UM Table 8-10",
    "PEA": "MC68000UM Table 8-10",
    # Table 8-11: BCD and extended arithmetic (ADDX/SUBX register and predecrement
    # pair, ABCD/SBCD register and predecrement pair, CMPM postincrement pair).
    "ADDX.reg": "MC68000UM Table 8-11",
    "ADDX.mem": "MC68000UM Table 8-11",
    "SUBX.mem": "MC68000UM Table 8-11",
    "ABCD.reg": "MC68000UM Table 8-11",
    "ABCD.mem": "MC68000UM Table 8-11",
    "SBCD.reg": "MC68000UM Table 8-11",
    "SBCD.mem": "MC68000UM Table 8-11",
    "CMPM": "MC68000UM Table 8-11",
    # Table 8-6: Scc memory and its 8(1/1)+EA total.
    "Scc.mem": "MC68000UM Table 8-6",
    # Table 8-13: MOVEP on a 16-bit bus (16 clocks word, 24 long).
    "MOVEP.w": "MC68000UM Table 8-13",
    "MOVEP.l": "MC68000UM Table 8-13",
    # Table 8-12: EXG, LINK/UNLINK, MOVE from/to USP, MOVE to SR, RESET, STOP, RTR, RTE.
    "LINK": "MC68000UM Table 8-12",
    "LINK.A7": "MC68000UM Table 8-12",
    "MOVEfromUSP": "MC68000UM Table 8-12",
    "MOVEtoSR": "MC68000UM Table 8-12",
    "MOVEtoUSP": "MC68000UM Table 8-12",
    "RESET": "MC68000UM Table 8-12",
    "STOP": "MC68000UM Table 8-12",
    "UNLINK": "MC68000UM Table 8-12",
    "UNLINK.A7": "MC68000UM Table 8-12",
    "EXG.DD": "MC68000UM Table 8-12",
    "EXG.AA": "MC68000UM Table 8-12",
    "EXG.DA": "MC68000UM Table 8-12",
    "RTR": "MC68000UM Table 8-12",
    "RTE": "MC68000UM Table 8-12",
    "CHK": "MC68000UM Table 8-12",
    "TRAPV": "MC68000UM Table 8-12",
    # Table 8-14: TRAP exception processing.
    "TRAP": "MC68000UM Table 8-14",
}

DELTA_KEYS = ("compared", "exact", "short", "long")

# Forms classified `exact` from zero-deviation corpus agreement whose model total
# is nevertheless a known offset from the manual's quoted total. The exact class
# stays a model/corpus claim, but the reason must carry the deviation so the
# citation is not read as raw manual equality.
MANUAL_DEVIATION = {
    "NEGX.l": ("the long-memory path charges 12+EA+4, four clocks above the "
               "table's 12(1/2)+EA long-memory total, so the zero-deviation "
               "agreement is with the pinned corpus; the four clocks are a "
               "recorded model deviation"),
}


def aggregate_stats(report):
    """Merge the authoring report's per-source timing stats into one dict per sub-form.

    Every source that declares a sub-form contributes to the same totals, so an
    exact claim covers the whole denominator rather than one file's sample. The
    authoring report is required: without it there is no measurement to classify.
    """
    stats = report.get("timing_stats")
    if not isinstance(stats, dict) or not stats:
        raise ValueError("timing_stats absent: authoring report required")
    merged = {}
    for source, forms in stats.items():
        if not isinstance(forms, dict):
            raise ValueError("timing_stats malformed: %s" % (source,))
        for form, cell in forms.items():
            if not isinstance(cell, dict):
                raise ValueError("timing_stats malformed: %s:%s" % (source, form))
            accumulator = merged.setdefault(
                form, {"compared": 0, "exact": 0, "short": 0, "long": 0,
                       "min_delta": None, "max_delta": None})
            for key in DELTA_KEYS:
                accumulator[key] += int(cell.get(key, 0))
            for key, choose in (("min_delta", min), ("max_delta", max)):
                value = cell.get(key)
                if value is None:
                    continue
                current = accumulator[key]
                accumulator[key] = value if current is None else choose(current, value)
    return merged


def classify(form, implemented, stats):
    """One class from the closed set plus its recorded reason.

    Branch order is fixed: the five locked families first (the class records the
    timing claim, not dispatch status), then dispatch status, then the
    zero-clean-retirement case, then the cited zero-deviation case, and finally
    a measured deviation. The function never reads register state and never
    chooses a class from a hand list.
    """
    if form in NON_EXACT:
        return "approximate", NON_EXACT[form]
    if not implemented:
        return "excluded", "not dispatched: timing unclaimed in this phase"
    if not stats or stats.get("compared", 0) == 0:
        return "excluded", "no clean-retirement records on the full lane; timing unclaimed"
    if form in MANUAL_TOTAL and stats.get("short", 0) == 0 and stats.get("long", 0) == 0:
        reason = ("model total equals %s for all applicable full-lane records; "
                  "a model claim, not hardware cycle accuracy" % MANUAL_TOTAL[form])
        if form in MANUAL_DEVIATION:
            reason = ("model total equals %s for all applicable full-lane records; "
                      "%s; a model claim, not hardware cycle accuracy"
                      % (MANUAL_TOTAL[form], MANUAL_DEVIATION[form]))
        return "exact", reason
    return "approximate", ("measured %d short / %d long over %d compared; retiming "
                           "deferred (no shipped total changes this phase)"
                           % (stats["short"], stats["long"], stats["compared"]))
