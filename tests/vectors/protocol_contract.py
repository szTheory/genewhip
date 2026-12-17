#!/usr/bin/env python3
"""Protocol v4 contract: banner, observed clocks, USP seed/compare, STOPPED,
and the defined-CCR mask boundary.

The real adapter is driven with hand-built v4 records so each must-have is proven
against the real core: a NOP reports three fields with a non-negative clock, USP
is seeded from initial[15] (MOVEfromUSP only passes if it is) and compared to
final[15] (a changed final USP is a mismatch), STOP maps to STOPPED, a difference
confined to the mask's undefined bits is `PASS undefined-bit`, and a defined Z
bit difference stays `register mismatch`.

A stub runner then proves the runner's half of the protocol: it answers exactly
the records it receives on stdin, one result line per input record in input
order, deriving each verdict from that record alone. It never reads selected.json
or manifest.json, so its result-line count equals the runner's active set by
construction - at plan 02 and on the final tree after later plan's dispatch gate
and selection regeneration.

`--adapter-only` runs just the direct-adapter cases, so a plan that may not yet
dispatch the newly implemented forms can prove the mask transport without a
selected-lane run.
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent
REG_COUNT = 18
USP = 15
SSP = 16
SR = 17
DEFAULT_MASK = 0xFFFF
PASS = "vector_protocol: PASS (v4 banner, clocks, USP seed/compare, STOPPED and mask boundary)"


REG_INDEX = {**{"d%d" % i: i for i in range(8)},
             **{"a%d" % i: 8 + i for i in range(7)},
             "usp": USP, "ssp": SSP, "sr": SR}


def state(**overrides):
    """18 registers in runner order: D0-D7, A0-A6, USP, SSP, SR."""
    values = [0] * REG_COUNT
    values[SR] = 0x2700
    values[SSP] = 0xFFFF00
    for name, value in overrides.items():
        values[REG_INDEX[name]] = value
    return values


def ram(pairs):
    return [str(len(pairs))] + [str(value) for pair in pairs for value in pair]


def record(opcode, initial, final, pc, final_pc, before, after, mask=DEFAULT_MASK):
    fields = [opcode] + initial + final + [pc, final_pc, mask] + ram(before) + ram(after)
    return " ".join(map(str, fields))


def nop(opcode=0x4E71, words=None, initial=None, final=None, pc=0x1004, final_pc=0x1006,
        mask=DEFAULT_MASK):
    initial = state(usp=0x12345678) if initial is None else initial
    final = list(initial) if final is None else final
    words = [opcode] if words is None else words
    before = [[0x1000 + i, byte]
              for i, byte in enumerate(b for word in words for b in (word >> 8, word & 0xFF))]
    return record(opcode, initial, final, pc, final_pc, before, before, mask)


def adapter(runner, records):
    process = subprocess.run([runner], input="\n".join(records) + "\n",
                             text=True, capture_output=True, timeout=30)
    if process.returncode != 0:
        raise RuntimeError("adapter infrastructure failure: " + process.stderr.strip())
    lines = process.stdout.splitlines()
    if not lines or lines[0] != "v4":
        raise RuntimeError("adapter did not print the v4 banner: " + process.stdout)
    parsed = []
    for line in lines[1:]:
        fields = line.split(" ", 2)
        if len(fields) != 3:
            raise RuntimeError("malformed result line: " + line)
        index, clocks, verdict = fields
        if not clocks.isdigit():
            raise RuntimeError("clocks is not a non-negative integer: " + line)
        parsed.append((index, int(clocks), verdict))
    return parsed


def expect(parsed, index, verdict):
    actual = parsed[index]
    if actual[0] != str(index) or actual[2] != verdict:
        raise RuntimeError("expected %s: %s, got %s" % (index, verdict, actual))
    return actual[1]


def stub_source(mode):
    return f'''#!/usr/bin/env python3
import sys
MODE = {mode!r}
lines = [line for line in sys.stdin.read().splitlines() if line.strip()]
with open(__file__ + ".stdin", "w", encoding="utf-8") as handle:
    handle.write("\\n".join(lines) + ("\\n" if lines else ""))
out = []
for index in range(len(lines)):
    verdict = "PASS"
    if MODE == "stopped" and index == 0:
        verdict = "STOPPED"
    number, clocks = str(index), "4"
    if MODE == "no_clocks" and index == 0:
        clocks = None
    if MODE == "negative" and index == 0:
        clocks = "-1"
    if MODE == "wrong_index" and index == 0:
        number = "1"
    out.append(number + " " + verdict if clocks is None else number + " " + clocks + " " + verdict)
if MODE == "empty":
    out = []
if MODE != "empty" and MODE != "no_banner":
    print("v4")
for line in out:
    print(line)
'''


def run_lane(runner, report):
    return subprocess.run([sys.executable, str(ROOT / "run_vectors.py"),
                           "--runner", str(runner), "--report", str(report)],
                          capture_output=True, text=True, timeout=120)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("runner", help="cpu_vector_runner path")
    parser.add_argument("--adapter-only", action="store_true",
                        help="run the direct-adapter cases and skip the stub-lane integration block")
    args = parser.parse_args()
    initial = state(usp=0x12345678)
    masked_n = list(initial)
    masked_n[SR] = initial[SR] ^ 0x0008  # N only: masked out by 0xFFF5
    defined_z = list(initial)
    defined_z[SR] = initial[SR] ^ 0x0004  # Z only: defined, must mismatch
    parsed = adapter(args.runner, [
        nop(),
        nop(opcode=0x4E68, initial=state(a0=0, usp=0x12345678),
            final=state(a0=0x12345678, usp=0x12345678)),
        nop(opcode=0x4E60, initial=state(a0=0x12345678, usp=0),
            final=state(a0=0x12345678, usp=0x12345678)),
        nop(final=state(usp=0x12345679)),
        # Upstream leaves the final PC unchanged for STOP (the halted CPU keeps
        # the PC at the value it already held), so final_pc equals pc here.
        nop(opcode=0x4E72, words=[0x4E72, 0x2700], pc=0x1004, final_pc=0x1004),
        # Only the masked-out N bit differs: a masked comparison is its own class.
        nop(initial=initial, final=masked_n, mask=0xFFF5),
        # A defined Z bit differs: the mask must not hide it.
        nop(initial=initial, final=defined_z, mask=0xFFF5),
    ])
    expect(parsed, 0, "PASS")                                   # NOP: three fields, clocks >= 0
    expect(parsed, 1, "PASS")                                   # MOVEfromUSP A0: proves USP seed
    expect(parsed, 2, "PASS")                                   # MOVEtoUSP A0
    expect(parsed, 3, "register mismatch")                      # final USP is compared
    expect(parsed, 4, "STOPPED")                                # STOP #0x2700
    expect(parsed, 5, "PASS undefined-bit")                     # masked N-only difference
    expect(parsed, 6, "register mismatch")                      # defined Z-bit difference

    if args.adapter_only:
        print(PASS)
        return

    with tempfile.TemporaryDirectory() as temporary:
        temporary = pathlib.Path(temporary)
        report = temporary / "report.json"
        for mode, reason in (
            ("no_banner", "adapter protocol mismatch"),
            ("empty", "runner dropped outcomes"),
            ("no_clocks", "adapter clocks"),
            ("negative", "adapter clocks"),
            ("wrong_index", "runner ordering mismatch"),
        ):
            stub = temporary / ("stub_" + mode + ".py")
            stub.write_text(stub_source(mode))
            os.chmod(stub, 0o755)
            result = run_lane(stub, report)
            if result.returncode != 2 or reason not in result.stderr:
                raise RuntimeError("wrong rejection for %s: %s%s" % (mode, result.stdout, result.stderr))

        stub = temporary / "stub_ok.py"
        stub.write_text(stub_source("ok"))
        os.chmod(stub, 0o755)
        result = run_lane(stub, report)
        if result.returncode != 0:
            raise RuntimeError("stub lane did not pass: " + result.stderr)
        sidecar = pathlib.Path(str(stub) + ".stdin").read_text()
        received = [line for line in sidecar.splitlines() if line.strip()]
        outcomes = json.loads(report.read_text())["outcomes"]
        report_counts = json.loads(result.stdout)["counts"]
        if report_counts.get("pass") != len(received):
            raise RuntimeError("counts.pass %s != stub input records %d"
                               % (report_counts.get("pass"), len(received)))
        replay = subprocess.run([sys.executable, str(stub)], input=sidecar,
                                capture_output=True, text=True, timeout=60).stdout.splitlines()
        if not replay or replay[0] != "v4" or len(replay) - 1 != len(received):
            raise RuntimeError("stub did not answer one result line per input record")
        dispatched = [row for row in outcomes if "observation" in row]
        if not dispatched or dispatched[0].get("status") != "pass" \
                or dispatched[0].get("observation") != "PASS":
            raise RuntimeError("first dispatched record is not a PASS")

        stub = temporary / "stub_stopped.py"
        stub.write_text(stub_source("stopped"))
        os.chmod(stub, 0o755)
        result = run_lane(stub, report)
        if result.returncode != 0:
            raise RuntimeError("STOPPED stub lane did not pass: " + result.stderr)
        outcomes = json.loads(report.read_text())["outcomes"]
        dispatched = [row for row in outcomes if "observation" in row]
        if not dispatched or dispatched[0].get("status") != "pass" \
                or dispatched[0].get("observation") != "STOPPED":
            raise RuntimeError("STOPPED was not reported as a pass completion")
    print(PASS)


if __name__ == "__main__":
    main()
