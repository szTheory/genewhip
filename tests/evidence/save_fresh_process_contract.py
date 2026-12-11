#!/usr/bin/env python3
"""Three-real-process battery-save continuation harness.

Process A runs the authored fixture with no save and writes a fresh container.
Process B starts from only A's container bytes, reaches the continued branch and
writes a new container. Process C starts from B's and reaches the residue branch.
Negative controls seed a missing, foreign, truncated, oversized, corrupt-magic
or corrupt-version container and must all stay fresh.

Only repository-relative source paths and temporary paths are used; the harness
never prints home paths, ROM bytes or save bytes.
"""
import argparse
import json
import pathlib
import subprocess
import sys
import tempfile

HEADER_SIZE = 36
PAYLOAD_SIZE = 8192
CONTAINER_SIZE = HEADER_SIZE + PAYLOAD_SIZE


class ContractError(AssertionError):
    pass


def check(condition, name):
    if not condition:
        raise ContractError(name)


def parse_stdout(text):
    fields, final = [], None
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        if "peek" in record:
            final = record
        elif "fnv1a64" in record:
            fields.append(record)
    check(final is not None, "headless printed a final peek line")
    check(len(fields) == 8, "headless printed eight field lines")
    return fields, final


def parse_container(data):
    check(len(data) == CONTAINER_SIZE, "container is exactly 8228 bytes")
    check(data[0:4] == b"GWSV", "container magic")
    check(int.from_bytes(data[4:6], "little") == 1, "container version")
    check(int.from_bytes(data[6:8], "little") == HEADER_SIZE, "container header size")
    check(int.from_bytes(data[8:12], "little") == 1, "container profile")
    check(int.from_bytes(data[12:16], "little") == PAYLOAD_SIZE, "container save size")
    return data[HEADER_SIZE:CONTAINER_SIZE]


def sram_word(payload):
    return (payload[0] << 8) | payload[1]


def invoke(headless, fixture, run_dir, seed=None, expect_reject=None, expect_preserved=None):
    save_path = run_dir / "save.gwsv"
    if seed is not None:
        save_path.write_bytes(seed)
    command = [str(headless), str(fixture), "--fields", "8", "--save-profile", "sram-8k",
               "--save", str(save_path), "--peek", "0x00ff0010", "2"]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    check(result.returncode == 0, f"headless exited zero ({run_dir.name})")
    if expect_reject is not None:
        check(expect_reject in result.stderr, f"typed rejection {expect_reject!r} ({run_dir.name})")
    check(save_path.is_file(), f"container written ({run_dir.name})")
    fields, final = parse_stdout(result.stdout)
    if expect_preserved is not None:
        check(save_path.read_bytes() == expect_preserved,
              f"existing save preserved ({run_dir.name})")
        payload = None
    else:
        payload = parse_container(save_path.read_bytes())
    return {
        "fields": fields,
        "final": final,
        "payload": payload,
        "marker": int(final["peek"], 16),
        "word": sram_word(payload) if payload is not None else None,
        "hash": fields[-1]["fnv1a64"],
        "container": save_path.read_bytes(),
        "stderr": result.stderr,
    }


def assert_state(run, expected, name):
    check(run["marker"] == expected["ram_marker"], f"{name} RAM marker")
    check(run["word"] == expected["sram_word"], f"{name} SRAM word")


def flip_container(valid, offset, value):
    data = bytearray(valid)
    data[offset] = value
    return bytes(data)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", required=True, type=pathlib.Path)
    parser.add_argument("--fixture", required=True, type=pathlib.Path)
    parser.add_argument("--oracle", required=True, type=pathlib.Path)
    args = parser.parse_args(argv[1:])

    headless = args.headless.resolve()
    fixture = args.fixture.resolve()
    oracle = json.loads(args.oracle.resolve().read_text())
    fresh, continued, residue = (oracle["states"][name] for name in ("fresh", "continued", "residue"))

    with tempfile.TemporaryDirectory(prefix="genewhip-save-fresh-") as temporary:
        root = pathlib.Path(temporary)

        def run_dir(name):
            path = root / name
            path.mkdir()
            return path

        a = invoke(headless, fixture, run_dir("a"))
        assert_state(a, fresh, "process A")
        check("SAVE: reject" not in a["stderr"], "process A has no missing-save rejection")

        b = invoke(headless, fixture, run_dir("b"), seed=a["container"])
        assert_state(b, continued, "process B")
        check(b["hash"] != a["hash"], "process B field hash differs from A")

        c = invoke(headless, fixture, run_dir("c"), seed=b["container"])
        assert_state(c, residue, "process C")
        check(c["hash"] != b["hash"] and c["hash"] != a["hash"], "process C field hash is distinct")

        # Determinism: repeat A and B with identical inputs.
        a2 = invoke(headless, fixture, run_dir("a2"))
        check(a2["hash"] == a["hash"] and a2["container"] == a["container"],
              "repeat A is deterministic")
        b2 = invoke(headless, fixture, run_dir("b2"), seed=a2["container"])
        check(b2["hash"] == b["hash"] and b2["container"] == b["container"],
              "repeat B is deterministic")

        # Missing-save control in its own directory stays fresh.
        missing = invoke(headless, fixture, run_dir("missing"))
        assert_state(missing, fresh, "missing save")
        check("SAVE: reject" not in missing["stderr"], "missing save is not a rejection")

        valid = a["container"]
        controls = {
            "foreign-digest": (flip_container(valid, 20, valid[20] ^ 0x01), "SAVE: reject identity"),
            "truncated": (valid[:CONTAINER_SIZE - 1], "SAVE: reject payload-size"),
            "oversized": (valid + b"\x00", "SAVE: reject payload-size"),
            "corrupt-magic": (flip_container(valid, 0, ord("X")), "SAVE: reject magic"),
            "corrupt-version": (flip_container(valid, 4, 2), "SAVE: reject version"),
        }
        for name, (seed, rejection) in controls.items():
            run = invoke(headless, fixture, run_dir(f"neg-{name}"), seed=seed,
                         expect_reject=rejection, expect_preserved=seed)
            check(run["hash"] == a["hash"] and run["marker"] == a["marker"],
                  f"negative control {name} stays fresh")
            check(run["word"] is None,
                  f"negative control {name} preserves the rejected save bytes")

    print("PASS: save_fresh_process_contract")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except ContractError as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
