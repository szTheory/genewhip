"""Contract test for the closed genewhip-bootcheck-v1 schema and validator.

Runs bootcheck.py --self-test, then drives --validate and
--validate --require-public over a valid record and a mutant matrix written to
a temporary directory. Also asserts the committed schema is closed JSON Schema
draft 2020-12 with the exact outcome and stage vocabularies.
"""
import copy
import json
import pathlib
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
BOOTCHECK = ROOT / "scripts" / "evidence" / "bootcheck.py"
SCHEMA = ROOT / "evidence" / "genewhip-bootcheck-v1.schema.json"

OUTCOMES = ["pass", "fail", "unsupported", "skipped", "unknown", "infrastructure-error"]
STAGES = ["load", "boot", "interaction", "sustained", "completion"]
DISPOSITIONS = ["reproduced", "resolved", "changed-cause", "not-reproduced", "unknown"]
PRIOR_OBSERVATIONS = ["working-control", "core-black-frames", "black-on-launch",
                      "content-load-rejection", "partial-render", "progression-stall",
                      "region-warning"]

FAILURES = []


def fail(name, detail):
    FAILURES.append(f"{name}: {detail}")


def check(name, condition, detail=""):
    if not condition:
        fail(name, detail)
        raise AssertionError(f"{name}: {detail}")


def run(*arguments):
    return subprocess.run(
        [sys.executable, "-I", str(BOOTCHECK), *map(str, arguments)],
        cwd=ROOT, text=True, capture_output=True, timeout=30)


def valid_record():
    return {
        "schema": "genewhip-bootcheck-v1",
        "visibility": "public",
        "outcome": "pass",
        "reason": "pipeline-integration",
        "reached_stage": "boot",
        "fixture": {"id": "genewhip-seam-ports-v1", "sha256": "a" * 64},
        "source": {"revision": "b" * 40, "state": "clean"},
        "build": {"identity": "c" * 64},
        "profile": "va3-ntsc-u-v1",
        "input": {"program": "none", "sha256": "d" * 64},
        "settings": {
            "diagnostics": False,
            "audio_rate_hz": 0,
            "save_profile": "none",
            "mapper_profile": "none",
            "reset_policy": "deterministic-zero",
        },
        "host": {"identity": "e" * 64},
        "identities": {"source_sha256": "f" * 64, "candidate_sha256": "0" * 64},
    }


def changed(base, path, value=None, *, delete=False):
    record = copy.deepcopy(base)
    parts = path.split(".")
    target = record
    for part in parts[:-1]:
        target = target[part]
    if delete:
        del target[parts[-1]]
    else:
        target[parts[-1]] = value
    return record


def expect_accept(name, record, *extra):
    result = run("--validate", record, *extra)
    check(name, result.returncode == 0, f"exit {result.returncode}: {result.stderr}")
    check(name, "pass" in result.stdout, f"missing pass line: {result.stdout!r}")


def expect_reject(name, record, *extra):
    result = run("--validate", record, *extra)
    check(name, result.returncode == 1, f"exit {result.returncode}: {result.stdout}")
    check(name, "REJECT:" in result.stderr, f"missing REJECT: {result.stderr!r}")


def schema_contract():
    schema = json.loads(SCHEMA.read_text())
    check("schema-draft", schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema",
          schema.get("$schema"))
    check("schema-root-closed", schema.get("additionalProperties") is False,
          "root additionalProperties must be false")
    stack = [schema]
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            continue
        if node.get("type") == "object":
            check("schema-closed", node.get("additionalProperties") is False,
                  f"object without additionalProperties false: {node.get('title', node)}")
        for key in ("properties", "items"):
            child = node.get(key)
            if isinstance(child, dict):
                stack.extend(child.values())
            elif isinstance(child, list):
                stack.extend(child)
    properties = schema["properties"]
    check("schema-outcomes", properties["outcome"]["enum"] == OUTCOMES,
          properties["outcome"]["enum"])
    check("schema-stages", properties["reached_stage"]["enum"] == STAGES,
          properties["reached_stage"]["enum"])
    rebaseline = properties["rebaseline"]
    check("schema-rebaseline-closed",
          rebaseline.get("type") == "object" and rebaseline.get("additionalProperties") is False,
          rebaseline)
    check("schema-dispositions",
          rebaseline["properties"]["disposition"]["enum"] == DISPOSITIONS,
          rebaseline["properties"]["disposition"].get("enum"))
    check("schema-prior-observations",
          rebaseline["properties"]["prior_observation"]["enum"] == PRIOR_OBSERVATIONS,
          rebaseline["properties"]["prior_observation"].get("enum"))
    for required in ("schema", "visibility", "outcome", "reason", "reached_stage",
                     "fixture", "source", "build", "profile", "input", "settings",
                     "host", "identities"):
        check(f"schema-required-{required}", required in schema["required"], required)

    # The Python validator rejects the parent-segment identifiers "." and "..".
    # The published schema must encode the equivalent exclusion, or a consumer
    # that validates with the schema alone would accept a parent-segment id.
    identifier_nodes = {
        "fixture.id": properties["fixture"]["properties"]["id"],
        "profile": properties["profile"],
        "input.program": properties["input"]["properties"]["program"],
    }
    for name, node in identifier_nodes.items():
        pattern = node.get("pattern")
        check(f"schema-{name}-pattern", pattern == "^[A-Za-z0-9_.-]{1,128}$", pattern)
        excluded = node.get("not", {}).get("enum")
        check(f"schema-{name}-parent-exclusion", excluded == [".", ".."], excluded)
        for value in (".", ".."):
            accepted = (re.fullmatch(pattern, value) is not None
                        and value not in excluded)
            check(f"schema-{name}-rejects-{value}", not accepted,
                  f"schema accepts the parent-segment id {value!r} for {name}")


def main():
    try:
        schema_contract()

        result = run("--self-test")
        check("self-test-exit", result.returncode == 0, result.stderr)
        check("self-test-pass-line", "pass" in result.stdout, result.stdout)

        base = valid_record()
        with tempfile.TemporaryDirectory(prefix="gw-bootcheck-contract-") as directory:
            directory = pathlib.Path(directory)

            def write(name, record):
                path = directory / f"{name}.json"
                path.write_text(json.dumps(record))
                return path

            expect_accept("valid-public", write("valid", base))

            for key in ("outcome", "reason", "reached_stage", "fixture.id",
                        "fixture.sha256", "source.revision", "build.identity",
                        "host.identity"):
                expect_reject(f"missing-{key}", write(f"missing-{key}",
                                                      changed(base, key, delete=True)))

            expect_reject("unknown-outcome",
                          write("unknown-outcome", changed(base, "outcome", "bogus")))
            expect_reject("unknown-stage",
                          write("unknown-stage", changed(base, "reached_stage", "diagnosis")))
            expect_reject("extra-top-key",
                          write("extra-top-key", changed(base, "extra", 1)))

            for field, value, label in (
                ("fixture.id", "/absolute/path", "absolute-fixture"),
                ("profile", "back\\slash", "backslash-profile"),
                ("input.program", "C:drive", "drive-input"),
                ("fixture.id", "../parent", "parent-fixture"),
                ("fixture.id", "..", "dotdot-fixture"),
                ("profile", ".", "dot-profile"),
                ("input.program", "..", "dotdot-input"),
            ):
                expect_reject(label, write(label, changed(base, field, value)))

            expect_reject("bad-digest",
                          write("bad-digest", changed(base, "fixture.sha256", "g" * 64)))
            expect_reject("bad-revision",
                          write("bad-revision", changed(base, "source.revision", "z" * 40)))
            expect_reject("missing-settings-key",
                          write("missing-settings-key",
                                changed(base, "settings.reset_policy", delete=True)))

            private = changed(base, "visibility", "private")
            private_path = write("private", private)
            expect_accept("private-accepted-by-validate", private_path)
            expect_reject("private-rejected-by-require-public", private_path,
                          "--require-public")

            with_rebaseline = copy.deepcopy(base)
            with_rebaseline["rebaseline"] = {
                "disposition": "reproduced", "prior_observation": "black-on-launch"}
            expect_accept("rebaseline-accepted", write("rebaseline", with_rebaseline))

            unrun = copy.deepcopy(base)
            unrun["visibility"] = "private"
            unrun["outcome"] = "unknown"
            unrun["reason"] = "private-rom-not-available"
            unrun["reached_stage"] = "load"
            unrun["fixture"]["sha256"] = None
            unrun["input"]["sha256"] = None
            unrun["rebaseline"] = {
                "disposition": "unknown", "prior_observation": "content-load-rejection"}
            expect_accept("unrun-null-digests-accepted", write("unrun", unrun))

            for outcome in ("pass", "fail", "unsupported", "skipped", "infrastructure-error"):
                mutant = copy.deepcopy(unrun)
                mutant["outcome"] = outcome
                expect_reject(f"null-digests-{outcome}",
                              write(f"null-{outcome}", mutant))
            for disposition in ("reproduced", "resolved", "changed-cause", "not-reproduced"):
                mutant = copy.deepcopy(unrun)
                mutant["rebaseline"]["disposition"] = disposition
                expect_reject(f"null-digests-{disposition}",
                              write(f"null-disp-{disposition}", mutant))
            expect_reject("null-digests-no-rebaseline",
                          write("null-no-rebaseline", changed(unrun, "rebaseline", delete=True)))
            expect_reject("unknown-disposition",
                          write("bad-disposition",
                                changed(with_rebaseline, "rebaseline.disposition", "bogus")))
            expect_reject("unknown-prior-observation",
                          write("bad-prior",
                                changed(with_rebaseline, "rebaseline.prior_observation", "bogus")))
            expect_reject("extra-rebaseline-key",
                          write("extra-rebaseline",
                                changed(with_rebaseline, "rebaseline.extra", 1)))
            expect_reject("missing-rebaseline-key",
                          write("missing-rebaseline",
                                changed(with_rebaseline, "rebaseline.disposition", delete=True)))

            oversized = directory / "oversized.json"
            oversized.write_bytes(b" " * (1024 * 1024 + 1))
            expect_reject("oversized", oversized)
    except AssertionError:
        pass
    except Exception as error:  # noqa: BLE001 - report and fail the contract
        fail("unexpected", f"{type(error).__name__}: {error}")

    if FAILURES:
        print("FAIL: bootcheck contract")
        for failure in FAILURES:
            print(f"  {failure}", file=sys.stderr)
        return 1
    print("bootcheck_contract: pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
