#!/usr/bin/env python3
"""Validate genewhip-bootcheck-v1 records against the committed closed contract.

The validator uses only the Python standard library and runs isolated (-I). It
accepts only regular files and reads at most 1 MiB per file, never imports or
executes record content, rejects unknown keys, enums, identifiers and digests
with ``REJECT:`` on stderr and a nonzero exit, and prints one pass line on
success.

The schema mirrors evidence/genewhip-bootcheck-v1.schema.json: the same closed
key set, the six outcomes, the five reached stages, the explicit visibility
field, the identifier patterns and the digest patterns. The exact identifier
values ``.`` and ``..`` match the pattern but are rejected explicitly.
"""
from __future__ import annotations

import argparse
import copy
import hashlib  # noqa: F401 - retained for the public validator surface
import json
import os
import pathlib
import re
import stat
import sys
import tempfile

MAX_RECORD_BYTES = 1024 * 1024

OUTCOMES = ("pass", "fail", "unsupported", "skipped", "unknown", "infrastructure-error")
STAGES = ("load", "boot", "interaction", "sustained", "completion")
STATES = ("clean", "dirty")
VISIBILITIES = ("public", "private")
SAVE_PROFILES = ("none", "sram-8k")
MAPPER_PROFILES = ("none", "sega")
RESET_POLICIES = ("deterministic-zero",)
MAX_AUDIO_RATE_HZ = 192000
DISPOSITIONS = ("reproduced", "resolved", "changed-cause", "not-reproduced", "unknown")
PRIOR_OBSERVATIONS = (
    "working-control", "core-black-frames", "black-on-launch",
    "content-load-rejection", "partial-render", "progression-stall",
    "region-warning",
)

REASON_RE = re.compile(r"^[a-z0-9-]{1,64}$")
IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
REVISION_RE = re.compile(r"^[0-9a-f]{40}$")

TOP_REQUIRED = frozenset({
    "schema", "visibility", "outcome", "reason", "reached_stage", "fixture",
    "source", "build", "profile", "input", "settings", "host", "identities",
})
TOP_ALLOWED = TOP_REQUIRED | {"observation", "rebaseline"}
FIXTURE_KEYS = frozenset({"id", "sha256"})
SOURCE_KEYS = frozenset({"revision", "state"})
BUILD_KEYS = frozenset({"identity"})
INPUT_KEYS = frozenset({"program", "sha256"})
SETTINGS_KEYS = frozenset({
    "diagnostics", "audio_rate_hz", "save_profile", "mapper_profile", "reset_policy",
})
HOST_KEYS = frozenset({"identity"})
OBSERVATION_KEYS = frozenset({"sha256"})
REBASELINE_KEYS = frozenset({"disposition", "prior_observation"})
IDENTITY_KEYS = frozenset({"source_sha256", "candidate_sha256"})


class Invalid(ValueError):
    """A record or file that does not satisfy the boot-check contract."""


def _object(value: object, name: str) -> dict:
    if not isinstance(value, dict):
        raise Invalid(f"{name}-not-object")
    return value


def _keys(value: dict, allowed: frozenset, required: frozenset, name: str) -> None:
    missing = sorted(required - set(value))
    if missing:
        raise Invalid(f"missing-{name}-{missing[0]}")
    extra = sorted(set(value) - allowed)
    if extra:
        raise Invalid(f"unexpected-{name}-{extra[0]}")


def _enum(value: object, allowed: tuple, name: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise Invalid(f"invalid-{name}")
    return value


def _identifier(value: object, name: str) -> str:
    if not isinstance(value, str) or not IDENTIFIER_RE.fullmatch(value):
        raise Invalid(f"invalid-{name}")
    # The pattern admits both exact dot values; a record identifier may not be
    # a current- or parent-directory segment.
    if value in (".", ".."):
        raise Invalid(f"parent-segment-{name}")
    return value


def _digest(value: object, name: str) -> str:
    if not isinstance(value, str) or not DIGEST_RE.fullmatch(value):
        raise Invalid(f"invalid-{name}")
    return value


def _revision(value: object, name: str) -> str:
    if not isinstance(value, str) or not REVISION_RE.fullmatch(value):
        raise Invalid(f"invalid-{name}")
    return value


def _conditional_digest(value: object, name: str, unrun: bool) -> object:
    """A digest, or null only for the exact unrun unknown/private-rom record."""
    if value is None:
        if unrun:
            return None
        raise Invalid(f"null-{name}")
    return _digest(value, name)


def validate(record: object, require_public: bool = False) -> None:
    """Validate one decoded record, raising Invalid on any contract violation."""
    record = _object(record, "record")
    _keys(record, TOP_ALLOWED, TOP_REQUIRED, "record")
    if record["schema"] != "genewhip-bootcheck-v1":
        raise Invalid("invalid-schema")
    visibility = _enum(record["visibility"], VISIBILITIES, "visibility")
    if require_public and visibility != "public":
        raise Invalid("private-record")
    outcome = _enum(record["outcome"], OUTCOMES, "outcome")
    reason = record["reason"]
    if not isinstance(reason, str) or not REASON_RE.fullmatch(reason):
        raise Invalid("invalid-reason")
    _enum(record["reached_stage"], STAGES, "reached_stage")

    disposition = None
    if "rebaseline" in record:
        rebaseline = _object(record["rebaseline"], "rebaseline")
        _keys(rebaseline, REBASELINE_KEYS, REBASELINE_KEYS, "rebaseline")
        disposition = _enum(rebaseline["disposition"], DISPOSITIONS,
                            "rebaseline-disposition")
        _enum(rebaseline["prior_observation"], PRIOR_OBSERVATIONS,
              "rebaseline-prior-observation")
    # Null fixture and input digests are honest only for a record that was never
    # run because the private ROM is absent. The schema allOf enforces the same
    # conjunction; no other outcome or disposition may carry null.
    unrun = (outcome == "unknown" and reason == "private-rom-not-available"
             and disposition == "unknown")

    fixture = _object(record["fixture"], "fixture")
    _keys(fixture, FIXTURE_KEYS, FIXTURE_KEYS, "fixture")
    _identifier(fixture["id"], "fixture-id")
    _conditional_digest(fixture["sha256"], "fixture-sha256", unrun)

    source = _object(record["source"], "source")
    _keys(source, SOURCE_KEYS, SOURCE_KEYS, "source")
    _revision(source["revision"], "source-revision")
    _enum(source["state"], STATES, "source-state")

    build = _object(record["build"], "build")
    _keys(build, BUILD_KEYS, BUILD_KEYS, "build")
    _digest(build["identity"], "build-identity")

    _identifier(record["profile"], "profile")

    command = _object(record["input"], "input")
    _keys(command, INPUT_KEYS, INPUT_KEYS, "input")
    _identifier(command["program"], "input-program")
    _conditional_digest(command["sha256"], "input-sha256", unrun)

    settings = _object(record["settings"], "settings")
    _keys(settings, SETTINGS_KEYS, SETTINGS_KEYS, "settings")
    diagnostics = settings["diagnostics"]
    if not isinstance(diagnostics, bool):
        raise Invalid("invalid-settings-diagnostics")
    rate = settings["audio_rate_hz"]
    if isinstance(rate, bool) or not isinstance(rate, int) or not 0 <= rate <= MAX_AUDIO_RATE_HZ:
        raise Invalid("invalid-settings-audio-rate")
    _enum(settings["save_profile"], SAVE_PROFILES, "settings-save-profile")
    _enum(settings["mapper_profile"], MAPPER_PROFILES, "settings-mapper-profile")
    _enum(settings["reset_policy"], RESET_POLICIES, "settings-reset-policy")

    host = _object(record["host"], "host")
    _keys(host, HOST_KEYS, HOST_KEYS, "host")
    _digest(host["identity"], "host-identity")

    if "observation" in record:
        observation = _object(record["observation"], "observation")
        _keys(observation, OBSERVATION_KEYS, OBSERVATION_KEYS, "observation")
        _digest(observation["sha256"], "observation-sha256")

    identities = _object(record["identities"], "identities")
    _keys(identities, IDENTITY_KEYS, IDENTITY_KEYS, "identities")
    _digest(identities["source_sha256"], "identities-source-sha256")
    _digest(identities["candidate_sha256"], "identities-candidate-sha256")


def load(path: pathlib.Path) -> object:
    """Read and decode one bounded JSON file without executing its content.

    The bound is enforced on the opened descriptor, not a path stat: a FIFO, a
    device, or a file that grows between stat and read cannot bypass it. Only
    regular files are accepted, and the read is capped at ``MAX_RECORD_BYTES``.
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise Invalid("file-unreadable") from error
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise Invalid("file-not-regular")
        chunks = []
        remaining = MAX_RECORD_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as error:
        raise Invalid("file-unreadable") from error
    finally:
        os.close(descriptor)
    raw = b"".join(chunks)
    if len(raw) > MAX_RECORD_BYTES:
        raise Invalid("file-too-large")
    if not raw:
        raise Invalid("file-empty")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise Invalid("json") from error


def _valid_record() -> dict:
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


def _changed(base: dict, path: str, value: object = None, *, delete: bool = False) -> dict:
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


def _expect_rejected(record: object, name: str, *, require_public: bool = False) -> None:
    try:
        validate(record, require_public=require_public)
    except Invalid:
        return
    raise AssertionError(f"accepted mutant: {name}")


def self_test() -> None:
    valid = _valid_record()
    validate(valid)
    with_observation = copy.deepcopy(valid)
    with_observation["observation"] = {"sha256": "1" * 64}
    validate(with_observation)

    for key in ("outcome", "reason", "reached_stage", "fixture.id", "fixture.sha256",
                "source.revision", "build.identity", "host.identity",
                "identities.source_sha256"):
        _expect_rejected(_changed(valid, key, delete=True), f"missing-{key}")

    _expect_rejected(_changed(valid, "outcome", "bogus"), "unknown-outcome")
    _expect_rejected(_changed(valid, "outcome", "infrastructure_error"), "underscore-outcome")
    _expect_rejected(_changed(valid, "reached_stage", "diagnosis"), "unknown-stage")
    _expect_rejected(_changed(valid, "extra", 1), "extra-top-level-key")
    _expect_rejected(_changed(valid, "fixture.extra", 1), "extra-fixture-key")

    for field in ("fixture.id", "profile", "input.program"):
        for value in ("/absolute/path", "back\\slash", "C:drive", "../parent",
                      ".", ".."):
            _expect_rejected(_changed(valid, field, value), f"{field}={value!r}")

    for path in ("fixture.sha256", "build.identity", "input.sha256", "host.identity",
                 "identities.source_sha256", "identities.candidate_sha256"):
        _expect_rejected(_changed(valid, path, "g" * 64), f"non-hex-{path}")
        _expect_rejected(_changed(valid, path, "a" * 63), f"short-{path}")
    _expect_rejected(_changed(valid, "fixture.sha256", "A" * 64), "uppercase-digest")
    _expect_rejected(_changed(valid, "observation", {"sha256": "bad"}),
                     "bad-observation-digest")
    _expect_rejected(_changed(valid, "source.revision", "z" * 40), "non-hex-revision")
    _expect_rejected(_changed(valid, "source.revision", "b" * 39), "short-revision")

    _expect_rejected(_changed(valid, "settings.reset_policy", delete=True),
                     "missing-settings-key")
    _expect_rejected(_changed(valid, "settings.diagnostics", "false"),
                     "string-diagnostics")
    _expect_rejected(_changed(valid, "settings.audio_rate_hz", True), "boolean-audio-rate")
    _expect_rejected(_changed(valid, "settings.audio_rate_hz", 192001), "high-audio-rate")
    _expect_rejected(_changed(valid, "settings.save_profile", "other"),
                     "unknown-save-profile")

    private = _changed(valid, "visibility", "private")
    validate(private)
    _expect_rejected(private, "private-record-in-public-mode", require_public=True)

    # rebaseline: optional closed object plus the narrow conditional-null rule.
    with_rebaseline = copy.deepcopy(valid)
    with_rebaseline["rebaseline"] = {"disposition": "reproduced",
                                     "prior_observation": "black-on-launch"}
    validate(with_rebaseline)

    unrun = copy.deepcopy(valid)
    unrun["visibility"] = "private"
    unrun["outcome"] = "unknown"
    unrun["reason"] = "private-rom-not-available"
    unrun["reached_stage"] = "load"
    unrun["fixture"]["sha256"] = None
    unrun["input"]["sha256"] = None
    unrun["rebaseline"] = {"disposition": "unknown",
                           "prior_observation": "content-load-rejection"}
    validate(unrun)

    # Null digests are rejected on every run outcome.
    for outcome in ("pass", "fail", "unsupported", "skipped", "infrastructure-error"):
        mutant = copy.deepcopy(unrun)
        mutant["outcome"] = outcome
        _expect_rejected(mutant, f"null-digests-{outcome}")
    # Null digests are rejected whenever the disposition is not unknown.
    for disposition in ("reproduced", "resolved", "changed-cause", "not-reproduced"):
        mutant = copy.deepcopy(unrun)
        mutant["rebaseline"]["disposition"] = disposition
        _expect_rejected(mutant, f"null-digests-{disposition}")
    # A record without the rebaseline object cannot satisfy the conjunction.
    _expect_rejected(_changed(unrun, "rebaseline", delete=True), "null-digests-no-rebaseline")
    _expect_rejected(_changed(with_rebaseline, "rebaseline.disposition", "bogus"),
                     "unknown-disposition")
    _expect_rejected(_changed(with_rebaseline, "rebaseline.prior_observation", "bogus"),
                     "unknown-prior-observation")
    _expect_rejected(_changed(with_rebaseline, "rebaseline.extra", 1),
                     "extra-rebaseline-key")
    _expect_rejected(_changed(with_rebaseline, "rebaseline.disposition", delete=True),
                     "missing-rebaseline-key")

    with tempfile.TemporaryDirectory(prefix="gw-bootcheck-selftest-") as directory:
        oversized = pathlib.Path(directory) / "oversized.json"
        oversized.write_bytes(b" " * (MAX_RECORD_BYTES + 1))
        try:
            load(oversized)
        except Invalid as error:
            if str(error) != "file-too-large":
                raise AssertionError(f"oversized rejected as {error}")
        else:
            raise AssertionError("accepted oversized file")

        empty = pathlib.Path(directory) / "empty.json"
        empty.write_bytes(b"")
        try:
            load(empty)
        except Invalid as error:
            if str(error) != "file-empty":
                raise AssertionError(f"empty rejected as {error}")
        else:
            raise AssertionError("accepted empty file")

        if hasattr(os, "mkfifo"):
            fifo = pathlib.Path(directory) / "record.fifo"
            os.mkfifo(fifo)
            try:
                load(fifo)
            except Invalid as error:
                if str(error) != "file-not-regular":
                    raise AssertionError(f"fifo rejected as {error}")
            else:
                raise AssertionError("accepted a non-regular file")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true",
                        help="run the mutant matrix over the closed contract")
    parser.add_argument("--validate", type=pathlib.Path, nargs="+", default=[],
                        metavar="FILE", help="validate one or more record files")
    parser.add_argument("--require-public", action="store_true",
                        help="reject a record whose visibility is not public")
    args = parser.parse_args()
    if args.require_public and not args.validate:
        parser.error("--require-public requires --validate")
    if not (args.self_test or args.validate):
        parser.error("select --self-test or --validate FILE ...")
    try:
        if args.self_test:
            self_test()
        for path in args.validate:
            validate(load(path), require_public=args.require_public)
    except Invalid as error:
        print(f"REJECT: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError) as error:
        print(f"REJECT: {error}", file=sys.stderr)
        return 1
    print("bootcheck contract: pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
