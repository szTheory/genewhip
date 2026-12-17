#!/usr/bin/env python3
"""Validate the committed docs/policy evidence policy artifacts.

Checks file presence and non-emptiness, unique clause IDs at the stable
``### {PREFIX}-{n}`` pattern, coverage of the BC, RT, OC, NP, ES and IM prefixes,
relative links that resolve inside the repository root (including the policy
index; a link into the absent private `.planning` tree records a visible SKIP),
the exact boot-check outcome/stage
vocabulary, and the public-safety rules: no absolute or home path, no Windows
drive path, no backslash, no digest literal, no image reference and no obvious
secret pattern.

Run isolated with ``-I``. Prints one pass line on success; returns 1 with a
clear message on the first failure. The standard library only.
"""
import argparse
import pathlib
import re
import sys

sys.dont_write_bytecode = True

DEFAULT_ROOT = pathlib.Path(__file__).resolve().parents[2]

POLICY_FILES = (
    "README.md",
    "boot-check-rule.md",
    "rejection-taxonomy.md",
    "oracle-classes.md",
    "no-title-patch.md",
    "evidence-separation.md",
    "invalidation-matrix.md",
    "black-frame-checklist.md",
    "sprite-visibility-checklist.md",
    "progression-checklist.md",
    "region-timing-checklist.md",
    "evidence-authority.md",
)
PREFIXES = ("BC", "RT", "OC", "NP", "ES", "IM", "BF", "SV", "PG", "RG", "EA")
OUTCOMES = ("pass", "fail", "unsupported", "skipped", "unknown", "infrastructure-error")
STAGES = ("load", "boot", "interaction", "sustained", "completion")
POLICY_DIR = pathlib.PurePosixPath("docs", "policy")

# The sprite-visibility checklist is a content contract, not only a file
# presence check: the SV-2 clause must enumerate the closed vocabulary in the
# classifier's declared order, and each normative clause must carry the terms
# that make it enforceable. A hollow or reordered clause fails here.
SPRITE_CHECKLIST = "sprite-visibility-checklist.md"
SV_TOKENS = (
    "load-rejected",
    "unsupported-execution",
    "unsupported-vdp-mode",
    "no-field-delivered",
    "insufficient-observation",
    "display-disabled",
    "sat-base-unconfigured-suspected",
    "sprite-chain-single",
    "sprite-not-drawn",
    "sprite-clipped",
    "sprite-overflow",
    "sprite-frame-limit",
    "sprite-palette-transparent",
    "sprite-priority-unobservable",
    "no-sprite-defect-observed",
)
SV_SECTION_RE = re.compile(r"^### (SV-[0-9]+)\b(.*?)(?=^### |\Z)", re.M | re.S)
SV_TOKEN_RE = re.compile(r"`([a-z0-9-]+)`")
SV_REQUIRED_TERMS = {
    "SV-1": ("first failing", "observation guard"),
    "SV-3": ("300", "insufficient-observation"),
    "SV-4": ("latched", "status.sprite_overflow"),
    "SV-5": (
        "sat-base-unconfigured-suspected",
        "sprite-chain-single",
        "sprite-not-drawn",
        "sprite-clipped",
        "sprite-overflow",
        "sprite-frame-limit",
        "sprite-palette-transparent",
    ),
    "SV-6": ("VRAM/SAT", "pattern palette", "priority", "S/TE"),
    "SV-7": ("fail", "unknown", "never a pass"),
    "SV-8": ("fails before", "passes after"),
    "SV-9": ("digest", "header", "NP-1"),
    "SV-10": ("advisory", "host tooling", "never re-runs"),
}

CLAUSE_RE = re.compile(r"^### ([A-Z]{2})-([0-9]+)\b", re.M)
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
EXTERNAL_RE = re.compile(r"^(?:https?:|mailto:)", re.I)

# The progression checklist is likewise a content contract: PG-2 must enumerate
# the closed vocabulary in the classifier's declared order, and each normative
# clause must carry the terms that make it enforceable. Splitting PG-2 on the
# literal "No unlisted string" keeps the umbrella-term prose (which may use
# backticks) out of the token extraction, so the extracted tuple is exactly the
# twelve-token classifier vocabulary.
PROGRESSION_CHECKLIST = "progression-checklist.md"
PG_TOKENS = (
    "load-rejected",
    "unsupported-execution",
    "unsupported-vdp-mode",
    "no-field-delivered",
    "insufficient-observation",
    "display-disabled",
    "render-failure-suspected",
    "cpu-stopped",
    "static-frame",
    "striped-frame",
    "input-not-consumed",
    "no-stall-observed",
)
PG_SECTION_RE = re.compile(r"^### (PG-[0-9]+)\b(.*?)(?=^### |\Z)", re.M | re.S)
PG_TOKEN_RE = re.compile(r"`([a-z0-9-]+)`")
PG_REQUIRED_TERMS = {
    "PG-1": ("first failing", "observation guard"),
    "PG-3": ("300", "insufficient-observation"),
    "PG-4": ("unsupported", "bit 31"),
    "PG-5": ("render-failure-suspected", "static-frame"),
    "PG-6": (
        "static-frame",
        "striped-frame",
        "frame-change-is-not-progress",
        "stall-unobservable",
    ),
    "PG-7": ("fail", "unknown", "never a pass"),
    "PG-8": ("fails before", "passes after"),
    "PG-9": ("digest", "header", "NP-1"),
    "PG-10": ("advisory", "host tooling", "never re-runs"),
}

# The region-and-timing checklist is a content contract: RG-1 through RG-9 must
# appear in document order, and each clause body must carry the multi-word terms
# that make it normative. Pinning multi-word phrases (not single letters) is what
# makes a thin or hollow clause fail rather than passing on a bare heading.
REGION_CHECKLIST = "region-timing-checklist.md"
RG_SECTION_RE = re.compile(r"^### (RG-[0-9]+)\b(.*?)(?=^### |\Z)", re.M | re.S)
RG_REQUIRED_TERMS = {
    "RG-1": ("region-profile-unsupported", "cartridge", "unchanged"),
    "RG-2": (
        "0x1f0",
        "any of the three bytes",
        "new-style 60 Hz",
        "spaces in any position",
        "blank or all-zero",
    ),
    "RG-3": ("E", "Europe", "SECAM", "unsupported"),
    "RG-4": ("classification label", "never", "selects nothing"),
    "RG-5": ("sourced constants", "visible progression", "does not exist"),
    "RG-6": ("authored fixture", "fails before", "passes after"),
    "RG-7": ("case-037", "private-rom-not-available", "no verdict"),
    "RG-8": ("digest", "title", "NP-1"),
    "RG-9": ("advisory", "one-directional", "authoritative"),
}

# The evidence-authority policy is the publication half of HARDEN-04: EA-1
# through EA-6 must appear in document order, and each clause body must carry
# the terms that make it enforceable. A hollow or reordered clause fails here
# instead of passing on file presence alone.
AUTHORITY_POLICY = "evidence-authority.md"
EA_SECTION_RE = re.compile(r"^### (EA-[0-9]+)\b(.*?)(?=^### |\Z)", re.M | re.S)
EA_REQUIRED_TERMS = {
    "EA-1": ("constant",),
    "EA-2": ("authority class", "closed set", "emulator-derived"),
    "EA-3": (
        "fixture",
        "fixture_digest",
        "digest",
        "repository-relative",
        "64-hex",
        "modeled",
        "declared-approximate",
        "declared-unknown",
    ),
    "EA-4": (
        "failing_before",
        "passing_after",
        "fails before",
        "passes after",
        "incomplete",
        "modeled",
        "declared-approximate",
        "declared-unknown",
    ),
    "EA-5": ("closed set", "never defaulted"),
    "EA-6": ("OC", "NP-1", "PG-8", "RG-6"),
}

UNSAFE_PATTERNS = (
    (re.compile(r"(?:^|[\s(])(?:/(?:Users|home|root|var|tmp|etc|opt|usr))/"), "absolute or home path"),
    (re.compile(r"~[\\/]"), "home path"),
    (re.compile(r"\b[A-Za-z]:[\\/]"), "Windows drive path"),
    (re.compile(r"\\"), "backslash"),
)
DIGEST_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
IMAGE_RE = re.compile(r"\.(?:png|jpe?g)\b", re.I)
SECRET_RE = re.compile(
    r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[A-Z0-9]{16}"
    r"|-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"
    r"|(?i:api[_-]?key|password|secret|token)\s*[=:]\s*[\"'][A-Za-z0-9/+_=.-]{16,}[\"']"
)


class ContractFailure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise ContractFailure(message)


def resolve(root, doc, target):
    """Resolve a markdown link target; return None for external/anchor links."""
    clean = target.split("#", 1)[0].split("?", 1)[0].strip()
    if not clean:
        return None
    if EXTERNAL_RE.match(clean):
        return None
    if clean.startswith("/"):
        return pathlib.Path(clean).resolve()
    return (doc.parent / clean).resolve()


def read_documents(root):
    base = root / POLICY_DIR
    require(base.is_dir(), f"missing policy directory: docs/policy")
    documents = {}
    for name in POLICY_FILES:
        path = base / name
        require(path.is_file(), f"missing policy file: docs/policy/{name}")
        text = path.read_text(encoding="utf-8")
        require(text.strip(), f"empty policy file: docs/policy/{name}")
        documents[name] = text
    return base, documents


def check_clauses(documents):
    seen = {}
    for name, text in documents.items():
        for match in CLAUSE_RE.finditer(text):
            prefix, number = match.group(1), match.group(2)
            clause = f"{prefix}-{number}"
            require(prefix in PREFIXES, f"docs/policy/{name}: unknown clause prefix in {clause}")
            require(clause not in seen,
                    f"duplicate clause ID {clause} in docs/policy/{name} (first in {seen.get(clause)})")
            seen[clause] = name
    for prefix in PREFIXES:
        require(any(clause.startswith(prefix + "-") for clause in seen),
                f"no clause with prefix {prefix}")


def check_links(root, base, documents):
    root = root.resolve()
    index = documents["README.md"]
    index_targets = []
    for target in LINK_RE.findall(index):
        resolved = resolve(root, base / "README.md", target)
        if resolved is not None:
            index_targets.append(resolved)

    for name in POLICY_FILES:
        if name == "README.md":
            continue
        expected = (base / name).resolve()
        require(expected in index_targets,
                f"docs/policy/README.md does not link policy file {name}")

    for name, text in documents.items():
        doc = base / name
        for target in LINK_RE.findall(text):
            resolved = resolve(root, doc, target)
            if resolved is None:
                continue
            require(_inside(root, resolved),
                    f"docs/policy/{name}: link target escapes the repository root: {target}")
            if not resolved.exists() and _under_planning(root, resolved):
                # The sanitized release source omits .planning. A link into
                # the private tree degrades to a visible SKIP; every public
                # link must still resolve.
                print(f"SKIP: {target} is absent in the release-source tree; "
                      "link requirement skipped", file=sys.stderr)
                continue
            require(resolved.exists(),
                    f"docs/policy/{name}: broken relative link: {target}")

    for expected in index_targets:
        require(_inside(root, expected), "policy index link escapes the repository root")


def _inside(root, path):
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _under_planning(root, path):
    return _inside(root / ".planning", path)


def check_bootcheck_vocabulary(documents):
    text = documents["boot-check-rule.md"]
    for outcome in OUTCOMES:
        require(f"`{outcome}`" in text,
                f"docs/policy/boot-check-rule.md is missing outcome token `{outcome}`")
    for stage in STAGES:
        require(f"`{stage}`" in text,
                f"docs/policy/boot-check-rule.md is missing stage token `{stage}`")
    require("not a pass" in text,
            "docs/policy/boot-check-rule.md is missing the 'not a pass' exclusion")


def check_sprite_checklist(documents):
    """Enforce the SV checklist content, not only its presence.

    Every clause SV-1 through SV-10 must be present, the SV-2 body must
    enumerate the closed vocabulary as backticked tokens in classifier order,
    and each remaining clause must carry the terms that make it normative.
    """
    name = SPRITE_CHECKLIST
    text = documents[name]
    sections = {match.group(1): match.group(2)
                for match in SV_SECTION_RE.finditer(text)}
    for number in range(1, 11):
        clause = f"SV-{number}"
        require(clause in sections, f"docs/policy/{name}: missing clause {clause}")
    for clause, terms in SV_REQUIRED_TERMS.items():
        body = sections[clause]
        for term in terms:
            require(term in body,
                    f"docs/policy/{name}: clause {clause} is missing {term!r}")
    vocabulary = sections["SV-2"].split("No unlisted string", 1)[0]
    tokens = tuple(SV_TOKEN_RE.findall(vocabulary))
    require(tokens == SV_TOKENS,
            f"docs/policy/{name}: SV-2 vocabulary {tokens!r} is not the closed "
            f"ordered set {SV_TOKENS!r}")


def check_progression_checklist(documents):
    """Enforce the PG checklist content, not only its presence.

    Every clause PG-1 through PG-10 must be present, the PG-2 body must
    enumerate the closed vocabulary as backticked tokens in classifier order
    before the "No unlisted string" marker, and each remaining clause must carry
    the terms that make it normative. A hollow, omitted or reordered clause fails
    here rather than passing on file existence alone.
    """
    name = PROGRESSION_CHECKLIST
    text = documents[name]
    sections = {match.group(1): match.group(2)
                for match in PG_SECTION_RE.finditer(text)}
    for number in range(1, 11):
        clause = f"PG-{number}"
        require(clause in sections, f"docs/policy/{name}: missing clause {clause}")
    for clause, terms in PG_REQUIRED_TERMS.items():
        body = sections[clause]
        for term in terms:
            require(term in body,
                    f"docs/policy/{name}: clause {clause} is missing {term!r}")
    vocabulary = sections["PG-2"].split("No unlisted string", 1)[0]
    tokens = tuple(PG_TOKEN_RE.findall(vocabulary))
    require(tokens == PG_TOKENS,
            f"docs/policy/{name}: PG-2 vocabulary {tokens!r} is not the closed "
            f"ordered set {PG_TOKENS!r}")
    require("umbrella term" in sections["PG-2"],
            f"docs/policy/{name}: PG-2 omits the umbrella-term explanation")


def check_region_checklist(documents):
    """Enforce the RG checklist content, not only its presence.

    RG-1 through RG-9 must be present in document order (a reordered checklist
    fails), and each clause body must carry the multi-word terms that make it
    normative, so a hollow or thin clause fails rather than passing on the
    heading alone.
    """
    name = REGION_CHECKLIST
    text = documents[name]
    order = tuple(match.group(1) for match in
                  re.finditer(r"^### (RG-[0-9]+)\b", text, re.M))
    expected = tuple(f"RG-{number}" for number in range(1, 10))
    require(order == expected,
            f"docs/policy/{name}: clause order {order!r} is not {expected!r}")
    sections = {match.group(1): match.group(2)
                for match in RG_SECTION_RE.finditer(text)}
    for clause, terms in RG_REQUIRED_TERMS.items():
        body = sections[clause]
        for term in terms:
            require(term in body,
                    f"docs/policy/{name}: clause {clause} is missing {term!r}")


def check_authority_policy(documents):
    """Enforce the EA evidence-authority policy content.

    EA-1 through EA-6 must be present in document order (a reordered or missing
    clause fails), and each clause body must carry the terms that make it
    normative, so a hollow clause cannot pass on the heading alone.
    """
    name = AUTHORITY_POLICY
    text = documents[name]
    order = tuple(match.group(1) for match in
                  re.finditer(r"^### (EA-[0-9]+)\b", text, re.M))
    expected = tuple(f"EA-{number}" for number in range(1, 7))
    require(order == expected,
            f"docs/policy/{name}: clause order {order!r} is not {expected!r}")
    sections = {match.group(1): match.group(2)
                for match in EA_SECTION_RE.finditer(text)}
    for clause, terms in EA_REQUIRED_TERMS.items():
        body = sections[clause]
        for term in terms:
            require(term in body,
                    f"docs/policy/{name}: clause {clause} is missing {term!r}")


def check_privacy(documents):
    for name, text in documents.items():
        for pattern, label in UNSAFE_PATTERNS:
            require(not pattern.search(text), f"docs/policy/{name}: contains a {label}")
        require(not DIGEST_RE.search(text), f"docs/policy/{name}: contains a digest literal")
        require(not IMAGE_RE.search(text), f"docs/policy/{name}: contains an image reference")
        require(not SECRET_RE.search(text), f"docs/policy/{name}: contains an obvious secret pattern")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=DEFAULT_ROOT,
                        help="repository root (defaults to the script's repository)")
    arguments = parser.parse_args()
    root = arguments.root.resolve()
    try:
        base, documents = read_documents(root)
        check_clauses(documents)
        check_links(root, base, documents)
        check_bootcheck_vocabulary(documents)
        check_sprite_checklist(documents)
        check_progression_checklist(documents)
        check_region_checklist(documents)
        check_authority_policy(documents)
        check_privacy(documents)
    except ContractFailure as failure:
        print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print(f"policy docs contract: pass ({len(POLICY_FILES)} files, {len(PREFIXES)} prefixes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
