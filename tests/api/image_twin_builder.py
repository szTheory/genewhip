#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Independent SMD/MDX twin construction for the Phase 40 image route.

This builder is a second construction, not the C decoder: it implements the
documented odd-first SMD de-interleave and the skip-four/XOR-``0x40`` MDX
transform directly from the format description, then authors the SMD and MDX
twins of ``fixtures/battery-save-v1/save.bin``. It never imports or invokes the
C code and never reads a real SMD or MDX file, so a shared decoder bug cannot
cancel out against this builder.

The hand-computed known-answer vector is pinned as a literal, independent of the
encode loop, before any loop-derived value is compared: raw
``00 40 FF 7F 80 53 45 47 41`` encodes (after the opaque prefix) to
``40 00 BF 3F C0 13 05 07 01``, including the ``SEGA`` -> ``13 05 07 01``
XOR-hidden marker row.

Standard library only. Run isolated with ``-I``.
"""
import hashlib
import json
import sys

SMD_HEADER = 512
SMD_BLOCK = 16384
MDX_PREFIX = bytes([0xDE, 0xAD, 0xBE, 0xEF])
MDX_XOR = 0x40
RAW_BYTES = 16384
RAW_SHA256 = "60967b0d8bc97ef0cc13d875998a6949e27646eae45a395934c1b2ea3d98202f"
FIXTURE_ID = "genewhip-battery-save-v1"
SRAM_PATTERN = bytes.fromhex("5241e0200020000000201fff")

# The hand-computed known-answer vector: the body is a literal, not the output of
# the encode loop. The last four raw bytes are "SEGA", so the encoded tail is the
# XOR-hidden marker (0x53 ^ 0x40 = 0x13 ... 0x41 ^ 0x40 = 0x01).
KNOWN_RAW = bytes([0x00, 0x40, 0xFF, 0x7F, 0x80, 0x53, 0x45, 0x47, 0x41])
KNOWN_MDX_BODY = bytes([0x40, 0x00, 0xBF, 0x3F, 0xC0, 0x13, 0x05, 0x07, 0x01])
# The odd-first known-answer block: decoded raw[i] = i & 0xFF. The first half of
# the block holds the odd decoded bytes, the second half the even decoded bytes.
KNOWN_SMD_RAW = bytes((index & 0xFF) for index in range(8))
KNOWN_SMD_BLOCK = bytes([0x01, 0x03, 0x05, 0x07, 0x00, 0x02, 0x04, 0x06])


def fnv1a64(data):
    """FNV-1a 64, matching the core's digest basis and prime."""
    value = 0xCBF29CE484222325
    for byte in data:
        value ^= byte
        value = (value * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return value


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def odd_first_span(raw):
    """Odd-first de-interleave: first half = odd decoded bytes, second half = even."""
    half = len(raw) // 2
    return (bytes(raw[2 * index + 1] for index in range(half))
            + bytes(raw[2 * index] for index in range(half)))


def smd_encode(raw):
    """Odd-first SMD encode: 512-byte header plus one de-interleaved block per 16384 raw bytes."""
    if len(raw) % SMD_BLOCK != 0:
        raise SystemExit("image_twin_builder: FAIL: raw length is not a whole SMD block")
    header = bytearray(SMD_HEADER)
    header[0x01] = 0x03
    header[0x08] = 0xAA
    header[0x09] = 0xBB
    header[0x0A] = 0x06
    out = bytearray(header)
    for block_start in range(0, len(raw), SMD_BLOCK):
        out.extend(odd_first_span(raw[block_start:block_start + SMD_BLOCK]))
    return bytes(out)


def mdx_encode(raw):
    """MDX encode: opaque four-byte prefix, then every raw byte XOR 0x40."""
    return MDX_PREFIX + bytes(byte ^ MDX_XOR for byte in raw)


def check(condition, reason):
    if not condition:
        raise SystemExit("image_twin_builder: FAIL: " + reason)


def verify_known_answers():
    # The hand-computed vectors are literals, so a wrong transform fails here
    # before any loop-derived fixture value is produced.
    check(mdx_encode(KNOWN_RAW) == MDX_PREFIX + KNOWN_MDX_BODY,
          "MDX encoder does not reproduce the hand-computed body")
    check(KNOWN_RAW[5:9] == b"SEGA", "known-answer raw tail is not the SEGA marker")
    check(KNOWN_MDX_BODY[5:9] == bytes([0x13, 0x05, 0x07, 0x01]),
          "known-answer encoded tail is not the XOR-hidden marker")
    check(odd_first_span(KNOWN_SMD_RAW) == KNOWN_SMD_BLOCK,
          "SMD encoder does not reproduce the hand-computed odd-first block")

def build(fixtures_dir, manifest_path):
    verify_known_answers()
    raw = (fixtures_dir / "save.bin").read_bytes()
    check(len(raw) == RAW_BYTES, "raw twin length is not 16384")
    check(sha256(raw) == RAW_SHA256, "raw twin digest is not the committed digest")
    check(raw[0x1B0:0x1BC] == SRAM_PATTERN,
          "raw twin header does not declare the SRAM profile")
    document = json.loads(manifest_path.read_text())
    row = next((entry for entry in document["fixtures"]
                if entry.get("id") == FIXTURE_ID), None)
    check(row is not None, "manifest lacks the battery-save row")
    check(row.get("sha256") == sha256(raw) and row.get("rom_bytes") == len(raw),
          "raw-twin-digest-mismatch: committed raw twin differs from the manifest row")

    smd = smd_encode(raw)
    mdx = mdx_encode(raw)
    decoded_sha256 = sha256(raw)
    image_twin = {
        "fixture": FIXTURE_ID,
        "raw": {
            "path": "save.bin",
            "bytes": len(raw),
            "sha256": sha256(raw),
            "fnv1a64": "%016x" % fnv1a64(raw),
        },
        "containers": [
            {
                "container": "smd",
                "format": "smd",
                "path": "save.smd",
                "bytes": len(smd),
                "sha256": sha256(smd),
                "decoded_sha256": decoded_sha256,
                "decoded_bytes": len(raw),
                "raw": {
                    "path": "save.bin",
                    "bytes": len(raw),
                    "sha256": sha256(raw),
                },
            },
            {
                "container": "mdx",
                "format": "mdx",
                "path": "save.mdx",
                "bytes": len(mdx),
                "sha256": sha256(mdx),
                "decoded_sha256": decoded_sha256,
                "decoded_bytes": len(raw),
                "raw": {
                    "path": "save.bin",
                    "bytes": len(raw),
                    "sha256": sha256(raw),
                },
            },
        ],
        "decoded": {"bytes": len(raw), "sha256": decoded_sha256},
        "header_flags": 1,
    }
    return raw, smd, mdx, image_twin


def manifest_twins(image_twin):
    """The repository-relative manifest binding for each authored container."""
    twins = []
    for entry in image_twin["containers"]:
        twins.append({
            "container": entry["container"],
            "format": entry["format"],
            "path": "fixtures/battery-save-v1/" + entry["path"],
            "sha256": entry["sha256"],
            "decoded_sha256": entry["decoded_sha256"],
            "decoded_bytes": entry["decoded_bytes"],
            "raw": {
                "path": "fixtures/battery-save-v1/" + entry["raw"]["path"],
                "bytes": entry["raw"]["bytes"],
                "sha256": entry["raw"]["sha256"],
            },
        })
    return twins


def write(fixtures_dir, manifest_path):
    raw, smd, mdx, image_twin = build(fixtures_dir, manifest_path)
    (fixtures_dir / "save.smd").write_bytes(smd)
    (fixtures_dir / "save.mdx").write_bytes(mdx)
    (fixtures_dir / "image-twin.json").write_text(
        json.dumps(image_twin, sort_keys=True, indent=2) + "\n")
    print("image_twin_builder: wrote save.smd=%d save.mdx=%d raw_sha256=%s"
          % (len(smd), len(mdx), sha256(raw)))
    print("container_twins: " + json.dumps(manifest_twins(image_twin), sort_keys=True))
    return 0


def check_committed(fixtures_dir, manifest_path):
    raw, smd, mdx, image_twin = build(fixtures_dir, manifest_path)
    if (fixtures_dir / "save.smd").read_bytes() != smd:
        raise SystemExit("image_twin_builder: smd-twin-drift")
    if (fixtures_dir / "save.mdx").read_bytes() != mdx:
        raise SystemExit("image_twin_builder: mdx-twin-drift")
    committed = json.loads((fixtures_dir / "image-twin.json").read_text())
    if committed != image_twin:
        raise SystemExit("image_twin_builder: manifest-drift")
    document = json.loads(manifest_path.read_text())
    row = next((entry for entry in document["fixtures"]
                if entry.get("id") == FIXTURE_ID), None)
    check(row is not None, "manifest lacks the battery-save row")
    if row.get("container_twins") != manifest_twins(image_twin):
        raise SystemExit("image_twin_builder: manifest-drift")
    print("image_twin_builder: PASS raw_sha256=%s smd_sha256=%s mdx_sha256=%s"
          % (sha256(raw), sha256(smd), sha256(mdx)))
    return 0


def parse_args(argv):
    fixtures = None
    mode = None
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg in ("--write", "--check"):
            mode = arg
        elif arg == "--fixtures" and index + 1 < len(argv):
            fixtures = argv[index + 1]
            index += 1
        else:
            raise SystemExit("image_twin_builder: FAIL: unknown argument " + arg)
        index += 1
    if mode is None or fixtures is None:
        raise SystemExit("image_twin_builder: FAIL: usage: --write|--check --fixtures DIR")
    import pathlib
    fixtures_dir = pathlib.Path(fixtures)
    manifest_path = fixtures_dir.parent / "manifest.json"
    return mode, fixtures_dir, manifest_path


def main(argv):
    mode, fixtures_dir, manifest_path = parse_args(argv)
    if mode == "--write":
        return write(fixtures_dir, manifest_path)
    return check_committed(fixtures_dir, manifest_path)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
