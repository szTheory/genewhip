#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Independent MDX fixture construction for the Phase 39 evidence record.

This builder is a second construction, not the C decoder: it implements the
skip-four/XOR-``0x40`` transform and the ``(size - 4) & ~1`` even-length rule
directly from the format description, then proves its own fixtures round-trip
through its own inverse. It never imports or invokes the C code and never reads
a real MDX file. It mirrors the same documented rule as the decoder, so the bulk
fixtures prove that the declared rule ran, not that the rule matches a real MDX
file. The nine-byte hand-computed literal is what breaks the circularity: it is
pinned independently of the encode loop, though it too follows the same rule.
The evidence record states this limit explicitly.

Two fixtures and their raw twin are authored:

* Fixture A: an opaque four-byte prefix, then every raw byte XORed with
  ``0x40``; the body length is ``len(raw)`` (even).
* Fixture B: the same body plus one trailing padding byte; the container is one
  byte longer but the even-length rule still decodes ``len(raw)`` bytes.

The hand-computed vector is pinned as a literal, independent of the encode loop:
raw ``00 40 FF 7F 80 53 45 47 41`` encodes to ``40 00 BF 3F C0 13 05 07 01``,
including the ``SEGA`` -> ``13 05 07 01`` marker row. The manifest prints the
raw and container SHA-256 digests, the decoded size, the trailing-byte shape and
the FNV-1a 64 of this builder's own raw twin. The FNV value is a self-consistency
check against this builder's twin only; it is not a literal shared with the C
contract, whose raw twin differs.

Standard library only. Run isolated with ``-I``.
"""
import hashlib
import sys

PREFIX = bytes([0xDE, 0xAD, 0xBE, 0xEF])
XOR = 0x40
BLOCK = 16384
TWIN_SIZE = 3 * BLOCK

# The hand-computed known-answer vector: the body is a literal, not the output
# of the encode loop. The last four raw bytes are "SEGA", so the encoded tail is
# the XOR-hidden marker (0x53 ^ 0x40 = 0x13 ... 0x41 ^ 0x40 = 0x01).
KNOWN_RAW = bytes([0x00, 0x40, 0xFF, 0x7F, 0x80, 0x53, 0x45, 0x47, 0x41])
KNOWN_ENCODED = bytes([0x40, 0x00, 0xBF, 0x3F, 0xC0, 0x13, 0x05, 0x07, 0x01])
SEGA = b"SEGA"
SEGA_ENCODED = bytes([0x13, 0x05, 0x07, 0x01])


def encode(raw, trailing=None):
    """Encode a raw image: opaque prefix, every byte XOR 0x40, optional padding."""
    body = PREFIX + bytes(byte ^ XOR for byte in raw)
    if trailing is None:
        return body
    return body + bytes([trailing])


def decode(container):
    """The builder's own inverse: skip four bytes, XOR 0x40, keep the even body."""
    size = (len(container) - len(PREFIX)) & ~1
    return bytes(container[len(PREFIX) + index] ^ XOR for index in range(size))


def fnv1a64(data):
    """FNV-1a 64, matching the core's digest basis and prime."""
    value = 0xCBF29CE484222325
    for byte in data:
        value ^= byte
        value = (value * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return value


def build_raw_twin():
    """A rom_init-style twin: vectors, BRA self, blank region, markers, last 0xAA."""
    raw = bytearray((index * 29 + 7) & 0xFF for index in range(TWIN_SIZE))
    for block in range(TWIN_SIZE // BLOCK):
        marker = bytes((0xA0 + block * 16 + offset) & 0xFF for offset in range(16))
        start = block * BLOCK
        raw[start:start + len(marker)] = marker
    # rom_init header: reset SSP 0x00FFFF00, reset PC 0x00000200.
    raw[0:4] = bytes([0x00, 0xFF, 0xFF, 0x00])
    raw[4:8] = bytes([0x00, 0x00, 0x02, 0x00])
    raw[0x200:0x202] = bytes([0x60, 0xFE])  # BRA self
    raw[0x1F0:0x1F3] = bytes([0x00, 0x00, 0x00])  # blank region declaration
    raw[-1] = 0xAA  # distinctive last byte: a dropped trailing byte is visible
    return bytes(raw)


def check(condition, reason):
    if not condition:
        raise SystemExit("mdx_fixture_builder: FAIL: " + reason)


def manifest(label, container, raw, trailing):
    print("%s: raw_sha256=%s container_sha256=%s decoded_size=%d trailing=%s"
          % (label, hashlib.sha256(raw).hexdigest(),
             hashlib.sha256(container).hexdigest(), len(raw), trailing))


def main():
    raw = build_raw_twin()
    fixture_a = encode(raw)
    fixture_b = encode(raw, trailing=0xFF)

    # The hand-computed vector is literal, so a wrong XOR or offset fails here
    # before any loop-derived value is compared.
    check(encode(KNOWN_RAW) == PREFIX + KNOWN_ENCODED,
          "encoder does not reproduce the hand-computed body")
    check(KNOWN_RAW[5:9] == SEGA, "known-answer raw tail is not the SEGA marker")
    check(KNOWN_ENCODED[5:9] == SEGA_ENCODED,
          "known-answer encoded tail is not the XOR-hidden marker")
    for index, expected in enumerate(KNOWN_ENCODED):
        check(encode(KNOWN_RAW)[len(PREFIX) + index] == expected,
              "known-answer encoded byte %d is not the literal" % index)
    # The nine-byte vector has an odd body, so the even-length rule decodes its
    # eight-byte prefix; the full nine-byte encoded body above is still pinned.
    check(decode(PREFIX + KNOWN_ENCODED) == KNOWN_RAW[:len(KNOWN_RAW) - 1],
          "known-answer even body does not decode to the raw prefix")

    # Fixture A: no trailing byte; the body is the raw twin.
    check(len(fixture_a) == len(PREFIX) + len(raw),
          "fixture A container length is not prefix plus body")
    check(decode(fixture_a) == raw, "fixture A does not decode to the raw twin")

    # Fixture B: a trailing padding byte; the even-length rule still yields raw.
    check(len(fixture_b) == len(PREFIX) + len(raw) + 1,
          "fixture B container length is not prefix plus body plus trailing")
    check(decode(fixture_b) == raw, "fixture B does not decode to the raw twin")
    check((len(fixture_b) - len(PREFIX)) & ~1 == len(raw),
          "fixture B decoded size is not the even raw length")

    manifest("fixture_a", fixture_a, raw, "absent")
    manifest("fixture_b", fixture_b, raw, "0xff")
    print("raw_fnv1a64: %016x" % fnv1a64(raw))
    print("mdx_fixture_builder: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
