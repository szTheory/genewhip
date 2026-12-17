#!/usr/bin/env python3
"""Per-family defined-CCR masks: the single comparison boundary for the vector lane.

Some families leave CCR bits architecturally undefined; the pinned oracle still
commits concrete values for them. The lane compares only the bits a family
defines and counts any difference in the rest as its own class, so an undefined
bit can never turn a pass into a fail or a fail into a pass.

Standard library only. `mask_for` is the only source of a mask; `inventory`
generates every manifest `defined_ccr` from it and `validate_mask` rejects any
mask that differs, so a widened mask is an infrastructure error.
"""
import sys

# Packed-BCD families leave N and V architecturally undefined (the handler still
# implements the hardware-captured rule; the mask keeps the comparison honest).
BCD_FORMS = ("ABCD.reg", "ABCD.mem", "SBCD.reg", "SBCD.mem", "NBCD")
# X, Z and C (0x15) plus the upper SR bits.
BCD_MASK = 0xFFF5
# DIVS leaves N and Z undefined on overflow; X, V and C (0x13) plus upper SR.
DIVS_MASK = 0xFFF3
# CHK defines X and N (N follows Dn < 0); Z, V and C are architecturally
# undefined. The corpus confirms N on every in-range record, so N stays compared.
CHK_MASK = 0xFFF8
# Every other form defines the whole SR.
DEFAULT_MASK = 0xFFFF

MASK_BY_FORM = {name: BCD_MASK for name in BCD_FORMS}
MASK_BY_FORM["DIVS"] = DIVS_MASK
MASK_BY_FORM["DIVU"] = DIVS_MASK
MASK_BY_FORM["CHK"] = CHK_MASK


def mask_for(name):
    """The exact defined-CCR mask for one sub-form name; never a caller default."""
    return MASK_BY_FORM.get(name, DEFAULT_MASK)


def validate_mask(name, mask):
    """Raise ValueError unless `mask` is exactly the family table entry for `name`."""
    if isinstance(mask, bool) or not isinstance(mask, int):
        raise ValueError("defined_ccr must be an integer for %s" % name)
    if not 0 <= mask <= 0xFFFF:
        raise ValueError("defined_ccr out of range for %s: %#06x" % (name, mask))
    if mask != mask_for(name):
        raise ValueError("defined_ccr widened or altered for %s: %#06x != %#06x"
                         % (name, mask, mask_for(name)))
    if (mask & 0xFFE0) != 0xFFE0:
        raise ValueError("defined_ccr clears upper SR bits for %s: %#06x" % (name, mask))
    if name == "DIVS" and mask != DIVS_MASK:
        raise ValueError("defined_ccr must be %#06x for DIVS: %#06x" % (DIVS_MASK, mask))
    if name == "DIVU" and mask != DIVS_MASK:
        raise ValueError("defined_ccr must be %#06x for DIVU: %#06x" % (DIVS_MASK, mask))
    if name == "CHK" and mask != CHK_MASK:
        raise ValueError("defined_ccr must be %#06x for CHK: %#06x" % (CHK_MASK, mask))
    if name in BCD_FORMS and mask != BCD_MASK:
        raise ValueError("defined_ccr must be %#06x for %s: %#06x" % (BCD_MASK, name, mask))
    return mask


def effective_mask(form, expected_sr, manifest_mask):
    """The mask compared for one record: DIVS/DIVU re-enable N/Z when V is clear.

    The oracle decides overflow from its own expected final V, so a defined-bit
    error can never be hidden behind a mask the model chose.
    """
    if form in ("DIVS", "DIVU"):
        return DIVS_MASK if (int(expected_sr) & 0x02) else DEFAULT_MASK
    return manifest_mask


def self_check():
    """Assert the table, the DIVS/DIVU both-V rule and the rejected masks."""
    assert mask_for("ABCD.reg") == BCD_MASK
    assert mask_for("ABCD.mem") == BCD_MASK
    assert mask_for("NBCD") == BCD_MASK
    assert mask_for("DIVS") == DIVS_MASK
    assert mask_for("DIVU") == DIVS_MASK
    assert mask_for("CHK") == CHK_MASK
    assert mask_for("NEGX.b") == DEFAULT_MASK
    assert mask_for("unknown.form") == DEFAULT_MASK
    for name in BCD_FORMS:
        assert validate_mask(name, BCD_MASK) == BCD_MASK
    assert validate_mask("DIVS", DIVS_MASK) == DIVS_MASK
    assert validate_mask("DIVU", DIVS_MASK) == DIVS_MASK
    assert validate_mask("CHK", CHK_MASK) == CHK_MASK
    assert validate_mask("RTR", DEFAULT_MASK) == DEFAULT_MASK
    assert effective_mask("DIVS", 0x2702, DIVS_MASK) == DIVS_MASK
    assert effective_mask("DIVS", 0x2700, DIVS_MASK) == DEFAULT_MASK
    assert effective_mask("DIVU", 0x2702, DIVS_MASK) == DIVS_MASK
    assert effective_mask("DIVU", 0x2700, DIVS_MASK) == DEFAULT_MASK
    assert effective_mask("ABCD.reg", 0x2700, BCD_MASK) == BCD_MASK
    assert effective_mask("CHK", 0x2700, CHK_MASK) == CHK_MASK
    for name, mask in (("ABCD.reg", 0x0000), ("ABCD.reg", 0xFFF4),
                       ("DIVS", 0xFFFF), ("DIVS", 0xFFF5),
                       ("DIVU", 0xFFFF), ("DIVU", 0xFFF5),
                       ("CHK", 0xFFFF), ("CHK", 0xFFF3), ("CHK", 0xFFF1),
                       ("RTR", BCD_MASK), ("RTR", 0x10000), ("RTR", "0xffff")):
        try:
            validate_mask(name, mask)
        except ValueError:
            continue
        raise AssertionError("validate_mask accepted %r for %s" % (mask, name))


def main():
    try:
        self_check()
    except AssertionError as error:
        print("defined_ccr: FAIL: %s" % error, file=sys.stderr)
        return 2
    print("defined_ccr: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
