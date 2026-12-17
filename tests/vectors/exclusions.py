#!/usr/bin/env python3
"""Closed exclusion taxonomy for the M68000 vector lane; standard library only.

A *pass* or *fail* is a semantic observation and carries no class. Every other
record carries exactly one class from ``RECORD_CLASSES``. Precedence is
first-applicable, in this exact order:

1. ``state-user-trace`` - the pre-dispatch applicability filter rejected the
   record (``SR & 0xA000 != 0x2000``); it was never dispatched. This is the
   only producer of the class.
2. ``state-supervisor-write`` - a dispatched record stopped
   ``UNSUPPORTED state`` and its sub-form writes SR / enters an exception
   return path (``SUPERVISOR_WRITE_FORMS``). These share ``sr_write`` /
   ``supervisor_state`` / ``return_exception`` in the core.
3. ``address-error-frame`` - the record stopped on an address error that the
   vector's own upstream ``re``/``we`` transaction predicts, or its memory
   access could not be modeled. A core address stop without that upstream
   transaction is an infrastructure error, never a silent exclusion. ``re``/
   ``we`` transactions mark the address-error frame the core does not build.
4. ``exception-frame`` - line A/F records and the trap paths: CHK out of range,
   TRAPV with V set, DIVU/DIVS divide-by-zero. These have no modeled frame.
5. ``instruction-form`` - an unsupported instruction encoding (checked ahead of
   the trap-path rule, because an illegal encoding such as an out-of-range CHK
   EA mode has no operand to resolve), or any remaining excluded record: an
   unimplemented sub-form that was never dispatched.

Derivations are auditable from the vector alone:

* CHK: ``Dn`` is ``(prefetch[0] >> 9) & 7``. The source word is
  ``D[reg] & 0xFFFF`` for a data-register source (mode 0), ``prefetch[1] &
  0xFFFF`` for the immediate source (mode 7 / register 4), and otherwise the
  value of the first data-space (function code 5) ``r``/``re`` word read in the
  record's ``transactions``; a program-space read (function code 6) is never
  the operand, and a memory record with no data-space word read raises
  ``ValueError`` instead of guessing. The low 16 bits of ``Dn`` and the source
  word are both read as signed 16-bit values. The trap path is taken when
  ``Dn < 0`` or ``Dn > source``.
* TRAPV: the opcode is ``0x4E76`` (the only encoding this sub-form names), and
  the trap path is taken when the initial SR V bit (``0x2``) is set.
* DIVU/DIVS: the trap path is the divide-by-zero stop, so it depends on the
  observed outcome (``UNSUPPORTED state``), never on the opcode alone.

A ``UNSUPPORTED state`` stop with no matching cause, or an
``UNSUPPORTED address`` stop without the upstream ``re``/``we`` transaction,
raises ``ValueError``; the classifier never guesses a class.
"""

RECORD_CLASSES = (
    "state-user-trace",
    "state-supervisor-write",
    "address-error-frame",
    "exception-frame",
    "instruction-form",
)

# Sub-forms whose ``UNSUPPORTED state`` stop comes from sr_write/supervisor_state.
SUPERVISOR_WRITE_FORMS = {"MOVEtoSR", "ORItoSR", "ANDItoSR", "EORItoSR", "STOP", "RTE"}

# Sub-forms whose divide-by-zero stop is the unmodeled exception frame.
DIVIDE_ZERO_FORMS = {"DIVU", "DIVS"}


def applicable(test):
    """Records outside supervisor/non-trace state were never dispatched."""
    return test["initial"]["sr"] & 0xA000 == 0x2000


def has_address_error(test):
    """A re/we transaction marks the address-error frame this core does not build."""
    return any(row[0] in ("re", "we") for row in test["transactions"])


def chk_operand_word(test):
    """Resolve CHK's source word from the record alone.

    ``prefetch[1]`` is the bound only for the immediate form. Register and
    memory sources carry it elsewhere, so using the extension word for them
    mislabels trap records and leaves the stop undetermined.
    """
    prefetch = test["initial"]["prefetch"]
    op = prefetch[0]
    mode = (op >> 3) & 7
    reg = op & 7
    if mode == 0:
        return test["initial"]["d%d" % reg] & 0xFFFF
    if mode == 7 and reg == 4:
        return prefetch[1] & 0xFFFF
    for row in test["transactions"]:
        if row[0] in ("r", "re") and len(row) > 5 and row[2] == 5 and row[4] == ".w":
            return int(row[5]) & 0xFFFF
    raise ValueError("CHK operand word unavailable: no data-space word read")


def is_trap_path(test, sub_form, outcome):
    """True when the record takes an exception path that has no modeled frame.

    ``outcome`` is required because the DIVU/DIVS rule depends on what the core
    observed (the divide-by-zero stop), not on the opcode alone.
    """
    if sub_form in ("LINEA", "LINEF"):
        return True
    if sub_form == "CHK":
        prefetch = test["initial"]["prefetch"]
        register = (prefetch[0] >> 9) & 7
        value = test["initial"]["d%d" % register] & 0xFFFF
        bound = chk_operand_word(test)
        signed_value = value - 0x10000 if value & 0x8000 else value
        signed_bound = bound - 0x10000 if bound & 0x8000 else bound
        return signed_value < 0 or signed_value > signed_bound
    if sub_form == "TRAPV":
        return bool(test["initial"]["sr"] & 0x2)
    if sub_form in DIVIDE_ZERO_FORMS:
        return outcome == "UNSUPPORTED state"
    return False


def exclusion_class(test, sub_form, outcome, dispatched, source, index):
    """Return the record's single class, ``None`` for pass/fail, or raise."""
    if not applicable(test):
        return "state-user-trace"
    if outcome == "UNSUPPORTED state" and sub_form in SUPERVISOR_WRITE_FORMS:
        return "state-supervisor-write"
    if outcome == "UNSUPPORTED address":
        if not has_address_error(test):
            raise ValueError("address stop without upstream address-error vector: %s[%d]"
                             % (source, index))
        return "address-error-frame"
    if has_address_error(test) and outcome == "unlisted memory read":
        return "address-error-frame"
    if outcome == "UNSUPPORTED instruction":
        # Checked before is_trap_path: an unsupported encoding (e.g. an illegal
        # CHK EA mode) has no operand word to resolve, so it must classify as
        # instruction-form instead of raising an infrastructure error.
        return "instruction-form"
    if is_trap_path(test, sub_form, outcome):
        return "exception-frame"
    if not dispatched:
        return "instruction-form"
    if outcome == "UNSUPPORTED state":
        raise ValueError("undetermined unsupported-state class: %s[%d]" % (source, index))
    return None
