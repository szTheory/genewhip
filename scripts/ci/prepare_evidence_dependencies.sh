#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
TIMEFORMAT='ci-stage %3R seconds'

# The signed assembler source build, receipt validation, ROM reproduction and
# FM comparison preparation are macOS-only today (otool/xcodebuild/clang and a
# macOS arm64 host identity). These stages run only on macOS: the path-selected
# macOS PR lane and the macOS safety lane on trusted main pushes, which is the
# release gate.
if [[ "$(uname -s)" != "Darwin" ]]; then
  echo 'deferred: signed assembler build, receipt validation, ROM reproduction and FM preparation (macOS release gate on push to main)' >&2
  exit 0
fi

# Keep historical toolchain.lock immutable. On clean/current hosts, build both
# targets from the exact signature-verified upstream Binutils source and record
# host/compiler/Python/verifier/assembler identities in separate receipts.
TIMEFORMAT='ci-stage z80-assembler-build %3R seconds'; time bash scripts/fixtures/z80-as.sh --current-host
TIMEFORMAT='ci-stage m68k-assembler-build %3R seconds'; time bash scripts/fixtures/m68k-as.sh --current-host
TIMEFORMAT='ci-stage z80-receipt-validation %3R seconds'; time python3 tests/evidence/independent_game_toolchain.py --validate-current-receipt build/tool-cache/z80-elf-as.receipt.json --target z80-elf --assembler build/tool-cache/z80-elf-as
TIMEFORMAT='ci-stage m68k-receipt-validation %3R seconds'; time python3 tests/evidence/independent_game_toolchain.py --validate-current-receipt build/tool-cache/m68k-elf-as.receipt.json --target m68k-elf --assembler build/tool-cache/m68k-elf-as
# Rebuild every frozen source-built ROM with these exact current-host receipts;
# any output drift blocks the lane and requires fresh fixture admission.
TIMEFORMAT='ci-stage rom-reproduction %3R seconds'; time bash scripts/fixtures/build-original-roms.sh --verify-reproducible
# The three authored bus-window fixtures have no fixtures/manifest.json row, so
# the default enumeration never reaches them. Verify them by their ledger names.
TIMEFORMAT='ci-stage bus-window-reproduction %3R seconds'; time bash scripts/fixtures/build-original-roms.sh --verify-reproducible io_window z80_ram_word init_combined
TIMEFORMAT='ci-stage fm-comparison-preparation %3R seconds'; time python3 -I scripts/ci/run_optional_fm.py -- python3 tools/evidence/fm_compare/compare.py --fetch --build
