#!/usr/bin/env bash
# Run every test suite for the BRY-NFET-AEAD-512 reference implementation.
# Exits non-zero on any failure.
#
# Usage:
#     bash spec/nfet_ref/run_all.sh            # full mode (~2 minutes)
#     bash spec/nfet_ref/run_all.sh --quick    # quick mode (~15 seconds)

set -euo pipefail

cd "$(dirname "$0")"

QUICK_FLAG=""
if [[ "${1:-}" == "--quick" ]]; then
    QUICK_FLAG="--quick"
fi

echo "============================================================"
echo "BRY-NFET-AEAD-512 reference: full test run"
echo "============================================================"
echo

echo "[1/7] Bry layer self-test (31 tests)"
python3 test_bry.py
echo

echo "[2/7] Full pipeline self-test (32 tests, incl. RFC 8439 Poly1305)"
python3 selftest.py
echo

echo "[3/7] Pinned test vectors (18 vectors)"
python3 verify_test_vectors.py
echo

echo "[4/7] Structural evaluation (Phase 4)"
python3 eval_harness.py $QUICK_FLAG
echo

echo "[5/7] Deep bit-independence (Phase 4 follow-up)"
python3 bit_independence_deep.py
echo

echo "[6/7] Reduced-round distinguishers (Phase 5)"
python3 reduced_round_distinguisher.py $QUICK_FLAG
echo

echo "[7/7] Differential probe (Phase 6)"
python3 differential_probe.py $QUICK_FLAG
echo

echo "============================================================"
echo "ALL REFERENCE TESTS PASSED"
echo "============================================================"
echo
echo "Remember: passing these tests does NOT prove security."
echo "See docs/NFET_SELF_ATTACK.md for the full honest evaluation."
echo "See docs/NFET_INTEGRATION_DECISION.md for why this is not"
echo "integrated into the BRY-NFET-SX product."
