"""BRY-NFET-SX candidate primitive — isolated reference implementation.

This package is a standalone reference implementation of the proposed
BRY-NFET-AEAD-512 candidate cryptographic primitive. It is deliberately
isolated from the existing bry_nfet_sx product codebase.

Files:
  - bry.py       : Bry-Core + Bry-Surface (public, deterministic,
                    reversible, unkeyed preprocessing layer)
  - constants.py : NFET public constants (C_i, RC generator, rotations)
  - nfet_block.py: NFETBlock (8-lane 64-bit keyed ARX core, 16 rounds)
  - poly1305.py  : standalone RFC 8439 Poly1305
  - aead.py      : BRY-NFET-AEAD-512 composition
  - test_bry.py  : self-test for the Bry layer
  - selftest.py  : self-test for the full pipeline

NOTHING IN THIS DIRECTORY CARRIES PRODUCT-SECURITY CLAIMS.
This is a candidate spec implementation intended for evaluation,
self-attack, and eventual external review. The existing BRY-NFET-SX
product continues to use ChaCha20-Poly1305 for actual secrecy.
"""
