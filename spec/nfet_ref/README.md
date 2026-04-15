# BRY-NFET-AEAD-512 — Reference Implementation

**Status:** candidate research artifact, UNREVIEWED

## What this is

A Python 3 reference implementation of the BRY-NFET-AEAD-512 candidate
cipher construction. It is deliberately isolated from the product code
in `src/bry_nfet_sx/`. The product continues to use ChaCha20-Poly1305
for actual secrecy. Nothing in this directory carries product-security
claims.

## What this is not

- Not a proof of security.
- Not production crypto. Do not import this into real applications.
- Not reviewed. See `docs/NFET_INTEGRATION_DECISION.md`.
- Not constant-time. The Python reference is for correctness, not
  side-channel safety.

## Layout

```
spec/nfet_ref/
├── __init__.py                    package doc
├── bry.py                         Bry-Core + Bry-Surface (public transform)
├── constants.py                   C_0..C_7, RC generator, rotations, pi, d_tag, d_enc
├── nfet_block.py                  NFETBlock, key schedule, round function
├── poly1305.py                    standalone RFC 8439 Poly1305
├── aead.py                        BRY-NFET-AEAD-512 composition
├── test_bry.py                    31 Bry self-tests
├── selftest.py                    32 full-pipeline self-tests
├── gen_test_vectors.py            generates test_vectors.json
├── verify_test_vectors.py         verifies reference matches vectors
├── test_vectors.json              18 pinned test vectors
├── eval_harness.py                Phase 4: structural evaluation
├── bit_independence_deep.py       Phase 4 follow-up
├── reduced_round_distinguisher.py Phase 5: reduced-round statistics
├── differential_probe.py          Phase 6: 1-bit differential probe
└── README.md                      (you are here)
```

Related documents in `docs/`:

- `docs/NFET_SPEC.md`             — formal spec
- `docs/NFET_SELF_ATTACK.md`      — honest self-attack report
- `docs/NFET_INTEGRATION_DECISION.md` — why this is not in the product

## Running

### Quick tests (seconds)

```bash
python3 spec/nfet_ref/test_bry.py              # 31 Bry tests
python3 spec/nfet_ref/selftest.py              # 32 full-pipeline tests
python3 spec/nfet_ref/verify_test_vectors.py   # 18 pinned vectors
```

### Evaluation (minutes)

```bash
python3 spec/nfet_ref/eval_harness.py --quick           # ~6s
python3 spec/nfet_ref/reduced_round_distinguisher.py --quick  # ~2s
python3 spec/nfet_ref/differential_probe.py --quick     # ~6s
python3 spec/nfet_ref/bit_independence_deep.py          # ~3s
```

### Full evaluation

```bash
python3 spec/nfet_ref/eval_harness.py                  # ~25s
python3 spec/nfet_ref/reduced_round_distinguisher.py   # ~6s
python3 spec/nfet_ref/differential_probe.py            # ~70s
```

### Everything at once

```bash
bash spec/nfet_ref/run_all.sh
```

### Regenerating pinned test vectors

```bash
python3 spec/nfet_ref/gen_test_vectors.py
```

Only re-run if the spec changes; otherwise this produces identical output.

## What a reviewer should do

If you are a credentialed cryptographer reviewing this work, the
recommended reading order is:

1. `docs/NFET_SPEC.md` — the formal spec
2. `spec/nfet_ref/bry.py`, `constants.py`, `nfet_block.py`, `poly1305.py`,
   `aead.py` — the reference implementation (read in that order)
3. `spec/nfet_ref/test_vectors.json` — pinned outputs to verify your
   independent implementation against
4. `docs/NFET_SELF_ATTACK.md` — self-attack report with all numbers
   and explicit non-coverage sections
5. `docs/NFET_INTEGRATION_DECISION.md` — the decision about product
   integration (short version: "no, not yet")

Then the interesting part:

6. Run your own attacks. Specifically:
   - SAT-based differential trail search against reduced-round
     `NFETBlock`. Find the best 1-bit and 2-bit trail probabilities.
   - Linear cryptanalysis. Find the best linear characteristic.
   - Related-key analysis of `expand_key_schedule`.
   - Weak-key search.
   - Slide attacks.
   - Invariant subspace search under the lane permutation π.

Any finding — positive or negative — is valuable. Please publish.

## How to reach the author

Email: bryanleonard@imagineqira.com
Subject: "NFET primitive review"

## License

The reference implementation is public research material. Use freely.
No warranty. No claim of fitness for any cryptographic purpose until
external review is complete.

Poly1305 is Daniel J. Bernstein's. Our `poly1305.py` is a clean-room
reimplementation from RFC 8439 with no borrowed code.

libsodium (mentioned elsewhere in the project) is ISC licensed.

Everything else in this directory is authored for this project and may
be freely copied and modified.
