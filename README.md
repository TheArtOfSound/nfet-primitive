# nfet-primitive

**Candidate cryptographic primitive + AEAD construction. UNREVIEWED. Research artifact only.**

**Owned by Qira LLC.** Authored by Bryan Leonard.
Contact: [bryanleonard@imagineqira.com](mailto:bryanleonard@imagineqira.com)
Licensed under Apache 2.0 (see [LICENSE](LICENSE), [NOTICE](NOTICE)).

---

## Read this first

This repository contains a **candidate** cryptographic primitive called
**NFET-SC-512** and a **candidate** AEAD construction called
**BRY-NFET-AEAD-512**. It is published by Qira LLC as a research
artifact so that external cryptographers can evaluate, attack, and
critique it.

**What this is:**

- A complete formal specification
- A reference implementation in Python 3
- 18 pinned test vectors
- A first-pass self-attack report with every number honestly disclosed
- An explicit integration decision stating that the primitive is NOT
  in any Qira LLC product and will not be until external review is
  complete

**What this is NOT:**

- Not a proof of security
- Not production cryptography
- Not deployed in any Qira LLC product
- Not reviewed by any credentialed cryptographer
- Not constant-time (the reference is for correctness, not side-channel safety)

**Do not use this in a real system.** The BRY-NFET-SX product at
[secure.imagineqira.com](https://secure.imagineqira.com) continues to
use **ChaCha20-Poly1305** for actual secrecy. That is not going to
change until a human cryptographer with a SAT solver and a week of
their life gives a real evaluation.

## Ownership and attribution

This work is the research artifact of **Qira LLC**. All files in this
repository are copyright 2026 Qira LLC and licensed under the Apache
License, Version 2.0. See [LICENSE](LICENSE) for the full text and
[NOTICE](NOTICE) for attribution notices.

Commercial use is permitted under the Apache 2.0 terms, but there is
no warranty and no claim that the primitive is secure. Anyone
deploying this primitive in a product without independent cryptographic
review is acting against the explicit guidance in this README and in
[docs/NFET_INTEGRATION_DECISION.md](docs/NFET_INTEGRATION_DECISION.md).

## Directory layout

```
nfet-primitive/
├── README.md                  ← you are here
├── LICENSE                    ← Apache 2.0
├── NOTICE                     ← copyright + third-party notices
├── .gitignore
├── docs/
│   ├── NFET_SPEC.md                     ← formal spec
│   ├── NFET_SELF_ATTACK.md              ← honest self-attack report
│   └── NFET_INTEGRATION_DECISION.md     ← why this is not in any product
└── spec/
    └── nfet_ref/
        ├── README.md                    ← reviewer orientation
        ├── run_all.sh                   ← one-command test runner
        ├── __init__.py
        ├── bry.py                       ← Bry-Core + Bry-Surface
        ├── constants.py                 ← public constants (pi, rotations, pi-permutation)
        ├── nfet_block.py                ← NFETBlock + key schedule + round function
        ├── poly1305.py                  ← standalone RFC 8439 Poly1305
        ├── aead.py                      ← BRY-NFET-AEAD-512 composition
        ├── test_bry.py                  ← 31 Bry self-tests
        ├── selftest.py                  ← 32 full-pipeline tests
        ├── gen_test_vectors.py          ← pinned vector generator
        ├── verify_test_vectors.py       ← vector verifier
        ├── test_vectors.json            ← 18 pinned test vectors
        ├── eval_harness.py              ← structural evaluation (Phase 4)
        ├── bit_independence_deep.py     ← Phase 4 follow-up
        ├── reduced_round_distinguisher.py ← Phase 5 statistical
        └── differential_probe.py        ← Phase 6 differential
```

## Running the tests

### Requirements

- Python 3.10 or later
- No external dependencies (the reference implementation uses only the
  Python standard library)

### Quick self-test (a few seconds)

```bash
python3 spec/nfet_ref/test_bry.py              # 31 Bry tests
python3 spec/nfet_ref/selftest.py              # 32 full-pipeline tests
python3 spec/nfet_ref/verify_test_vectors.py   # 18 pinned vectors
```

### Structural and cryptanalytic evaluation

```bash
python3 spec/nfet_ref/eval_harness.py --quick           # ~6s
python3 spec/nfet_ref/reduced_round_distinguisher.py --quick
python3 spec/nfet_ref/differential_probe.py --quick
python3 spec/nfet_ref/bit_independence_deep.py
```

### Full evaluation (~2 minutes)

```bash
bash spec/nfet_ref/run_all.sh
```

### Full evaluation, quick mode (~15 seconds)

```bash
bash spec/nfet_ref/run_all.sh --quick
```

## Reading order for reviewers

If you are a cryptographer reading this repo for the first time, the
recommended order is:

1. **[docs/NFET_SPEC.md](docs/NFET_SPEC.md)** — formal specification
   with public constants, round function, key schedule, AEAD composition
2. **[spec/nfet_ref/bry.py](spec/nfet_ref/bry.py)** → **constants.py** →
   **nfet_block.py** → **poly1305.py** → **aead.py** — the reference
   implementation in that order
3. **[spec/nfet_ref/test_vectors.json](spec/nfet_ref/test_vectors.json)**
   — pinned outputs to verify your independent implementation against
4. **[docs/NFET_SELF_ATTACK.md](docs/NFET_SELF_ATTACK.md)** — honest
   self-attack report with every number and explicit non-coverage
5. **[docs/NFET_INTEGRATION_DECISION.md](docs/NFET_INTEGRATION_DECISION.md)**
   — the decision not to integrate until external review

Then the interesting part:

6. **Run your own attacks.** Specifically:
   - SAT-based differential trail search against reduced-round `NFETBlock`
   - Linear cryptanalysis
   - Related-key analysis of `expand_key_schedule`
   - Weak-key search
   - Slide attacks
   - Invariant subspace search under the lane permutation π
   - Rotational cryptanalysis on the ARX core

Any finding — positive or negative — is valuable. Please publish.

## Known weakness of this self-attack

**The primitive's statistical safety margin is suspiciously large.**
NFETBlock reaches statistical indistinguishability from a random oracle
at **R=2**. The production round count is R=16. That is an 8× safety
margin on statistical tests.

This can mean the round function is genuinely powerful, OR it can mean
a structural symmetry is causing the state to *look* uniform faster
than it actually mixes against adaptive adversaries. The self-attack
cannot distinguish these two cases. Only SAT-based differential trail
search by a real cryptographer can. This is explicitly flagged in
[docs/NFET_SELF_ATTACK.md §4.3](docs/NFET_SELF_ATTACK.md).

If you find that NFET-SC-512 has a real differential characteristic at
full rounds, please file an issue or email
[bryanleonard@imagineqira.com](mailto:bryanleonard@imagineqira.com)
with the subject "NFET break" and the details. Credible findings will
be acknowledged publicly on this repository with attribution you approve,
and the integration decision document will be updated accordingly.

## What NOT to do with this repo

- **Do not deploy NFET-SC-512 in a production system** without at
  least one credentialed cryptographer review.
- **Do not use this primitive as the sole secrecy layer** for anything
  that matters. It has not survived adversarial review.
- **Do not copy the Bry layer alone and call it a cipher.** Bry is a
  deterministic, public, unkeyed preprocessor. It is not the secrecy
  layer. The secrecy layer in this design is NFETBlock keystream +
  Poly1305, and that's what needs adversarial review.
- **Do not claim this primitive is "reviewed"** because the self-attack
  tests pass. The self-attack is written by the primitive's author,
  which is insufficient by definition. Every broken amateur cipher in
  history passes its author's self-tests.

## Related

- **BRY-NFET-SX product**: [secure.imagineqira.com](https://secure.imagineqira.com)
  — the Qira LLC product that uses ChaCha20-Poly1305 for actual secrecy.
  NFET-SC-512 is **not** part of this product.
- **Qira LLC**: [imagineqira.com](https://imagineqira.com)

## Contact

For questions, review feedback, or proposals:

- **Email**: [bryanleonard@imagineqira.com](mailto:bryanleonard@imagineqira.com)
- Subject prefix for primitive review: `NFET review:`
- Subject prefix for reported flaws: `NFET break:`

## Changelog

| Version | Date | Summary |
|---|---|---|
| 0.0.1 | 2026-04-15 | Initial candidate spec, reference implementation, self-attack report, integration decision, 81 passing self-tests, 18 pinned test vectors. Published as research artifact. UNREVIEWED. |
