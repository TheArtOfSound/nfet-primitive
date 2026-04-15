"""NFETBlock — the 512-bit keyed block function.

Implements the NFET-SC-512 primitive as specified:
  - 8-lane state (each lane is a 64-bit word)
  - 16 rounds
  - Parallel round structure (Q1 answer)
  - Key schedule K^(r) = W^(r+1), computed by running the schedule r+1
    times from W^(0) (Q2 answer)
  - Double key injection per round: once inside phi_i via K_i^(r),
    once inside z_i via K_{(i+r) mod 8}^(r) (Q3 answer)
  - Additive feedforward mod 2^64, not XOR (Q4 answer)
  - Little-endian word serialization for the output (default)

Public constants live in constants.py. Nothing in this file depends
on any secret value or hidden state.
"""

from __future__ import annotations

from constants import (
    WORD_MASK,
    WORD_BITS,
    LANES,
    ROUNDS,
    KEY_BYTES,
    NONCE_BYTES,
    BLOCK_BYTES,
    C,
    RC,
    ALPHA,
    BETA,
    KSCHED_MULTIPLIER,
    RHO,
    SIGMA,
    PI,
    NU_CONST,
    rotl64,
    add64,
    mul64,
    xor64,
)


# ---------------------------------------------------------------------
# Key / nonce / counter parsing
# ---------------------------------------------------------------------


def _bytes_to_words_le(b: bytes, count: int) -> list[int]:
    """Parse `count` little-endian 64-bit words from `b`. Length must
    be exactly count * 8."""
    if len(b) != count * 8:
        raise ValueError(
            f"expected {count * 8} bytes, got {len(b)}"
        )
    return [
        int.from_bytes(b[i * 8 : (i + 1) * 8], "little")
        for i in range(count)
    ]


def _words_to_bytes_le(words: list[int]) -> bytes:
    out = bytearray()
    for w in words:
        out.extend((w & WORD_MASK).to_bytes(8, "little"))
    return bytes(out)


# ---------------------------------------------------------------------
# Key schedule
#
# Per Q2 answer: K^(r) = W^(r+1). To produce the subkeys for round r,
# we run the schedule r+1 times starting from the initial W^(0).
#
# The schedule step is:
#
#   t_i  = ((w_i + RC_r + i) <<< alpha_i) XOR w_{(i+3) mod 8}
#                                         XOR (w_{(i+5) mod 8} <<< beta_i)
#   w'_i = t_i * KSCHED_MULTIPLIER (mod 2^64)
#
# The round constant RC_r used at schedule step r comes from the RC
# table. For r beyond len(RC), wrap the index (we only ever need up to
# index len(RC)-1 = ROUNDS-1 since we produce subkeys for rounds 0..15).
# ---------------------------------------------------------------------


def _initial_schedule_state(
    key_words: list[int],
    nonce_words: list[int],
    ctr: int,
    domain: int,
) -> list[int]:
    if len(key_words) != 4:
        raise ValueError(f"expected 4 key words, got {len(key_words)}")
    if len(nonce_words) != 2:
        raise ValueError(f"expected 2 nonce words, got {len(nonce_words)}")
    return [
        key_words[0],
        key_words[1],
        key_words[2],
        key_words[3],
        nonce_words[0],
        nonce_words[1],
        ctr & WORD_MASK,
        domain & WORD_MASK,
    ]


def _schedule_step(w: list[int], round_index: int) -> list[int]:
    """One schedule step. Produces the new W^(r+1) from W^(r).

    `round_index` is the round number this schedule output will feed
    into. It determines which RC constant is used.
    """
    rc = RC[round_index % len(RC)]
    t = [0] * LANES
    for i in range(LANES):
        mixed = add64(w[i], rc, i)
        rotated = rotl64(mixed, ALPHA[i])
        neighbor_3 = w[(i + 3) % LANES]
        neighbor_5_rot = rotl64(w[(i + 5) % LANES], BETA[i])
        t[i] = xor64(rotated, neighbor_3, neighbor_5_rot)
    w_new = [mul64(t[i], KSCHED_MULTIPLIER) for i in range(LANES)]
    return w_new


def expand_key_schedule(
    key: bytes,
    nonce: bytes,
    ctr: int,
    domain: int,
    num_rounds: int = ROUNDS,
) -> list[list[int]]:
    """Produce `num_rounds` subkey vectors K^(0) .. K^(num_rounds-1).

    Returns a list of `num_rounds` lists, each of LANES 64-bit words.
    Default num_rounds is ROUNDS (16).

    Per Q2 answer: K^(r) = W^(r+1). We start with W^(0) = initial,
    then run the schedule once to get W^(1) = K^(0), twice to get
    W^(2) = K^(1), etc.

    The `num_rounds` parameter is used by the reduced-round evaluation
    harness; production calls always use the default.
    """
    if num_rounds < 1 or num_rounds > len(RC) * 16:
        raise ValueError(f"num_rounds out of range: {num_rounds}")
    key_words = _bytes_to_words_le(key, 4)
    nonce_words = _bytes_to_words_le(nonce, 2)
    w = _initial_schedule_state(key_words, nonce_words, ctr, domain)
    subkeys: list[list[int]] = []
    for r in range(num_rounds):
        # K^(r) = W^(r+1) = schedule_step(W^(r)), using RC_r
        w = _schedule_step(w, r)
        subkeys.append(list(w))
    return subkeys


# ---------------------------------------------------------------------
# Initial block state
# ---------------------------------------------------------------------


def _initial_block_state(
    key: bytes,
    nonce: bytes,
    ctr: int,
    domain: int,
) -> list[int]:
    """Build x^(0) from K, N, ctr, d via XOR with C_0..C_7."""
    key_words = _bytes_to_words_le(key, 4)
    nonce_words = _bytes_to_words_le(nonce, 2)
    return [
        key_words[0] ^ C[0],
        key_words[1] ^ C[1],
        key_words[2] ^ C[2],
        key_words[3] ^ C[3],
        nonce_words[0] ^ C[4],
        nonce_words[1] ^ C[5],
        (ctr & WORD_MASK) ^ C[6],
        (domain & WORD_MASK) ^ C[7],
    ]


# ---------------------------------------------------------------------
# Round function
#
# Per Q1 answer: parallel round. All phi_i computed from x^(r), then
# all nu_i from phi_i, then all z_i, then permute by pi to produce
# x^(r+1).
#
# Per Q3 answer: two key injection points per round — once in phi_i
# via K_i^(r), and once in z_i via K_{(i+r) mod 8}^(r).
# ---------------------------------------------------------------------


def _compute_phi(state: list[int], subkey: list[int], round_index: int) -> list[int]:
    """Local field phi_i for each lane (parallel)."""
    rc = RC[round_index % len(RC)]
    phi = [0] * LANES
    for i in range(LANES):
        term_prev = rotl64(state[(i - 1) % LANES], ALPHA[i])
        term_self = state[i]
        term_next = rotl64(state[(i + 1) % LANES], BETA[i])
        phi[i] = add64(term_prev, term_self, term_next, subkey[i], rc)
    return phi


def _compute_nu(phi: list[int]) -> list[int]:
    """Nonlinear response nu_i for each lane.

    nu_i = ((phi XOR (phi <<< 17))
            * (((phi >> 1) | 1) XOR NU_CONST)) mod 2^64
    """
    nu = [0] * LANES
    for i in range(LANES):
        p = phi[i]
        rotated = rotl64(p, 17)
        left = (p ^ rotated) & WORD_MASK
        right = (((p >> 1) | 1) ^ NU_CONST) & WORD_MASK
        nu[i] = mul64(left, right)
    return nu


def _compute_z(
    state: list[int],
    nu: list[int],
    subkey: list[int],
    round_index: int,
) -> list[int]:
    """Lane update z_i (parallel).

    z_i = ((x_i XOR nu_i XOR K_{(i+r) mod 8}) <<< rho_i)
          + (nu_{(i+3) mod 8} <<< sigma_i) (mod 2^64)
    """
    z = [0] * LANES
    for i in range(LANES):
        inner = state[i] ^ nu[i] ^ subkey[(i + round_index) % LANES]
        left = rotl64(inner, RHO[i])
        right = rotl64(nu[(i + 3) % LANES], SIGMA[i])
        z[i] = add64(left, right)
    return z


def _apply_permutation(z: list[int]) -> list[int]:
    """x^(r+1) = permuted z via pi: x_i^(r+1) = z_{pi[i]}."""
    return [z[PI[i]] for i in range(LANES)]


def _round(
    state: list[int],
    subkey: list[int],
    round_index: int,
) -> list[int]:
    phi = _compute_phi(state, subkey, round_index)
    nu = _compute_nu(phi)
    z = _compute_z(state, nu, subkey, round_index)
    return _apply_permutation(z)


# ---------------------------------------------------------------------
# NFETBlock entry point
# ---------------------------------------------------------------------


def nfet_block(
    key: bytes,
    nonce: bytes,
    ctr: int,
    domain: int,
    rounds: int = ROUNDS,
) -> bytes:
    """Compute one NFET block and return 64 bytes of output.

    Inputs:
      - key    : 32 bytes (256 bits)
      - nonce  : 16 bytes (128 bits)
      - ctr    : 64-bit unsigned integer counter
      - domain : 64-bit unsigned integer domain separator
      - rounds : number of rounds (default ROUNDS=16). Used by the
                 reduced-round evaluation harness to measure how
                 quickly the round function converges to ideal
                 avalanche/diffusion. Production calls always use 16.

    Output:
      - 64 bytes = 8 words of little-endian 64-bit output

    Per Q4 answer: feedforward is additive (o_i = x_i^(rounds) + x_i^(0) mod 2^64).
    """
    if len(key) != KEY_BYTES:
        raise ValueError(f"key must be {KEY_BYTES} bytes, got {len(key)}")
    if len(nonce) != NONCE_BYTES:
        raise ValueError(f"nonce must be {NONCE_BYTES} bytes, got {len(nonce)}")
    if not (0 <= ctr <= WORD_MASK):
        raise ValueError(f"ctr must fit in 64 bits, got {ctr}")
    if not (0 <= domain <= WORD_MASK):
        raise ValueError(f"domain must fit in 64 bits, got {domain}")
    if rounds < 1:
        raise ValueError(f"rounds must be >= 1, got {rounds}")

    subkeys = expand_key_schedule(key, nonce, ctr, domain, num_rounds=rounds)
    x0 = _initial_block_state(key, nonce, ctr, domain)
    state = list(x0)
    for r in range(rounds):
        state = _round(state, subkeys[r], r)

    # Additive feedforward per Q4 answer
    output_words = [add64(state[i], x0[i]) for i in range(LANES)]
    return _words_to_bytes_le(output_words)


# ---------------------------------------------------------------------
# Keystream generation (helper for AEAD and stream-mode use)
# ---------------------------------------------------------------------


def nfet_keystream(key: bytes, nonce: bytes, domain: int, n_bytes: int) -> bytes:
    """Produce `n_bytes` of keystream by iterating NFETBlock with
    incrementing counter starting at 0."""
    if n_bytes < 0:
        raise ValueError("n_bytes must be non-negative")
    out = bytearray()
    ctr = 0
    while len(out) < n_bytes:
        block = nfet_block(key, nonce, ctr, domain)
        out.extend(block)
        ctr += 1
        if ctr > WORD_MASK:
            raise ValueError("counter overflow")
    return bytes(out[:n_bytes])
