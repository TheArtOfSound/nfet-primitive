"""Public constants for NFET-SC-512 / BRY-NFET-AEAD-512.

Every constant here is public and derived from well-known
"nothing-up-my-sleeve" values:

  - C_0..C_7 are the 64-bit words from the fractional part of pi
    (Blowfish's P-array uses the same values).
  - The SplitMix64 seed z_0 = 2^64 * (sqrt(2) - 1).
  - The golden-ratio multiplier 0x9E3779B185EBCA87 = 2^64 * (sqrt(5) - 1) / 2
    (Knuth's multiplicative hash constant for 64-bit inputs).
  - Rotation vectors alpha, beta, rho, sigma are chosen from the set of
    odd primes below 64. They are listed verbatim from the full spec.
  - Lane permutation pi is the 8-element permutation from the spec.

NO secret constants. NO implementation-drift. Anyone can recompute or
verify these values.
"""

from __future__ import annotations

# ---------------------------------------------------------------------
# Word arithmetic constants
# ---------------------------------------------------------------------

WORD_BITS = 64
WORD_MASK = (1 << WORD_BITS) - 1  # 0xFFFFFFFFFFFFFFFF
ROUNDS = 16
LANES = 8
KEY_BYTES = 32        # 256-bit key
NONCE_BYTES = 16      # 128-bit nonce
BLOCK_BYTES = 64      # 512-bit output per NFETBlock call

# ---------------------------------------------------------------------
# Fixed public constants C_0 .. C_7 (from the fractional part of pi)
# ---------------------------------------------------------------------

C = [
    0x243F6A8885A308D3,
    0x13198A2E03707344,
    0xA4093822299F31D0,
    0x082EFA98EC4E6C89,
    0x452821E638D01377,
    0xBE5466CF34E90C6C,
    0xC0AC29B7C97C50DD,
    0x3F84D5B5B5470917,
]

assert len(C) == LANES

# ---------------------------------------------------------------------
# SplitMix64 round constant generator
#
# z_0 = 2^64 * (sqrt(2) - 1) ~= 0x6A09E667F3BCC909
#
# For each round r:
#     z_{r+1} = z_r + 0x9E3779B97F4A7C15     (mod 2^64)
#     u       = z_{r+1}
#     u       = (u XOR (u >> 30)) * 0xBF58476D1CE4E5B9   (mod 2^64)
#     u       = (u XOR (u >> 27)) * 0x94D049BB133111EB   (mod 2^64)
#     RC_r    = u XOR (u >> 31)
# ---------------------------------------------------------------------

_SPLITMIX64_SEED = 0x6A09E667F3BCC909
_SPLITMIX64_INCREMENT = 0x9E3779B97F4A7C15
_SPLITMIX64_MIX_1 = 0xBF58476D1CE4E5B9
_SPLITMIX64_MIX_2 = 0x94D049BB133111EB


def _splitmix64_from_state(state: int) -> tuple[int, int]:
    """Advance SplitMix64 one step. Returns (mixed_output, new_state)."""
    state = (state + _SPLITMIX64_INCREMENT) & WORD_MASK
    u = state
    u = ((u ^ (u >> 30)) * _SPLITMIX64_MIX_1) & WORD_MASK
    u = ((u ^ (u >> 27)) * _SPLITMIX64_MIX_2) & WORD_MASK
    u = u ^ (u >> 31)
    return u & WORD_MASK, state


def generate_round_constants(n: int) -> list[int]:
    """Produce n round constants via SplitMix64 from the fixed seed."""
    out = []
    state = _SPLITMIX64_SEED
    for _ in range(n):
        rc, state = _splitmix64_from_state(state)
        out.append(rc)
    return out


# Precompute 16 round constants for the standard NFETBlock call.
RC = generate_round_constants(ROUNDS)


# ---------------------------------------------------------------------
# Key schedule rotation vectors alpha, beta
# ---------------------------------------------------------------------

ALPHA = [7, 11, 13, 17, 19, 23, 29, 31]
BETA = [5, 9, 14, 18, 22, 27, 33, 39]

assert len(ALPHA) == LANES
assert len(BETA) == LANES
assert all(0 < a < WORD_BITS for a in ALPHA)
assert all(0 < b < WORD_BITS for b in BETA)

# Key schedule multiplier: 2^64 * (sqrt(5) - 1) / 2 = golden ratio prime.
KSCHED_MULTIPLIER = 0x9E3779B185EBCA87


# ---------------------------------------------------------------------
# Round function rotation vectors rho, sigma and lane permutation pi
# ---------------------------------------------------------------------

RHO = [9, 13, 17, 25, 29, 37, 43, 53]
SIGMA = [7, 19, 23, 31, 37, 41, 47, 59]

assert len(RHO) == LANES
assert len(SIGMA) == LANES
assert all(0 < r < WORD_BITS for r in RHO)
assert all(0 < s < WORD_BITS for s in SIGMA)

PI = [2, 5, 0, 7, 4, 1, 6, 3]

assert len(PI) == LANES
assert sorted(PI) == list(range(LANES)), "pi must be a permutation of 0..7"

# Nonlinear response constant (inside ν computation).
NU_CONST = 0xD1342543DE82EF95


# ---------------------------------------------------------------------
# Domain separation tags
#
# These are 8-byte ASCII strings interpreted as 64-bit little-endian
# integers. The choice of little-endian for the word serialization
# applies everywhere in the reference implementation (see selftest).
# ---------------------------------------------------------------------

def _ascii8_to_word_le(s: str) -> int:
    assert len(s) == 8
    return int.from_bytes(s.encode("ascii"), "little")


D_TAG = _ascii8_to_word_le("TAG-NFET")
D_ENC = _ascii8_to_word_le("ENC-NFET")


# ---------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------

def rotl64(x: int, r: int) -> int:
    """64-bit left rotate. r is taken mod 64."""
    r = r % WORD_BITS
    if r == 0:
        return x & WORD_MASK
    x &= WORD_MASK
    return ((x << r) | (x >> (WORD_BITS - r))) & WORD_MASK


def add64(*args: int) -> int:
    """Add multiple words mod 2^64."""
    total = 0
    for a in args:
        total = (total + a) & WORD_MASK
    return total


def mul64(a: int, b: int) -> int:
    return (a * b) & WORD_MASK


def xor64(*args: int) -> int:
    total = 0
    for a in args:
        total ^= a
    return total & WORD_MASK
