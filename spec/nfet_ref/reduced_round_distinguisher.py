"""Reduced-round distinguisher suite for NFETBlock.

Runs statistical tests at each round count R=1..16 and reports which
round counts are distinguishable from uniform random. This tells us
the minimum number of rounds needed for the output to look like
random, plus a safety margin above that.

Tests run at each round count:
  1. Byte-frequency chi-square (256-bin chi-sq on bytes of keystream)
  2. Bit balance (mean value of output bits, should be 0.5)
  3. Serial bit correlation (consecutive bits should be uncorrelated)
  4. Runs test (number of monotone runs of identical bits)
  5. Block entropy (Shannon entropy of 8-bit symbols)
  6. Hamming weight distribution (weight of each 64-byte block,
     expected mean 256 with std ~11.3)

For each test, compute the statistic at R=1..16 using a fixed amount
of keystream (64 KiB). Flag the smallest R where the statistic
becomes indistinguishable from uniform random.

Output: a big table showing every statistic at every round count.

Run with:
    python spec/nfet_ref/reduced_round_distinguisher.py
"""

from __future__ import annotations

import math
import os
import random
import statistics
import sys
import time

_SELF_DIR = os.path.dirname(os.path.abspath(__file__))
if _SELF_DIR not in sys.path:
    sys.path.insert(0, _SELF_DIR)

from constants import D_ENC, ROUNDS, BLOCK_BYTES  # noqa: E402
from nfet_block import nfet_block  # noqa: E402


KEY_BYTES = 32
NONCE_BYTES = 16


# ---------------------------------------------------------------------
# Keystream generation at reduced rounds
# ---------------------------------------------------------------------


def reduced_round_keystream(
    key: bytes,
    nonce: bytes,
    domain: int,
    n_blocks: int,
    rounds: int,
) -> bytes:
    """Generate n_blocks * 64 bytes of keystream at the given round count."""
    out = bytearray()
    for ctr in range(n_blocks):
        out.extend(nfet_block(key, nonce, ctr, domain, rounds=rounds))
    return bytes(out)


# ---------------------------------------------------------------------
# Statistical tests
# ---------------------------------------------------------------------


def byte_chi_square(data: bytes) -> dict:
    """Chi-square test of byte frequencies against uniform distribution."""
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    expected = n / 256
    chi_sq = sum((c - expected) ** 2 / expected for c in counts)
    # Expected under null: df=255, mean=255, std=sqrt(2*255)=~22.58
    return {
        "chi_square": chi_sq,
        "min_bucket": min(counts),
        "max_bucket": max(counts),
        "mean_bucket": sum(counts) / 256,
        "distinct_byte_values": sum(1 for c in counts if c > 0),
    }


def bit_balance(data: bytes) -> dict:
    """Mean value of output bits. Should be exactly 0.5 under uniform."""
    total_bits = len(data) * 8
    ones = sum(bin(b).count("1") for b in data)
    fraction = ones / total_bits
    # Under the null, mean is 0.5 and std is 1/(2*sqrt(total_bits))
    std = 1.0 / (2 * math.sqrt(total_bits))
    z_score = (fraction - 0.5) / std if std > 0 else 0.0
    return {
        "ones": ones,
        "total_bits": total_bits,
        "fraction_ones": fraction,
        "expected": 0.5,
        "std_under_null": std,
        "z_score": z_score,
    }


def serial_bit_correlation(data: bytes) -> dict:
    """Sample correlation between consecutive output bits. Should be ~0."""
    # Convert bytes to bits (little-endian within byte to match sodium convention)
    bits = []
    for b in data:
        for i in range(8):
            bits.append((b >> i) & 1)
    n = len(bits)
    if n < 2:
        return {"correlation": 0.0, "z_score": 0.0, "n_bits": n}
    mean = sum(bits) / n
    var = sum((x - mean) ** 2 for x in bits) / n
    if var == 0:
        return {"correlation": 0.0, "z_score": 0.0, "n_bits": n}
    # Autocorrelation at lag 1
    cov = sum(
        (bits[i] - mean) * (bits[i + 1] - mean) for i in range(n - 1)
    ) / (n - 1)
    corr = cov / var
    # Under the null, corr is ~ N(0, 1/n)
    z = corr * math.sqrt(n)
    return {
        "correlation": corr,
        "z_score": z,
        "n_bits": n,
    }


def runs_test(data: bytes) -> dict:
    """NIST-style runs test. Count monotone runs of identical bits.
    Under uniform distribution, expected number of runs = n/2 + 1
    where n is the total bit count."""
    bits = []
    for b in data:
        for i in range(8):
            bits.append((b >> i) & 1)
    n = len(bits)
    if n < 2:
        return {"runs": 0, "expected": 0, "z_score": 0.0}
    runs = 1
    for i in range(1, n):
        if bits[i] != bits[i - 1]:
            runs += 1
    # Under uniform, mean_runs = 1 + 2*p*(1-p)*n, std = sqrt(2*p*(1-p)*n)
    # With p=0.5 this simplifies to mean = n/2 + 1, std = sqrt(n/2)
    # Actually more precisely NIST uses the test under the equiprobable
    # assumption. The z-score is (runs - 2n*p*q) / (2*sqrt(n)*p*q) where p=0.5.
    mean = (n - 1) / 2 + 1  # approximately n/2 for large n
    std = math.sqrt((n - 1) / 4.0)
    z = (runs - mean) / std if std > 0 else 0.0
    return {
        "runs": runs,
        "expected": mean,
        "std": std,
        "z_score": z,
        "n_bits": n,
    }


def shannon_entropy_bytes(data: bytes) -> dict:
    """Shannon entropy of the byte distribution. Target: 8.0 bits/byte
    for uniform distribution. Degradation indicates bias."""
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    entropy = 0.0
    for c in counts:
        if c > 0:
            p = c / n
            entropy -= p * math.log2(p)
    return {
        "entropy_bits_per_byte": entropy,
        "deficit_from_8": 8.0 - entropy,
    }


def hamming_weight_distribution(data: bytes) -> dict:
    """Treat the data as 64-byte blocks (512 bits each). Compute the
    Hamming weight of each block. Expected mean 256, std sqrt(128)
    ~= 11.31 under uniform."""
    n_blocks = len(data) // 64
    if n_blocks == 0:
        return {"n_blocks": 0, "mean_weight": 0.0, "std_weight": 0.0}
    weights = []
    for i in range(n_blocks):
        block = data[i * 64 : (i + 1) * 64]
        w = sum(bin(b).count("1") for b in block)
        weights.append(w)
    mean_w = statistics.mean(weights)
    std_w = statistics.stdev(weights) if n_blocks > 1 else 0.0
    return {
        "n_blocks": n_blocks,
        "mean_weight": mean_w,
        "std_weight": std_w,
        "min_weight": min(weights),
        "max_weight": max(weights),
    }


# ---------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------


def main() -> int:
    parser = sys.argv[1:]
    quick = "--quick" in parser

    # Generate a fixed amount of keystream at each round count
    # 64 KiB of keystream = 1024 blocks. Plenty for byte-distribution
    # statistics without being too slow.
    n_blocks = 256 if quick else 1024  # 16 KiB or 64 KiB
    print("=" * 72)
    print(f"NFETBlock reduced-round distinguisher suite ({'quick' if quick else 'full'} mode)")
    print(f"  keystream: {n_blocks} blocks ({n_blocks * 64} bytes) per round count")
    print("=" * 72)
    print()

    rng = random.Random(0xDEEB9009)
    key = bytes(rng.getrandbits(8) for _ in range(KEY_BYTES))
    nonce = bytes(rng.getrandbits(8) for _ in range(NONCE_BYTES))
    print(f"Fixed key:   {key.hex()[:32]}...")
    print(f"Fixed nonce: {nonce.hex()}")
    print()

    round_counts = list(range(1, ROUNDS + 1))

    # Thresholds for what "passes" each test
    # (these are mechanical, not definitive security thresholds)
    # For chi-square with 255 df: null mean=255, null std=22.58
    # For bit balance: |z| should be small (say |z| < 5)
    # For serial correlation: |z| should be small (say |z| < 5)
    # For runs test: |z| should be small
    # For Shannon entropy: deficit should be tiny (< 0.001 bits/byte)
    # For Hamming weight: mean ~256 std ~11.3

    results = {}

    for r in round_counts:
        t0 = time.time()
        data = reduced_round_keystream(key, nonce, D_ENC, n_blocks, r)
        cs = byte_chi_square(data)
        bb = bit_balance(data)
        sc = serial_bit_correlation(data)
        rt = runs_test(data)
        se = shannon_entropy_bytes(data)
        hw = hamming_weight_distribution(data)
        results[r] = {
            "chi_square": cs["chi_square"],
            "distinct_bytes": cs["distinct_byte_values"],
            "bit_balance_z": bb["z_score"],
            "bit_fraction": bb["fraction_ones"],
            "serial_corr": sc["correlation"],
            "serial_corr_z": sc["z_score"],
            "runs_z": rt["z_score"],
            "entropy": se["entropy_bits_per_byte"],
            "entropy_deficit": se["deficit_from_8"],
            "hw_mean": hw["mean_weight"],
            "hw_std": hw["std_weight"],
            "time_s": time.time() - t0,
        }

    # Expected finite-sample Shannon-entropy bias for uniform data:
    # approximately (K-1) / (2 * N * ln 2) where K=256, N=n_bytes.
    # Allow up to 3x this as "consistent with uniform".
    n_bytes = n_blocks * 64
    expected_entropy_bias = 255.0 / (2 * n_bytes * math.log(2))
    entropy_deficit_threshold = 3.0 * expected_entropy_bias

    # Print a single big table
    print(
        f"{'R':>3} | {'chi-sq':>9} | {'distinct':>8} | {'bal_frac':>9} | {'bal_z':>7} | "
        f"{'serial_z':>9} | {'runs_z':>8} | {'H bit/B':>9} | "
        f"{'HW mean':>8} | {'HW std':>7}"
    )
    print("-" * 104)
    for r in round_counts:
        row = results[r]
        print(
            f"{r:3d} | "
            f"{row['chi_square']:9.2f} | "
            f"{row['distinct_bytes']:8d} | "
            f"{row['bit_fraction']:9.5f} | "
            f"{row['bit_balance_z']:7.2f} | "
            f"{row['serial_corr_z']:9.3f} | "
            f"{row['runs_z']:8.3f} | "
            f"{row['entropy']:9.6f} | "
            f"{row['hw_mean']:8.3f} | "
            f"{row['hw_std']:7.3f}"
        )
    print()

    # Interpretation: identify the smallest R where all stats pass
    print("INTERPRETATION:")
    print("  Under uniform random keystream, expected ranges:")
    print(f"    chi_square     : 255 +/- 22.6 (3-sigma: [188, 322])")
    print(f"    distinct_bytes : 256 (every byte value appears at least once)")
    print(f"    bit_fraction   : ~0.5  (|z| < 5)")
    print(f"    serial_corr_z  : |z| < 5")
    print(f"    runs_z         : |z| < 5")
    print(f"    entropy_deficit: < {entropy_deficit_threshold:.5f}")
    print(f"                     (3x finite-sample bias at N={n_bytes} bytes)")
    print(f"    hw_mean        : 250..262, hw_std 9.0..14.0")
    print()

    def row_passes(r: dict) -> bool:
        if not (188 <= r["chi_square"] <= 322):
            return False
        if r["distinct_bytes"] != 256:
            return False
        if abs(r["bit_balance_z"]) > 5:
            return False
        if abs(r["serial_corr_z"]) > 5:
            return False
        if abs(r["runs_z"]) > 5:
            return False
        if r["entropy_deficit"] > entropy_deficit_threshold:
            return False
        if not (250 <= r["hw_mean"] <= 262):
            return False
        if not (9.0 <= r["hw_std"] <= 14.0):
            return False
        return True

    smallest_pass = None
    for r in round_counts:
        if row_passes(results[r]):
            if smallest_pass is None:
                smallest_pass = r
            print(f"  R={r}: PASS")
        else:
            print(f"  R={r}: fail")

    print()
    if smallest_pass is None:
        print(f"  *** NO round count passes all tests up to R={ROUNDS}. ***")
        print(f"  *** This is a critical finding and should be investigated. ***")
    else:
        print(f"  Smallest round count passing all tests: R={smallest_pass}")
        margin = ROUNDS - smallest_pass
        ratio = ROUNDS / smallest_pass
        print(f"  Default ROUNDS={ROUNDS} provides a safety margin of {margin} rounds")
        print(f"  (ratio {ratio:.2f}x over the smallest passing round count)")
    print()
    print("CAVEAT: passing these statistical tests does NOT prove")
    print("cryptographic security. They rule out trivial bias but cannot")
    print("rule out differential/linear attacks, algebraic attacks,")
    print("or structural weaknesses. Phase 6 (differential probe) is")
    print("where actual cryptanalytic structure gets tested.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
