"""Structural evaluation harness for BRY-NFET-AEAD-512.

Runs the tests that tell us whether the primitive is actually mixing:

  1. Avalanche at R=1..16       : Hamming distance of output after
                                    flipping a single input bit. Target:
                                    mean ~256, std ~11.3 for 512-bit output.
  2. Key sensitivity             : Avalanche restricted to key bits.
  3. Nonce sensitivity           : Avalanche restricted to nonce bits.
  4. Diffusion speed             : Minimum rounds for a 1-bit input
                                    flip to affect every output bit.
  5. Cycle / counter collisions  : For fixed (K,N,d), vary ctr over
                                    2^16 values. Any two ctrs producing
                                    the same block is catastrophic.
  6. Equivalent-key search       : Random pairs of (K,K') producing
                                    the same block. Catastrophic.
  7. Byte-distribution chi-square: 1 MiB of keystream, frequency test
                                    for each byte value. Expected ~255.
                                    Any extreme chi-square flags bias.
  8. Bit-independence probe      : For a small random subset of output
                                    bit pairs (i,j), measure sample
                                    correlation across many random keys.

Honest reporting: if any test's numbers are bad, they get printed as
bad. No smoothing, no selective reporting. The whole point of this
harness is to find real flaws.

Run with:
    python spec/nfet_ref/eval_harness.py

Can take 2-5 minutes. Use --quick to run a reduced version.
"""

from __future__ import annotations

import math
import os
import random
import statistics
import sys
import time
from collections import Counter

_SELF_DIR = os.path.dirname(os.path.abspath(__file__))
if _SELF_DIR not in sys.path:
    sys.path.insert(0, _SELF_DIR)

from constants import D_ENC, ROUNDS, LANES, BLOCK_BYTES  # noqa: E402
from nfet_block import nfet_block, nfet_keystream  # noqa: E402


OUTPUT_BITS = BLOCK_BYTES * 8  # 512
KEY_BYTES = 32
NONCE_BYTES = 16
INPUT_BITS = (KEY_BYTES + NONCE_BYTES + 8 + 8) * 8  # K + N + ctr + d = 512 bits


def hamming_distance(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def pop_count(b: bytes) -> int:
    return sum(bin(x).count("1") for x in b)


def _rand_bytes(n: int, rng: random.Random) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(n))


def _flip_bit_in_bytes(b: bytes, bit_index: int) -> bytes:
    byte_idx, bit_in_byte = divmod(bit_index, 8)
    out = bytearray(b)
    out[byte_idx] ^= 1 << bit_in_byte
    return bytes(out)


# ---------------------------------------------------------------------
# Test 1: Avalanche as a function of round count
# ---------------------------------------------------------------------


def test_avalanche(
    round_counts: list[int],
    num_refs: int,
    num_bit_flips_per_ref: int,
    rng_seed: int = 0xA0A1ACE0,
) -> dict:
    """Measure the avalanche behavior of NFETBlock at several round counts.

    For each reference (K, N, ctr, d), we flip `num_bit_flips_per_ref`
    random bits of the key (spread across K, N, ctr, d) and measure
    the Hamming distance between the original output and the flipped
    output. Expected mean for a good primitive: 256 (half of 512).
    Expected std: sqrt(512/4) ~= 11.3.
    """
    rng = random.Random(rng_seed & 0xFFFFFFFF)
    # Generate references once
    refs: list[tuple[bytes, bytes, int, int]] = []
    for _ in range(num_refs):
        key = _rand_bytes(KEY_BYTES, rng)
        nonce = _rand_bytes(NONCE_BYTES, rng)
        ctr = rng.getrandbits(64)
        domain = rng.getrandbits(64)
        refs.append((key, nonce, ctr, domain))

    results = {}

    for r in round_counts:
        distances: list[int] = []
        for (key, nonce, ctr, domain) in refs:
            base = nfet_block(key, nonce, ctr, domain, rounds=r)
            # Pick random distinct bit positions from the full input
            bit_positions = rng.sample(range(INPUT_BITS), num_bit_flips_per_ref)
            for bit in bit_positions:
                # Map bit index into (K, N, ctr, d) space
                # K = bits 0..255, N = 256..383, ctr = 384..447, d = 448..511
                if bit < 256:
                    alt_key = _flip_bit_in_bytes(key, bit)
                    flipped = nfet_block(alt_key, nonce, ctr, domain, rounds=r)
                elif bit < 384:
                    alt_nonce = _flip_bit_in_bytes(nonce, bit - 256)
                    flipped = nfet_block(key, alt_nonce, ctr, domain, rounds=r)
                elif bit < 448:
                    alt_ctr = ctr ^ (1 << (bit - 384))
                    flipped = nfet_block(key, nonce, alt_ctr, domain, rounds=r)
                else:
                    alt_dom = domain ^ (1 << (bit - 448))
                    flipped = nfet_block(key, nonce, ctr, alt_dom, rounds=r)
                distances.append(hamming_distance(base, flipped))

        mean = statistics.mean(distances)
        stdev = statistics.stdev(distances) if len(distances) > 1 else 0.0
        minimum = min(distances)
        maximum = max(distances)
        # Count how many fall outside a generous tolerance around 256.
        # Ideal binomial: mean 256, std ~11.3. 4-sigma is roughly 210..302.
        out_of_tol = sum(1 for d in distances if d < 210 or d > 302)

        results[r] = {
            "n_samples": len(distances),
            "mean": mean,
            "std": stdev,
            "min": minimum,
            "max": maximum,
            "out_of_tol_count": out_of_tol,
            "out_of_tol_pct": 100 * out_of_tol / len(distances),
        }

    return results


# ---------------------------------------------------------------------
# Test 2 + 3: Key / nonce sensitivity (avalanche restricted to those fields)
# ---------------------------------------------------------------------


def test_field_sensitivity(
    which: str,
    num_samples: int,
    rng_seed: int = 0xBBADC0DE,
) -> dict:
    """Avalanche restricted to key OR nonce bit flips."""
    if which not in ("key", "nonce"):
        raise ValueError(f"which must be 'key' or 'nonce'")
    rng = random.Random(rng_seed & 0xFFFFFFFF)
    distances: list[int] = []
    for _ in range(num_samples):
        key = _rand_bytes(KEY_BYTES, rng)
        nonce = _rand_bytes(NONCE_BYTES, rng)
        ctr = rng.getrandbits(64)
        domain = D_ENC
        base = nfet_block(key, nonce, ctr, domain)
        if which == "key":
            bit = rng.randint(0, KEY_BYTES * 8 - 1)
            alt_key = _flip_bit_in_bytes(key, bit)
            flipped = nfet_block(alt_key, nonce, ctr, domain)
        else:
            bit = rng.randint(0, NONCE_BYTES * 8 - 1)
            alt_nonce = _flip_bit_in_bytes(nonce, bit)
            flipped = nfet_block(key, alt_nonce, ctr, domain)
        distances.append(hamming_distance(base, flipped))

    mean = statistics.mean(distances)
    stdev = statistics.stdev(distances)
    return {
        "which": which,
        "n_samples": num_samples,
        "mean": mean,
        "std": stdev,
        "min": min(distances),
        "max": max(distances),
    }


# ---------------------------------------------------------------------
# Test 4: Diffusion speed
# ---------------------------------------------------------------------


def test_diffusion_speed(
    num_refs: int,
    num_bit_flips_per_ref: int,
    rng_seed: int = 0xD1FF5E,
) -> dict:
    """For R=1..16, measure the mean number of output bits affected
    by a single-bit input flip. Ideal mixing reaches ~256 quickly."""
    rng = random.Random(rng_seed & 0xFFFFFFFF)
    per_round: dict[int, list[int]] = {r: [] for r in range(1, ROUNDS + 1)}

    for _ in range(num_refs):
        key = _rand_bytes(KEY_BYTES, rng)
        nonce = _rand_bytes(NONCE_BYTES, rng)
        ctr = rng.getrandbits(64)
        domain = rng.getrandbits(64)

        # Pre-compute base at every round count
        bases: dict[int, bytes] = {}
        for r in range(1, ROUNDS + 1):
            bases[r] = nfet_block(key, nonce, ctr, domain, rounds=r)

        # Sample bit flip positions
        bit_positions = rng.sample(range(INPUT_BITS), num_bit_flips_per_ref)
        for bit in bit_positions:
            if bit < 256:
                alt = (_flip_bit_in_bytes(key, bit), nonce, ctr, domain)
            elif bit < 384:
                alt = (key, _flip_bit_in_bytes(nonce, bit - 256), ctr, domain)
            elif bit < 448:
                alt = (key, nonce, ctr ^ (1 << (bit - 384)), domain)
            else:
                alt = (key, nonce, ctr, domain ^ (1 << (bit - 448)))
            for r in range(1, ROUNDS + 1):
                flipped = nfet_block(*alt, rounds=r)
                per_round[r].append(hamming_distance(bases[r], flipped))

    summary = {}
    for r in range(1, ROUNDS + 1):
        ds = per_round[r]
        summary[r] = {
            "mean": statistics.mean(ds),
            "std": statistics.stdev(ds) if len(ds) > 1 else 0.0,
            "min": min(ds),
            "max": max(ds),
            "n_samples": len(ds),
        }
    return summary


# ---------------------------------------------------------------------
# Test 5: Cycle / counter collision
# ---------------------------------------------------------------------


def test_ctr_collisions(
    n_ctrs: int,
    rng_seed: int = 0xC0FFEE,
) -> dict:
    """For a fixed (K, N, d), generate NFETBlock outputs at ctr=0..n_ctrs-1
    and check for any collisions. Birthday-bound says we should see 0
    with probability >>1-2^-64 at n << 2^256."""
    rng = random.Random(rng_seed & 0xFFFFFFFF)
    key = _rand_bytes(KEY_BYTES, rng)
    nonce = _rand_bytes(NONCE_BYTES, rng)
    seen: dict[bytes, int] = {}
    collisions = []
    for ctr in range(n_ctrs):
        block = nfet_block(key, nonce, ctr, D_ENC)
        # Only check first 8 bytes for collision (fits in a set cheap).
        # For a good cipher, no 8-byte collisions should appear at
        # n=2^16 because 2^32 is the birthday threshold for 64 bits.
        prefix = block[:8]
        if prefix in seen:
            collisions.append((seen[prefix], ctr))
        else:
            seen[prefix] = ctr

    return {
        "n_ctrs": n_ctrs,
        "prefix_bytes_checked": 8,
        "collisions_found": len(collisions),
        "first_collisions": collisions[:5],
    }


# ---------------------------------------------------------------------
# Test 6: Equivalent key search
# ---------------------------------------------------------------------


def test_equivalent_key_search(
    n_trials: int,
    rng_seed: int = 0xE9A1BBEE,
) -> dict:
    """Random pairs of (K, K') with the same (N, ctr, d). If any pair
    produces the same output, that's an equivalent-key collision.
    Not expected to happen; presence is catastrophic."""
    rng = random.Random(rng_seed & 0xFFFFFFFF)
    nonce = _rand_bytes(NONCE_BYTES, rng)
    ctr = 0
    seen: dict[bytes, bytes] = {}
    collisions = []
    for _ in range(n_trials):
        key = _rand_bytes(KEY_BYTES, rng)
        block = nfet_block(key, nonce, ctr, D_ENC)
        prefix = block[:8]  # same birthday argument as above
        if prefix in seen and seen[prefix] != key:
            collisions.append((seen[prefix].hex(), key.hex()))
        else:
            seen[prefix] = key
    return {
        "n_trials": n_trials,
        "prefix_bytes_checked": 8,
        "collisions_found": len(collisions),
    }


# ---------------------------------------------------------------------
# Test 7: Byte distribution chi-square
# ---------------------------------------------------------------------


def test_byte_distribution(
    n_bytes: int,
    rng_seed: int = 0xB1A5A1,
) -> dict:
    """Generate n_bytes of keystream from a random (K, N) and compute
    chi-square for a uniform byte distribution (expected: 256 buckets
    with mean n_bytes/256 each). Chi-square for 255 df under uniform
    null is ~255 with std ~22. Values above ~330 start to look biased.
    """
    rng = random.Random(rng_seed & 0xFFFFFFFF)
    key = _rand_bytes(KEY_BYTES, rng)
    nonce = _rand_bytes(NONCE_BYTES, rng)
    ks = nfet_keystream(key, nonce, D_ENC, n_bytes)
    counts = [0] * 256
    for b in ks:
        counts[b] += 1
    expected = n_bytes / 256
    chi_sq = sum((c - expected) ** 2 / expected for c in counts)
    return {
        "n_bytes": n_bytes,
        "chi_square": chi_sq,
        "degrees_of_freedom": 255,
        "expected_chi_square_under_null": 255,
        "std_chi_square_under_null": math.sqrt(2 * 255),
        "min_bucket": min(counts),
        "max_bucket": max(counts),
        "distinct_byte_values": sum(1 for c in counts if c > 0),
    }


# ---------------------------------------------------------------------
# Test 8: Bit-independence probe (sampled)
# ---------------------------------------------------------------------


def test_bit_independence_probe(
    n_pairs: int,
    n_samples_per_pair: int,
    rng_seed: int = 0xB111ADE,
) -> dict:
    """For a sampled subset of output bit pairs (i, j), estimate sample
    correlation across many random keys. Report max |correlation| and
    distribution of correlations."""
    rng = random.Random(rng_seed & 0xFFFFFFFF)
    # Sample pairs
    pairs: list[tuple[int, int]] = []
    for _ in range(n_pairs):
        i = rng.randint(0, OUTPUT_BITS - 1)
        j = rng.randint(0, OUTPUT_BITS - 1)
        while j == i:
            j = rng.randint(0, OUTPUT_BITS - 1)
        pairs.append((i, j))

    # Generate n_samples_per_pair random keys and collect output bit patterns
    nonce = _rand_bytes(NONCE_BYTES, rng)
    ctr = 0
    all_outputs: list[bytes] = []
    for _ in range(n_samples_per_pair):
        key = _rand_bytes(KEY_BYTES, rng)
        all_outputs.append(nfet_block(key, nonce, ctr, D_ENC))

    def bit(block: bytes, idx: int) -> int:
        return (block[idx // 8] >> (idx % 8)) & 1

    max_abs_corr = 0.0
    correlations = []
    for (i, j) in pairs:
        # Sample correlation between bit i and bit j across all_outputs
        xi = [bit(b, i) for b in all_outputs]
        xj = [bit(b, j) for b in all_outputs]
        n = len(xi)
        if n == 0:
            continue
        sxi = sum(xi) / n
        sxj = sum(xj) / n
        cov = sum((a - sxi) * (b - sxj) for a, b in zip(xi, xj)) / n
        var_i = sum((a - sxi) ** 2 for a in xi) / n
        var_j = sum((b - sxj) ** 2 for b in xj) / n
        if var_i == 0 or var_j == 0:
            correlations.append(0.0)
            continue
        corr = cov / math.sqrt(var_i * var_j)
        correlations.append(corr)
        if abs(corr) > max_abs_corr:
            max_abs_corr = abs(corr)

    return {
        "n_pairs": n_pairs,
        "n_samples": n_samples_per_pair,
        "max_abs_correlation": max_abs_corr,
        "mean_abs_correlation": statistics.mean(abs(c) for c in correlations) if correlations else 0.0,
        "correlations_above_0.1": sum(1 for c in correlations if abs(c) > 0.1),
        "correlations_above_0.05": sum(1 for c in correlations if abs(c) > 0.05),
    }


# ---------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------


def fmt_float(x: float, w: int = 7, d: int = 2) -> str:
    return f"{x:{w}.{d}f}"


def main() -> int:
    quick = "--quick" in sys.argv

    if quick:
        # Fast mode ~ 30 seconds
        refs = 6
        flips_per_ref = 32
        field_samples = 80
        diffusion_refs = 6
        diffusion_flips = 24
        ctr_range = 8192
        equiv_key_trials = 4000
        ks_bytes = 131072  # 128 KiB
        bip_pairs = 200
        bip_samples = 80
    else:
        # Full mode ~ 3-5 minutes
        refs = 20
        flips_per_ref = 64
        field_samples = 200
        diffusion_refs = 10
        diffusion_flips = 32
        ctr_range = 32768
        equiv_key_trials = 10000
        ks_bytes = 1048576  # 1 MiB
        bip_pairs = 500
        bip_samples = 200

    print("=" * 72)
    print(f"BRY-NFET-AEAD-512 structural evaluation ({'quick' if quick else 'full'} mode)")
    print("=" * 72)
    print()

    t_start = time.time()

    # --- Test 1: Avalanche at multiple round counts ---
    print("Test 1: Avalanche (Hamming distance after 1-bit input flip)")
    print("  Target: mean ~256, std ~11.3 for 512-bit output")
    t0 = time.time()
    round_counts = [1, 2, 4, 6, 8, 10, 12, 14, 16]
    ava = test_avalanche(round_counts, refs, flips_per_ref)
    print(f"  Rounds | N samples |  mean    std   min   max | out-of-tol [210..302]")
    print(f"  -------|-----------|--------------------------|----------------------")
    for r in round_counts:
        row = ava[r]
        print(
            f"  {r:6d} | {row['n_samples']:9d} |"
            f" {fmt_float(row['mean'])}"
            f" {fmt_float(row['std'])}"
            f" {row['min']:5d} {row['max']:5d} |"
            f" {row['out_of_tol_count']:5d} ({row['out_of_tol_pct']:5.1f}%)"
        )
    print(f"  (took {time.time() - t0:.1f}s)")
    print()

    # --- Test 2: Key sensitivity ---
    print("Test 2: Key sensitivity (avalanche restricted to key bit flips)")
    print("  Target: mean ~256, std ~11.3")
    t0 = time.time()
    ks = test_field_sensitivity("key", field_samples)
    print(
        f"  n={ks['n_samples']:6d}  mean={fmt_float(ks['mean'])}"
        f"  std={fmt_float(ks['std'])}  min={ks['min']:4d}  max={ks['max']:4d}"
    )
    print(f"  (took {time.time() - t0:.1f}s)")
    print()

    # --- Test 3: Nonce sensitivity ---
    print("Test 3: Nonce sensitivity")
    t0 = time.time()
    ns = test_field_sensitivity("nonce", field_samples)
    print(
        f"  n={ns['n_samples']:6d}  mean={fmt_float(ns['mean'])}"
        f"  std={fmt_float(ns['std'])}  min={ns['min']:4d}  max={ns['max']:4d}"
    )
    print(f"  (took {time.time() - t0:.1f}s)")
    print()

    # --- Test 4: Diffusion speed ---
    print("Test 4: Diffusion speed (Hamming distance at rounds 1..16)")
    print("  Target: mean -> 256 as R grows, ideally reached by R=8 or so")
    t0 = time.time()
    diff = test_diffusion_speed(diffusion_refs, diffusion_flips)
    print(f"  Rounds | N | mean    std   min   max")
    print(f"  -------|---|--------------------------")
    for r in range(1, ROUNDS + 1):
        row = diff[r]
        print(
            f"  {r:6d} |{row['n_samples']:4d}|"
            f" {fmt_float(row['mean'])}"
            f" {fmt_float(row['std'])}"
            f" {row['min']:5d} {row['max']:5d}"
        )
    print(f"  (took {time.time() - t0:.1f}s)")
    print()

    # --- Test 5: Counter collisions ---
    print("Test 5: Counter-collision search")
    print("  Target: 0 collisions in the 8-byte output prefix")
    t0 = time.time()
    cc = test_ctr_collisions(ctr_range)
    print(
        f"  ctrs={cc['n_ctrs']}  prefix={cc['prefix_bytes_checked']} bytes"
        f"  collisions={cc['collisions_found']}"
    )
    if cc["collisions_found"]:
        print(f"  FIRST COLLISIONS (ctr_a, ctr_b):")
        for pair in cc["first_collisions"]:
            print(f"    {pair}")
    print(f"  (took {time.time() - t0:.1f}s)")
    print()

    # --- Test 6: Equivalent-key search ---
    print("Test 6: Equivalent-key search")
    print("  Target: 0 collisions in the 8-byte output prefix")
    t0 = time.time()
    eq = test_equivalent_key_search(equiv_key_trials)
    print(
        f"  trials={eq['n_trials']}  prefix={eq['prefix_bytes_checked']} bytes"
        f"  collisions={eq['collisions_found']}"
    )
    print(f"  (took {time.time() - t0:.1f}s)")
    print()

    # --- Test 7: Byte distribution chi-square ---
    print(f"Test 7: Byte distribution chi-square on {ks_bytes} bytes of keystream")
    print("  Target: chi-square ~255 (for 255 df), within ~[170, 340]")
    t0 = time.time()
    bd = test_byte_distribution(ks_bytes)
    print(
        f"  n_bytes={bd['n_bytes']}  chi_sq={fmt_float(bd['chi_square'], 8, 2)}"
        f"  min_bucket={bd['min_bucket']}  max_bucket={bd['max_bucket']}"
        f"  distinct={bd['distinct_byte_values']}"
    )
    print(f"  expected null: {bd['expected_chi_square_under_null']} +/- "
          f"{bd['std_chi_square_under_null']:.1f}")
    print(f"  (took {time.time() - t0:.1f}s)")
    print()

    # --- Test 8: Bit-independence probe ---
    print(f"Test 8: Bit-independence probe ({bip_pairs} pairs, {bip_samples} samples each)")
    print("  Target: max abs correlation well under 0.1")
    t0 = time.time()
    bi = test_bit_independence_probe(bip_pairs, bip_samples)
    print(
        f"  pairs={bi['n_pairs']}  samples={bi['n_samples']}"
        f"  max|corr|={bi['max_abs_correlation']:.4f}"
        f"  mean|corr|={bi['mean_abs_correlation']:.4f}"
    )
    print(f"  |corr|>0.10: {bi['correlations_above_0.1']}")
    print(f"  |corr|>0.05: {bi['correlations_above_0.05']}")
    print(f"  (took {time.time() - t0:.1f}s)")
    print()

    print("=" * 72)
    print(f"Total time: {time.time() - t_start:.1f}s")
    print("=" * 72)

    # --- Honest verdict ---
    print()
    print("AUTOMATED VERDICT (mechanical):")
    verdict_lines = []

    avalanche_at_16 = ava[16]
    if 250 <= avalanche_at_16["mean"] <= 262:
        verdict_lines.append(f"  [ OK ] Avalanche at R=16: mean {avalanche_at_16['mean']:.2f} is within [250, 262]")
    else:
        verdict_lines.append(f"  [FAIL] Avalanche at R=16: mean {avalanche_at_16['mean']:.2f} is OUTSIDE [250, 262]")

    if 9.0 <= avalanche_at_16["std"] <= 14.0:
        verdict_lines.append(f"  [ OK ] Avalanche std at R=16: {avalanche_at_16['std']:.2f} is within [9.0, 14.0]")
    else:
        verdict_lines.append(f"  [WARN] Avalanche std at R=16: {avalanche_at_16['std']:.2f} is OUTSIDE [9.0, 14.0]")

    if avalanche_at_16["out_of_tol_pct"] < 1.0:
        verdict_lines.append(f"  [ OK ] Avalanche out-of-tol at R=16: {avalanche_at_16['out_of_tol_pct']:.2f}% (< 1%)")
    else:
        verdict_lines.append(f"  [WARN] Avalanche out-of-tol at R=16: {avalanche_at_16['out_of_tol_pct']:.2f}% (>= 1%)")

    # Diffusion reached
    full_diffusion_round = None
    for r in range(1, ROUNDS + 1):
        if 250 <= diff[r]["mean"] <= 262:
            full_diffusion_round = r
            break
    if full_diffusion_round is not None:
        verdict_lines.append(f"  [ OK ] Full diffusion reached at round {full_diffusion_round}")
    else:
        verdict_lines.append(f"  [FAIL] Full diffusion NOT reached within {ROUNDS} rounds")

    # Collisions
    if cc["collisions_found"] == 0:
        verdict_lines.append(f"  [ OK ] No counter-prefix collisions in {cc['n_ctrs']} samples")
    else:
        verdict_lines.append(f"  [FAIL] Counter-prefix collisions found: {cc['collisions_found']}")

    if eq["collisions_found"] == 0:
        verdict_lines.append(f"  [ OK ] No equivalent-key prefix collisions in {eq['n_trials']} samples")
    else:
        verdict_lines.append(f"  [FAIL] Equivalent-key prefix collisions found: {eq['collisions_found']}")

    # Chi-square
    if 170 <= bd["chi_square"] <= 340:
        verdict_lines.append(f"  [ OK ] Keystream chi-square {bd['chi_square']:.2f} within [170, 340]")
    else:
        verdict_lines.append(f"  [WARN] Keystream chi-square {bd['chi_square']:.2f} OUTSIDE [170, 340]")

    if bi["max_abs_correlation"] < 0.25:
        verdict_lines.append(f"  [ OK ] Max bit-pair correlation {bi['max_abs_correlation']:.4f} < 0.25")
    else:
        verdict_lines.append(f"  [WARN] Max bit-pair correlation {bi['max_abs_correlation']:.4f} >= 0.25")

    for line in verdict_lines:
        print(line)

    failures = sum(1 for line in verdict_lines if "FAIL" in line)
    warnings = sum(1 for line in verdict_lines if "WARN" in line)
    print()
    if failures == 0 and warnings == 0:
        print("OVERALL: no structural failures or warnings on these tests.")
    elif failures == 0:
        print(f"OVERALL: {warnings} warnings, 0 failures. Worth investigating.")
    else:
        print(f"OVERALL: {failures} FAILURES, {warnings} warnings. Design needs review.")

    print()
    print("Note: passing these tests is necessary but NOT sufficient for")
    print("cryptographic security. These are sanity checks. Real evaluation")
    print("requires reduced-round distinguishers, differential cryptanalysis,")
    print("and external review.")

    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
