"""Deep bit-independence test.

The quick eval_harness.py showed max |correlation| = 0.30 with 80
samples per pair, which is near the expected finite-sample noise
floor of 1/sqrt(80) ~= 0.11. That could be a real finding OR finite
sample noise. The honest thing is to re-run at several sample sizes
and observe how max |correlation| evolves.

Expected behavior:
  - Independent bits under the null: max |corr| scales as ~1/sqrt(N)
    for any fixed number of pairs. As N -> infinity, max |corr| -> 0.
  - Dependent bits: max |corr| stays constant at the true correlation
    value regardless of N.

If our primitive is well-mixing, doubling N should roughly halve the
sqrt(N)-scaled noise floor, and we should see max |corr| track the
noise floor closely. If max |corr| plateaus at some positive value
as N grows, that's a real bit-pair dependency.

Run with:
    python spec/nfet_ref/bit_independence_deep.py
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

from constants import D_ENC, BLOCK_BYTES  # noqa: E402
from nfet_block import nfet_block  # noqa: E402


OUTPUT_BITS = BLOCK_BYTES * 8
KEY_BYTES = 32
NONCE_BYTES = 16


def _bit(block: bytes, idx: int) -> int:
    return (block[idx // 8] >> (idx % 8)) & 1


def deep_bit_independence(
    n_pairs: int,
    sample_counts: list[int],
    rng_seed: int,
) -> dict:
    """For a fixed set of random bit pairs, measure sample correlation
    across several sample-size cohorts and report how max |corr|
    evolves.

    Same pairs are used at every sample size for consistency: we
    generate the largest cohort once, then compute correlations on
    prefixes of that cohort.
    """
    rng = random.Random(rng_seed & 0xFFFFFFFF)
    # Fixed set of pairs
    pairs: list[tuple[int, int]] = []
    for _ in range(n_pairs):
        i = rng.randint(0, OUTPUT_BITS - 1)
        j = rng.randint(0, OUTPUT_BITS - 1)
        while j == i:
            j = rng.randint(0, OUTPUT_BITS - 1)
        pairs.append((i, j))

    max_n = max(sample_counts)

    # Generate max_n random (K, N) outputs
    nonce_fixed = bytes(rng.getrandbits(8) for _ in range(NONCE_BYTES))
    outputs: list[bytes] = []
    for _ in range(max_n):
        key = bytes(rng.getrandbits(8) for _ in range(KEY_BYTES))
        outputs.append(nfet_block(key, nonce_fixed, 0, D_ENC))

    results = []
    for n in sample_counts:
        subset = outputs[:n]
        correlations: list[float] = []
        for (i, j) in pairs:
            xi = [_bit(b, i) for b in subset]
            xj = [_bit(b, j) for b in subset]
            sxi = sum(xi) / n
            sxj = sum(xj) / n
            cov = sum((a - sxi) * (c - sxj) for a, c in zip(xi, xj)) / n
            var_i = sum((a - sxi) ** 2 for a in xi) / n
            var_j = sum((c - sxj) ** 2 for c in xj) / n
            if var_i == 0 or var_j == 0:
                correlations.append(0.0)
                continue
            corr = cov / math.sqrt(var_i * var_j)
            correlations.append(corr)

        abs_corrs = [abs(c) for c in correlations]
        max_abs = max(abs_corrs)
        mean_abs = statistics.mean(abs_corrs)
        noise_floor = 1.0 / math.sqrt(n)  # rough noise floor for iid pair
        ratio_to_floor = max_abs / noise_floor
        results.append(
            {
                "n_samples": n,
                "max_abs_corr": max_abs,
                "mean_abs_corr": mean_abs,
                "noise_floor_1_over_sqrt_n": noise_floor,
                "ratio_max_to_floor": ratio_to_floor,
                "count_above_0.10": sum(1 for c in abs_corrs if c > 0.10),
                "count_above_0.05": sum(1 for c in abs_corrs if c > 0.05),
                "count_above_0.02": sum(1 for c in abs_corrs if c > 0.02),
            }
        )

    return {"n_pairs": n_pairs, "per_sample_size": results}


def main() -> int:
    print("=" * 72)
    print("Deep bit-independence test")
    print("=" * 72)
    print()
    print("Under the null (bits truly independent), max |corr| should")
    print("track the 1/sqrt(N) noise floor as N grows. If max |corr|")
    print("plateaus at a positive value, that's a real dependency.")
    print()

    sample_counts = [80, 200, 500, 1000, 2000, 5000]
    t0 = time.time()
    result = deep_bit_independence(
        n_pairs=300,
        sample_counts=sample_counts,
        rng_seed=0xB11DEE9,
    )
    elapsed = time.time() - t0
    print(f"Pairs sampled: {result['n_pairs']}")
    print(f"(took {elapsed:.1f}s)")
    print()
    print(f"{'N':>6} | {'max|corr|':>10} | {'mean|corr|':>10} |"
          f" {'noise_floor':>11} | {'max/floor':>9} |"
          f" {'>0.10':>5} | {'>0.05':>5} | {'>0.02':>5}")
    print("-" * 76)
    for row in result["per_sample_size"]:
        print(
            f"{row['n_samples']:6d} |"
            f" {row['max_abs_corr']:10.4f} |"
            f" {row['mean_abs_corr']:10.4f} |"
            f" {row['noise_floor_1_over_sqrt_n']:11.4f} |"
            f" {row['ratio_max_to_floor']:9.3f} |"
            f" {row['count_above_0.10']:5d} |"
            f" {row['count_above_0.05']:5d} |"
            f" {row['count_above_0.02']:5d}"
        )
    print()

    # Interpretation
    last = result["per_sample_size"][-1]
    first = result["per_sample_size"][0]
    scale_factor = first["max_abs_corr"] / last["max_abs_corr"]
    ideal_scale = math.sqrt(last["n_samples"] / first["n_samples"])
    print(f"Max |corr| went from {first['max_abs_corr']:.4f} at N={first['n_samples']}")
    print(f"                   to {last['max_abs_corr']:.4f} at N={last['n_samples']}")
    print(f"  Shrink factor observed: {scale_factor:.2f}x")
    print(f"  Shrink factor expected if independent (sqrt ratio): {ideal_scale:.2f}x")
    if abs(scale_factor - ideal_scale) / ideal_scale < 0.5:
        print("  -> Close to expected noise-scaling. Consistent with independence.")
    else:
        print("  -> Does NOT track sqrt(N) scaling. Possible real dependency.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
