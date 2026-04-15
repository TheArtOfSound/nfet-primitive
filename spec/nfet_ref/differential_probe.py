"""Differential cryptanalysis probe for NFETBlock.

Statistical tests (Phases 4 and 5) only look at marginal distributions
of output bytes and bits — they can miss structural differential
characteristics. This probe looks for differential trails.

For a 1-bit input difference Delta, compute the output XOR difference
DeltaO over many random (K, N, ctr, d) base points. For each output
bit j, measure the fraction of trials where DeltaO_j = 0. Under
uniform distribution of DeltaO this is exactly 0.5; any bias is a
differential characteristic.

Report per round count R = 1..16:
  - For each input bit position i (sampled):
      - Run N trials
      - Compute P(DeltaO_j = 0) for each output bit j
      - bias_j = P - 0.5
      - max |bias| across all output bits
  - Max over input positions: the worst-case differential bias at R

Under uniform DeltaO, max |bias| across 512 output bits with N trials
is approximately 2.5 / sqrt(N) from the tail of the half-normal
distribution. For N=200, noise floor is ~0.18. For N=1000, ~0.08.
For N=5000, ~0.035.

If a primitive has a real differential characteristic at round R,
the max |bias| at R stays constant regardless of N. If it's noise,
it shrinks as 1/sqrt(N).

Run with:
    python spec/nfet_ref/differential_probe.py
    python spec/nfet_ref/differential_probe.py --quick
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
INPUT_BITS = (KEY_BYTES + NONCE_BYTES + 8 + 8) * 8  # 512
OUTPUT_BITS = BLOCK_BYTES * 8  # 512


def _flip_bit_in_bytes(b: bytes, bit_index: int) -> bytes:
    byte_idx, bit_in_byte = divmod(bit_index, 8)
    out = bytearray(b)
    out[byte_idx] ^= 1 << bit_in_byte
    return bytes(out)


def _apply_input_bit_flip(
    key: bytes, nonce: bytes, ctr: int, domain: int, bit: int
) -> tuple[bytes, bytes, int, int]:
    if bit < 256:
        return _flip_bit_in_bytes(key, bit), nonce, ctr, domain
    elif bit < 384:
        return key, _flip_bit_in_bytes(nonce, bit - 256), ctr, domain
    elif bit < 448:
        return key, nonce, ctr ^ (1 << (bit - 384)), domain
    else:
        return key, nonce, ctr, domain ^ (1 << (bit - 448))


def probe_input_bit_at_round(
    input_bit: int,
    rounds: int,
    n_trials: int,
    rng: random.Random,
) -> dict:
    """For a fixed 1-bit input differential, run n_trials random base
    points and compute output bit biases at the given round count."""
    # Count, per output bit, how many times DeltaO_j == 0
    # We need P(DeltaO_j = 0). Count unset bits in DeltaO.
    unset_counts = [0] * OUTPUT_BITS
    for _ in range(n_trials):
        key = bytes(rng.getrandbits(8) for _ in range(KEY_BYTES))
        nonce = bytes(rng.getrandbits(8) for _ in range(NONCE_BYTES))
        ctr = rng.getrandbits(64)
        domain = rng.getrandbits(64)
        out_a = nfet_block(key, nonce, ctr, domain, rounds=rounds)
        alt = _apply_input_bit_flip(key, nonce, ctr, domain, input_bit)
        out_b = nfet_block(*alt, rounds=rounds)
        # Compute XOR
        for byte_idx in range(BLOCK_BYTES):
            delta = out_a[byte_idx] ^ out_b[byte_idx]
            for bit_in_byte in range(8):
                if not ((delta >> bit_in_byte) & 1):
                    unset_counts[byte_idx * 8 + bit_in_byte] += 1

    # P(DeltaO_j = 0) = unset / n_trials
    # bias_j = P - 0.5
    biases = [(c / n_trials) - 0.5 for c in unset_counts]
    abs_biases = [abs(b) for b in biases]
    max_abs = max(abs_biases)
    # Find which output bits exceed a threshold
    mean_abs = statistics.mean(abs_biases)
    return {
        "max_abs_bias": max_abs,
        "mean_abs_bias": mean_abs,
        "above_0.05": sum(1 for b in abs_biases if b > 0.05),
        "above_0.10": sum(1 for b in abs_biases if b > 0.10),
    }


def run_probe(
    round_counts: list[int],
    input_bits: list[int],
    n_trials: int,
    rng_seed: int,
) -> dict:
    """Run the differential probe over all (R, input_bit) pairs."""
    results = {r: [] for r in round_counts}
    rng = random.Random(rng_seed)
    for r in round_counts:
        for bit in input_bits:
            res = probe_input_bit_at_round(bit, r, n_trials, rng)
            res["input_bit"] = bit
            results[r].append(res)
    return results


def summarize(results: dict) -> dict:
    """For each round count, find the worst-case input bit and the
    noise-floor expectation."""
    summary = {}
    for r, per_bit in results.items():
        max_max = max(p["max_abs_bias"] for p in per_bit)
        mean_max = statistics.mean(p["max_abs_bias"] for p in per_bit)
        worst_bit = max(per_bit, key=lambda p: p["max_abs_bias"])
        total_above_0_05 = sum(p["above_0.05"] for p in per_bit)
        total_above_0_10 = sum(p["above_0.10"] for p in per_bit)
        summary[r] = {
            "worst_case_max_abs_bias": max_max,
            "mean_max_abs_bias": mean_max,
            "worst_input_bit": worst_bit["input_bit"],
            "n_input_bits": len(per_bit),
            "total_output_bits_above_0.05": total_above_0_05,
            "total_output_bits_above_0.10": total_above_0_10,
        }
    return summary


def main() -> int:
    quick = "--quick" in sys.argv
    if quick:
        input_bit_count = 16
        n_trials = 200
        round_counts = [1, 2, 4, 8, 16]
    else:
        input_bit_count = 32
        n_trials = 500
        round_counts = [1, 2, 3, 4, 6, 8, 10, 12, 14, 16]

    # Sample the input bits uniformly across K (bits 0..255), N (bits 256..383),
    # ctr (384..447), and d (448..511).
    rng = random.Random(0xD1FFC0DE)
    input_bits = sorted(rng.sample(range(INPUT_BITS), input_bit_count))

    print("=" * 72)
    print(f"NFETBlock differential probe ({'quick' if quick else 'full'} mode)")
    print("=" * 72)
    print()
    # Statistically-grounded noise floor:
    # Each individual measurement: bias = p_hat - 0.5 where p_hat is the
    # fraction of trials with delta_bit = 0 out of n_trials.
    # Var(p_hat) = 0.25/n_trials, std = 0.5/sqrt(n_trials).
    # Max of M absolute-normal measurements under the null is expected
    # to be approximately sqrt(2 ln M) * std.
    n_measurements = input_bit_count * OUTPUT_BITS
    per_meas_std = 0.5 / math.sqrt(n_trials)
    expected_max_null = math.sqrt(2 * math.log(n_measurements)) * per_meas_std
    # Individual measurement noise floor (for interpreting single values)
    per_meas_noise = per_meas_std

    print(f"Round counts:      {round_counts}")
    print(f"Input bits:        {input_bit_count} sampled from 512 positions")
    print(f"Trials / bit:      {n_trials}")
    print(f"Measurements/R:    {n_measurements} ({input_bit_count} * {OUTPUT_BITS})")
    print(f"Per-measurement std under null: {per_meas_std:.5f}")
    print(f"Expected max |bias| under null: {expected_max_null:.5f}")
    print(f"  (= sqrt(2*log({n_measurements})) * {per_meas_std:.5f})")
    print()

    t0 = time.time()
    results = run_probe(round_counts, input_bits, n_trials, rng_seed=0xDEA1B175)
    elapsed = time.time() - t0
    summary = summarize(results)

    print(f"(took {elapsed:.1f}s)")
    print()
    print(f"{'R':>3} | {'worst |bias|':>12} | {'mean max|bias|':>14} | "
          f"{'bits>0.05':>10} | {'bits>0.10':>10} | worst input bit")
    print("-" * 88)
    for r in round_counts:
        s = summary[r]
        print(
            f"{r:3d} | "
            f"{s['worst_case_max_abs_bias']:12.4f} | "
            f"{s['mean_max_abs_bias']:14.4f} | "
            f"{s['total_output_bits_above_0.05']:10d} | "
            f"{s['total_output_bits_above_0.10']:10d} | "
            f"{s['worst_input_bit']}"
        )
    print()

    # Interpretation
    print(f"INTERPRETATION:")
    print(f"  A 'clean' round produces max |bias| consistent with the")
    print(f"  expected-max value {expected_max_null:.4f} for {n_measurements} measurements.")
    print(f"  Biases dramatically above that indicate real differential")
    print(f"  characteristics, not noise tails.")
    print()
    for r in round_counts:
        s = summary[r]
        worst = s["worst_case_max_abs_bias"]
        ratio = worst / expected_max_null if expected_max_null > 0 else float("inf")
        if ratio < 1.2:
            verdict = "CLEAN (within 1.2x expected-max)"
        elif ratio < 2.0:
            verdict = "WATCH (1.2-2.0x expected-max — borderline)"
        elif ratio < 3.0:
            verdict = "SUSPICIOUS (2-3x expected-max)"
        else:
            verdict = f"BIASED ({ratio:.1f}x expected-max — real differential)"
        print(f"  R={r:2d}: worst |bias| = {worst:.4f}  ({verdict})")
    print()
    # Noise tail expectation for bit counts:
    # For 8192 null-normal values with std per_meas_std,
    # P(|bias| > 0.10) = 2 * (1 - Phi(0.10 / per_meas_std))
    # Use normal survival approx
    def phi_sf(x):
        return 0.5 * math.erfc(x / math.sqrt(2))
    exp_count_0_05 = n_measurements * 2 * phi_sf(0.05 / per_meas_std)
    exp_count_0_10 = n_measurements * 2 * phi_sf(0.10 / per_meas_std)
    print(f"  Under null (n_measurements={n_measurements}, std per meas={per_meas_std:.4f}):")
    print(f"    expected count of |bias| > 0.05: {exp_count_0_05:.0f}")
    print(f"    expected count of |bias| > 0.10: {exp_count_0_10:.1f}")
    print()

    # Minimum clean round count
    clean_r = None
    for r in sorted(round_counts):
        if summary[r]["worst_case_max_abs_bias"] < expected_max_null * 1.2:
            clean_r = r
            break
    if clean_r is not None:
        print(f"  Smallest clean round count: R={clean_r}")
        margin = ROUNDS - clean_r
        print(f"  Default ROUNDS={ROUNDS} gives a differential safety margin of {margin} rounds")
    else:
        print("  *** No round count achieves CLEAN differential behavior. ***")

    return 0


if __name__ == "__main__":
    sys.exit(main())
