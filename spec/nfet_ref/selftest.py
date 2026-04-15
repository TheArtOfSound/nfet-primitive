"""Full self-test for BRY-NFET-AEAD-512.

Run with:
    python spec/nfet_ref/selftest.py

Exits 0 on success, non-zero on any failure. Exercises:

  - Constants sanity (permutation is a permutation, rotations in range)
  - SplitMix64 round constant determinism
  - Key schedule determinism and expansion size
  - NFETBlock determinism
  - NFETBlock produces different outputs for different (K, N, ctr, d)
  - NFETBlock output is not obviously biased (basic sanity)
  - Poly1305 self-consistency (RFC 8439 has fixed test vectors)
  - BRY-NFET-AEAD-512 round trip on various inputs
  - AEAD rejects wrong key, wrong nonce, wrong AAD, tampered ciphertext,
    tampered tag

This is a correctness + sanity self-test, not a cryptanalytic
evaluation. Real evaluation lives in Phases 4-6.
"""

from __future__ import annotations

import os
import sys
import random

_SELF_DIR = os.path.dirname(os.path.abspath(__file__))
if _SELF_DIR not in sys.path:
    sys.path.insert(0, _SELF_DIR)

from constants import (  # noqa: E402
    WORD_MASK,
    ROUNDS,
    LANES,
    C,
    RC,
    PI,
    KSCHED_MULTIPLIER,
    NU_CONST,
    D_TAG,
    D_ENC,
    generate_round_constants,
)
from nfet_block import nfet_block, nfet_keystream, expand_key_schedule  # noqa: E402
from poly1305 import poly1305_mac, poly1305_verify, poly1305_aead_input  # noqa: E402
from aead import encrypt, decrypt, decrypt_raw, AEADError  # noqa: E402


FAILURES: list[str] = []


def run(name: str, fn) -> None:
    try:
        fn()
        print(f"  PASS  {name}")
    except AssertionError as e:
        print(f"  FAIL  {name}: {e}")
        FAILURES.append(name)
    except Exception as e:
        print(f"  ERROR {name}: {type(e).__name__}: {e}")
        FAILURES.append(name)


# ---------------------------------------------------------------------
# Constants sanity
# ---------------------------------------------------------------------

def test_pi_is_permutation():
    assert sorted(PI) == list(range(LANES))


def test_constants_in_range():
    for c in C:
        assert 0 <= c <= WORD_MASK
    for rc in RC:
        assert 0 <= rc <= WORD_MASK
    assert 0 <= KSCHED_MULTIPLIER <= WORD_MASK
    assert 0 <= NU_CONST <= WORD_MASK
    assert 0 <= D_TAG <= WORD_MASK
    assert 0 <= D_ENC <= WORD_MASK


def test_domain_separation_distinct():
    assert D_TAG != D_ENC, "d_tag and d_enc must differ"


def test_splitmix_determinism():
    rc1 = generate_round_constants(16)
    rc2 = generate_round_constants(16)
    assert rc1 == rc2
    assert rc1 == RC


def test_splitmix_non_trivial():
    # Check the RCs are not all zero or all the same
    assert len(set(RC)) == len(RC), "RC collisions"


# ---------------------------------------------------------------------
# Key schedule sanity
# ---------------------------------------------------------------------

def test_key_schedule_size():
    key = bytes(32)
    nonce = bytes(16)
    subs = expand_key_schedule(key, nonce, 0, D_ENC)
    assert len(subs) == ROUNDS
    for s in subs:
        assert len(s) == LANES
        for w in s:
            assert 0 <= w <= WORD_MASK


def test_key_schedule_determinism():
    key = os.urandom(32)
    nonce = os.urandom(16)
    a = expand_key_schedule(key, nonce, 7, D_ENC)
    b = expand_key_schedule(key, nonce, 7, D_ENC)
    assert a == b


def test_key_schedule_differs_by_input():
    key = os.urandom(32)
    nonce = os.urandom(16)
    a = expand_key_schedule(key, nonce, 0, D_ENC)
    b = expand_key_schedule(key, nonce, 1, D_ENC)  # different ctr
    c = expand_key_schedule(key, nonce, 0, D_TAG)  # different domain
    assert a != b, "schedules must differ when ctr differs"
    assert a != c, "schedules must differ when domain differs"


# ---------------------------------------------------------------------
# NFETBlock sanity
# ---------------------------------------------------------------------

def test_nfet_block_size():
    key = bytes(32)
    nonce = bytes(16)
    out = nfet_block(key, nonce, 0, D_ENC)
    assert len(out) == 64  # 512 bits


def test_nfet_block_determinism():
    key = os.urandom(32)
    nonce = os.urandom(16)
    a = nfet_block(key, nonce, 0, D_ENC)
    b = nfet_block(key, nonce, 0, D_ENC)
    assert a == b


def test_nfet_block_varies_with_inputs():
    """Different (K, N, ctr, d) should produce different outputs
    with overwhelming probability."""
    key = os.urandom(32)
    nonce = os.urandom(16)
    base = nfet_block(key, nonce, 0, D_ENC)
    # Change ctr
    a = nfet_block(key, nonce, 1, D_ENC)
    # Change nonce (flip one bit)
    alt_nonce = bytearray(nonce)
    alt_nonce[0] ^= 0x01
    b = nfet_block(key, bytes(alt_nonce), 0, D_ENC)
    # Change key (flip one bit)
    alt_key = bytearray(key)
    alt_key[0] ^= 0x01
    c = nfet_block(bytes(alt_key), nonce, 0, D_ENC)
    # Change domain
    d = nfet_block(key, nonce, 0, D_TAG)
    # All four should differ from base
    for name, val in [("ctr", a), ("nonce", b), ("key", c), ("domain", d)]:
        assert val != base, f"block output didn't change when {name} changed"


def test_nfet_block_not_trivially_biased():
    """Produce 1 KiB of keystream and check the byte distribution is
    not wildly skewed. Not a real statistical test, just a sanity
    check that we're not emitting all-zeros or a constant."""
    key = os.urandom(32)
    nonce = os.urandom(16)
    ks = nfet_keystream(key, nonce, D_ENC, 1024)
    assert len(ks) == 1024
    # No byte should dominate more than 20% of the output
    from collections import Counter
    counts = Counter(ks)
    max_count = max(counts.values())
    assert max_count < 1024 * 0.20, (
        f"some byte appeared {max_count} times in 1 KiB — suspiciously biased"
    )
    # Should see at least 200 distinct byte values
    assert len(counts) > 200, (
        f"only {len(counts)} distinct byte values in 1 KiB — biased"
    )


def test_nfet_keystream_contiguous():
    """Keystream at length 128 should equal 2 consecutive NFET blocks."""
    key = os.urandom(32)
    nonce = os.urandom(16)
    ks = nfet_keystream(key, nonce, D_ENC, 128)
    block0 = nfet_block(key, nonce, 0, D_ENC)
    block1 = nfet_block(key, nonce, 1, D_ENC)
    assert ks == block0 + block1


def test_nfet_block_rejects_bad_inputs():
    key = bytes(32)
    nonce = bytes(16)
    # wrong key length
    try:
        nfet_block(b"\x00" * 31, nonce, 0, D_ENC)
        raise AssertionError("expected rejection of short key")
    except ValueError:
        pass
    # wrong nonce length
    try:
        nfet_block(key, b"\x00" * 15, 0, D_ENC)
        raise AssertionError("expected rejection of short nonce")
    except ValueError:
        pass


# ---------------------------------------------------------------------
# Poly1305 — RFC 8439 Section 2.5.2 test vector
# ---------------------------------------------------------------------

def test_poly1305_rfc8439_vector():
    """Known-answer test from RFC 8439 Section 2.5.2."""
    key_hex = (
        "85d6be7857556d337f4452fe42d506a8"
        "0103808afb0db2fd4abff6af4149f51b"
    )
    msg = b"Cryptographic Forum Research Group"
    expected_tag_hex = "a8061dc1305136c6c22b8baf0c0127a9"
    key = bytes.fromhex(key_hex)
    tag = poly1305_mac(key, msg)
    assert tag.hex() == expected_tag_hex, (
        f"Poly1305 RFC vector mismatch: got {tag.hex()}, expected {expected_tag_hex}"
    )


def test_poly1305_verify_positive():
    key = os.urandom(32)
    msg = b"hello world"
    tag = poly1305_mac(key, msg)
    assert poly1305_verify(key, msg, tag)


def test_poly1305_verify_negative():
    key = os.urandom(32)
    msg = b"hello world"
    tag = poly1305_mac(key, msg)
    bad_tag = bytearray(tag)
    bad_tag[0] ^= 0x01
    assert not poly1305_verify(key, msg, bytes(bad_tag))


def test_poly1305_empty_message():
    key = os.urandom(32)
    tag = poly1305_mac(key, b"")
    assert len(tag) == 16
    assert poly1305_verify(key, b"", tag)


def test_poly1305_aead_input_format():
    """Check the AEAD input assembly follows RFC 8439 layout."""
    aad = b"AAA"  # length 3, needs 13 bytes of pad
    ct = b"BBBB"  # length 4, needs 12 bytes of pad
    inp = poly1305_aead_input(aad, ct)
    expected = (
        b"AAA" + b"\x00" * 13 +
        b"BBBB" + b"\x00" * 12 +
        (3).to_bytes(8, "little") +
        (4).to_bytes(8, "little")
    )
    assert inp == expected


# ---------------------------------------------------------------------
# BRY-NFET-AEAD-512 round trip
# ---------------------------------------------------------------------

def test_aead_round_trip_basic():
    key = os.urandom(32)
    nonce = os.urandom(16)
    pt = "hello world"
    ct, tag = encrypt(pt, key, nonce)
    assert decrypt(ct, tag, key, nonce) == pt


def test_aead_round_trip_with_aad():
    key = os.urandom(32)
    nonce = os.urandom(16)
    pt = "message with associated data"
    aad = b"associated data 123"
    ct, tag = encrypt(pt, key, nonce, aad)
    assert decrypt(ct, tag, key, nonce, aad) == pt


def test_aead_round_trip_various_inputs():
    key = os.urandom(32)
    nonce = os.urandom(16)
    cases = [
        "",
        "a",
        "AAAAAAAAAA",
        "café",
        "hello\x00world",
        "emoji: 😀",
        "Greek: αβγδ",
        "Chinese: 中文",
        "A" * 1000,
        "\n\t\r newlines tabs ",
        "MY NAME IS BRYAN.",
    ]
    for pt in cases:
        ct, tag = encrypt(pt, key, nonce)
        back = decrypt(ct, tag, key, nonce)
        assert back == pt, f"round trip failed for {pt!r}"


def test_aead_determinism():
    """Same (plaintext, key, nonce, aad) -> same ciphertext and tag."""
    key = bytes(range(32))
    nonce = bytes(range(16))
    pt = "deterministic payload"
    aad = b"aad"
    ct1, tag1 = encrypt(pt, key, nonce, aad)
    ct2, tag2 = encrypt(pt, key, nonce, aad)
    assert ct1 == ct2
    assert tag1 == tag2


def test_aead_rejects_wrong_key():
    key = os.urandom(32)
    nonce = os.urandom(16)
    pt = "secret"
    ct, tag = encrypt(pt, key, nonce)
    wrong_key = bytearray(key)
    wrong_key[0] ^= 0x01
    try:
        decrypt(ct, tag, bytes(wrong_key), nonce)
        raise AssertionError("expected AEAD failure with wrong key")
    except AEADError:
        pass


def test_aead_rejects_wrong_nonce():
    key = os.urandom(32)
    nonce = os.urandom(16)
    pt = "secret"
    ct, tag = encrypt(pt, key, nonce)
    wrong_nonce = bytearray(nonce)
    wrong_nonce[0] ^= 0x01
    try:
        decrypt(ct, tag, key, bytes(wrong_nonce))
        raise AssertionError("expected AEAD failure with wrong nonce")
    except AEADError:
        pass


def test_aead_rejects_tampered_ciphertext():
    key = os.urandom(32)
    nonce = os.urandom(16)
    pt = "tamper me"
    ct, tag = encrypt(pt, key, nonce)
    bad_ct = bytearray(ct)
    bad_ct[0] ^= 0x01
    try:
        decrypt(bytes(bad_ct), tag, key, nonce)
        raise AssertionError("expected AEAD failure with tampered ct")
    except AEADError:
        pass


def test_aead_rejects_tampered_tag():
    key = os.urandom(32)
    nonce = os.urandom(16)
    pt = "tag tamper"
    ct, tag = encrypt(pt, key, nonce)
    bad_tag = bytearray(tag)
    bad_tag[0] ^= 0x01
    try:
        decrypt(ct, bytes(bad_tag), key, nonce)
        raise AssertionError("expected AEAD failure with tampered tag")
    except AEADError:
        pass


def test_aead_rejects_wrong_aad():
    key = os.urandom(32)
    nonce = os.urandom(16)
    pt = "aad matters"
    ct, tag = encrypt(pt, key, nonce, b"original")
    try:
        decrypt(ct, tag, key, nonce, b"different")
        raise AssertionError("expected AEAD failure with wrong aad")
    except AEADError:
        pass


def test_aead_empty_plaintext():
    key = os.urandom(32)
    nonce = os.urandom(16)
    ct, tag = encrypt("", key, nonce)
    assert decrypt(ct, tag, key, nonce) == ""


def test_aead_raw_bytes():
    """decrypt_raw returns bytes for arbitrary binary data."""
    key = os.urandom(32)
    nonce = os.urandom(16)
    pt = bytes(range(256))
    ct, tag = encrypt(pt, key, nonce)
    back = decrypt_raw(ct, tag, key, nonce)
    assert back == pt


def test_aead_large_plaintext():
    key = os.urandom(32)
    nonce = os.urandom(16)
    pt = "A" * 10000
    ct, tag = encrypt(pt, key, nonce)
    back = decrypt(ct, tag, key, nonce)
    assert back == pt


def test_aead_different_nonces_produce_different_ciphertexts():
    key = os.urandom(32)
    pt = "same plaintext"
    n1 = os.urandom(16)
    n2 = os.urandom(16)
    ct1, _ = encrypt(pt, key, n1)
    ct2, _ = encrypt(pt, key, n2)
    assert ct1 != ct2


# ---------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------

def main() -> int:
    print("=" * 60)
    print("BRY-NFET-AEAD-512 full self-test")
    print("=" * 60)

    tests = [
        # Constants
        ("constants: pi is a permutation", test_pi_is_permutation),
        ("constants: values in 64-bit range", test_constants_in_range),
        ("constants: domain tags distinct", test_domain_separation_distinct),
        ("constants: SplitMix64 deterministic", test_splitmix_determinism),
        ("constants: SplitMix64 non-trivial", test_splitmix_non_trivial),
        # Key schedule
        ("schedule: produces ROUNDS subkey vectors", test_key_schedule_size),
        ("schedule: deterministic", test_key_schedule_determinism),
        ("schedule: differs when inputs differ", test_key_schedule_differs_by_input),
        # NFETBlock
        ("nfet_block: output is 64 bytes", test_nfet_block_size),
        ("nfet_block: deterministic", test_nfet_block_determinism),
        ("nfet_block: changes with K/N/ctr/d", test_nfet_block_varies_with_inputs),
        ("nfet_block: 1 KiB keystream not trivially biased", test_nfet_block_not_trivially_biased),
        ("nfet_block: keystream = blocks concatenated", test_nfet_keystream_contiguous),
        ("nfet_block: rejects wrong-size key/nonce", test_nfet_block_rejects_bad_inputs),
        # Poly1305
        ("poly1305: RFC 8439 test vector", test_poly1305_rfc8439_vector),
        ("poly1305: verify positive", test_poly1305_verify_positive),
        ("poly1305: verify negative", test_poly1305_verify_negative),
        ("poly1305: empty message", test_poly1305_empty_message),
        ("poly1305: aead input format", test_poly1305_aead_input_format),
        # AEAD
        ("aead: basic round trip", test_aead_round_trip_basic),
        ("aead: round trip with aad", test_aead_round_trip_with_aad),
        ("aead: round trip on many inputs", test_aead_round_trip_various_inputs),
        ("aead: determinism", test_aead_determinism),
        ("aead: rejects wrong key", test_aead_rejects_wrong_key),
        ("aead: rejects wrong nonce", test_aead_rejects_wrong_nonce),
        ("aead: rejects tampered ciphertext", test_aead_rejects_tampered_ciphertext),
        ("aead: rejects tampered tag", test_aead_rejects_tampered_tag),
        ("aead: rejects wrong aad", test_aead_rejects_wrong_aad),
        ("aead: empty plaintext", test_aead_empty_plaintext),
        ("aead: raw binary bytes", test_aead_raw_bytes),
        ("aead: large plaintext (10 KB)", test_aead_large_plaintext),
        ("aead: different nonces -> different ciphertexts", test_aead_different_nonces_produce_different_ciphertexts),
    ]

    for name, fn in tests:
        run(name, fn)

    print()
    print("=" * 60)
    if FAILURES:
        print(f"FAIL: {len(FAILURES)} / {len(tests)} tests failed:")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"PASS: all {len(tests)} tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
