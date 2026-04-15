"""Self-test for the Bry layer.

Run with:
    python spec/nfet_ref/test_bry.py

Exits 0 on success, non-zero on any failure. Designed as a standalone
script so it does NOT get picked up by pytest running on the main
bry_nfet_sx test suite. This isolation is intentional.
"""

from __future__ import annotations

import os
import random
import sys

# Add this directory to the module search path so "import bry" works
# when the script is run directly.
_SELF_DIR = os.path.dirname(os.path.abspath(__file__))
if _SELF_DIR not in sys.path:
    sys.path.insert(0, _SELF_DIR)

from bry import (  # noqa: E402
    klass,
    bry_core_encode,
    bry_core_decode,
    bry_core_serialize,
    bry_core_deserialize,
    bry_core_pad,
    bry_core_unpad,
    bry_surface_encode,
    bry_surface_decode,
)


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
# Bry-Core tests
# ---------------------------------------------------------------------

def test_core_worked_example_first_five_tokens():
    """Verify the first 5 tokens for 'MY NAME IS BRYAN.' match the spec."""
    msg = "MY NAME IS BRYAN.".encode("utf-8")
    toks = bry_core_encode(msg)
    expected = [(77, 2), (242, 2), (5, 5), (58, 5), (207, 11)]
    assert toks[:5] == expected, f"got {toks[:5]}, expected {expected}"


def test_core_worked_example_full_round_trip():
    msg = "MY NAME IS BRYAN.".encode("utf-8")
    toks = bry_core_encode(msg)
    back = bry_core_decode(toks)
    assert back == msg, f"round trip failed: {back!r} != {msg!r}"


def test_core_empty_round_trip():
    toks = bry_core_encode(b"")
    assert toks == []
    assert bry_core_decode(toks) == b""


def test_core_single_byte_round_trip():
    for b in range(256):
        toks = bry_core_encode(bytes([b]))
        assert len(toks) == 1
        back = bry_core_decode(toks)
        assert back == bytes([b]), f"byte {b}: round trip failed"


def test_core_unicode_round_trip():
    cases = [
        "café",
        "☃ snowman",
        "hello\x00world",
        "😀 emoji",
        "αβγδ Greek",
        "中文",
        "hello, world! Multi-line\nsecond line\tand tab.",
        "",
        "A",
        "AAAA AAAA AAAA",
    ]
    for text in cases:
        msg = text.encode("utf-8")
        toks = bry_core_encode(msg)
        back = bry_core_decode(toks)
        assert back == msg, f"round trip failed for {text!r}"


def test_core_all_255_byte_random():
    rng = random.Random(0xC0FFEE)
    for length in [1, 7, 16, 64, 100, 513, 1024]:
        msg = bytes(rng.randint(0, 255) for _ in range(length))
        toks = bry_core_encode(msg)
        back = bry_core_decode(toks)
        assert back == msg, f"random round trip failed at length {length}"


def test_core_tamper_y_detected():
    """Flipping a byte in the y stream causes cascade failure on decode."""
    msg = b"Sensitive payload for tamper test"
    toks = bry_core_encode(msg)
    # Flip one bit in token 5's y
    y, m = toks[5]
    toks[5] = (y ^ 0x01, m)
    try:
        bry_core_decode(toks)
        raise AssertionError("expected tamper to cause decode failure or wrong output")
    except ValueError:
        pass  # expected


def test_core_tamper_m_detected():
    """Flipping the nibble in one token causes immediate mismatch."""
    msg = b"tamper the nibble"
    toks = bry_core_encode(msg)
    y, m = toks[3]
    toks[3] = (y, (m + 1) % 16)
    try:
        bry_core_decode(toks)
        raise AssertionError("expected nibble tamper to cause ValueError")
    except ValueError:
        pass


def test_core_determinism():
    """Same input always produces same output. No hidden state."""
    msg = b"deterministic check"
    toks1 = bry_core_encode(msg)
    toks2 = bry_core_encode(msg)
    toks3 = bry_core_encode(msg)
    assert toks1 == toks2 == toks3


# ---------------------------------------------------------------------
# Bry-Core serialization + padding
# ---------------------------------------------------------------------

def test_core_serialize_round_trip():
    msg = b"serialize test"
    toks = bry_core_encode(msg)
    ser = bry_core_serialize(toks)
    assert len(ser) == 2 * len(toks)
    toks2 = bry_core_deserialize(ser)
    assert toks == toks2
    back = bry_core_decode(toks2)
    assert back == msg


def test_core_deserialize_rejects_odd_length():
    try:
        bry_core_deserialize(b"\x01\x02\x03")
        raise AssertionError("expected ValueError on odd-length stream")
    except ValueError:
        pass


def test_core_padding_bucket_lengths():
    """Padded length is always a multiple of 64 and at least 64."""
    for length in [0, 1, 63, 64, 65, 127, 128, 129, 512, 1000]:
        s = b"X" * length
        p = bry_core_pad(s)
        assert len(p) % 64 == 0, f"padded length not multiple of 64 at L={length}"
        assert len(p) >= length + 1, f"padded length too short at L={length}"
        assert p[length] == 0x80, f"pad marker missing at L={length}"
        for i in range(length + 1, len(p)):
            assert p[i] == 0x00, f"pad bytes not zero at L={length}, pos {i}"


def test_core_padding_round_trip():
    for length in [0, 1, 2, 63, 64, 65, 127, 128, 129, 1000, 9999]:
        s = bytes(range(length % 256)) * (length // 256 + 1)
        s = s[:length]
        p = bry_core_pad(s)
        back = bry_core_unpad(p)
        assert back == s, f"pad/unpad mismatch at L={length}"


def test_core_padding_rejects_malformed():
    """A stream of all zeros is malformed (no 0x80 marker)."""
    try:
        bry_core_unpad(b"\x00" * 64)
        raise AssertionError("expected ValueError on all-zero padding")
    except ValueError:
        pass


def test_core_padding_with_data_ending_in_zero():
    """Data ending with 0x00 bytes must still unpad correctly because
    the 0x80 marker sits between data and trailing zeros."""
    for trailing_zeros in range(0, 5):
        s = b"hello" + b"\x00" * trailing_zeros
        p = bry_core_pad(s)
        back = bry_core_unpad(p)
        assert back == s, f"pad/unpad failed with {trailing_zeros} trailing data zeros"


# ---------------------------------------------------------------------
# Bry-Surface tests
# ---------------------------------------------------------------------

def test_surface_example_8_3_matches_spec():
    """Example 8.3 from the full Bry spec: 'Qira 2026!'."""
    text = "Qira 2026!"
    expected = "+7^9^+8^1-#2#0#2#6--e"
    assert bry_surface_encode(text) == expected
    assert bry_surface_decode(expected) == text


def test_surface_example_8_1_corrected():
    """Example 8.1 from the full Bry spec is buggy as written. The
    corrected version (what the alphabet table actually produces for
    'MY NAME IS BRYAN.') is used here."""
    text = "MY NAME IS BRYAN."
    corrected = "+3++5-+41+35-9+9-2+8++51+4--p"
    assert bry_surface_encode(text) == corrected
    assert bry_surface_decode(corrected) == text


def test_surface_example_8_2_corrected():
    text = "My name is Bryan."
    corrected = "+3^++5-^+4^1^+3^5-^9^+9-2^+8^++5^1^+4--p"
    assert bry_surface_encode(text) == corrected
    assert bry_surface_decode(corrected) == text


def test_surface_round_trips_ascii_alphabet():
    """Every ASCII character that's directly tokenizable must round-trip."""
    for ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789":
        enc = bry_surface_encode(ch)
        dec = bry_surface_decode(enc)
        assert dec == ch, f"round trip failed for {ch!r} -> {enc!r} -> {dec!r}"


def test_surface_round_trips_punctuation():
    for ch in ".,!?;:'\"-_/\\()[]{}<>@#$%^&*+=|~`":
        enc = bry_surface_encode(ch)
        dec = bry_surface_decode(enc)
        assert dec == ch, f"punct round trip failed for {ch!r} -> {enc!r} -> {dec!r}"


def test_surface_round_trips_whitespace():
    for ch in [" ", "\t", "\n", "\r"]:
        enc = bry_surface_encode(ch)
        dec = bry_surface_decode(enc)
        assert dec == ch, f"whitespace round trip failed for {ch!r}"


def test_surface_round_trips_unicode_via_escape():
    cases = [
        "café",
        "☃ snowman",
        "hello\x00world",
        "😀",
        "αβγ",
        "中文",
    ]
    for text in cases:
        enc = bry_surface_encode(text)
        dec = bry_surface_decode(enc)
        assert dec == text, f"Unicode round trip failed for {text!r}"


def test_surface_malformed_rejected():
    bad_inputs = [
        "~",       # truncated escape
        "~G",      # truncated escape
        "~ZZ",     # non-hex escape
        "~0",      # truncated escape
        "???",     # unknown tokens (? is not in the alphabet)
        "\x00",    # control char
    ]
    for bad in bad_inputs:
        try:
            result = bry_surface_decode(bad)
            raise AssertionError(
                f"expected decode error for {bad!r}, got {result!r}"
            )
        except ValueError:
            pass


def test_surface_longest_match_disambiguation():
    """The lexer must consume the longest valid token at each position.

    This is the rule that lets adjacent letter tokens like +4 then 1 (NA)
    parse correctly without a separator, because no token +41 exists.
    """
    # NA = N A = +4 1
    assert bry_surface_encode("NA") == "+41"
    assert bry_surface_decode("+41") == "NA"
    # But "+1" alone = K
    assert bry_surface_decode("+1") == "K"
    # "+41" is "+4" + "1" not "+" + "41"
    # "++" = T, "++1" = U, so U in context
    assert bry_surface_encode("U") == "++1"
    assert bry_surface_decode("++1") == "U"
    # "++12" = U then 1? No, "2" alone is valid (=B), so ++1 then 2
    assert bry_surface_decode("++12") == "UB"


def test_surface_determinism():
    for text in ["hello", "MY NAME IS BRYAN.", "Qira 2026!"]:
        e1 = bry_surface_encode(text)
        e2 = bry_surface_encode(text)
        assert e1 == e2


# ---------------------------------------------------------------------
# Class function sanity
# ---------------------------------------------------------------------

def test_klass_vowels():
    for v in "AEIOUaeiou":
        assert klass(ord(v)) == 1


def test_klass_consonants():
    for c in "BCDFGHJKLMNPQRSTVWXYZbcdfghjklmnpqrstvwxyz":
        assert klass(ord(c)) == 2


def test_klass_digits():
    for d in "0123456789":
        assert klass(ord(d)) == 3


def test_klass_whitespace():
    for w in [0x09, 0x0A, 0x0D, 0x20]:
        assert klass(w) == 4


def test_klass_punctuation_sample():
    for p in ".,!?;:'\"-_/\\()[]{}<>@#$%^&*+=|~`":
        assert klass(ord(p)) == 5


def test_klass_other():
    assert klass(0x00) == 0
    assert klass(0x01) == 0
    assert klass(0x7F) == 0  # DEL
    assert klass(0xC3) == 0  # UTF-8 lead byte


# ---------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------

def main() -> int:
    print("=" * 56)
    print("Bry layer self-test")
    print("=" * 56)

    tests = [
        # Bry-Core
        ("bry_core: first 5 tokens match spec", test_core_worked_example_first_five_tokens),
        ("bry_core: full worked example round trip", test_core_worked_example_full_round_trip),
        ("bry_core: empty round trip", test_core_empty_round_trip),
        ("bry_core: every single byte 0..255 round trips", test_core_single_byte_round_trip),
        ("bry_core: Unicode inputs round trip", test_core_unicode_round_trip),
        ("bry_core: random byte streams round trip", test_core_all_255_byte_random),
        ("bry_core: tamper in y detected", test_core_tamper_y_detected),
        ("bry_core: tamper in m detected", test_core_tamper_m_detected),
        ("bry_core: determinism", test_core_determinism),
        # Serialization + padding
        ("bry_core: serialize/deserialize round trip", test_core_serialize_round_trip),
        ("bry_core: deserialize rejects odd length", test_core_deserialize_rejects_odd_length),
        ("bry_core: padding produces 64-byte buckets", test_core_padding_bucket_lengths),
        ("bry_core: pad/unpad round trip", test_core_padding_round_trip),
        ("bry_core: unpad rejects all-zero stream", test_core_padding_rejects_malformed),
        ("bry_core: pad works with data ending in zeros", test_core_padding_with_data_ending_in_zero),
        # Bry-Surface
        ("bry_surface: example 8.3 matches spec", test_surface_example_8_3_matches_spec),
        ("bry_surface: example 8.1 corrected", test_surface_example_8_1_corrected),
        ("bry_surface: example 8.2 corrected", test_surface_example_8_2_corrected),
        ("bry_surface: all ASCII letters + digits round trip", test_surface_round_trips_ascii_alphabet),
        ("bry_surface: all punctuation round trips", test_surface_round_trips_punctuation),
        ("bry_surface: whitespace round trips", test_surface_round_trips_whitespace),
        ("bry_surface: Unicode via ~HH escapes", test_surface_round_trips_unicode_via_escape),
        ("bry_surface: malformed inputs rejected", test_surface_malformed_rejected),
        ("bry_surface: longest-match disambiguation", test_surface_longest_match_disambiguation),
        ("bry_surface: determinism", test_surface_determinism),
        # Class function
        ("klass: vowels", test_klass_vowels),
        ("klass: consonants", test_klass_consonants),
        ("klass: digits", test_klass_digits),
        ("klass: whitespace", test_klass_whitespace),
        ("klass: punctuation sample", test_klass_punctuation_sample),
        ("klass: other", test_klass_other),
    ]

    for name, fn in tests:
        run(name, fn)

    print()
    print("=" * 56)
    if FAILURES:
        print(f"FAIL: {len(FAILURES)} / {len(tests)} tests failed:")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"PASS: all {len(tests)} tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
