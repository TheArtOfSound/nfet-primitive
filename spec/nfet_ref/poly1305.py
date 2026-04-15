"""Poly1305 — standalone reference implementation per RFC 8439.

This is a textbook Poly1305 MAC. No dependency on pyca/cryptography.
It exists so the BRY-NFET-AEAD-512 reference is fully auditable.

Inputs:
  - 32-byte one-time key: first 16 bytes become r (clamped), next 16
    bytes are s
  - arbitrary byte string message

Output:
  - 16-byte tag

Standard Poly1305 r-clamping per RFC 8439:
  r[3], r[7], r[11], r[15] &= 0x0F   (clear top 4 bits)
  r[4], r[8], r[12]        &= 0xFC   (clear bottom 2 bits)

Used with AEAD input format:
  A || pad16(A) || C || pad16(C) || len64(A) || len64(C)

where pad16(x) is zero-padding to the next 16-byte boundary.
"""

from __future__ import annotations

# Poly1305 prime p = 2^130 - 5
_P1305 = (1 << 130) - 5


def _clamp_r(r_bytes: bytes) -> int:
    """Apply standard Poly1305 r-clamping and return r as integer."""
    if len(r_bytes) != 16:
        raise ValueError(f"r must be 16 bytes, got {len(r_bytes)}")
    r = bytearray(r_bytes)
    r[3] &= 0x0F
    r[7] &= 0x0F
    r[11] &= 0x0F
    r[15] &= 0x0F
    r[4] &= 0xFC
    r[8] &= 0xFC
    r[12] &= 0xFC
    return int.from_bytes(bytes(r), "little")


def poly1305_mac(key: bytes, msg: bytes) -> bytes:
    """Compute the 16-byte Poly1305 MAC of `msg` under one-time `key`.

    Follows RFC 8439 Section 2.5 exactly.
    """
    if len(key) != 32:
        raise ValueError(f"Poly1305 key must be 32 bytes, got {len(key)}")
    r = _clamp_r(key[:16])
    s = int.from_bytes(key[16:32], "little")

    acc = 0
    offset = 0
    while offset < len(msg):
        block = msg[offset : offset + 16]
        # Interpret the block plus a trailing 0x01 byte as a little-endian
        # integer. For partial blocks, zero-pad to 16 bytes before adding
        # the 0x01 byte.
        block_int = int.from_bytes(block, "little") | (1 << (8 * len(block)))
        acc = (acc + block_int) % _P1305
        acc = (acc * r) % _P1305
        offset += 16

    acc = (acc + s) & ((1 << 128) - 1)  # mod 2^128
    return acc.to_bytes(16, "little")


def poly1305_verify(key: bytes, msg: bytes, expected_tag: bytes) -> bool:
    """Constant-time-ish tag comparison. Not strictly constant time
    because Python comparison is not guaranteed, but close enough for
    a reference implementation. Production use should call a hardened
    Poly1305."""
    if len(expected_tag) != 16:
        return False
    computed = poly1305_mac(key, msg)
    # XOR-accumulated diff
    diff = 0
    for a, b in zip(computed, expected_tag):
        diff |= a ^ b
    return diff == 0


def _pad16(data: bytes) -> bytes:
    """Zero-pad `data` to the next 16-byte boundary. Zero-length input
    produces zero-length output (no padding added)."""
    rem = len(data) % 16
    if rem == 0:
        return b""
    return b"\x00" * (16 - rem)


def poly1305_aead_input(aad: bytes, ciphertext: bytes) -> bytes:
    """Assemble the authentication input per RFC 8439 Section 2.8:

        A || pad16(A) || C || pad16(C) || len64(A) || len64(C)

    where the lengths are 64-bit little-endian byte counts.
    """
    return (
        aad
        + _pad16(aad)
        + ciphertext
        + _pad16(ciphertext)
        + len(aad).to_bytes(8, "little")
        + len(ciphertext).to_bytes(8, "little")
    )
