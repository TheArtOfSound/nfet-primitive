"""BRY-NFET-AEAD-512 composition.

Full candidate AEAD cipher system combining:

  Plaintext text
    -> Bry-Core (byte-level public reversible preprocessing)
    -> 64-byte bucketed padding
    -> NFETBlock keystream under d_enc domain
    -> ciphertext
    -> Poly1305 tag (one-time key from NFETBlock under d_tag domain)

Inputs on encrypt:
  - plaintext   : Unicode string (encoded as UTF-8) OR raw bytes
  - associated_data : arbitrary byte string (can be empty)
  - key         : 32 bytes (256 bits)
  - nonce       : 16 bytes (128 bits) — MUST be unique per key

Output on encrypt:
  - ciphertext bytes
  - 16-byte Poly1305 tag

The ciphertext+tag carry everything needed for decryption given the
same (key, nonce) and associated_data. We do NOT re-derive the nonce
or stash it in the ciphertext — the caller is responsible for
transporting the nonce alongside the ciphertext.
"""

from __future__ import annotations

from bry import (
    bry_core_encode,
    bry_core_decode,
    bry_core_serialize,
    bry_core_deserialize,
    bry_core_pad,
    bry_core_unpad,
)
from constants import KEY_BYTES, NONCE_BYTES, D_TAG, D_ENC
from nfet_block import nfet_block, nfet_keystream
from poly1305 import poly1305_mac, poly1305_verify, poly1305_aead_input


class AEADError(ValueError):
    """Raised when encryption or decryption fails due to invalid input
    or failed authentication."""


def _derive_poly_key(key: bytes, nonce: bytes) -> bytes:
    """Derive the 32-byte Poly1305 one-time key from NFETBlock(K, N, 0, d_tag)."""
    block = nfet_block(key, nonce, 0, D_TAG)
    return block[:32]  # First 32 bytes of the 64-byte block


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError(
            f"XOR length mismatch: {len(a)} vs {len(b)}"
        )
    return bytes(x ^ y for x, y in zip(a, b))


def _validate_key_nonce(key: bytes, nonce: bytes) -> None:
    if len(key) != KEY_BYTES:
        raise AEADError(f"key must be {KEY_BYTES} bytes, got {len(key)}")
    if len(nonce) != NONCE_BYTES:
        raise AEADError(f"nonce must be {NONCE_BYTES} bytes, got {len(nonce)}")


def encrypt(
    plaintext: str | bytes,
    key: bytes,
    nonce: bytes,
    associated_data: bytes = b"",
) -> tuple[bytes, bytes]:
    """BRY-NFET-AEAD-512 encryption.

    Returns (ciphertext, tag). Both are bytes.

    Pipeline:
      1. Encode plaintext as UTF-8 bytes (if string)
      2. Bry-Core encode -> list of (y, m) tokens
      3. Serialize tokens to a 2-byte-per-token stream
      4. Pad to 64-byte bucket
      5. XOR with NFET keystream under d_enc domain
      6. Compute Poly1305 tag over (aad || pad || ct || pad || len64(aad) || len64(ct))
    """
    _validate_key_nonce(key, nonce)
    if isinstance(plaintext, str):
        pt_bytes = plaintext.encode("utf-8")
    else:
        pt_bytes = bytes(plaintext)

    # Step 1-2: Bry encode
    tokens = bry_core_encode(pt_bytes)
    # Step 3: Serialize
    serialized = bry_core_serialize(tokens)
    # Step 4: Pad
    padded = bry_core_pad(serialized)
    # Step 5: XOR with keystream
    keystream = nfet_keystream(key, nonce, D_ENC, len(padded))
    ciphertext = _xor_bytes(padded, keystream)
    # Step 6: Poly1305 tag
    poly_key = _derive_poly_key(key, nonce)
    auth_input = poly1305_aead_input(associated_data, ciphertext)
    tag = poly1305_mac(poly_key, auth_input)

    return ciphertext, tag


def decrypt(
    ciphertext: bytes,
    tag: bytes,
    key: bytes,
    nonce: bytes,
    associated_data: bytes = b"",
) -> str:
    """BRY-NFET-AEAD-512 decryption.

    Returns the plaintext as a Unicode string. Raises AEADError if
    authentication fails, padding is malformed, Bry nibble check
    fails, or the decoded bytes are not valid UTF-8.

    Pipeline (reverse of encrypt):
      1. Verify Poly1305 tag
      2. XOR ciphertext with keystream
      3. Unpad
      4. Deserialize to (y, m) tokens
      5. Bry-Core decode -> UTF-8 bytes
      6. UTF-8 decode
    """
    _validate_key_nonce(key, nonce)
    if len(tag) != 16:
        raise AEADError(f"tag must be 16 bytes, got {len(tag)}")

    # Step 1: Verify tag
    poly_key = _derive_poly_key(key, nonce)
    auth_input = poly1305_aead_input(associated_data, ciphertext)
    if not poly1305_verify(poly_key, auth_input, tag):
        raise AEADError("authentication failed: tag mismatch")

    # Step 2: Recover padded bytes
    keystream = nfet_keystream(key, nonce, D_ENC, len(ciphertext))
    padded = _xor_bytes(ciphertext, keystream)

    # Step 3: Unpad
    try:
        serialized = bry_core_unpad(padded)
    except ValueError as e:
        raise AEADError(f"malformed padding: {e}")

    # Step 4: Deserialize
    try:
        tokens = bry_core_deserialize(serialized)
    except ValueError as e:
        raise AEADError(f"malformed Bry token stream: {e}")

    # Step 5: Bry decode
    try:
        pt_bytes = bry_core_decode(tokens)
    except ValueError as e:
        raise AEADError(f"Bry decode failed: {e}")

    # Step 6: UTF-8 decode
    try:
        return pt_bytes.decode("utf-8")
    except UnicodeDecodeError as e:
        raise AEADError(f"decoded bytes are not valid UTF-8: {e}")


def decrypt_raw(
    ciphertext: bytes,
    tag: bytes,
    key: bytes,
    nonce: bytes,
    associated_data: bytes = b"",
) -> bytes:
    """Like decrypt() but returns raw bytes instead of a UTF-8 string.

    Useful when the original plaintext was arbitrary binary data rather
    than text.
    """
    _validate_key_nonce(key, nonce)
    if len(tag) != 16:
        raise AEADError(f"tag must be 16 bytes, got {len(tag)}")

    poly_key = _derive_poly_key(key, nonce)
    auth_input = poly1305_aead_input(associated_data, ciphertext)
    if not poly1305_verify(poly_key, auth_input, tag):
        raise AEADError("authentication failed: tag mismatch")

    keystream = nfet_keystream(key, nonce, D_ENC, len(ciphertext))
    padded = _xor_bytes(ciphertext, keystream)

    try:
        serialized = bry_core_unpad(padded)
    except ValueError as e:
        raise AEADError(f"malformed padding: {e}")

    try:
        tokens = bry_core_deserialize(serialized)
    except ValueError as e:
        raise AEADError(f"malformed Bry token stream: {e}")

    try:
        return bry_core_decode(tokens)
    except ValueError as e:
        raise AEADError(f"Bry decode failed: {e}")
