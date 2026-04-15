"""Generate pinned test vectors for BRY-NFET-AEAD-512.

Run with:
    python spec/nfet_ref/gen_test_vectors.py

Writes test_vectors.json in the same directory. These vectors are
exact byte-level outputs that any conforming implementation of the
spec must match. They lock down the current reference implementation
as the source of truth for later regression testing.

The vectors cover:

  - 5 NFETBlock outputs at fixed (K, N, ctr, d) inputs
  - 4 key schedule intermediate W^(r) values at a fixed (K, N, ctr, d)
  - 6 BRY-NFET-AEAD-512 full-pipeline (plaintext, AD, K, N) -> (C, tag)
  - 3 Bry-Core encoding test cases
  - 1 RFC 8439 Poly1305 reproduction to prove our Poly1305 is standard

Each vector includes input bytes in hex, output bytes in hex, and a
short description of what the vector is checking.
"""

from __future__ import annotations

import json
import os
import sys

_SELF_DIR = os.path.dirname(os.path.abspath(__file__))
if _SELF_DIR not in sys.path:
    sys.path.insert(0, _SELF_DIR)

from constants import D_TAG, D_ENC, ROUNDS, LANES  # noqa: E402
from nfet_block import nfet_block, expand_key_schedule  # noqa: E402
from poly1305 import poly1305_mac  # noqa: E402
from aead import encrypt, decrypt  # noqa: E402
from bry import bry_core_encode, bry_core_serialize  # noqa: E402


def _hex(b: bytes) -> str:
    return b.hex()


def _vector_nfet_block(label, key, nonce, ctr, domain, desc):
    out = nfet_block(key, nonce, ctr, domain)
    return {
        "label": label,
        "description": desc,
        "inputs": {
            "key_hex": _hex(key),
            "nonce_hex": _hex(nonce),
            "ctr": ctr,
            "domain_hex": f"{domain:016x}",
        },
        "output_hex": _hex(out),
    }


def _vector_aead(label, pt, aad, key, nonce, desc):
    ct, tag = encrypt(pt, key, nonce, aad)
    # Sanity: round trip must work on the vector we're about to pin
    back = decrypt(ct, tag, key, nonce, aad)
    if isinstance(pt, str):
        assert back == pt, "self-round-trip failed during vector generation"
        pt_hex = _hex(pt.encode("utf-8"))
    else:
        assert back == pt.decode("utf-8") if isinstance(pt, bytes) else True
        pt_hex = _hex(pt)

    return {
        "label": label,
        "description": desc,
        "inputs": {
            "plaintext_utf8_hex": pt_hex if isinstance(pt, str) else _hex(pt),
            "plaintext_str": pt if isinstance(pt, str) else None,
            "aad_hex": _hex(aad),
            "key_hex": _hex(key),
            "nonce_hex": _hex(nonce),
        },
        "outputs": {
            "ciphertext_hex": _hex(ct),
            "tag_hex": _hex(tag),
            "ciphertext_len": len(ct),
        },
    }


def _vector_bry_core(label, text, desc):
    b = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    toks = bry_core_encode(b)
    ser = bry_core_serialize(toks)
    return {
        "label": label,
        "description": desc,
        "input_utf8_hex": _hex(b),
        "input_str": text if isinstance(text, str) else None,
        "tokens": toks,
        "serialized_hex": _hex(ser),
    }


def _vector_key_schedule(label, key, nonce, ctr, domain, desc):
    subs = expand_key_schedule(key, nonce, ctr, domain)
    return {
        "label": label,
        "description": desc,
        "inputs": {
            "key_hex": _hex(key),
            "nonce_hex": _hex(nonce),
            "ctr": ctr,
            "domain_hex": f"{domain:016x}",
        },
        "subkeys_hex": [
            [f"{w:016x}" for w in row] for row in subs
        ],
    }


def _vector_poly1305_rfc():
    key = bytes.fromhex(
        "85d6be7857556d337f4452fe42d506a8"
        "0103808afb0db2fd4abff6af4149f51b"
    )
    msg = b"Cryptographic Forum Research Group"
    tag = poly1305_mac(key, msg)
    return {
        "label": "poly1305_rfc8439_section_2_5_2",
        "description": "RFC 8439 Section 2.5.2 Poly1305 test vector",
        "inputs": {
            "key_hex": _hex(key),
            "msg_hex": _hex(msg),
            "msg_str": msg.decode("ascii"),
        },
        "expected_tag_hex": "a8061dc1305136c6c22b8baf0c0127a9",
        "computed_tag_hex": _hex(tag),
        "agrees_with_rfc": tag.hex() == "a8061dc1305136c6c22b8baf0c0127a9",
    }


# Fixed test keys / nonces — these are the pinned inputs. They must
# not be used for any real encryption. They exist solely so any future
# implementation can regenerate these vectors and compare.

_K_ZERO = bytes(32)
_N_ZERO = bytes(16)
_K_ONE = b"\x01" * 32
_N_ONE = b"\x01" * 16
_K_SEQ = bytes(range(32))
_N_SEQ = bytes(range(16))


def main() -> int:
    vectors = {
        "spec": "BRY-NFET-AEAD-512 v0.0.1 candidate",
        "reference_implementation": "spec/nfet_ref/ (Python)",
        "rounds": ROUNDS,
        "lanes": LANES,
        "block_bytes": 64,
        "key_bytes": 32,
        "nonce_bytes": 16,
        "word_byte_order": "little-endian",
        "domain_tag_hex": f"{D_TAG:016x}",
        "domain_enc_hex": f"{D_ENC:016x}",
        "nfet_block_vectors": [
            _vector_nfet_block(
                "all_zeros_ctr_0_enc",
                _K_ZERO, _N_ZERO, 0, D_ENC,
                "all-zero key, all-zero nonce, ctr=0, domain=d_enc",
            ),
            _vector_nfet_block(
                "all_zeros_ctr_0_tag",
                _K_ZERO, _N_ZERO, 0, D_TAG,
                "all-zero key, all-zero nonce, ctr=0, domain=d_tag",
            ),
            _vector_nfet_block(
                "all_zeros_ctr_1_enc",
                _K_ZERO, _N_ZERO, 1, D_ENC,
                "all-zero key, all-zero nonce, ctr=1, domain=d_enc",
            ),
            _vector_nfet_block(
                "all_ones_ctr_0_enc",
                _K_ONE, _N_ONE, 0, D_ENC,
                "all-0x01 key, all-0x01 nonce, ctr=0, domain=d_enc",
            ),
            _vector_nfet_block(
                "sequential_ctr_42_enc",
                _K_SEQ, _N_SEQ, 42, D_ENC,
                "key bytes 0..31, nonce bytes 0..15, ctr=42, domain=d_enc",
            ),
        ],
        "key_schedule_vectors": [
            _vector_key_schedule(
                "schedule_all_zeros_ctr_0_enc",
                _K_ZERO, _N_ZERO, 0, D_ENC,
                "Full 16-round subkey expansion for all-zero inputs",
            ),
            _vector_key_schedule(
                "schedule_seq_ctr_42_enc",
                _K_SEQ, _N_SEQ, 42, D_ENC,
                "Full 16-round subkey expansion for sequential key/nonce",
            ),
        ],
        "bry_core_vectors": [
            _vector_bry_core(
                "bry_core_empty",
                "",
                "Empty input produces empty token list",
            ),
            _vector_bry_core(
                "bry_core_my_name_is_bryan",
                "MY NAME IS BRYAN.",
                "Spec's worked example for Bry-Core",
            ),
            _vector_bry_core(
                "bry_core_hello_world",
                "hello, world!",
                "Simple lowercase/punctuation mix",
            ),
            _vector_bry_core(
                "bry_core_utf8_cafe",
                "café",
                "UTF-8 multi-byte character",
            ),
        ],
        "aead_vectors": [
            _vector_aead(
                "aead_empty",
                "", b"", _K_ZERO, _N_ZERO,
                "Empty plaintext, empty AAD, zero key+nonce",
            ),
            _vector_aead(
                "aead_hello_world",
                "hello world", b"", _K_ZERO, _N_ZERO,
                "'hello world' with zero key+nonce",
            ),
            _vector_aead(
                "aead_with_aad",
                "secret message", b"associated data",
                _K_SEQ, _N_SEQ,
                "Plaintext + AAD with sequential K/N",
            ),
            _vector_aead(
                "aead_my_name_is_bryan",
                "MY NAME IS BRYAN.", b"",
                _K_ZERO, _N_SEQ,
                "Spec's Bry example string, zero key, sequential nonce",
            ),
            _vector_aead(
                "aead_utf8_cafe",
                "café", b"",
                _K_ONE, _N_ONE,
                "UTF-8 multi-byte plaintext",
            ),
            _vector_aead(
                "aead_long_plaintext",
                "A" * 500, b"aad",
                _K_SEQ, _N_SEQ,
                "500-character plaintext (forces multi-block keystream)",
            ),
        ],
        "poly1305_rfc_vector": _vector_poly1305_rfc(),
    }

    output_path = os.path.join(_SELF_DIR, "test_vectors.json")
    with open(output_path, "w") as f:
        json.dump(vectors, f, indent=2)

    print(f"Wrote {output_path}")
    print(f"  NFETBlock vectors:      {len(vectors['nfet_block_vectors'])}")
    print(f"  Key schedule vectors:   {len(vectors['key_schedule_vectors'])}")
    print(f"  Bry-Core vectors:       {len(vectors['bry_core_vectors'])}")
    print(f"  AEAD vectors:           {len(vectors['aead_vectors'])}")
    print(f"  Poly1305 RFC vector:    1 (agrees with RFC 8439: {vectors['poly1305_rfc_vector']['agrees_with_rfc']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
