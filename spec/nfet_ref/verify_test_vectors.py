"""Verify that the reference implementation agrees with test_vectors.json.

Run with:
    python spec/nfet_ref/verify_test_vectors.py

Any future implementation of BRY-NFET-AEAD-512 can use the same
test_vectors.json file and a script like this to confirm byte-level
compliance with this spec.

Exits 0 if every vector matches, non-zero on any mismatch.
"""

from __future__ import annotations

import json
import os
import sys

_SELF_DIR = os.path.dirname(os.path.abspath(__file__))
if _SELF_DIR not in sys.path:
    sys.path.insert(0, _SELF_DIR)

from nfet_block import nfet_block, expand_key_schedule  # noqa: E402
from poly1305 import poly1305_mac  # noqa: E402
from aead import encrypt, decrypt  # noqa: E402
from bry import bry_core_encode, bry_core_serialize  # noqa: E402


FAILURES: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    if ok:
        print(f"  PASS  {name}")
    else:
        print(f"  FAIL  {name}: {detail}")
        FAILURES.append(name)


def main() -> int:
    path = os.path.join(_SELF_DIR, "test_vectors.json")
    with open(path) as f:
        vectors = json.load(f)

    print("=" * 60)
    print("Verifying reference implementation against test_vectors.json")
    print("=" * 60)
    print()

    # --- NFETBlock vectors ---
    for v in vectors["nfet_block_vectors"]:
        key = bytes.fromhex(v["inputs"]["key_hex"])
        nonce = bytes.fromhex(v["inputs"]["nonce_hex"])
        ctr = v["inputs"]["ctr"]
        domain = int(v["inputs"]["domain_hex"], 16)
        expected = bytes.fromhex(v["output_hex"])
        actual = nfet_block(key, nonce, ctr, domain)
        check(
            f"nfet_block: {v['label']}",
            actual == expected,
            f"got {actual.hex()[:32]}..., expected {expected.hex()[:32]}...",
        )

    # --- Key schedule vectors ---
    for v in vectors["key_schedule_vectors"]:
        key = bytes.fromhex(v["inputs"]["key_hex"])
        nonce = bytes.fromhex(v["inputs"]["nonce_hex"])
        ctr = v["inputs"]["ctr"]
        domain = int(v["inputs"]["domain_hex"], 16)
        expected_rows = v["subkeys_hex"]
        actual_rows = expand_key_schedule(key, nonce, ctr, domain)
        ok = len(actual_rows) == len(expected_rows)
        if ok:
            for row_idx, (exp_row, act_row) in enumerate(zip(expected_rows, actual_rows)):
                for col_idx, (exp_hex, act_word) in enumerate(zip(exp_row, act_row)):
                    if act_word != int(exp_hex, 16):
                        ok = False
                        break
                if not ok:
                    break
        check(
            f"key_schedule: {v['label']}",
            ok,
            "subkey mismatch" if not ok else "",
        )

    # --- Bry-Core vectors ---
    for v in vectors["bry_core_vectors"]:
        input_bytes = bytes.fromhex(v["input_utf8_hex"])
        expected_tokens = [tuple(t) for t in v["tokens"]]
        expected_ser_hex = v["serialized_hex"]
        actual_tokens = bry_core_encode(input_bytes)
        actual_ser = bry_core_serialize(actual_tokens)
        ok = actual_tokens == expected_tokens and actual_ser.hex() == expected_ser_hex
        check(
            f"bry_core: {v['label']}",
            ok,
            f"token or serialization mismatch" if not ok else "",
        )

    # --- AEAD vectors ---
    for v in vectors["aead_vectors"]:
        pt_hex = v["inputs"]["plaintext_utf8_hex"]
        pt_bytes = bytes.fromhex(pt_hex)
        aad = bytes.fromhex(v["inputs"]["aad_hex"])
        key = bytes.fromhex(v["inputs"]["key_hex"])
        nonce = bytes.fromhex(v["inputs"]["nonce_hex"])
        expected_ct = bytes.fromhex(v["outputs"]["ciphertext_hex"])
        expected_tag = bytes.fromhex(v["outputs"]["tag_hex"])
        # Encrypt
        try:
            pt_str = pt_bytes.decode("utf-8")
            ct, tag = encrypt(pt_str, key, nonce, aad)
        except UnicodeDecodeError:
            ct, tag = encrypt(pt_bytes, key, nonce, aad)
        enc_ok = ct == expected_ct and tag == expected_tag
        # Decrypt
        try:
            back = decrypt(expected_ct, expected_tag, key, nonce, aad)
            if isinstance(back, str):
                back_bytes = back.encode("utf-8")
            else:
                back_bytes = back
            dec_ok = back_bytes == pt_bytes
        except Exception as e:
            dec_ok = False
        check(
            f"aead: {v['label']}",
            enc_ok and dec_ok,
            f"encrypt_ok={enc_ok}, decrypt_ok={dec_ok}",
        )

    # --- Poly1305 RFC vector ---
    pv = vectors["poly1305_rfc_vector"]
    key = bytes.fromhex(pv["inputs"]["key_hex"])
    msg = bytes.fromhex(pv["inputs"]["msg_hex"])
    expected = pv["expected_tag_hex"]
    tag = poly1305_mac(key, msg)
    check(
        f"poly1305: {pv['label']}",
        tag.hex() == expected,
        f"got {tag.hex()}, expected {expected}",
    )

    print()
    print("=" * 60)
    total = (
        len(vectors["nfet_block_vectors"])
        + len(vectors["key_schedule_vectors"])
        + len(vectors["bry_core_vectors"])
        + len(vectors["aead_vectors"])
        + 1
    )
    if FAILURES:
        print(f"FAIL: {len(FAILURES)} / {total} vectors failed")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"PASS: all {total} test vectors verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
