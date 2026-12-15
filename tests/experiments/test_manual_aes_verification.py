"""Day 11 Comprehensive Manual AES Verification & GCM/CBC Mode Difference Suite.

Verifies:
1. SubBytes/S-box, ShiftRows, MixColumns, AddRoundKey, Key Expansion (11 round keys),
   and 10-round structure where Round 10 omits MixColumns.
2. Exact NIST FIPS-197 test vector match across both manual modules (yusuf_aes.py,
   mehmet_aes.py) and cryptography's AES-128 implementation.
3. Identical output with cryptography when given identical mode/IV/PKCS#7 padding,
   contrasted with AES-128-GCM's 12-byte nonce, unpadded CTR stream, and 16-byte tag.
4. Strict architectural boundary: production networking (src/server, src/shared) never
   imports manual AES experiment modules.
"""

from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from experiments.manual_aes import mehmet_aes, yusuf_aes

NIST_KEY_HEX = "000102030405060708090a0b0c0d0e0f"
NIST_PLAINTEXT_HEX = "00112233445566778899aabbccddeeff"
NIST_CIPHERTEXT_HEX = "69c4e0d86a7b0430d8cdb78070b4c55a"


def test_nist_standard_vector_matches_both_manual_modules_and_cryptography_library() -> None:
    key = bytes.fromhex(NIST_KEY_HEX)
    plaintext = bytes.fromhex(NIST_PLAINTEXT_HEX)
    expected = bytes.fromhex(NIST_CIPHERTEXT_HEX)

    yusuf_ct = yusuf_aes.encrypt_block(plaintext, key)
    mehmet_ct = mehmet_aes.encrypt_block(plaintext, key, 128)

    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    library_ct = encryptor.update(plaintext) + encryptor.finalize()

    assert yusuf_ct == expected
    assert mehmet_ct == expected
    assert library_ct == expected
    assert yusuf_aes.decrypt_block(yusuf_ct, key) == plaintext


def test_ten_round_schedule_omits_mix_columns_on_final_round() -> None:
    key = bytes.fromhex(NIST_KEY_HEX)
    plaintext = bytes.fromhex(NIST_PLAINTEXT_HEX)

    round_keys = yusuf_aes.key_expansion(key)
    assert len(round_keys) == 11  # Round 0 + 10 rounds for AES-128

    # Manually execute rounds 0..9 + final round WITH MixColumns to prove omitting
    # MixColumns in Round 10 is essential for FIPS-197 compliance
    state = yusuf_aes.bytes_to_state(plaintext)
    yusuf_aes.add_round_key(state, round_keys[0])
    for r in range(1, 10):
        yusuf_aes.sub_bytes(state)
        yusuf_aes.shift_rows(state)
        yusuf_aes.mix_columns(state)
        yusuf_aes.add_round_key(state, round_keys[r])

    # Clone state before Round 10
    state_without_final_mix = [list(row) for row in state]
    state_with_wrong_final_mix = [list(row) for row in state]

    # Correct Round 10: SubBytes -> ShiftRows -> AddRoundKey
    yusuf_aes.sub_bytes(state_without_final_mix)
    yusuf_aes.shift_rows(state_without_final_mix)
    yusuf_aes.add_round_key(state_without_final_mix, round_keys[10])

    # Incorrect Round 10: erroneously includes MixColumns
    yusuf_aes.sub_bytes(state_with_wrong_final_mix)
    yusuf_aes.shift_rows(state_with_wrong_final_mix)
    yusuf_aes.mix_columns(state_with_wrong_final_mix)
    yusuf_aes.add_round_key(state_with_wrong_final_mix, round_keys[10])

    correct_bytes = yusuf_aes.state_to_bytes(state_without_final_mix)
    wrong_bytes = yusuf_aes.state_to_bytes(state_with_wrong_final_mix)

    assert correct_bytes.hex() == NIST_CIPHERTEXT_HEX
    assert wrong_bytes.hex() != NIST_CIPHERTEXT_HEX


def test_cbc_pkcs7_matches_library_and_contrasts_with_aes_gcm_nonce_and_tag() -> None:
    key = bytes.fromhex(NIST_KEY_HEX)
    iv_16 = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    nonce_12 = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaab")
    # 21-byte non-block-aligned payload AND 16-byte exact-block payload
    for sample in (b"Kriptoloji Lab Deneyi", bytes.fromhex(NIST_PLAINTEXT_HEX)):
        # 1. Manual AES-128-CBC + PKCS#7 matches cryptography AES-128-CBC + PKCS#7 byte-for-byte
        manual_cbc_ct = yusuf_aes.encrypt_cbc(sample, key, iv_16)

        padder = sym_padding.PKCS7(128).padder()
        padded = padder.update(sample) + padder.finalize()
        cbc_enc = Cipher(algorithms.AES(key), modes.CBC(iv_16)).encryptor()
        lib_cbc_ct = cbc_enc.update(padded) + cbc_enc.finalize()

        assert manual_cbc_ct == lib_cbc_ct
        # PKCS#7 always expands 16-byte block to 32 bytes, or 21-byte payload to 32 bytes
        assert len(manual_cbc_ct) == 32

        # 2. Production AES-128-GCM uses 12B nonce, NO block padding (ciphertext length == len(sample)),
        #    plus 16B GHASH authentication tag
        gcm_ct_and_tag = AESGCM(key).encrypt(nonce_12, sample, b"aad-header")
        assert len(gcm_ct_and_tag) == len(sample) + 16
        assert gcm_ct_and_tag[: len(sample)] != manual_cbc_ct[: len(sample)]


def test_production_network_modules_never_import_manual_aes() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    production_files = [
        repo_root / "src" / "server" / "relay.py",
        repo_root / "src" / "shared" / "crypto" / "aes_gcm.py",
        repo_root / "src" / "clients" / "client-app" / "application" / "client_core.py",
    ]
    for file_path in production_files:
        source_text = file_path.read_text(encoding="utf-8")
        assert "manual_aes" not in source_text
        assert "yusuf_aes" not in source_text
        assert "mehmet_aes" not in source_text
