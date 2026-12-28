import base64
import hashlib
import json
import struct
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from npvbot.npvs import crypto as npvs_crypto
from npvbot.npvs.crypto import NpvInvalidPassword, NpvPasswordRequired
from npvbot.npvs import decrypt_npvs_bytes, detect_format, inspect_npvs_bytes


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def make_v1_passphrase_file(password: str = "test-pass", iterations: int = 5_000) -> bytes:
    """Build a small authenticated NPVS v1 test envelope using real AEAD."""
    salt = b"S" * 16
    dek = b"D" * 32
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations, 32)
    wrap_nonce = b"W" * 12
    wrapped_dek = wrap_nonce + ChaCha20Poly1305(key).encrypt(wrap_nonce, dek, salt)
    header = {
        "passphrase": {
            "salt": _b64url(salt),
            "wrap": _b64url(wrapped_dek),
            "iters": iterations,
        },
        "policy": {"displayMessage": "test"},
    }
    header_raw = json.dumps(header, separators=(",", ":")).encode("utf-8")
    body_nonce = b"N" * 12
    plaintext = b'{"configs":[]}'
    body = ChaCha20Poly1305(dek).encrypt(body_nonce, plaintext, header_raw)
    return (
        b"NPVS"
        + bytes([1])
        + struct.pack(">I", len(header_raw))
        + header_raw
        + body_nonce
        + struct.pack(">I", len(body))
        + body
    )


def make_v5_passphrase_file(password: str = "test-pass") -> bytes:
    """Build a small NPVS v5 passphrase envelope with an empty NPF record set."""
    salt = b"S" * 16
    iterations = 5_000
    dek = b"D" * 32
    kdk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations, 32)
    wrap_nonce = b"W" * 12
    wrapped_dek = wrap_nonce + ChaCha20Poly1305(kdk).encrypt(wrap_nonce, dek, salt)

    base = bytearray(53)
    base[0] = 1
    base[1:17] = b"C" * 16
    base[50] = 1  # passphrase method
    base[51:53] = b"\x00\x00"  # no recipient entries
    prefix = bytes(base) + struct.pack(">I", iterations) + salt + wrapped_dek

    nonce = b"N" * 12
    meta_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=nonce,
        info=b"NPVS-v5/metadata",
    ).derive(dek)
    metadata = json.dumps({"policy": {"displayMessage": "v5 test"}}).encode()
    meta_blob = ChaCha20Poly1305(meta_key).encrypt(nonce, metadata, prefix)
    header = prefix + struct.pack(">I", len(meta_blob)) + meta_blob

    body = b"NPF\x01" + b"I" * 32 + b"\x00\x00"
    return (
        b"NPVS" + bytes([5]) + struct.pack(">I", len(header)) + header
        + nonce + struct.pack(">I", len(body)) + body
    )


def make_v1_appkey_file(table_index: int = 0) -> bytes:
    """Build a Gen-1 AppKey envelope for either packaged white-box table set."""
    salt = b"A" * 16
    decrypter = npvs_crypto.NpvsDecrypter()
    candidates = decrypter._whitebox().custodian_kdks(salt)
    kdk = candidates[table_index]
    dek = b"D" * 32
    wrap_nonce = b"W" * 12
    wrapped_dek = wrap_nonce + ChaCha20Poly1305(kdk).encrypt(wrap_nonce, dek, salt)
    header = {
        "appKey": {"salt": _b64url(salt), "wrap": _b64url(wrapped_dek)},
        "policy": {"displayMessage": "appkey test"},
    }
    header_raw = json.dumps(header, separators=(",", ":")).encode("utf-8")
    nonce = b"N" * 12
    plaintext = b'{"configs":[]}'
    body = ChaCha20Poly1305(dek).encrypt(nonce, plaintext, header_raw)
    return (
        b"NPVS" + bytes([1]) + struct.pack(">I", len(header_raw)) + header_raw
        + nonce + struct.pack(">I", len(body)) + body
    )


def make_v5_appkey_file() -> bytes:
    """Build a compact Gen-2 AppKey envelope without external fixtures."""
    salt = b"A" * 16
    config_id = b"C" * 16
    dek = b"D" * 32
    a16 = npvs_crypto._gen2_a16(salt, npvs_crypto.load_gen2_tables())
    kdk = hashlib.sha256(b"npvtunnel/appkey/v2 " + a16 + config_id).digest()
    wrap_nonce = b"W" * 12
    wrapped_dek = wrap_nonce + ChaCha20Poly1305(kdk).encrypt(wrap_nonce, dek, salt)

    base = bytearray(53)
    base[0] = 1
    base[1:17] = config_id
    base[50] = 2  # AppKey method
    base[51:53] = b"\x00\x00"  # no recipient entries
    prefix = bytes(base) + b"\x00\x00" + salt + wrapped_dek

    nonce = b"N" * 12
    meta_key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=nonce, info=b"NPVS-v5/metadata"
    ).derive(dek)
    metadata = json.dumps({"policy": {"displayMessage": "v5 appkey test"}}).encode()
    meta_blob = ChaCha20Poly1305(meta_key).encrypt(nonce, metadata, prefix)
    header = prefix + struct.pack(">I", len(meta_blob)) + meta_blob

    body = b"NPF\x01" + b"I" * 32 + b"\x00\x00"
    return (
        b"NPVS" + bytes([5]) + struct.pack(">I", len(header)) + header
        + nonce + struct.pack(">I", len(body)) + body
    )


class DetectorTests(unittest.TestCase):
    def test_supported_versions(self):
        for version in (0, 1, 5):
            info = detect_format(b"NPVS" + bytes([version]) + b"\x00\x00\x00\x00")
            self.assertTrue(info.supported_by_engine)
            self.assertEqual(info.version, version)

    def test_unsupported_version_is_explicit(self):
        info = inspect_npvs_bytes(b"NPVS" + bytes([4]) + b"\x00\x00\x00\x00")
        self.assertFalse(info.supported_by_engine)
        self.assertIn("4", info.label)
        self.assertIn("0، 1 و 5", info.reason)

    def test_base64_wrapped_envelope(self):
        raw = b"NPVS" + bytes([5]) + bytes(range(256))
        for wrapped in (base64.b64encode(raw), base64.urlsafe_b64encode(raw).rstrip(b"=")):
            info = detect_format(wrapped)
            self.assertTrue(info.supported_by_engine)
            self.assertTrue(info.is_base64_wrapped)

    def test_non_binary_does_not_false_positive(self):
        info = detect_format(b"some text that contains NPF marker")
        self.assertEqual(info.kind, "unknown")


class DecryptionTests(unittest.TestCase):
    def setUp(self):
        # Reset the service singleton so the test is isolated.
        from npvbot import npvs as recovery_service
        recovery_service._DECRYPTER = None
        npvs_crypto._TABLES_CACHE = None
        npvs_crypto._TBOXES_V1_CACHE = None
        npvs_crypto._GEN2_CACHE = None

    def test_passphrase_round_trip(self):
        data = make_v1_passphrase_file()
        result = decrypt_npvs_bytes(data, "test-pass")
        self.assertEqual(result.format.version, 1)
        self.assertEqual(result.plaintext, '{"configs":[]}')
        self.assertEqual(result.creator_message, "test")
        # Passphrase-only files do not need to load large white-box tables.
        self.assertIsNone(npvs_crypto._TABLES_CACHE)

    def test_v0_uses_the_gen1_passphrase_path(self):
        data = bytearray(make_v1_passphrase_file())
        data[4] = 0
        result = decrypt_npvs_bytes(bytes(data), "test-pass")
        self.assertEqual(result.format.version, 0)
        self.assertEqual(result.plaintext, '{"configs":[]}')

    def test_missing_password_has_separate_signal(self):
        with self.assertRaises(NpvPasswordRequired):
            decrypt_npvs_bytes(make_v1_passphrase_file())

    def test_wrong_password_is_distinct(self):
        with self.assertRaises(NpvInvalidPassword):
            decrypt_npvs_bytes(make_v1_passphrase_file(), "wrong")

    def test_kdf_iteration_ceiling_is_enforced(self):
        with self.assertRaisesRegex(ValueError, "حداکثر"):
            decrypt_npvs_bytes(make_v1_passphrase_file(iterations=10_000_001), "test-pass")

    def test_gen2_passphrase_round_trip(self):
        data = make_v5_passphrase_file()
        result = decrypt_npvs_bytes(data, "test-pass")
        self.assertEqual(result.format.version, 5)
        self.assertEqual(result.plaintext, "")
        self.assertEqual(result.creator_message, "v5 test")

    def test_gen1_appkey_table_candidates(self):
        for table_index in (0, 1):
            with self.subTest(table_index=table_index):
                result = decrypt_npvs_bytes(make_v1_appkey_file(table_index))
                self.assertEqual(result.format.version, 1)
                self.assertEqual(result.plaintext, '{"configs":[]}')
                self.assertEqual(result.creator_message, "appkey test")

    def test_gen2_appkey_round_trip(self):
        result = decrypt_npvs_bytes(make_v5_appkey_file())
        self.assertEqual(result.format.version, 5)
        self.assertEqual(result.plaintext, "")
        self.assertEqual(result.creator_message, "v5 appkey test")


if __name__ == "__main__":
    unittest.main()
