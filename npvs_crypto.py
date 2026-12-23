"""Encrypted (binary) NPVS support: Gen-1 (v0/v1) and Gen-2 (v5) envelopes.

Decryption routines follow the public NPVS container format as implemented in
the MIT-licensed reference https://github.com/TheLouisMahdi/npvt-terminal-converter
and https://github.com/aminbaghaeidev/NPVT-NPVS-Decrypter (algorithm-level
reference; this file is an independent implementation for this bot).

Used by bot.py when the uploaded .npvs file is a binary/encrypted envelope
instead of plain text. The decrypted plaintext is then fed to npv_core.js,
which already handles JSON / URI / sentinel profiles.
"""

import base64
import binascii
import hashlib
import json
import os
import struct
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SHIFT_ORDER = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]
NPV_SENTINEL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-"

DATA_DIR = Path(__file__).with_name("npvs_data")
# Keep a hard ceiling even when an environment variable is misconfigured.
# Operators may lower this value for a stricter CPU budget, but cannot raise it
# above the conservative 10M-iteration ceiling on the free 0.1-CPU service.
_CONFIGURED_KDF_LIMIT = int(os.environ.get("NPVS_MAX_KDF_ITERS", "10000000"))
if _CONFIGURED_KDF_LIMIT < 1:
    raise RuntimeError("NPVS_MAX_KDF_ITERS must be a positive integer.")
MAX_PBKDF2_ITERATIONS = min(_CONFIGURED_KDF_LIMIT, 10_000_000)

_TABLES_CACHE: Optional[Dict[str, List[int]]] = None
_TBOXES_V1_CACHE: Optional[List[int]] = None


# ------------------------------ tables --------------------------------
def load_tables() -> Dict[str, List[int]]:
    """Load lookup tables once; repeated jobs reuse the same bounded cache."""
    global _TABLES_CACHE
    if _TABLES_CACHE is None:
        with open(DATA_DIR / "npv_tables.json", "r", encoding="utf-8") as f:
            raw = json.load(f)
        _TABLES_CACHE = {
            k: list(v["data"])
            for k, v in raw.items()
            if isinstance(v, dict) and "data" in v
        }
    return _TABLES_CACHE


def load_tboxes_last_v1() -> Optional[List[int]]:
    global _TBOXES_V1_CACHE
    if _TBOXES_V1_CACHE is None:
        p = DATA_DIR / "tboxes_last_v1.bin"
        if p.exists():
            with open(p, "rb") as f:
                _TBOXES_V1_CACHE = list(f.read())
    return _TBOXES_V1_CACHE


_GEN2_CACHE: Optional[bytes] = None


def load_gen2_tables() -> bytes:
    global _GEN2_CACHE
    if _GEN2_CACHE is not None:
        return _GEN2_CACHE
    with open(DATA_DIR / "gen2_tables.bin.z", "rb") as f:
        data = zlib.decompress(f.read())
    expected = 13 * 57344 + 4096
    if len(data) != expected:
        raise ValueError(f"gen2 tables size mismatch: {len(data)} != {expected}")
    _GEN2_CACHE = data
    return data


# ------------------------------ sentinels ------------------------------
def decode_sentinel_token(tok: str) -> Optional[str]:
    for pad in ("", "=", "==", "==="):
        t = tok + pad
        for alt in (None, "-_"):
            try:
                b = base64.b64decode(t, altchars=alt)
                return b.decode("utf-8", errors="replace")
            except Exception:
                pass
    return None


def decode_sentinels(s: str) -> str:
    if not isinstance(s, str):
        return s
    prefix = "npvs1:"
    out = []
    while prefix in s:
        before, s = s.split(prefix, 1)
        out.append(before)
        j = 0
        while j < len(s) and s[j] in NPV_SENTINEL_ALPHABET:
            j += 1
        tok = s[:j]
        s = s[j:]
        dec = decode_sentinel_token(tok)
        out.append(dec if dec is not None else prefix + tok)
    out.append(s)
    return "".join(out)


def walk_decode_sentinels(v: Any) -> Any:
    if isinstance(v, str):
        return decode_sentinels(v)
    if isinstance(v, dict):
        return {k: walk_decode_sentinels(val) for k, val in v.items()}
    if isinstance(v, list):
        return [walk_decode_sentinels(val) for val in v]
    return v


def b64url_decode(s: str) -> bytes:
    s = s.strip()
    rem = len(s) % 4
    if rem:
        s += "=" * (4 - rem)
    try:
        return base64.urlsafe_b64decode(s)
    except Exception:
        return base64.b64decode(s)


class NpvPasswordRequired(Exception):
    """NPVS file is passphrase-protected and no password was supplied."""


class NpvInvalidPassword(ValueError):
    """A supplied passphrase did not authenticate the NPVS key envelope."""


def _pbkdf2(password: str, salt: bytes, iterations: int) -> bytes:
    """Bound attacker-controlled KDF work before handing it to OpenSSL."""
    if not isinstance(iterations, int) or isinstance(iterations, bool):
        raise ValueError("تعداد تکرارهای KDF نامعتبر است.")
    if iterations < 1 or iterations > MAX_PBKDF2_ITERATIONS:
        raise ValueError(
            f"تعداد تکرارهای KDF خارج از محدودهٔ مجاز است (حداکثر {MAX_PBKDF2_ITERATIONS:,})."
        )
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, 32)


# ------------------------------ white-box AES ------------------------------
class WhiteBoxAesCtr:
    def __init__(self, tables: Dict[str, List[int]]):
        self.TY = tables["tyBoxes"]
        self.MBL = tables["mbl"]
        self.XT = tables["xorTable"]
        self.TBL = tables["tboxesLast"]

    def _core(self, block: List[int]) -> List[int]:
        buf = [block[self.SHIFT_ORDER[i]] for i in range(16)] if False else None
        buf = list(block)
        buf = [buf[self.SHIFT_ORDER[i]] for i in range(16)]

        for col in range(4):
            c0 = col * 4
            iC = self.TY[c0 * 256 + buf[c0]]
            iC2 = self.TY[(c0 + 1) * 256 + buf[c0 + 1]]
            iC3 = self.TY[(c0 + 2) * 256 + buf[c0 + 2]]
            iC4 = self.TY[(c0 + 3) * 256 + buf[c0 + 3]]

            for j in range(4):
                slot = col * 24 + j * 6
                hi = 28 - j * 8
                lo = 24 - j * 8

                b10 = self.XT[(slot * 16 + ((iC >> hi) & 15)) * 16 + ((iC2 >> hi) & 15)]
                b11 = self.XT[(slot * 16 + ((iC3 >> hi) & 15)) * 16 + ((iC4 >> hi) & 15)]
                m1 = self.XT[(slot + 2) * 256 + ((iC >> lo) & 15) * 16 + ((iC2 >> lo) & 15)]
                m2 = self.XT[(slot + 3) * 256 + ((iC3 >> lo) & 15) * 16 + ((iC4 >> lo) & 15)]
                lo_v = self.XT[(slot + 5) * 256 + m1 * 16 + m2]
                hi_v = self.XT[(slot + 4) * 256 + b10 * 16 + b11]
                buf[c0 + j] = lo_v | (hi_v << 4)

            iC5 = self.MBL[c0 * 256 + buf[c0]]
            iC6 = self.MBL[(c0 + 1) * 256 + buf[c0 + 1]]
            iC7 = self.MBL[(c0 + 2) * 256 + buf[c0 + 2]]
            iC8 = self.MBL[(c0 + 3) * 256 + buf[c0 + 3]]

            for j in range(4):
                slot = col * 24 + j * 6
                hi = 28 - j * 8
                lo = 24 - j * 8

                a1 = self.XT[(slot * 16 + ((iC5 >> hi) & 15)) * 16 + ((iC6 >> hi) & 15)]
                a2 = self.XT[(slot * 16 + ((iC7 >> hi) & 15)) * 16 + ((iC8 >> hi) & 15)]
                hi_v = self.XT[(slot + 4) * 256 + a1 * 16 + a2]
                b1 = self.XT[(slot + 2) * 256 + ((iC5 >> lo) & 15) * 16 + ((iC6 >> lo) & 15)]
                b2 = self.XT[(slot + 3) * 256 + ((iC7 >> lo) & 15) * 16 + ((iC8 >> lo) & 15)]
                lo_v = self.XT[(slot + 5) * 256 + b1 * 16 + b2]
                buf[c0 + j] = (hi_v << 4) | lo_v

        buf = [buf[self.SHIFT_ORDER[i]] for i in range(16)]
        return [self.TBL[i * 256 + buf[i]] for i in range(16)]

    SHIFT_ORDER = SHIFT_ORDER

    def _ctr(self, nonce: List[int], data: bytes) -> bytes:
        counter = list(nonce)
        out = bytearray(len(data))
        for off in range(0, len(data), 16):
            ks = self._core(counter)
            for i in range(15, -1, -1):
                counter[i] = (counter[i] + 1) & 0xFF
                if counter[i]:
                    break
            block = data[off : off + 16]
            for i, b in enumerate(block):
                out[off + i] = b ^ ks[i]
        return bytes(out)

    def custodian_kdks(self, salt: bytes) -> List[bytes]:
        """Gen-1 AppKey: derive KDK candidates from the white-box AES stream."""
        material = bytearray(32)
        material[:16] = salt[:16]
        prefix = b"npvtunnel/appkey/v1 "
        kdks = []
        # Current and legacy table generations are both valid AppKey routes.
        # Try the active table first, then the legacy v1 table if present.
        variants = [self.TBL]
        v1 = load_tboxes_last_v1()
        if v1 and v1 is not self.TBL:
            variants.append(v1)
        prev = self.TBL
        for tlast in variants:
            self.TBL = tlast
            try:
                stream = self._ctr(list(material[:16]), bytes(material[16:]))
                kdks.append(hashlib.sha256(prefix + stream).digest())
            finally:
                self.TBL = prev
        return kdks


# ------------------------------ Gen-2 helpers ------------------------------
def _gen2_a16(salt: bytes, tables: bytes) -> bytes:
    state = list(salt)
    for b in range(13):
        block = tables[b * 57344 : (b + 1) * 57344]
        state = [state[SHIFT_ORDER[i]] for i in range(16)]
        for j in range(4):
            _gen2_group(state, block, j)
    page = tables[13 * 57344 :]
    return bytes(page[0x100 * i + state[SHIFT_ORDER[i]]] for i in range(16))


def _be32(b: bytes, off: int) -> int:
    return (b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3]


def _gen2_group(state: List[int], block: bytes, j: int) -> None:
    s = state[4 * j : 4 * j + 4]
    base1 = 0x6000 + 0x1000 * j
    args1 = [
        _be32(block, base1 + 4 * s[0]),
        _be32(block, base1 + 0x400 + 4 * s[1]),
        _be32(block, base1 + 0x800 + 4 * s[2]),
        _be32(block, base1 + 0xC00 + 4 * s[3]),
    ]
    w1 = _gen2_sub7dc0(block, j, *args1)
    state[4 * j : 4 * j + 4] = w1

    base2 = 0xA000 + 0x1000 * j
    args2 = [
        _be32(block, base2 + 4 * w1[0]),
        _be32(block, base2 + 0x400 + 4 * w1[1]),
        _be32(block, base2 + 0x800 + 4 * w1[2]),
        _be32(block, base2 + 0xC00 + 4 * w1[3]),
    ]
    w2 = _gen2_sub7dc0(block, j, *args2)
    state[4 * j : 4 * j + 4] = w2


def _gen2_sub7dc0(block: bytes, i: int, x3: int, x4: int, x5: int, x6: int) -> List[int]:
    m32 = lambda v: v & 0xFFFFFFFF
    at = lambda addr: block[addr]

    x2 = i
    x3, x4, x5, x6 = m32(x3), m32(x4), m32(x5), m32(x6)

    x8 = m32(x2 + m32(x2 << 1))
    x12 = m32(x3 >> 0x14)
    x11 = m32(x3 >> 0x18)
    x13 = (x4 >> 0x18) & 0xF
    x14 = m32(x5 >> 0x18)
    x10 = x6
    x9 = m32(x8 << 3)
    x8 = x4
    x12 &= 0xF0
    x12 += x13
    x13 = m32(x5 >> 0x14)
    x16 = x8 >> 0x1C
    x9 &= 0xFFFFFFFF
    x11 &= 0xF0
    x14 &= 0xF0
    x15 = m32(x6 >> 0x18) & 0xF
    x13 &= 0xF0
    x17 = m32(x3 >> 0x10)
    x9 <<= 8
    x8 &= 0xF
    x13 += x15
    x17 &= 0xF0
    x11 = x9 + x11
    x14 = x9 + x14
    x12 = x9 + x12
    x16 = at(x11 + x16)
    x14 += x10 >> 28
    x12 = at(x12 + 0x200)
    x13 = x9 + x13
    x0 = m32(x6 >> 0x14) & 0xF
    x14 = at(x14 + 0x100)
    x15 = x9 + (x16 << 4)
    x13 = at(x13 + 0x300)
    x12 = x9 + (x12 << 4)
    x16 = m32(x4 >> 0x14) & 0xF
    x10 &= 0xF
    x14 = x15 + x14
    x15 = m32(x5 >> 0x10)
    x12 += x13
    x13 = m32(x3 >> 0xC)
    x14 = at(x14 + 0x400)
    x12 = at(x12 + 0x500)
    x15 &= 0xF0
    x16 = x17 + x16
    x15 += x0
    x0 = m32(x4 >> 0x10) & 0xF
    x17 = m32(x5 >> 0xC)
    x12 |= x14 << 4
    x13 &= 0xF0
    x14 = m32(x6 >> 0x10) & 0xF
    x13 += x0
    x17 &= 0xF0
    x16 = x9 + x16
    out0 = x12 & 0xFF
    x13 = x9 + x13
    x12 = x17 + x14
    x14 = at(x16 + 0x600)
    x13 = at(x13 + 0x800)
    x15 = x9 + x15
    x12 = x9 + x12
    x15 = at(x15 + 0x700)
    x16 = m32(x5 >> 8)
    x12 = at(x12 + 0x900)
    x14 = x9 + (x14 << 4)
    x13 = x9 + (x13 << 4)
    x0 = m32(x6 >> 0xC) & 0xF
    x17 = m32(x3 >> 8)
    x14 += x15
    x12 = x13 + x12
    x13 = x16 & 0xF0
    x14 = at(x14 + 0xA00)
    x12 = at(x12 + 0xB00)
    x15 = m32(x3 >> 4)
    x13 += x0
    x0 = m32(x4 >> 8) & 0xF
    x16 = m32(x4 >> 0xC) & 0xF
    x12 |= x14 << 4
    x14 = x15 & 0xF0
    x17 &= 0xF0
    x14 += x0
    x15 = x9 + 0xC00
    x0 = m32(x5 >> 4)
    x17 = x15 + x17
    out1 = x12 & 0xFF
    x12 = m32(x6 >> 8) & 0xF
    x16 = at(x17 + x16)
    x14 = x9 + x14
    x17 = x0 & 0xF0
    x14 = at(x14 + 0xE00)
    x12 = x17 + x12
    x13 = x15 + x13
    x12 = x9 + x12
    x13 = at(x13 + 0x100)
    x15 = x9 + (x16 << 4)
    x12 = at(x12 + 0xF00)
    x14 = x9 + (x14 << 4)
    x16 = 0x1000
    x13 = x15 + x13
    x17 = m32(x6 >> 4) & 0xF
    x0 = x5 & 0xF0
    x12 = x14 + x12
    x14 = 0x1100
    x13 = at(x13 + x16)
    x12 = at(x12 + x14)
    x14 = 0x1200
    x15 = m32(x4 >> 4) & 0xF
    x16 = x3 & 0xF0
    x17 = x0 + x17
    x14 = x9 + x14
    x12 |= x13 << 4
    x13 = (x3 & 0xF) << 4
    x16 = x14 + x16
    out2 = x12 & 0xFF
    x8 = x13 + x8
    x12 = x14 + x17
    x14 = (x5 & 0xF) << 4
    x13 = at(x16 + x15)
    x8 = x9 + x8
    x15 = 0x1400
    x12 = at(x12 + 0x100)
    x8 = at(x8 + x15)
    x10 = x14 + x10
    x14 = 0x1500
    x10 = x9 + x10
    x13 = x9 + (x13 << 4)
    x10 = at(x10 + x14)
    x8 = x9 + (x8 << 4)
    x9 = x13 + x12
    x12 = 0x1600
    x8 += x10
    x10 = 0x1700
    x9 = at(x9 + x12)
    x8 = at(x8 + x10)
    x8 |= x9 << 4
    out3 = x8 & 0xFF
    return [out0, out1, out2, out3]


# ------------------------------ main entry ------------------------------
class NpvsDecrypter:
    def __init__(self) -> None:
        # White-box tables are loaded lazily: passphrase-only v1 and Gen-2
        # password files do not need the Gen-1 lookup arrays.
        self.wb_aes: Optional[WhiteBoxAesCtr] = None

    def _whitebox(self) -> WhiteBoxAesCtr:
        if self.wb_aes is None:
            self.wb_aes = WhiteBoxAesCtr(load_tables())
        return self.wb_aes

    def decrypt(self, data: bytes, password: str = "") -> Dict[str, Any]:
        """Decrypt a binary NPVS envelope.

        Returns {"plaintext": str, "creator_message": str} — the plaintext is
        JSON / links / profiles text meant for npv_core.js.
        """
        if len(data) < 9 or data[:4] != b"NPVS":
            raise ValueError("فایل با پاکت باینری NPVS همخوانی ندارد.")
        version = data[4]
        if version in (0, 1):
            return self._decrypt_v1(data, password)
        if version == 5:
            return self._decrypt_gen2(data, password)
        raise ValueError(f"نسخه پشتیبانی‌نشده NPVS: {version}")

    # ---------- Gen-1 ----------
    def _decrypt_v1(self, data: bytes, password: str = "") -> Dict[str, Any]:
        hdr_len = struct.unpack(">I", data[5:9])[0]
        if 9 + hdr_len > len(data):
            raise ValueError("طول هدر نامعتبر است.")
        hdr_raw = data[9 : 9 + hdr_len]
        hdr = json.loads(hdr_raw.decode("utf-8"))
        if not isinstance(hdr, dict):
            raise ValueError("ساختار هدر NPVS نامعتبر است.")

        off = 9 + hdr_len
        if off + 16 > len(data):
            raise ValueError("بخش بدنه ناقص است.")
        nonce = data[off : off + 12]
        body_len = struct.unpack(">I", data[off + 12 : off + 16])[0]
        off += 16
        if body_len < 16 or off + body_len > len(data):
            raise ValueError("طول بدنه نامعتبر است.")
        body = data[off : off + body_len]

        policy = hdr.get("policy", {}) or {}
        creator_message = "\n".join(
            m.strip().replace("\r\n", "\n")
            for m in (policy.get("displayMessage"), policy.get("customServerMessage"))
            if m and m.strip()
        )

        dek = None
        app_key = hdr.get("appKey")
        passphrase_wrap = hdr.get("passphrase")
        if app_key:
            if not isinstance(app_key, dict):
                raise ValueError("ساختار AppKey در هدر NPVS نامعتبر است.")
            salt = b64url_decode(app_key["salt"])
            wrap = b64url_decode(app_key["wrap"])
            for kdk in self._whitebox().custodian_kdks(salt):
                try:
                    dek = ChaCha20Poly1305(kdk).decrypt(wrap[:12], wrap[12:], salt)
                    break
                except Exception:
                    continue
        if dek is None and passphrase_wrap:
            if not isinstance(passphrase_wrap, dict):
                raise ValueError("ساختار رمز عبور در هدر NPVS نامعتبر است.")
            if not password:
                hint = f"\nپیام سازنده: {creator_message}" if creator_message else ""
                raise NpvPasswordRequired("این فایل NPVS با رمز عبور قفل شده است." + hint)
            salt = b64url_decode(passphrase_wrap["salt"])
            wrap = b64url_decode(passphrase_wrap["wrap"])
            iters = passphrase_wrap.get("iters", 600000)
            derived = _pbkdf2(password, salt, iters)
            try:
                dek = ChaCha20Poly1305(derived).decrypt(wrap[:12], wrap[12:], salt)
            except Exception as exc:
                raise NpvInvalidPassword("رمز عبور وارد شده نادرست است.") from exc

        if dek is None:
            if passphrase_wrap:
                raise NpvPasswordRequired("برای این فایل NPVS رمز عبور لازم است.")
            raise ValueError("کلید AppKey سازگار پیدا نشد و این فایل مسیر passphrase ندارد.")

        try:
            pt = ChaCha20Poly1305(dek).decrypt(nonce, body, hdr_raw)
        except Exception as exc:
            raise ValueError(f"خطا در بازگشایی بدنه پیام ChaCha20: {exc}")

        plaintext = decode_sentinels(pt.decode("utf-8", errors="replace"))
        return {"plaintext": plaintext, "creator_message": creator_message}

    # ---------- Gen-2 ----------
    def _decrypt_gen2(self, data: bytes, password: str = "") -> Dict[str, Any]:
        hdr_len = struct.unpack(">I", data[5:9])[0]
        if 9 + hdr_len > len(data):
            raise ValueError("طول هدر Gen2 نامعتبر است.")
        h = data[9 : 9 + hdr_len]
        if len(h) < 53:
            raise ValueError("هدر Gen2 ناقص است.")
        if h[0] != 1:
            raise ValueError(f"نسخه فشرده هدر Gen2 پشتیبانی نمی‌شود: {h[0]}")

        config_id = h[1:17]
        method = h[50]
        recipients = struct.unpack(">H", h[51:53])[0]
        off = 53 + recipients * (32 + 0x5D)
        if off > len(h):
            raise ValueError("فهرست گیرندگان در هدر Gen2 ناقص است.")

        if method == 2:  # AppKey
            if off + 78 > len(h):
                raise ValueError("بخش AppKey در هدر ناقص است.")
            salt = h[off + 2 : off + 18]
            wrap = h[off + 18 : off + 78]
            off += 78
        elif method == 1:  # Passphrase
            if off + 80 > len(h):
                raise ValueError("بخش Passphrase در هدر ناقص است.")
            iters = struct.unpack(">I", h[off : off + 4])[0]
            salt = h[off + 4 : off + 20]
            wrap = h[off + 20 : off + 80]
            off += 80
        else:
            raise ValueError("روش بازگشایی این فایل نیازمند کلید خصوصی گیرنده است.")

        if off + 4 > len(h):
            raise ValueError("طول فرادادهٔ هدر Gen2 وجود ندارد.")
        meta_len = struct.unpack(">I", h[off : off + 4])[0]
        if off + 4 + meta_len > len(h):
            raise ValueError("فرادادهٔ هدر Gen2 ناقص است.")
        meta_blob = h[off + 4 : off + 4 + meta_len]
        prefix = h[:off]

        nonce_off = 9 + hdr_len
        if nonce_off + 16 > len(data):
            raise ValueError("بخش nonce یا طول بدنهٔ Gen2 ناقص است.")
        nonce = data[nonce_off : nonce_off + 12]
        body_len = struct.unpack(">I", data[nonce_off + 12 : nonce_off + 16])[0]
        if nonce_off + 16 + body_len > len(data):
            raise ValueError("طول بدنهٔ Gen2 از اندازهٔ فایل بیشتر است.")
        body = data[nonce_off + 16 : nonce_off + 16 + body_len]

        creator_message = ""
        metadata: Dict[str, Any] = {}
        dek = None
        if method == 2:
            a16 = _gen2_a16(salt, load_gen2_tables())
            kdk = hashlib.sha256(b"npvtunnel/appkey/v2 " + a16 + config_id).digest()
        else:
            if not password:
                raise NpvPasswordRequired("این فایل NPVS با رمز عبور قفل شده است.")
            kdk = _pbkdf2(password, salt, iters)

        try:
            dek = ChaCha20Poly1305(kdk).decrypt(wrap[:12], wrap[12:], salt)
        except Exception as exc:
            if method == 1:
                raise NpvInvalidPassword("رمز عبور فایل NPVS نادرست است.") from exc
            raise ValueError("بازگشایی کلید AppKey ناموفق بود.") from exc

        try:
            meta_key = HKDF(
                algorithm=hashes.SHA256(), length=32, salt=nonce, info=b"NPVS-v5/metadata"
            ).derive(dek)
            meta_bytes = ChaCha20Poly1305(meta_key).decrypt(nonce, meta_blob, prefix)
            metadata = json.loads(meta_bytes.decode("utf-8"))
            policy = metadata.get("policy", {}) or {}
            creator_message = "\n".join(
                m.strip().replace("\r\n", "\n")
                for m in (policy.get("displayMessage"), policy.get("customServerMessage"))
                if m and m.strip()
            )
        except Exception:
            pass

        if len(body) < 38 or body[:4] != b"NPF\x01":
            raise ValueError("فرمت بدنه NPF نامعتبر است.")
        content_id = body[4:36]
        count = struct.unpack(">H", body[36:38])[0]
        b_off = 38
        fields: Dict[int, bytes] = {}
        for _ in range(count):
            if b_off + 6 > len(body):
                break
            seq, _flags, blob_len = struct.unpack(">HHH", body[b_off : b_off + 6])
            end = b_off + 6 + blob_len
            if end > len(body):
                raise ValueError("رکورد فیلد در بدنهٔ Gen2 ناقص است.")
            blob = body[b_off + 6 : end]
            b_off = end
            field_key = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=content_id,
                info=b"NPV-fields-v1/field/" + struct.pack(">H", seq),
            ).derive(dek)
            pt_len = len(blob) - 16
            if pt_len < 0:
                continue
            aad = (
                b"NPV-fields-v1/record/"
                + content_id
                + struct.pack(">H", seq)
                + struct.pack(">I", pt_len)
            )
            try:
                fields[seq] = ChaCha20Poly1305(field_key).decrypt(bytes(12), blob, aad)
            except Exception:
                continue

        sentinel_table = fields.get(0xFFFF)
        if sentinel_table is not None:
            spec = json.loads(sentinel_table.decode("utf-8"))
            configs = self._gen2_substitute(spec.get("configs", []), fields)
            plaintext = json.dumps({"configs": configs}, ensure_ascii=False)
        else:
            parts = []
            for seq in sorted(fields.keys()):
                txt = fields[seq].decode("utf-8", errors="replace").strip()
                if txt:
                    parts.append(txt)
            plaintext = "\n".join(parts)
        return {"plaintext": plaintext, "creator_message": creator_message}

    @staticmethod
    def _gen2_substitute(v: Any, fields: Dict[int, bytes]) -> Any:
        if isinstance(v, int):
            raw = fields.get(v, b"")
            s = raw.decode("utf-8", errors="replace").strip()
            if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
                try:
                    s = json.loads(s)
                except Exception:
                    s = s[1:-1]
            return decode_sentinels(s)
        if isinstance(v, dict):
            return {k: NpvsDecrypter._gen2_substitute(val, fields) for k, val in v.items()}
        if isinstance(v, list):
            return [NpvsDecrypter._gen2_substitute(val, fields) for val in v]
        return v


def looks_like_binary_npvs(data: bytes) -> bool:
    """Detect only a real NPVS binary envelope or its base64 wrapper."""
    raw = unwrap_npvs(data)
    return len(raw) >= 5 and raw[:4] == b"NPVS" and raw[4] != 0x20


def unwrap_npvs(data: bytes) -> bytes:
    """Decode standard or URL-safe Base64 wrappers around binary NPVS data."""
    try:
        encoded = "".join(data.decode("ascii").split())
    except UnicodeDecodeError:
        return data

    padding = "=" * ((-len(encoded)) % 4)
    for altchars in (None, b"-_"):
        try:
            decoded = base64.b64decode(encoded + padding, altchars=altchars, validate=True)
        except (ValueError, binascii.Error):
            continue
        if decoded.startswith(b"NPVS"):
            return decoded
    return data
