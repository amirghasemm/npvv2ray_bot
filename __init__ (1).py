"""NPVS inspection and recovery (versions 0, 1, 5; known passphrase or AppKey)."""
from __future__ import annotations

import binascii
import json
import struct
import zlib
from dataclasses import dataclass
from typing import Any

from .crypto import (
    NpvInvalidPassword,
    NpvPasswordRequired,
    NpvsDecrypter,
    looks_like_binary_npvs,
    unwrap_npvs,
)


@dataclass(frozen=True)
class FormatInfo:
    kind: str
    version: int | None
    label: str
    supported_by_engine: bool
    reason: str = ""
    is_base64_wrapped: bool = False


def detect_format(data: bytes) -> FormatInfo:
    if not data:
        return FormatInfo("empty", None, "فایل خالی", False, "فایل داده‌ای ندارد.")

    raw = unwrap_npvs(data)
    wrapped = raw is not data and raw != data

    if raw.startswith(b"NPVO1"):
        return FormatInfo(
            "npvo-open", None, "NPVO1 (خروجی باز)", False,
            "این مسیر فقط پاکت‌های باینری NPVS رمزدار را بازیابی می‌کند.", wrapped,
        )

    if raw.startswith(b"NPVS "):
        return FormatInfo(
            "npvs-text", None, "NPVS متنی", False,
            "این ورودی پاکت باینری رمزدار نیست و باید توسط مبدل متنی بررسی شود.", wrapped,
        )

    if len(raw) < 5 or raw[:4] != b"NPVS":
        return FormatInfo(
            "unknown", None, "فرمت ناشناخته", False,
            "امضای باینری NPVS پیدا نشد.", wrapped,
        )

    version = raw[4]
    if version in (0, 1):
        return FormatInfo("npvs", version, f"NPVS نسل اول (نسخه {version})", True, "", wrapped)
    if version == 5:
        return FormatInfo("npvs", version, "NPVS نسل دوم (نسخه 5)", True, "", wrapped)

    return FormatInfo(
        "npvs-unsupported", version, f"NPVS نسخه {version}", False,
        "نسخه‌های پشتیبانی‌شده فقط 0، 1 و 5 هستند؛ نسخه‌های دیگر و فایل‌های وابسته به گیرنده پشتیبانی نمی‌شوند.",
        wrapped,
    )


# Low-level parser failures that must surface as a clear Persian message
# instead of an unhandled struct/JSON error ("خطای داخلی" in the bot).
_PARSE_ERRORS = (
    struct.error,
    json.JSONDecodeError,
    UnicodeDecodeError,
    binascii.Error,
    zlib.error,
    KeyError,
    IndexError,
    ValueError,
)


@dataclass(frozen=True)
class RecoveryResult:
    format: FormatInfo
    plaintext: str
    creator_message: str


# Lazy singleton: white-box lookup tables are expensive to parse and are reused
# between jobs. The bot serializes conversion jobs, so this instance is safe.
_DECRYPTER: NpvsDecrypter | None = None


def _decrypter() -> NpvsDecrypter:
    global _DECRYPTER
    if _DECRYPTER is None:
        _DECRYPTER = NpvsDecrypter()
    return _DECRYPTER


def inspect_npvs_bytes(data: bytes) -> FormatInfo:
    return detect_format(data)


def decrypt_npvs_bytes(data: bytes, password: str = "") -> RecoveryResult:
    raw = unwrap_npvs(data)
    info = detect_format(data)
    if not info.supported_by_engine:
        suffix = f" {info.reason}" if info.reason else ""
        raise ValueError(f"قابل بازیابی نیست: {info.label}.{suffix}")

    try:
        result: dict[str, Any] = _decrypter().decrypt(raw, password)
    except (NpvPasswordRequired, NpvInvalidPassword):
        # Password flow must reach the bot untouched so it can keep the file
        # pending and let the user retry with /pass.
        raise
    except _PARSE_ERRORS as exc:
        # NpvInvalidPassword subclasses ValueError but is re-raised above, so
        # only genuine structural corruption ends up here.
        raise ValueError(
            f"ساختار فایل NPVS معتبر نیست یا فایل خراب است ({type(exc).__name__}: {exc})."
        ) from exc

    plaintext = result.get("plaintext") if isinstance(result, dict) else None
    if not isinstance(plaintext, str):
        raise ValueError("موتور NPVS خروجی متنی معتبری برنگرداند.")
    creator_message = result.get("creator_message") or ""
    return RecoveryResult(info, plaintext, str(creator_message))
