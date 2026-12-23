"""In-memory NPVS inspection/decryption service for the bot's low-RAM plan."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from npvs_crypto import NpvPasswordRequired, NpvsDecrypter, unwrap_npvs
from .detector import FormatInfo, detect_format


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
    except NpvPasswordRequired:
        raise

    plaintext = result.get("plaintext") if isinstance(result, dict) else None
    if not isinstance(plaintext, str):
        raise ValueError("موتور NPVS خروجی متنی معتبری برنگرداند.")
    creator_message = result.get("creator_message") or ""
    return RecoveryResult(info, plaintext, str(creator_message))
