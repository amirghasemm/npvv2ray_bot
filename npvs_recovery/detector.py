"""Conservative NPVS envelope detection (no speculative NPF scanning)."""
from __future__ import annotations

from dataclasses import dataclass

from npvs_crypto import unwrap_npvs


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
