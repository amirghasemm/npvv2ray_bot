"""NPV / NPVS / text conversion through npv_core.js."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from . import npvs

NODE_SCRIPT = Path(__file__).with_name("npv_core.js")
NODE_TIMEOUT = 45
NODE_HEAP_MB = 96


class _NpvsBinary(Exception):
    pass


def _run_node(data: bytes) -> dict:
    try:
        result = subprocess.run(
            ["node", f"--max-old-space-size={NODE_HEAP_MB}", str(NODE_SCRIPT)],
            input=data, capture_output=True, timeout=NODE_TIMEOUT,
            # The converter needs no secrets: do not hand it BOT_TOKEN.
            env={k: os.environ[k] for k in ("PATH", "SYSTEMROOT") if k in os.environ},
        )
    except subprocess.TimeoutExpired:
        raise ValueError("تبدیل در مهلت ۴۵ ثانیه کامل نشد.") from None
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", errors="replace").strip()
        if message == "NPVS_BINARY":
            raise _NpvsBinary()
        raise ValueError(message[:700] or "فرمت ورودی قابل تبدیل نیست.")
    try:
        payload = json.loads(result.stdout)
    except ValueError:
        raise ValueError("پاسخ مبدل معتبر نیست.") from None
    if not isinstance(payload, dict):
        raise ValueError("ساختار خروجی مبدل معتبر نیست.")
    return payload


def convert(data: bytes, password: str = "") -> tuple[dict, str]:
    """Return (payload, creator_message). Raises NPVS password errors as-is."""
    if not npvs.looks_like_binary_npvs(data):
        try:
            return _run_node(data), ""
        except _NpvsBinary:
            pass
    recovered = npvs.decrypt_npvs_bytes(data, password=password)
    try:
        payload = _run_node(recovered.plaintext.encode("utf-8"))
    except _NpvsBinary:
        raise ValueError("محتوای باز شدهٔ NPVS با قالب‌های پشتیبانی‌شده همخوانی ندارد.") from None
    return payload, recovered.creator_message
