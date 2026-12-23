"""Low-resource NPVS inspection and recovery adapter for the Telegram bot."""

from .detector import FormatInfo, detect_format
from .service import decrypt_npvs_bytes, inspect_npvs_bytes

__all__ = ["FormatInfo", "detect_format", "decrypt_npvs_bytes", "inspect_npvs_bytes"]
