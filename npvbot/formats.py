"""Decoders for encrypted proxy/VPN config formats, ported to Python from the
MIT-licensed Pantegnos project (https://github.com/FrontierTM/Pantegnos,
internal/modules/impl/*). These read files the user already owns, extracting
readable server metadata — the legitimate decrypt flow of the reference tool.

Implemented formats (all keys are public constants shipped inside the apps):
- V2Box  (.v2box export, v2box://locked= link)
- SlipNet (.slip: slipnet://, slipnet-enc://, slipnet-bundle-enc://)
- NetMod  (.nm: nm-*:// links)
- HA Tunnel Plus (.hat)
- DarkTunnel (.dark: darktunnel://)

Every function raises ConfigDecodeError with a Persian message on failure.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class ConfigDecodeError(ValueError):
    """Base error for all format decoders (Persian message)."""


class ConfigPasswordRequired(ConfigDecodeError):
    """Format needs a password; mirrors NpvPasswordRequired flow of the bot."""


class ConfigInvalidPassword(ConfigDecodeError):
    """Supplied password did not authenticate the container."""


# --------------------------------------------------------------------------
# shared helpers
# --------------------------------------------------------------------------

def _gcm_open(key: bytes, nonce: bytes, sealed: bytes) -> bytes:
    """AES-GCM open; `sealed` is ciphertext followed by the 16-byte tag."""
    return AESGCM(key).decrypt(nonce, sealed, None)


def _ecb_decrypt(key: bytes, data: bytes) -> bytes:
    ctx = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return ctx.update(data) + ctx.finalize()


def _b64_std(data: str) -> bytes:
    clean = "".join(data.split())
    pad = (-len(clean)) % 4
    return base64.b64decode(clean + "=" * pad)


def _b64_flexible(value: str) -> bytes:
    """V2Box base64: standard, unpadded standard, then unpadded URL-safe."""
    clean = value.strip()
    try:
        return base64.b64decode(clean)
    except Exception:
        pass
    try:
        return base64.b64decode(clean.rstrip("=") + "=" * ((-len(clean.rstrip("="))) % 4))
    except Exception:
        pass
    return base64.urlsafe_b64decode(clean.rstrip("=") + "=" * ((-len(clean.rstrip("="))) % 4))


def _pkcs7_unpad_strict(data: bytes, block: int = 16) -> bytes:
    if not data or len(data) % block:
        raise ConfigDecodeError("طول داده با اندازهٔ بلوک همخوان نیست.")
    n = data[-1]
    if not 1 <= n <= block or data[-n:] != bytes([n]) * n:
        raise ConfigDecodeError("padding نامعتبر است.")
    return data[:-n]


def _pretty_json(raw: bytes) -> str:
    try:
        return json.dumps(json.loads(raw), indent=4, ensure_ascii=False)
    except Exception:
        return raw.decode("utf-8", errors="replace")


def _http_time(seconds: float) -> str:
    import datetime as _dt
    when = _dt.datetime.fromtimestamp(round(seconds), tz=_dt.timezone.utc)
    out = when.strftime("%Y-%m-%dT%H:%M:%SZ")
    if _dt.datetime.now(tz=_dt.timezone.utc) > when:
        out += " (expired)"
    return out


# --------------------------------------------------------------------------
# V2Box  (ported from impl/v2box.go)
# --------------------------------------------------------------------------
V2BOX_MAGIC = "v2box_export"
V2BOX_STATIC_KEY = b"V2BoxEncryptionKey2026_Secret!#%"


def looks_like_v2box(data: bytes) -> bool:
    try:
        text = data.decode("utf-8", errors="ignore").strip()
    except Exception:
        return False
    if text.lower().startswith("v2box://"):
        return True
    try:
        obj = json.loads(text)
        return isinstance(obj, dict) and obj.get("magic") == V2BOX_MAGIC
    except Exception:
        return False


def decrypt_v2box(data: bytes, password: str = "") -> str:
    text = data.decode("utf-8", errors="strict").strip()
    if text.lower().startswith("v2box://"):
        return _v2box_link(text)
    try:
        exp = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigDecodeError("فایل .v2box یک JSON معتبر نیست.") from exc
    if not isinstance(exp, dict) or exp.get("magic") != V2BOX_MAGIC:
        raise ConfigDecodeError("این فایل خروجی V2Box نیست (magic نامعتبر).")
    for field in ("ciphertext", "nonce", "tag"):
        if not exp.get(field):
            raise ConfigDecodeError("خروجی V2Box فاقد ciphertext/nonce/tag است.")

    protected = bool(exp.get("isPasswordProtected"))
    key = V2BOX_STATIC_KEY
    if protected:
        if not password:
            raise ConfigPasswordRequired("این خروجی V2Box با رمز عبور قفل شده است.")
        key = hashlib.sha256(password.encode()).digest()

    try:
        nonce = _b64_flexible(exp["nonce"])
        tag = _b64_flexible(exp["tag"])
        ciphertext = _b64_flexible(exp["ciphertext"])
    except Exception as exc:
        raise ConfigDecodeError(f"base64 فیلدهای V2Box نامعتبر است ({exc}).") from exc
    if len(nonce) != 12:
        raise ConfigDecodeError(f"طول nonce برابر {len(nonce)} است؛ باید ۱۲ بایت باشد.")
    if len(tag) != 16:
        raise ConfigDecodeError(f"طول tag برابر {len(tag)} است؛ باید ۱۶ بایت باشد.")

    try:
        payload = _gcm_open(key, nonce, ciphertext + tag)
    except (InvalidTag, ValueError) as exc:
        if protected:
            raise ConfigInvalidPassword("رمز عبور نادرست است یا فایل V2Box خراب است.") from exc
        raise ConfigDecodeError("رمزگشایی V2Box ناموفق بود (فایل خراب).") from exc

    lines = ["// ---- V2Box export ----", f"// version: {exp.get('version', '?')}"]
    lines.append("// password: required" if protected else "// password: not set (fixed app key)")
    exp_ts = exp.get("expirationTimestamp")
    lines.append(f"// expires: {_http_time(exp_ts)}" if exp_ts is not None else "// expires: not set")
    devices = exp.get("allowedDeviceIDs") or []
    lines.append("// device lock: " + (", ".join(devices) if devices else "not set"))

    try:
        package = json.loads(payload)
    except Exception:
        lines += ["// payload: not JSON", "", payload.decode("utf-8", errors="replace")]
        return "\n".join(lines) + "\n"

    configs = package.get("configs") or package.get("a") or []
    raws = package.get("raws") or package.get("b") or {}
    lines.append(f"// configs: {len(configs)}")
    lines.append(f"// raw configs: {len(raws)}")
    import_locked = protected or exp_ts is not None or bool(devices)
    for i, raw in enumerate(configs):
        if isinstance(raw, dict):
            lines.append(f"// config {i + 1}: {_v2box_summary(raw, import_locked)}")
    lines.append("")
    try:
        lines.append(json.dumps(package, indent=2, ensure_ascii=False))
    except Exception:
        lines.append(payload.decode("utf-8", errors="replace"))
    return "\n".join(lines) + "\n"


def _v2box_link(text: str) -> str:
    body = text[len("v2box://"):]
    if not body.startswith("locked="):
        raise ConfigDecodeError(
            "لینک v2box:// یک لینک نصب است، نه پروفایل؛ فایلی که به آن اشاره می‌کند را دانلود و باز کن."
        )
    try:
        plain = _b64_flexible(body[len("locked="):].strip()).decode("utf-8", errors="replace")
    except Exception as exc:
        raise ConfigDecodeError(f"لینک قفل‌شدهٔ V2Box نامعتبر است ({exc}).") from exc
    profiles = [ln.strip() for ln in plain.replace("\r\n", "\n").split("\n") if ln.strip()]
    lines = [
        "// ---- V2Box locked profile link ----",
        "// cipher: none (base64 only)",
        f"// profiles: {len(profiles)}",
        "// note: V2Box imports these only when this device matches a profile's deviceID",
        "",
    ]
    if not profiles:
        lines.append("// (the link carries no profiles)")
    lines.extend(profiles)
    return "\n".join(lines) + "\n"


def _v2box_summary(p: dict, import_locked: bool) -> str:
    parts = [str(p.get("configType") or "unknown")]
    if p.get("remarks"):
        parts.append(f'"{str(p["remarks"]).replace(chr(10), " ")[:80]}"')
    if p.get("server"):
        target = str(p["server"])
        if p.get("serverPort"):
            target += ":" + str(p["serverPort"])
        parts.append("at " + target)
    transport = "/".join(x for x in (p.get("network"), p.get("security")) if x)
    if transport:
        parts.append(f"({transport})")
    if p.get("isLocked"):
        parts.append("[locked]")
    elif import_locked:
        parts.append("[locked on import]")
    if p.get("deviceID"):
        parts.append("device " + str(p["deviceID"]))
    if p.get("expirationTimestamp") is not None:
        parts.append("expires " + _http_time(float(p["expirationTimestamp"])))
    return " ".join(parts)


# --------------------------------------------------------------------------
# SlipNet  (ported from impl/slipnet.go)
# --------------------------------------------------------------------------
SLIPNET_KEY = bytes.fromhex("214F052025B2F949605A5429EC3D5FA80C2022C168AD946E68852D447214DBD3")

_SLIP_V1 = ["Version", "Tunnel Type/Mode", "Name", "Domain", "Resolvers", "AuthMode",
            "KeepAlive", "CC", "Port", "Host", "GSO"]
_SLIP_V20 = _SLIP_V1 + [
    "DNSTT Public Key", "SOCKS Username", "SOCKS Password", "SSH Enabled", "SSH Username",
    "SSH Password", "SSH Port", "Forward DNS thru SSH", "SSH Host", "Use Server DNS",
    "DoH URL", "DNS Transport", "SSH Auth Type", "SSH Private Key (B64)", "SSH Key Passphrase (B64)",
    "Tor Bridge Lines (B64)", "DNSTT Authoritative", "Naive Port", "Naive Username", "Naive Password (B64)",
    "Is Locked", "Lock Password Hash", "Expiration Date", "Allow Sharing", "Bound Device ID",
    "Resolvers Hidden", "Hidden Resolvers", "NoizDNS Stealth", "DNS Payload Size", "SOCKS5 Server Port",
    "VayDNS DNSTT Compat", "VayDNS Record Type", "VayDNS Max Qname Len", "VayDNS RPS", "VayDNS Idle Timeout",
    "VayDNS Keepalive", "VayDNS UDP Timeout", "VayDNS Max Num Labels", "VayDNS Client Id Size",
]
_SLIP_V21 = _SLIP_V20 + [
    "SSH TLS Enabled", "SSH TLS SNI", "SSH HTTP Proxy Host", "SSH HTTP Proxy Port",
    "SSH HTTP Proxy Custom Host", "SSH WS Enabled", "SSH WS Path", "SSH WS Use TLS",
    "SSH WS Custom Host",
]
_SLIP_V22 = _SLIP_V21 + ["SSH Payload (B64)"]
_SLIP_V24 = _SLIP_V22 + ["Resolver Mode", "RR Spread Count"]
_SLIP_V25 = _SLIP_V24 + [
    "VLESS UUID", "VLESS Security", "VLESS Transport", "VLESS WS Path", "CDN IP",
    "CDN Port", "SNI Fragment Enabled", "SNI Fragment Strategy", "SNI Fragment Delay MS",
    "Legacy SNI (Empty)",
]
_SLIP_V27 = _SLIP_V25 + [
    "CH Padding Enabled", "WS Header Obfuscation", "WS Padding Enabled",
    "SNI Spoof TTL", "Fake Decoy Host", "TCP Max Seg",
]
_SLIP_V28 = _SLIP_V27 + ["VLESS SNI"]
SLIP_SCHEMAS = {
    "1": _SLIP_V1, "20": _SLIP_V20, "21": _SLIP_V21, "22": _SLIP_V22,
    "23": _SLIP_V24, "24": _SLIP_V24, "25": _SLIP_V25, "26": _SLIP_V27,
    "27": _SLIP_V27, "28": _SLIP_V28,
}
_SLIP_LOCKED_LABELS = {
    "Is Locked", "SSH TLS Enabled", "SSH WS Enabled", "SSH WS Use TLS",
    "SNI Fragment Enabled", "CH Padding Enabled", "WS Header Obfuscation",
    "WS Padding Enabled",
}
_SLIP_TF_LABELS = {
    "VayDNS DNSTT Compat", "Resolvers Hidden", "GSO", "DNSTT Authoritative",
    "SSH Enabled", "Forward DNS thru SSH", "Use Server DNS", "Allow Sharing",
    "NoizDNS Stealth",
}


def decrypt_slipnet(data: bytes, password: str = "") -> str:
    text = data.decode("utf-8", errors="strict").strip()
    proto, _, rest = text.partition("://")
    proto = proto.lower()
    if proto == "slipnet-bundle-enc":
        return _slip_bundle(rest, password)
    if proto == "slipnet":
        plain = _b64_std(rest).decode("utf-8", errors="replace")
        return _slip_profile(plain)
    if proto == "slipnet-enc":
        plain = _slip_blob(rest.strip())
        return _slip_profile(plain)
    raise ConfigDecodeError("پروتکل SlipNet شناسایی نشد.")


def _slip_blob(blob: str) -> str:
    try:
        raw = _b64_std(blob)
    except Exception as exc:
        raise ConfigDecodeError(f"base64 فایل SlipNet نامعتبر است ({exc}).") from exc
    # Reference layout: flag(1) + nonce(12) + ciphertext||tag(>=16, GCM).
    if len(raw) < 13 + 16:
        raise ConfigDecodeError("blob رمزدار SlipNet خیلی کوتاه است.")
    nonce, sealed = raw[1:13], raw[13:]
    try:
        return _gcm_open(SLIPNET_KEY, nonce, sealed).decode(
            "utf-8", errors="replace"
        )
    except Exception as exc:
        raise ConfigDecodeError("رمزگشایی SlipNet ناموفق بود (کلید/IV).") from exc


def _slip_bundle(blob: str, password: str) -> str:
    if not password:
        raise ConfigPasswordRequired("این بستهٔ SlipNet با رمز عبور قفل شده است.")
    try:
        raw = _b64_std(blob)
    except Exception as exc:
        raise ConfigDecodeError(f"base64 بستهٔ SlipNet نامعتبر است ({exc}).") from exc
    # Version(1) + Salt(16) + IV(12) + at least one GCM block (16)
    if len(raw) < 1 + 16 + 12 + 16:
        raise ConfigDecodeError("بستهٔ رمزدار SlipNet ناقص است.")
    if raw[0] != 0x01:
        raise ConfigDecodeError(f"نسخهٔ بستهٔ رمزدار SlipNet پشتیبانی نمی‌شود: 0x{raw[0]:02x}")
    salt, iv, sealed = raw[1:17], raw[17:29], raw[29:]
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000, 32)
    try:
        return _gcm_open(key, iv, sealed).decode(
            "utf-8", errors="replace"
        )
    except Exception as exc:
        raise ConfigInvalidPassword("رمز عبور نادرست است یا بستهٔ SlipNet خراب است.") from exc


def _slip_profile(plain: str) -> str:
    plain = plain.rstrip("|")
    parts = plain.split("|")
    if not parts or not parts[0]:
        raise ConfigDecodeError("متن رمزگشایی‌شدهٔ SlipNet خالی است.")
    ver = parts[0]
    schema = SLIP_SCHEMAS.get(ver)
    lines = [f"\n[+] Detected Profile Version: {ver}", "FIELD".ljust(30) + " | VALUE", "-" * 80]
    for i, value in enumerate(parts):
        label = schema[i] if schema and i < len(schema) else f"Field {i}"
        display = value if value else "(empty)"
        if label in _SLIP_LOCKED_LABELS:
            display = "🔒 YES / ✅ TRUE" if value == "1" else "🔓 NO / ❌ FALSE"
        elif value and label in _SLIP_TF_LABELS:
            display = "✅ TRUE" if value == "1" else "❌ FALSE"
        lines.append(label.ljust(30) + " | " + display)
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# NetMod  (ported from impl/netmod.go)
# --------------------------------------------------------------------------
NETMOD_KEYS = [b"<n3t5yn4^n3tm0d>", b"_netsyna_netmod_", b"nicetrybuddygoon"]


def decrypt_netmod(data: bytes) -> str:
    text = data.decode("utf-8", errors="strict").strip()
    proto, _, rest = text.partition("://")
    if not proto.lower().startswith("nm-"):
        raise ConfigDecodeError("لینک NetMod شناسایی نشد.")
    compact = re.sub(r"[\s]+", "", rest)
    try:
        ct = _b64_std(compact)
    except Exception as exc:
        raise ConfigDecodeError(f"base64 فایل NetMod نامعتبر است ({exc}).") from exc
    last_err: Exception | None = None
    for key in NETMOD_KEYS:
        if len(ct) == 0 or len(ct) % 16:
            last_err = ConfigDecodeError("طول ciphertext ضریب ۱۶ نیست.")
            continue
        try:
            plain = _pkcs7_unpad_strict(_ecb_decrypt(key, ct))
        except ConfigDecodeError as exc:
            last_err = exc
            continue
        out = _pretty_json(plain)
        return f"{proto}://\n{out}"
    raise ConfigDecodeError(f"هیچ کلید NetMod منطبق نشد ({last_err}).")


# --------------------------------------------------------------------------
# HA Tunnel Plus  (ported from impl/hat.go)
# --------------------------------------------------------------------------
HAT_KEY = "8515D40BD04D8C97"


def decrypt_hat(data: bytes) -> str:
    text = data.decode("utf-8", errors="strict").strip()
    try:
        ct = _b64_std(text)
    except Exception as exc:
        raise ConfigDecodeError(f"base64 فایل HA Tunnel نامعتبر است ({exc}).") from exc
    if not ct or len(ct) % 16:
        raise ConfigDecodeError("طول ciphertext فایل HA Tunnel ضریب ۱۶ نیست.")
    key = hashlib.sha1(HAT_KEY.encode()).digest()[:16]
    plain = _ecb_decrypt(key, ct)
    # Reference uses a soft trim fallback when padding is malformed.
    try:
        plain = _pkcs7_unpad_strict(plain)
    except ConfigDecodeError:
        plain = plain.rstrip(b"\x00 ")
        while plain and plain[-1] < 32:
            plain = plain[:-1]
    return _pretty_json(plain)


# --------------------------------------------------------------------------
# DarkTunnel  (ported from impl/dark.go)
# --------------------------------------------------------------------------
DT_KEY_256 = b"$B&E)H@McQfThWmZq4t7w!z%C*F-JaNd"
DT_KEY_192 = b"F)J@NcRfUjXn2r4u7x!A%D*G"
DT_IV = bytes.fromhex("232e39185523184a5723586242200e05")


def _aes_cfb_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    # CFB-128: plaintext = ciphertext XOR E(previous ciphertext block, IV first)
    previous = iv + data[:max(0, (len(data) - 1) // 16 * 16)]
    ctx = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    stream = ctx.update(previous) + ctx.finalize()
    return bytes(a ^ b for a, b in zip(data, stream))


def _decode_any(value: Any, key: bytes) -> Any:
    """Recursively decrypt Encrypted* fields like Go cleanEncrypted."""
    if isinstance(value, dict):
        cleaned = {}
        for k, val in value.items():
            if isinstance(k, str) and k.startswith("Encrypted") and isinstance(val, (bytes, bytearray)) and val:
                try:
                    cleaned[k] = _aes_cfb_decrypt(bytes(val), key, DT_IV)
                    continue
                except Exception:
                    pass
            cleaned[k] = _decode_any(val, key)
        return cleaned
    if isinstance(value, list):
        return [_decode_any(v, key) for v in value]
    return value


def decrypt_darktunnel(data: bytes) -> str:
    text = data.decode("utf-8", errors="strict").strip()
    if text.lower().startswith("darktunnel://"):
        text = text[len("darktunnel://"):]
    try:
        outer = json.loads(_b64_std(text))
    except Exception as exc:
        raise ConfigDecodeError(f"بدنهٔ DarkTunnel نامعتبر است ({exc}).") from exc
    if not isinstance(outer, dict) or not isinstance(outer.get("encryptedLockedConfig"), str):
        raise ConfigDecodeError("کلید encryptedLockedConfig در فایل DarkTunnel پیدا نشد.")
    try:
        enc = _b64_std(outer["encryptedLockedConfig"])
    except Exception as exc:
        raise ConfigDecodeError(f"base64 بخش رمزدار DarkTunnel نامعتبر است ({exc}).") from exc

    try:
        import msgpack
        unpacked = msgpack.unpackb(_aes_cfb_decrypt(enc, DT_KEY_256, DT_IV), raw=False)
    except Exception as exc:
        raise ConfigDecodeError(f"رمزگشایی بخش رمزدار DarkTunnel ناموفق بود ({exc}).") from exc

    if isinstance(unpacked, dict):
        inner = unpacked.get("EncryptedLockedConfig")
        if isinstance(inner, (bytes, bytearray)) and inner:
            try:
                inner_plain = _aes_cfb_decrypt(bytes(inner), DT_KEY_192, DT_IV)
                unpacked["EncryptedLockedConfig"] = _decode_any(
                    msgpack.unpackb(inner_plain, raw=False), DT_KEY_192
                )
            except Exception:
                pass

    outer["encryptedLockedConfig"] = unpacked
    try:
        return json.dumps(outer, indent=4, ensure_ascii=False, default=repr)
    except Exception as exc:
        raise ConfigDecodeError(f"ساخت خروجی DarkTunnel ناموفق بود ({exc}).") from exc


# --------------------------------------------------------------------------
# registry — used by bot.py to dispatch by extension / prefix
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class FormatModule:
    name: str
    extensions: tuple[str, ...]
    prefixes: tuple[str, ...]
    decode: Any                               # callable(data: bytes, password: str) -> str


MODULES: tuple[FormatModule, ...] = (
    FormatModule("V2Box", (".v2box",), ("v2box://",), decrypt_v2box),
    FormatModule("SlipNet", (".slip",), ("slipnet://", "slipnet-enc://", "slipnet-bundle-enc://"),
                 decrypt_slipnet),
    FormatModule("NetMod", (".nm",), (), lambda d, p: decrypt_netmod(d)),
    FormatModule("HA Tunnel Plus", (".hat",), (), lambda d, p: decrypt_hat(d)),
    FormatModule("DarkTunnel", (".dark",), ("darktunnel://",), lambda d, p: decrypt_darktunnel(d)),
)

PANTEGNOS_EXTENSIONS = {ext for mod in MODULES for ext in mod.extensions}


def find_module(filename: str, data: bytes) -> FormatModule | None:
    """Match by extension first, then by content."""
    from pathlib import Path
    suffix = Path(filename or "").suffix.lower()
    for mod in MODULES:
        if suffix in mod.extensions:
            return mod
    head = data.lstrip()[:32].lower()
    for mod in MODULES:
        for p in mod.prefixes:
            if head.startswith(p.lower().encode()):
                return mod
    # V2Box exports are often shared renamed to .json / .txt
    if head.startswith(b"{") and looks_like_v2box(data):
        return MODULES[0]
    return None
