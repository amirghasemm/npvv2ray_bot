"""Parse share links (vless:// vmess:// trojan:// ss:// socks:// wireguard://)
and build a complete, ready-to-import V2Ray/Xray JSON client config out of them.

This is the reverse direction of npv_core.js (config -> links) and reuses the
same field conventions so both conversions round-trip consistently.

Behaviors learned from the Aether Desktop parser (QW-AI-Code/Aether_Desktop,
src-tauri/src/custom/parser.rs — Apache-2.0):
- vmess links may be the JSON/base64 form OR the plain URI form
- whole-input base64 "subscription" bodies are decoded and re-parsed
- wireguard:// / wg:// links become wireguard outbounds
- grpc serviceName/mode, xhttp mode/extra, allowInsecure/insecure,
  pqv/mldsa65Verify, headerType=http request objects
- users get level 8; listen/userLevel settings mirror a real client

Public entry points:
    build_v2ray_config(links) -> dict       # full client config
    parse_share_links(text_or_bytes) -> list[str]  # extract links from any text
    extract_links(text_or_bytes) -> list[str]     # + subscription base64 unwrap
    build_xray_outbounds(text_or_bytes) -> list[dict]  # for /links mode
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
import urllib.parse
from typing import Any


class LinkParseError(ValueError):
    """Raised when no valid share link can be extracted."""


SUPPORTED_SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "ssr://",
                     "socks://", "socks5://", "wireguard://", "wg://")
_MAX_LINKS = 500
_MAX_OUTBOUNDS = 50


# --------------------------------------------------------------------------
# link extraction
# --------------------------------------------------------------------------

def parse_share_links(data: bytes | str) -> list[str]:
    text = data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data
    return split_links(text)[0]


_SCHEME_RE = re.compile(r"(?<![A-Za-z0-9])(?:vless|vmess|trojan|ssr|ss|socks5|socks|wireguard|wg)://", re.I)
_OPTION_RE = re.compile(r"(?:^|\s)(?=(?:پورت|port\b|0\.0\.0\.0|مسیر|بلاک|block\b|full\b|lan\b))", re.I)


def split_links(text: str) -> tuple[list[str], str]:
    """Return (links, leftover words). Handles several links on one line and
    options written after a link; spaces inside a #name are kept."""
    links: list[str] = []
    rest: list[str] = []
    for line in text.replace("\r\n", "\n").split("\n"):
        line = line.strip().lstrip("\ufeff")
        starts = [m.start() for m in _SCHEME_RE.finditer(line)]
        if not starts:
            rest.append(line)
            continue
        rest.append(line[:starts[0]])
        for begin, end in zip(starts, starts[1:] + [len(line)]):
            segment = line[begin:end].strip()
            head, _, tail = segment.partition(" ")
            if "#" in head and tail:
                name_part, *options = _OPTION_RE.split(tail, maxsplit=1)
                head = f"{head} {name_part}".strip()
                tail = options[0] if options else ""
            rest.append(tail)
            if len(links) < _MAX_LINKS:
                links.append(head)
    return links, " ".join(" ".join(rest).split())


def _looks_base64(s: str) -> bool:
    return bool(s) and not re.search(r"[^A-Za-z0-9+/=]", s)


def extract_links(data: bytes | str) -> list[str]:
    """parse_share_links + the Aether rule: a text with no link lines that
    decodes from base64 into a link list is a subscription body — unwrap it."""
    text = data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data
    links = parse_share_links(text)
    if links:
        return links
    compact = "".join(text.split())
    if not _looks_base64(compact) or len(compact) < 16 or len(compact) % 4 == 1:
        return []
    try:
        decoded = base64.b64decode(_b64pad(compact)).decode("utf-8", errors="strict")
    except (binascii.Error, UnicodeDecodeError):
        return []
    if decoded != text:
        return parse_share_links(decoded)
    return []


# --------------------------------------------------------------------------
# link -> outbound parsing
# --------------------------------------------------------------------------

def _b64pad(s: str) -> str:
    return s + "=" * ((-len(s)) % 4)


def _b64decode_text(s: str) -> str:
    """Strict base64/base64url -> UTF-8; raises ValueError on anything else."""
    clean = "".join(s.split()).replace("-", "+").replace("_", "/")
    return base64.b64decode(_b64pad(clean), validate=True).decode("utf-8")


def _qs_to_dict(query: str) -> dict:
    """?a=1&b=2, keeping the last value per key ('+' stays literal)."""
    out = {}
    for part in query.split("&"):
        if part:
            key, _, val = part.partition("=")
            out[urllib.parse.unquote(key)] = urllib.parse.unquote(val)
    return out


def _split_hostport(netloc: str) -> tuple[str, int]:
    host, _, port = netloc.rpartition(":")
    host = host.strip("[]")
    if not host or not port.isdigit():
        raise LinkParseError(f"پورت در لینک پیدا نشد: {netloc}")
    return host, int(port)


def _is_domain(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return True


def _req_uuid_like(uid: str) -> None:
    if not uid or len(uid) < 8:
        raise LinkParseError("شناسه کاربر (uuid) در لینک نامعتبر است.")


def parse_vless(uri: str) -> dict:
    parsed = urllib.parse.urlsplit(uri)
    if not parsed.hostname or not parsed.port:
        raise LinkParseError("آدرس/پورت در لینک VLESS پیدا نشد.")
    uuid = parsed.username or ""
    _req_uuid_like(uuid)
    params = _qs_to_dict(parsed.query)
    stream = _stream_from_params(params, parsed.hostname, "none")
    return {
        "protocol": "vless",
        "settings": {
            "address": parsed.hostname,
            "port": parsed.port,
            "id": uuid,
            "encryption": params.get("encryption") or "none",
            "level": 8,
            **({"flow": params["flow"]} if params.get("flow") else {}),
        },
        "streamSettings": stream,
        "_remarks": urllib.parse.unquote(parsed.fragment) if parsed.fragment else "",
    }


def parse_vmess(uri: str) -> dict:
    body = uri[len("vmess://"):]
    # Aether: the fragment (#name) is not part of the base64 body.
    body, _, frag = body.partition("#")
    json_form = None
    try:
        decoded = _b64decode_text(body)
        if decoded.lstrip().startswith("{"):
            json_form = json.loads(decoded)
    except ValueError:
        json_form = None
    if json_form is not None:
        return _vmess_from_json(json_form)

    # Plain URI form (v2rayN-style): vmess://uuid@host:port?type=ws&security=tls
    parsed = urllib.parse.urlsplit(uri)
    if not parsed.hostname or not parsed.port:
        raise LinkParseError("لینک VMess نه فرم base64 معتبر است و نه فرم URI.")
    _req_uuid_like(parsed.username or "")
    params = _qs_to_dict(parsed.query)
    user = {
        "id": parsed.username,
        "security": params.get("encryption", params.get("scy", "")) or "auto",
        "level": 8,
    }
    stream = _stream_from_params(params, parsed.hostname, "none")
    remark = urllib.parse.unquote(frag or parsed.fragment or "")
    return {
        "protocol": "vmess",
        "settings": {"address": parsed.hostname, "port": parsed.port, **user},
        "streamSettings": stream,
        "_remarks": remark,
    }


def _vmess_from_json(payload: dict) -> dict:
    s = lambda k: "" if payload.get(k) is None else str(payload[k]).strip()
    host = s("add")
    if not host or not s("port"):
        raise LinkParseError("آدرس/پورت در لینک VMess پیدا نشد.")
    _req_uuid_like(s("id"))
    net = s("net") or "tcp"
    params: dict[str, str] = {
        "type": net, "headerType": s("type"), "host": s("host"), "path": s("path"),
        "security": s("tls"), "sni": s("sni"), "alpn": s("alpn"), "fp": s("fp"),
        "allowInsecure": s("allowInsecure") or s("insecure"),
        "pcs": s("pcs"), "vcn": s("vcn"),
    }
    if net == "grpc":
        params["serviceName"] = s("path")
        params["mode"] = "multi" if s("type") == "multi" else "gun"
    if net == "kcp":
        params["seed"] = s("path")
    if net in ("xhttp", "splithttp"):
        params["mode"] = s("type") or "auto"
    tls = params.get("security") or ""
    default_sec = "tls" if tls in ("tls", "reality") else "none"
    stream = _stream_from_params(params, host, default_sec)
    if tls == "reality":
        stream["security"] = "reality"
    return {
        "protocol": "vmess",
        "settings": {
            "address": host,
            "port": int(s("port")),
            "id": s("id"),
            "security": s("scy") or "auto",
            "level": 8,
        },
        "streamSettings": stream,
        "_remarks": s("ps"),
    }


def parse_trojan(uri: str) -> dict:
    parsed = urllib.parse.urlsplit(uri)
    if not parsed.hostname or not parsed.port:
        raise LinkParseError("آدرس/پورت در لینک Trojan پیدا نشد.")
    password = parsed.netloc.rpartition("@")[0]
    if not password:
        raise LinkParseError("لینک Trojan رمز عبور ندارد.")
    params = _qs_to_dict(parsed.query)
    # Aether: trojan defaults to TLS, not "none".
    stream = _stream_from_params(params, parsed.hostname, "tls")
    server = {
        "address": parsed.hostname,
        "port": parsed.port,
        "password": urllib.parse.unquote(password),
        "level": 8,
    }
    return {
        "protocol": "trojan",
        "settings": server,
        "streamSettings": stream,
        "_remarks": urllib.parse.unquote(parsed.fragment) if parsed.fragment else "",
    }


_SS_CIPHERS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305",
    "xchacha20-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}


def parse_ss(uri: str) -> dict:
    body = uri[len("ss://"):]
    fragment = ""
    if "#" in body:
        body, _, fragment = body.partition("#")
    query = ""
    if "?" in body:
        body, _, query = body.partition("?")
    body = body.rstrip("/")
    if "@" in body:
        # SIP002: base64(method:password)@host:port  (or plain method:password@)
        userinfo, _, netloc = body.rpartition("@")
        plain = None
        try:
            plain = _b64decode_text(urllib.parse.unquote(userinfo))
        except ValueError:
            plain = urllib.parse.unquote(userinfo)
        creds = plain
    else:
        # Legacy: ss://base64(method:password@host:port)
        try:
            whole = _b64decode_text(body)
        except ValueError as exc:
            raise LinkParseError("بدنهٔ base64 لینک Shadowsocks معتبر نیست.") from exc
        creds, _, netloc = whole.rpartition("@")
    method, _, password = creds.partition(":")
    plugin = _qs_to_dict(query).get("plugin", "")
    if plugin and not plugin.startswith("none"):
        raise LinkParseError(f"پلاگین Shadowsocks ({plugin}) پشتیبانی نمی‌شود.")
    host, port = _split_hostport(netloc)
    if method.lower() not in _SS_CIPHERS:
        raise LinkParseError(f"رمزنگاری Shadowsocks ({method[:30]}) در Xray پشتیبانی نمی‌شود.")
    if not method or not password:
        raise LinkParseError("روش رمزنگاری/رمز در لینک Shadowsocks پیدا نشد.")
    return {
        "protocol": "shadowsocks",
        "settings": {
            "address": host, "port": port,
            "method": method.lower(), "password": password, "level": 8,
        },
        "streamSettings": {"network": "raw"},
        "_remarks": urllib.parse.unquote(fragment),
    }


def parse_socks(uri: str) -> dict:
    parsed = urllib.parse.urlsplit(uri)
    if not parsed.hostname or not parsed.port:
        raise LinkParseError("آدرس/پورت در لینک SOCKS پیدا نشد.")
    server: dict[str, Any] = {
        "address": parsed.hostname,
        "port": parsed.port,
    }
    if parsed.username:
        server.update({
            "user": urllib.parse.unquote(parsed.username),
            "pass": urllib.parse.unquote(parsed.password or ""),
            "level": 8,
        })
    return {
        "protocol": "socks",
        "settings": server,
        "streamSettings": {},
        "_remarks": urllib.parse.unquote(parsed.fragment) if parsed.fragment else "",
    }


def parse_wireguard(uri: str) -> dict:
    """Aether wireguard() — wg://privatekey@host:port?publickey=...&address=..."""
    parsed = urllib.parse.urlsplit(uri)
    if not parsed.hostname or not parsed.port:
        raise LinkParseError("آدرس/پورت در لینک WireGuard پیدا نشد.")
    if not parsed.username:
        raise LinkParseError("کلید خصوصی در لینک WireGuard پیدا نشد.")
    params = _qs_to_dict(parsed.query)
    peer_key = params.get("publickey") or params.get("publicKey") or params.get("public_key")
    if not peer_key:
        raise LinkParseError("کلید عمومی سرور (publickey) در لینک WireGuard پیدا نشد.")
    addresses = [a.strip() for a in (params.get("address") or params.get("ip") or "10.0.0.2/32").split(",") if a.strip()]
    settings: dict[str, Any] = {
        "secretKey": urllib.parse.unquote(parsed.username),
        "address": addresses,
        "mtu": int(params.get("mtu") or 1280),
    }
    if params.get("reserved"):
        try:
            settings["reserved"] = [int(x.strip()) for x in params["reserved"].split(",")]
        except ValueError:
            pass
    peer: dict[str, Any] = {
        "publicKey": peer_key,
        "endpoint": f"{parsed.hostname}:{parsed.port}",
        "allowedIPs": ["0.0.0.0/0", "::/0"],
    }
    psk = params.get("presharedkey") or params.get("preSharedKey")
    if psk:
        peer["preSharedKey"] = psk
    settings["peers"] = [peer]
    return {
        "protocol": "wireguard",
        "settings": settings,
        "streamSettings": {},
        "_remarks": urllib.parse.unquote(parsed.fragment) if parsed.fragment else "",
    }


_PARSERS = {
    "vless": parse_vless,
    "vmess": parse_vmess,
    "trojan": parse_trojan,
    "ss": parse_ss,
    "socks": parse_socks,
    "socks5": parse_socks,
    "wireguard": parse_wireguard,
    "wg": parse_wireguard,
}


def _stream_from_params(params: dict, address: str, default_security: str = "none") -> dict:
    """streamSettings from common v2rayN/Xray share-link params (Aether stream())."""
    def v(*keys: str) -> str:
        for k in keys:
            val = (params.get(k) or "").strip()
            if val:
                return val
        return ""

    t = v("type", "net").lower() or "tcp"
    aliases = {"tcp": "raw", "websocket": "ws", "gun": "grpc", "mkcp": "kcp", "splithttp": "xhttp", "http": None}
    net = aliases.get(t, t)
    if net is None:
        raise LinkParseError("انتقال HTTP/2 (h2) از Xray حذف شده؛ از XHTTP استفاده کن.")
    if net == "quic":
        raise LinkParseError("انتقال QUIC از Xray حذف شده است.")
    if net not in ("raw", "ws", "grpc", "httpupgrade", "xhttp", "kcp"):
        raise LinkParseError(f"انتقال پشتیبانی‌نشده: {t}")

    security = (v("security").lower() or default_security)
    if security == "xtls":
        security = "tls"
    if security not in ("tls", "reality", "none", ""):
        raise LinkParseError(f"امنیت پشتیبانی‌نشده: {security}")

    host = v("host")
    path = v("path")
    sni = v("sni", "serverName", "peer")
    if not sni:
        sni = host.split(",")[0] if host else (address if _is_domain(address) else "")
    alpn = [x.strip() for x in v("alpn").split(",") if x.strip()]

    stream: dict[str, Any] = {"network": net}
    if security == "tls":
        tls: dict[str, Any] = {}
        if v("pcs"):
            tls["pinnedPeerCertSha256"] = v("pcs")
        if v("vcn"):
            tls["verifyPeerCertByName"] = v("vcn")
        if sni:
            tls["serverName"] = sni
        if v("fp", "fingerprint"):
            tls["fingerprint"] = v("fp", "fingerprint")
        if alpn:
            tls["alpn"] = alpn
        stream["security"] = "tls"
        stream["tlsSettings"] = tls
    elif security == "reality":
        pbk = v("pbk", "publicKey")
        if not pbk:
            raise LinkParseError("لینک REALITY کلید عمومک (pbk) ندارد.")
        r: dict[str, Any] = {
            "fingerprint": v("fp", "fingerprint") or "chrome",
            "publicKey": pbk,
            "shortId": v("sid", "shortId"),
            "spiderX": v("spx", "spiderX"),
        }
        if sni:
            r["serverName"] = sni
        pqv = v("pqv", "mldsa65Verify")
        if pqv:
            r["mldsa65Verify"] = pqv
        stream["security"] = "reality"
        stream["realitySettings"] = r
    else:
        stream["security"] = "none"

    if security == "reality" and net not in ("raw", "xhttp", "grpc"):
        raise LinkParseError(f"REALITY با انتقال {t} کار نمی‌کند.")

    if net == "raw":
        if v("headerType").lower() == "http":
            request: dict[str, Any] = {"path": [p.strip() for p in (path or "/").split(",")]}
            if host:
                request["headers"] = {"Host": [h.strip() for h in host.split(",")]}
            stream["rawSettings"] = {"header": {"type": "http", "request": request}}
    elif net in ("ws", "httpupgrade"):
        s: dict[str, Any] = {"path": path or "/"}
        if host:
            s["host"] = host
        stream["wsSettings" if net == "ws" else "httpupgradeSettings"] = s
    elif net == "grpc":
        g: dict[str, Any] = {
            "serviceName": v("serviceName") or path,
            "multiMode": v("mode").lower() == "multi",
        }
        if v("authority"):
            g["authority"] = v("authority")
        stream["grpcSettings"] = g
    elif net == "xhttp":
        x: dict[str, Any] = {"path": path or "/", "mode": v("mode") or "auto"}
        if host:
            x["host"] = host
        if v("extra"):
            try:
                x["extra"] = json.loads(v("extra"))
            except json.JSONDecodeError:
                pass
        stream["xhttpSettings"] = x
    elif net == "kcp":
        if v("seed") or v("headerType") not in ("", "none"):
            raise LinkParseError("header/seed در mKCP از Xray حذف شده است.")
    return stream


def _check_supported(ob: dict) -> None:
    """Reject what current Xray refuses: one bad outbound breaks the whole file."""
    settings, protocol = ob["settings"], ob["protocol"]
    if settings.get("flow", "") not in ("", "xtls-rprx-vision", "xtls-rprx-vision-udp443"):
        raise LinkParseError(f"flow پشتیبانی نمی‌شود: {settings['flow'][:30]}")
    plain = ob.get("streamSettings", {}).get("security", "none") == "none"
    needs_tls = protocol == "trojan" or (protocol == "vless" and settings["encryption"] == "none")
    if plain and needs_tls:
        host = settings["address"]
        try:
            private = ipaddress.ip_address(host).is_private
        except ValueError:
            private = host == "localhost" or host.endswith((".local", ".lan"))
        if not private:
            raise LinkParseError(f"{protocol} بدون TLS روی سرور عمومی در Xray جدید ممنوع است.")


def parse_single_link(link: str) -> dict:
    scheme = link.split("://", 1)[0].lower()
    parser = _PARSERS.get(scheme)
    if scheme == "ssr":
        raise LinkParseError("لینک‌های SSR پشتیبانی نمی‌شوند.")
    if not parser:
        raise LinkParseError(f"پروتکل {scheme}:// پشتیبانی نمی‌شود.")
    try:
        outbound = parser(link)
        _check_supported(outbound)
        return outbound
    except LinkParseError:
        raise
    except (ValueError, TypeError) as exc:  # bad port, bad number, broken IPv6 bracket...
        raise LinkParseError(f"لینک {scheme}:// خراب است ({exc}).") from exc


# --------------------------------------------------------------------------
# outbound collection + full V2Ray/Xray client config
# --------------------------------------------------------------------------

def build_xray_outbounds(data: bytes | str) -> tuple[list[dict], list[str]]:
    """Parse every link in the input into (outbounds, errors). Used by /links."""
    outbounds: list[dict] = []
    errors: list[str] = []
    for link in extract_links(data):
        try:
            outbounds.append(parse_single_link(link))
        except LinkParseError as exc:
            errors.append(str(exc))
    return outbounds, errors


_DNS_SERVERS = ["1.1.1.1", "8.8.8.8"]
# The first outbound (the proxy) is Xray's default, so only exceptions are listed.
_DEFAULT_RULES = [
    {"type": "field", "outboundTag": "direct", "ip": ["geoip:private"]},
]


def build_v2ray_config(links: list[str], instructions: str = "") -> dict:
    """Build one full client config. The first parsable link becomes the proxy
    outbound; remaining links are kept as extra outbounds with select tags.
    `instructions` is free-form user text applied with best effort."""
    if not links:
        raise LinkParseError("هیچ لینکی برای ساخت کانفیگ داده نشد.")
    outbounds: list[dict] = []
    errors: list[str] = []
    for link in links:
        if len(outbounds) >= _MAX_OUTBOUNDS:
            break
        try:
            ob = parse_single_link(link)
        except LinkParseError as exc:
            errors.append(str(exc))
            continue
        ob.pop("_remarks", None)
        outbounds.append(ob)
    if not outbounds:
        raise LinkParseError("هیچ لینک معتبری پیدا نشد: " + " | ".join(errors[:3]))

    config = _skeleton(instructions)
    proxy = outbounds[0]
    proxy["tag"] = "proxy"
    for i, ob in enumerate(outbounds[1:], start=2):
        ob["tag"] = f"proxy{i}"
    config["outbounds"] = [
        proxy,
        *outbounds[1:],
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "block", "protocol": "blackhole", "settings": {"response": {"type": "none"}}},
    ]
    if len(outbounds) > 1:
        # Let the client probe every server and use the fastest one.
        config["observatory"] = {"subjectSelector": ["proxy"], "probeInterval": "3m",
                                 "probeURL": "https://www.gstatic.com/generate_204"}
        config["routing"]["balancers"] = [{"tag": "auto", "selector": ["proxy"],
                                           "strategy": {"type": "leastPing"},
                                           "fallbackTag": "proxy"}]
        config["routing"]["rules"].append(
            {"type": "field", "network": "tcp,udp", "balancerTag": "auto"})
    if errors:
        config["_skipped"] = errors
    if any(re.search(r"(?i)[?&](allowInsecure|insecure)=(1|true)", x) for x in links):
        config["_insecure"] = True
    return config


def build_config_from_text(data: bytes | str, instructions: str = "") -> dict:
    """extract_links (with subscription unwrap) + build_v2ray_config."""
    links = extract_links(data)
    if not links:
        raise LinkParseError(
            "هیچ لینک پروکسی (vless/vmess/trojan/ss/socks/wireguard) پیدا نشد."
        )
    return build_v2ray_config(links, instructions)


# ---------- best-effort application of free-form user instructions ----------

def _skeleton(instructions: str) -> dict[str, Any]:
    """The full-config skeleton; user instructions tweak ports/routing."""
    low = (instructions or "").lower()

    socks_port, http_port = 10808, 10809
    m = re.search(r"(?:پورت|\bport)\D{0,3}(\d{2,5})", low) or re.search(r"\b(\d{4,5})\s*port\b", low)
    if m and 1 <= int(m.group(1)) <= 65535:
        socks_port = int(m.group(1))
        if socks_port == http_port:
            http_port = 10808
    # Opening the unauthenticated proxy to the LAN needs an explicit request.
    listen = "127.0.0.1"
    if re.search(r"0\.0\.0\.0|\blan\b|اشتراک در شبکه", low):
        listen = "0.0.0.0"

    rules = [dict(r) for r in _DEFAULT_RULES]
    if re.search(r"(بلاک|مسدود)\s*(کردن\s*)?تبلیغ|\bblock ads\b|\bads? ?block", low):
        rules.insert(0, {"type": "field", "outboundTag": "block",
                         "domain": ["geosite:category-ads-all"]})

    return {
        "log": {"loglevel": "warning"},
        "dns": {"servers": list(_DNS_SERVERS)},
        "inbounds": [{
            "tag": "socks-in",
            "port": socks_port,
            "listen": listen,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True, "userLevel": 8},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": False},
        }, {
            "tag": "http-in",
            "port": http_port,
            "listen": listen,
            "protocol": "http",
            "settings": {"userLevel": 8},
        }],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": rules},
    }


def config_to_json(config: dict) -> str:
    display = {k: v for k, v in config.items() if not k.startswith("_")}
    return json.dumps(display, indent=2, ensure_ascii=False)


def outbounds_to_json(outbounds: list[dict]) -> str:
    """Array of outbounds (or a single outbound) for /links mode."""
    pretty = []
    for ob in outbounds:
        clean = {k: v for k, v in ob.items() if k != "_remarks"}
        pretty.append(clean)
    return json.dumps(pretty[0] if len(pretty) == 1 else pretty, indent=2, ensure_ascii=False)
