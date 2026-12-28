"""Tests for the Pantegnos-format decoders and the link->config builder.

Every decoder is exercised against a synthetic envelope built with the same
public constants the real apps embed (mirroring the Go reference tests)."""
import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tests.aes import AES

from npvbot import formats as pm
from npvbot import links as link_config


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


# ------------------------------- V2Box ------------------------------------
def build_v2box(password: str | None, payload: dict) -> bytes:
    key = V2BOX_KEY = (
        hashlib.sha256(password.encode()).digest() if password
        else pm.V2BOX_STATIC_KEY
    )
    nonce = b"N" * 12
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct = cipher.encrypt(json.dumps(payload).encode())
    exp = {
        "version": 1,
        "magic": "v2box_export",
        "isPasswordProtected": password is not None,
        "expirationTimestamp": None,
        "allowedDeviceIDs": [],
        "ciphertext": _b64(ct),
        "nonce": _b64(nonce),
        "tag": _b64(cipher.digest()),
    }
    return json.dumps(exp).encode()


# ------------------------------- SlipNet -----------------------------------
def build_slipnet_enc() -> bytes:
    nonce = b"I" * 12
    cipher = AES.new(pm.SLIPNET_KEY, AES.MODE_GCM, nonce=nonce)
    profile = "1|tunnel|MyProfile|example.com|1.1.1.1|0|30|IR|443|example.com|0"
    ct = cipher.encrypt(profile.encode())
    # Reference AEAD layout: flag byte + nonce + ciphertext + 16-byte GCM tag
    return f"slipnet-enc://{_b64(b'\x00' + nonce + ct + cipher.digest())}".encode()


def build_slipnet_bundle(password: str) -> bytes:
    salt = b"S" * 16
    iv = b"V" * 12
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000, 32)
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    ct = cipher.encrypt(b"bundle-content")
    return f"slipnet-bundle-enc://{_b64(b'\x01' + salt + iv + ct + cipher.digest())}".encode()


# ------------------------------- NetMod ------------------------------------
def build_netmod() -> bytes:
    import re
    key = pm.NETMOD_KEYS[0]
    plain = json.dumps({"host": "1.2.3.4", "port": 443}).encode()
    pad = 16 - len(plain) % 16
    plain += bytes([pad]) * pad
    ct = AES.new(key, AES.MODE_ECB).encrypt(plain)
    return f"nm-v2ray://{_b64(ct)}".encode()


# ------------------------------- HA Tunnel ----------------------------------
def build_hat() -> bytes:
    key = hashlib.sha1(pm.HAT_KEY.encode()).digest()[:16]
    plain = json.dumps({"host": "5.6.7.8", "port": 80}).encode()
    pad = 16 - len(plain) % 16
    plain += bytes([pad]) * pad
    ct = AES.new(key, AES.MODE_ECB).encrypt(plain)
    return _b64(ct).encode()


# ------------------------------- DarkTunnel --------------------------------
def build_darktunnel() -> bytes:
    import msgpack
    # The inner "Encrypted*" fields must themselves be CFB-encrypted bytes,
    # exactly like the app produces them.
    payload_ct = AES.new(pm.DT_KEY_192, AES.MODE_CFB, iv=pm.DT_IV, segment_size=128).encrypt(
        b"secret-bytes"
    )
    inner = {"EncryptedPayload": payload_ct, "Server": "9.9.9.9"}
    inner_enc = AES.new(pm.DT_KEY_192, AES.MODE_CFB, iv=pm.DT_IV, segment_size=128).encrypt(
        msgpack.packb(inner, use_bin_type=True)
    )
    outer_pack = {"EncryptedLockedConfig": inner_enc}
    outer_enc = AES.new(pm.DT_KEY_256, AES.MODE_CFB, iv=pm.DT_IV, segment_size=128).encrypt(
        msgpack.packb(outer_pack, use_bin_type=True)
    )
    return ("darktunnel://" + _b64(json.dumps({"encryptedLockedConfig": _b64(outer_enc)}).encode())).encode()


# ------------------------------- tests --------------------------------------
class V2BoxTests(unittest.TestCase):
    def test_static_key_round_trip(self):
        data = build_v2box(None, {"configs": [{"configType": "vless", "server": "1.1.1.1"}]})
        text = pm.decrypt_v2box(data)
        self.assertIn("V2Box export", text)
        self.assertIn("password: not set", text)
        self.assertIn("1.1.1.1", text)

    def test_password_protected_flow(self):
        data = build_v2box("pw123", {"configs": []})
        with self.assertRaises(pm.ConfigPasswordRequired):
            pm.decrypt_v2box(data)
        with self.assertRaises(pm.ConfigInvalidPassword):
            pm.decrypt_v2box(data, "wrong")
        text = pm.decrypt_v2box(data, "pw123")
        self.assertIn("password: required", text)

    def test_locked_link(self):
        plain = "vless://uuid@1.2.3.4:443?security=tls#name1\nvless://u2@5.6.7.8:80#name2"
        data = ("v2box://locked=" + _b64(plain.encode())).encode()
        text = pm.decrypt_v2box(data)
        self.assertIn("locked profile link", text)
        self.assertIn("profiles: 2", text)
        self.assertIn("vless://uuid@1.2.3.4:443", text)


class SlipNetTests(unittest.TestCase):
    def test_enc_round_trip(self):
        text = pm.decrypt_slipnet(build_slipnet_enc())
        self.assertIn("Detected Profile Version: 1", text)
        self.assertIn("MyProfile", text)
        self.assertIn("example.com", text)

    def test_bundle_needs_password(self):
        data = build_slipnet_bundle("secret")
        with self.assertRaises(pm.ConfigPasswordRequired):
            pm.decrypt_slipnet(data)
        with self.assertRaises(pm.ConfigInvalidPassword):
            pm.decrypt_slipnet(data, "bad")
        text = pm.decrypt_slipnet(data, "secret")
        self.assertEqual(text, "bundle-content")

    def test_plain_slipnet(self):
        profile = "1|tcp|plainprof|host|dns|0|30|IR|443|h|0"
        data = f"slipnet://{_b64(profile.encode())}".encode()
        text = pm.decrypt_slipnet(data)
        self.assertIn("plainprof", text)


class NetModTests(unittest.TestCase):
    def test_round_trip(self):
        text = pm.decrypt_netmod(build_netmod())
        self.assertIn("nm-v2ray://", text)
        self.assertIn('"1.2.3.4"', text)


class HatTests(unittest.TestCase):
    def test_round_trip(self):
        text = pm.decrypt_hat(build_hat())
        self.assertIn('"5.6.7.8"', text)
        self.assertIn('"port": 80', text)


class DarkTunnelTests(unittest.TestCase):
    def test_round_trip(self):
        text = pm.decrypt_darktunnel(build_darktunnel())
        self.assertIn("9.9.9.9", text)
        # the nested EncryptedPayload field must have been decrypted too
        self.assertIn("secret-bytes", text)

class RegistryTests(unittest.TestCase):
    def test_find_by_extension(self):
        self.assertIsNotNone(pm.find_module("x.v2box", b"{}"))
        self.assertIsNotNone(pm.find_module("x.slip", b"slipnet-enc://..."))
        self.assertIsNone(pm.find_module("x.txt", b"plain text"))

    def test_find_by_prefix(self):
        mod = pm.find_module("input.txt", b"darktunnel://abc")
        self.assertIsNotNone(mod)
        self.assertEqual(mod.name, "DarkTunnel")


# ------------------------------
class LinkConfigTests(unittest.TestCase):
    VLESS = "vless://uuid-1234@example.com:443?type=ws&security=tls&host=cdn.example.com&path=/vless&sni=example.com&flow=xtls-rprx-vision#My%20Server"
    TROJAN = "trojan://pass123@t.example.com:443?security=reality&pbk=KEY&sid=ab&sni=t.example.com#trojan1"
    SS = "ss://" + base64.b64encode(b"aes-256-gcm:sspass").decode().rstrip("=") + "@1.2.3.4:8388#ss1"
    SOCKS = "socks://user:pw@5.6.7.8:1080#socks1"

    def test_vless_parsing(self):
        ob = link_config.parse_single_link(self.VLESS)
        self.assertEqual(ob["protocol"], "vless")
        entry = ob["settings"]
        self.assertEqual(entry["address"], "example.com")
        self.assertEqual(entry["port"], 443)
        self.assertEqual(entry["id"], "uuid-1234")
        self.assertEqual(entry["flow"], "xtls-rprx-vision")
        stream = ob["streamSettings"]
        self.assertEqual(stream["network"], "ws")
        self.assertEqual(stream["security"], "tls")
        self.assertEqual(stream["tlsSettings"]["serverName"], "example.com")
        self.assertEqual(stream["wsSettings"]["path"], "/vless")
        self.assertEqual(ob["_remarks"], "My Server")

    def test_vmess_parsing(self):
        import urllib.parse
        payload = {
            "v": "2", "ps": "vm", "add": "vm.example.com", "port": "8443",
            "id": "aaaa-bbbb", "aid": "0", "scy": "auto",
            "net": "ws", "host": "h.example.com", "path": "/vm",
            "tls": "tls", "sni": "s.example.com", "type": "",
        }
        link = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
        ob = link_config.parse_single_link(link)
        entry = ob["settings"]
        self.assertEqual(entry["address"], "vm.example.com")
        self.assertEqual(entry["id"], "aaaa-bbbb")
        self.assertEqual(ob["streamSettings"]["wsSettings"]["path"], "/vm")

    def test_trojan_reality(self):
        ob = link_config.parse_single_link(self.TROJAN)
        server = ob["settings"]
        self.assertEqual(server["password"], "pass123")
        reality = ob["streamSettings"]["realitySettings"]
        self.assertEqual(reality["publicKey"], "KEY")
        self.assertEqual(reality["shortId"], "ab")

    def test_ss_and_socks(self):
        ss = link_config.parse_single_link(self.SS)
        server = ss["settings"]
        self.assertEqual(server["method"], "aes-256-gcm")
        self.assertEqual(server["password"], "sspass")
        self.assertEqual(server["address"], "1.2.3.4")
        socks = link_config.parse_single_link(self.SOCKS)
        self.assertEqual(socks["settings"]["user"], "user")

    def test_full_config_structure(self):
        config = link_config.build_v2ray_config([self.VLESS, self.TROJAN, self.SS, self.SOCKS])
        self.assertEqual(len(config["inbounds"]), 2)
        tags = [ob["tag"] for ob in config["outbounds"]]
        self.assertEqual(tags, ["proxy", "proxy2", "proxy3", "proxy4", "direct", "block"])
        self.assertEqual(config["outbounds"][0]["tag"], "proxy")
        self.assertEqual(config["outbounds"][0]["tag"], "proxy")
        text = link_config.config_to_json(config)
        parsed = json.loads(text)
        self.assertIn("inbounds", parsed)
        self.assertNotIn("_remarks", parsed)

    def test_invalid_link(self):
        with self.assertRaises(link_config.LinkParseError):
            link_config.build_v2ray_config([])


class AetherLearningsTests(unittest.TestCase):
    """Behaviors ported from the Aether Desktop parser."""

    def test_vmess_uri_form(self):
        # v2rayN-style plain URI vmess link, not the base64 JSON form.
        link = "vmess://11111111-2222-3333-4444-555555555555@vm.example.com:8443?type=grpc&security=tls&sni=s.example.com&serviceName=grpc-svc#uri-form"
        ob = link_config.parse_single_link(link)
        self.assertEqual(ob["protocol"], "vmess")
        entry = ob["settings"]
        self.assertEqual(entry["address"], "vm.example.com")
        self.assertEqual(entry["id"], "11111111-2222-3333-4444-555555555555")
        stream = ob["streamSettings"]
        self.assertEqual(stream["network"], "grpc")
        self.assertEqual(stream["grpcSettings"]["serviceName"], "grpc-svc")
        self.assertEqual(stream["tlsSettings"]["serverName"], "s.example.com")
        self.assertEqual(ob["_remarks"], "uri-form")

    def test_vmess_json_grpc_mode(self):
        payload = {"v": "2", "ps": "g", "add": "g.example.com", "port": "443",
                   "id": "aaaa-bbbb", "aid": "0", "net": "grpc", "path": "gnrpc", "tls": "tls"}
        link = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
        ob = link_config.parse_single_link(link)
        g = ob["streamSettings"]["grpcSettings"]
        self.assertEqual(g["serviceName"], "gnrpc")
        self.assertFalse(g["multiMode"])

    def test_subscription_base64_body(self):
        links = ["vless://11111111-2222-3333-4444-555555555555@a.com:443?security=tls#one",
                 "trojan://p@b.com:443#two"]
        body = base64.b64encode("\n".join(links).encode()).decode()
        # extract_links must unwrap the whole-text base64 subscription
        extracted = link_config.extract_links(body)
        self.assertEqual(len(extracted), 2)
        config = link_config.build_config_from_text(body)
        self.assertEqual(len(config["outbounds"]), 4)  # 2 proxies + direct + block

    def test_wireguard_link(self):
        link = "wireguard://PRIVATEKEY@wg.example.com:51820?publickey=PEERKEY&address=10.5.0.2/32&presharedkey=PSK&mtu=1420#wg1"
        ob = link_config.parse_single_link(link)
        self.assertEqual(ob["protocol"], "wireguard")
        s = ob["settings"]
        self.assertEqual(s["secretKey"], "PRIVATEKEY")
        self.assertEqual(s["address"], ["10.5.0.2/32"])
        self.assertEqual(s["mtu"], 1420)
        peer = s["peers"][0]
        self.assertEqual(peer["publicKey"], "PEERKEY")
        self.assertEqual(peer["preSharedKey"], "PSK")
        self.assertEqual(peer["endpoint"], "wg.example.com:51820")
        self.assertEqual(peer["allowedIPs"], ["0.0.0.0/0", "::/0"])
        # wireguard outbounds work inside a full config too
        config = link_config.build_v2ray_config([link])
        self.assertEqual(config["outbounds"][0]["protocol"], "wireguard")

    def test_transport_aliases_and_security(self):
        base = "vless://uuid-1234@example.com:443?security=reality&pbk=PBK&fp=firefox"
        ob = link_config.parse_single_link(base + "&type=tcp&flow=xtls-rprx-vision#r1")
        stream = ob["streamSettings"]
        self.assertEqual(stream["network"], "raw")          # tcp -> raw (Aether)
        self.assertEqual(stream["security"], "reality")
        self.assertEqual(stream["realitySettings"]["publicKey"], "PBK")
        self.assertEqual(stream["realitySettings"]["fingerprint"], "firefox")
        # xtls is mapped to tls
        ob2 = link_config.parse_single_link(
            "vless://uuid-1234@example.com:443?security=xtls&type=ws&path=/x#r2")
        self.assertEqual(ob2["streamSettings"]["security"], "tls")

    def test_trojan_defaults_to_tls(self):
        ob = link_config.parse_single_link("trojan://pw@t.com:443#t")
        # Aether: trojan without security param still gets TLS
        self.assertEqual(ob["streamSettings"]["security"], "tls")

    def test_socks5_scheme_alias(self):
        ob = link_config.parse_single_link("socks5://u:p@1.2.3.4:1080#s5")
        self.assertEqual(ob["protocol"], "socks")
        self.assertEqual(ob["settings"]["user"], "u")

    def test_user_instructions_apply(self):
        link = "vless://uuid-1234@example.com:443?security=tls#srv"
        config = link_config.build_v2ray_config([link], "پورت 2080 همه ترافیک بلاک تبلیغات")
        self.assertEqual(config["inbounds"][0]["port"], 2080)
        self.assertTrue(any(r["outboundTag"] == "block" for r in config["routing"]["rules"]))

    def test_build_xray_outbounds_links_mode(self):
        text = "vless://uuid-1234@example.com:443?security=tls#ok\nnot-a-link"
        outbounds, errors = link_config.build_xray_outbounds(text)
        self.assertEqual(len(outbounds), 1)
        self.assertEqual(outbounds[0]["protocol"], "vless")
        text = link_config.outbounds_to_json(outbounds)
        parsed = json.loads(text)
        self.assertIn("protocol", parsed)  # single outbound -> object, not array

    def test_bom_and_multilink_limit(self):
        text = "\ufeffvless://uuid-1234@example.com:443?security=tls#bom"
        links = link_config.parse_share_links(text)
        self.assertEqual(len(links), 1)


def _fake_tme_page(channel: str, posts: list[tuple[int, str, str, str | None]]) -> str:
    """Build a minimal t.me/s/<channel> HTML page like the real preview page.
    posts: (message_id, file_name, size_text, posted_at_or_None)"""
    blocks = []
    for msg_id, name, size, posted in posts:
        posted = posted or "2026-01-01T10:00:00+00:00"
        doc = ""
        if name:
            doc = (
                f'<a class="tgme_widget_message_document" href="#">'
                f'<div class="tgme_widget_message_document_title">{name}</div>'
                f'<div class="tgme_widget_message_document_extra">{size}</div></a>'
            )
        blocks.append(
            f'<div data-post="{channel}/{msg_id}" class="tgme_widget_message">'
            f'{doc}<span class="tgme_widget_message_date"><time datetime="{posted}">'
            f"Jan 1</time></span></div>"
        )
    return "<html><body>" + "".join(blocks) + "</body></html>"


if __name__ == "__main__":
    unittest.main()
