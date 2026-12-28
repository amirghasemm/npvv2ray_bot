/* npv-core.js — NapsternetV (.npvt / .npvs) -> V2Ray share links.
 * Pure client-side port of the NCore toolkit (white-box AES-CTR, NPVO1
 * sentinel decoding, flat-profile -> URI conversion). No dependencies.
 * Works in browsers and Node (for testing).
 */
(function (global) {
  "use strict";

  // ---------------- base64 helpers ----------------
  function b64ToBytes(str) {
    var s = String(str).replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    s = s.replace(/[^A-Za-z0-9+/=]/g, "");
    while (s.length % 4) s += "=";
    if (/[^A-Za-z0-9+/=]/.test(s)) throw new Error("bad base64");
    var n = s.length;
    while (n > 0 && s.charAt(n - 1) === "=") n--;
    var outLen = Math.floor(n * 6 / 8);
    var bytes = new Uint8Array(outLen);
    var acc = 0, bits = 0, p = 0;
    for (var i = 0; i < n; i++) {
      var c = s.charCodeAt(i);
      var v = c >= 65 && c <= 90 ? c - 65
        : c >= 97 && c <= 122 ? c - 97 + 26
        : c >= 48 && c <= 57 ? c - 48 + 52
        : c === 43 ? 62 : c === 47 ? 63 : -1;
      if (v < 0) throw new Error("bad base64 char");
      acc = (acc << 6) | v; bits += 6;
      if (bits >= 8) { bits -= 8; bytes[p++] = (acc >> bits) & 0xFF; }
    }
    return bytes;
  }
  function bytesToB64(bytes) {
    var A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var out = "";
    for (var i = 0; i < bytes.length; i += 3) {
      var b0 = bytes[i];
      var b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
      var b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
      out += A[b0 >> 2] + A[((b0 & 3) << 4) | (b1 >> 4)];
      out += i + 1 < bytes.length ? A[((b1 & 15) << 2) | (b2 >> 6)] : "=";
      out += i + 2 < bytes.length ? A[b2 & 63] : "=";
    }
    return out;
  }
  function bytesToB64Url(bytes) {
    return bytesToB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  // ---------------- white-box AES-CTR ----------------
  function WBAESCTR(blob) {
    this.u8 = blob;
    this.u32 = new Uint32Array(blob.buffer, blob.byteOffset, Math.floor(blob.length / 4));
    this.nr = this.u32[0];
    this.roundStride = 16 * 256 * 4 * 2 + 96 * 256; // tyboxes+mbl+xor per round
    this.tLastOff = 4 + (this.nr - 1) * this.roundStride;
  }
  WBAESCTR.prototype._tybox = function (rnd, box, b) {
    return this.u32[1 + rnd * (this.roundStride >> 2) + box * 256 + b];
  };
  WBAESCTR.prototype._mbl = function (rnd, box, b) {
    return this.u32[1 + rnd * (this.roundStride >> 2) + 16 * 256 + box * 256 + b];
  };
  WBAESCTR.prototype._xor = function (rnd, slot, a, b) {
    return this.u8[4 + rnd * this.roundStride + 2 * 16 * 256 * 4 + slot * 256 + a * 16 + b];
  };
  WBAESCTR.prototype._tlast = function (i, b) {
    return this.u8[this.tLastOff + i * 256 + b];
  };
  WBAESCTR.prototype._shiftRows = function (s) {
    var O = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];
    var r = new Uint8Array(16);
    for (var i = 0; i < 16; i++) r[i] = s[O[i]];
    return r;
  };
  WBAESCTR.prototype._encryptBlock = function (block) {
    var rnd, col, j, base, slot, hi, lo;
    var buf = new Uint8Array(block);
    for (rnd = 0; rnd < this.nr - 1; rnd++) {
      buf = this._shiftRows(buf);
      for (col = 0; col < 4; col++) {
        base = col * 4;
        var c = [
          this._tybox(rnd, base, buf[base]), this._tybox(rnd, base + 1, buf[base + 1]),
          this._tybox(rnd, base + 2, buf[base + 2]), this._tybox(rnd, base + 3, buf[base + 3])
        ];
        for (j = 0; j < 4; j++) {
          slot = col * 24 + j * 6; hi = 28 - j * 8; lo = 24 - j * 8;
          var b10 = this._xor(rnd, slot, (c[0] >>> hi) & 15, (c[1] >>> hi) & 15);
          var b11 = this._xor(rnd, slot + 1, (c[2] >>> hi) & 15, (c[3] >>> hi) & 15);
          var idx2 = this._xor(rnd, slot + 2, (c[0] >>> lo) & 15, (c[1] >>> lo) & 15);
          var idx3 = this._xor(rnd, slot + 3, (c[2] >>> lo) & 15, (c[3] >>> lo) & 15);
          var val5 = this._xor(rnd, slot + 5, idx2, idx3);
          var val4 = this._xor(rnd, slot + 4, b10 & 255, b11 & 255);
          buf[base + j] = (val5 | (val4 << 4)) & 255;
        }
        var d = [
          this._mbl(rnd, base, buf[base]), this._mbl(rnd, base + 1, buf[base + 1]),
          this._mbl(rnd, base + 2, buf[base + 2]), this._mbl(rnd, base + 3, buf[base + 3])
        ];
        for (j = 0; j < 4; j++) {
          slot = col * 24 + j * 6; hi = 28 - j * 8; lo = 24 - j * 8;
          var e0 = this._xor(rnd, slot, (d[0] >>> hi) & 15, (d[1] >>> hi) & 15);
          var e1 = this._xor(rnd, slot + 1, (d[2] >>> hi) & 15, (d[3] >>> hi) & 15);
          var e2 = this._xor(rnd, slot + 2, (d[0] >>> lo) & 15, (d[1] >>> lo) & 15);
          var e3 = this._xor(rnd, slot + 3, (d[2] >>> lo) & 15, (d[3] >>> lo) & 15);
          var val4b = this._xor(rnd, slot + 4, e0, e1) & 255;
          var val5b = this._xor(rnd, slot + 5, e2, e3);
          buf[base + j] = ((val4b << 4) | val5b) & 255;
        }
      }
    }
    buf = this._shiftRows(buf);
    var out = new Uint8Array(16);
    for (var i = 0; i < 16; i++) out[i] = this._tlast(i, buf[i]);
    return out;
  };
  WBAESCTR.prototype.decrypt = function (data) {
    if (data.length < 16) throw new Error("ciphertext truncated");
    var counter = new Uint8Array(data.subarray(0, 16));
    var ct = data.subarray(16);
    var out = new Uint8Array(ct.length);
    var ks = null;
    for (var i = 0; i < ct.length; i++) {
      var pos = i & 15;
      if (pos === 0) {
        ks = this._encryptBlock(counter);
        for (var j = 15; j >= 0; j--) {
          counter[j] = (counter[j] + 1) & 255;
          if (counter[j]) break;
        }
      }
      out[i] = ks[pos] ^ ct[i];
    }
    return out;
  };

  // ---------------- sentinel (npvs1:...) ----------------
  var SENT_RE = /^npvs1:([A-Za-z0-9+/_=-]+)$/;
  function decodeSentinelValue(v) {
    if (typeof v !== "string") return v;
    var m = SENT_RE.exec(v);
    if (!m) return v;
    try {
      return new TextDecoder("utf-8").decode(b64ToBytes(m[1]));
    } catch (e) { return v; }
  }
  function decodeProfile(profile) {
    var out = {};
    for (var k in profile) {
      out[k] = typeof profile[k] === "string" ? decodeSentinelValue(profile[k]) : profile[k];
    }
    return out;
  }

  // ---------------- text helpers ----------------
  function txt(v) {
    if (v === null || v === undefined) return "";
    if (typeof v === "boolean") return v ? "true" : "false";
    return String(v).trim();
  }
  function asInt(v, dflt) {
    var n = parseInt(txt(v), 10);
    return isNaN(n) ? (dflt || 0) : n;
  }
  function truthy(v) {
    if (typeof v === "boolean") return v;
    return ["true", "1", "yes"].indexOf(txt(v).toLowerCase()) >= 0;
  }
  function splitAddress(address) {
    var a = txt(address);
    if (a.indexOf("[") === 0) {
      var m = /^\[([^\]]+)\](?::(\d+))?$/.exec(a);
      if (m) return [m[1], asInt(m[2])];
    }
    var parts = a.split(":");
    if (parts.length === 2 && parts[1] !== "" && !isNaN(parts[1])) return [parts[0], asInt(parts[1])];
    return [a, 0];
  }
  function encodeURIComponentSafe(s) {
    return encodeURIComponent(String(s));
  }
  function frag(remarks) { return encodeURIComponentSafe(remarks || "server"); }

  // ---------------- stream settings (flat profile -> Xray shape) ---------
  var NETWORKS = ["tcp", "raw", "ws", "h2", "http", "grpc", "kcp", "quic", "httpupgrade", "xhttp"];
  function streamSettings(p) {
    var network = txt(p.network || "tcp").toLowerCase();
    if (network === "raw") network = "tcp";
    if (NETWORKS.indexOf(network) < 0) network = "tcp";
    var security = txt(p.security || "none").toLowerCase();
    if (["tls", "reality"].indexOf(security) < 0) security = "";
    var stream = { network: network };
    if (security) stream.security = security;

    var host = txt(p.host), path = txt(p.path), headerType = txt(p.headerType);
    if (network === "ws") {
      var ws = {};
      if (path) ws.path = path;
      if (host) ws.headers = { Host: host };
      stream.wsSettings = ws;
    } else if (network === "grpc") {
      var g = {};
      if (txt(p.serviceName)) g.serviceName = txt(p.serviceName);
      var mode = txt(p.mode || p.xhttpMode);
      if (mode === "multi" || mode === "gun") g.multiMode = mode === "multi";
      stream.grpcSettings = g;
    } else if (network === "kcp") {
      var k = {};
      if (headerType && headerType !== "none") k.header = { type: headerType };
      if (txt(p.seed)) k.seed = txt(p.seed);
      stream.kcpSettings = k;
    } else if (network === "quic") {
      var q = {};
      if (txt(p.quicSecurity)) q.security = txt(p.quicSecurity);
      if (txt(p.key)) q.key = txt(p.key);
      stream.quicSettings = q;
    } else if (network === "h2" || network === "http") {
      var h2 = {};
      if (host) h2.host = host.split(",").filter(Boolean);
      if (path) h2.path = path;
      stream.network = "h2"; stream.httpSettings = h2;
    } else if (network === "httpupgrade") {
      var up = {};
      if (path) up.path = path;
      if (host) up.host = host;
      stream.httpupgradeSettings = up;
    } else if (network === "xhttp") {
      var xh = {};
      if (path) xh.path = path;
      if (host) xh.host = host;
      if (txt(p.xhttpMode || p.mode)) xh.mode = txt(p.xhttpMode || p.mode);
      if (txt(p.xhttpExtra)) {
        try { xh.extra = JSON.parse(p.xhttpExtra); } catch (e) { /* keep */ }
      }
      stream.xhttpSettings = xh;
    } else {
      var tcp = {};
      if (headerType && headerType !== "none") {
        tcp.header = { type: headerType };
        var req = {};
        if (path) req.path = [path];
        if (host) req.headers = { Host: host };
        if (req.path || req.headers) tcp.header.request = req;
      }
      stream.tcpSettings = tcp;
    }
    if (security === "tls") {
      var tls = {};
      if (txt(p.sni)) tls.serverName = txt(p.sni);
      var fp = txt(p.fingerPrint || p.fingerprint);
      if (fp) tls.fingerprint = fp;
      if (txt(p.alpn)) tls.alpn = txt(p.alpn).split(",").map(function (s) { return s.trim(); }).filter(Boolean);
      if (truthy(p.tlsAllowInsecure) || truthy(p.insecure)) tls.allowInsecure = true;
      stream.tlsSettings = tls;
    } else if (security === "reality") {
      var r = {};
      if (txt(p.sni)) r.serverName = txt(p.sni);
      var fp2 = txt(p.fingerPrint || p.fingerprint);
      if (fp2) r.fingerprint = fp2;
      if (txt(p.publicKey)) r.publicKey = txt(p.publicKey);
      if (p.shortId !== undefined) r.shortId = txt(p.shortId);
      if (txt(p.spiderX)) r.spiderX = txt(p.spiderX);
      stream.realitySettings = r;
    }
    return stream;
  }

  // ---------------- URI params from streamSettings ----------------
  var PROXY_PROTOCOLS = ["vless", "vmess", "trojan", "shadowsocks", "socks", "http"];
  function streamParams(stream) {
    var params = {};
    if (!stream) return params;
    var network = txt(stream.network || "tcp");
    if (network === "raw") network = "tcp";
    params.type = network;
    var security = txt(stream.security || "");
    if (security && security !== "none") params.security = security;
    else if (["ws", "grpc", "httpupgrade"].indexOf(network) >= 0) params.security = "none";

    if (security === "tls") {
      var tls = stream.tlsSettings || {};
      if (tls.serverName) params.sni = String(tls.serverName);
      if (tls.fingerprint) params.fp = String(tls.fingerprint);
      if (tls.alpn && tls.alpn.length) params.alpn = tls.alpn.join(",");
      if (tls.allowInsecure) params.allowInsecure = "1";
    } else if (security === "reality") {
      var r = stream.realitySettings || {};
      if (r.serverName) params.sni = String(r.serverName);
      if (r.fingerprint) params.fp = String(r.fingerprint);
      if (r.publicKey) params.pbk = String(r.publicKey);
      if (r.shortId !== undefined && r.shortId !== "") params.sid = String(r.shortId);
      if (r.spiderX) params.spx = String(r.spiderX);
    }
    if (network === "ws") {
      var ws = stream.wsSettings || {};
      if (ws.path) params.path = String(ws.path);
      var wh = ws.headers || {};
      var host = ws.host || wh.Host || wh.host;
      if (host) params.host = String(host);
    } else if (network === "grpc") {
      var g = stream.grpcSettings || {};
      if (g.serviceName) params.serviceName = String(g.serviceName);
      if (g.multiMode) params.mode = "multi";
    } else if (network === "kcp") {
      var k = stream.kcpSettings || {};
      var ht = (k.header || {}).type;
      if (ht && ht !== "none") params.headerType = String(ht);
      if (k.seed) params.seed = String(k.seed);
    } else if (network === "httpupgrade") {
      var up = stream.httpupgradeSettings || {};
      if (up.path) params.path = String(up.path);
      if (up.host) params.host = String(up.host);
    } else if (network === "h2" || network === "h3") {
      var h2 = stream.httpSettings || {};
      if (h2.path) params.path = String(h2.path);
      if (h2.host) params.host = h2.host.join ? h2.host.join(",") : String(h2.host);
    } else if (network === "xhttp") {
      var xh = stream.xhttpSettings || {};
      if (xh.path) params.path = String(xh.path);
      if (xh.host) params.host = String(xh.host);
      if (xh.mode) params.mode = String(xh.mode);
      if (xh.extra) params.extra = JSON.stringify(xh.extra);
    } else if (network === "tcp") {
      var tcp = stream.rawSettings || stream.tcpSettings || {};
      var ht2 = (tcp.header || {}).type;
      if (ht2 && ht2 !== "none") params.headerType = String(ht2);
    }
    return params;
  }
  function queryString(params) {
    var parts = [];
    for (var k in params) {
      if (params[k] !== "") parts.push(encodeURIComponentSafe(k) + "=" + encodeURIComponentSafe(params[k]));
    }
    return parts.join("&");
  }
  function hostPort(address, port) {
    port = parseInt(port, 10);
    var a = String(address).trim();
    if (a.indexOf("[") === 0) return a + ":" + port;
    if (a.indexOf(":") >= 0) return "[" + a + "]:" + port;
    return a + ":" + port;
  }

  // ---------------- outbound -> URI ----------------
  function endpoint(outbound) {
    var s = outbound.settings || {};
    var entry = (s.vnext && s.vnext[0]) || (s.servers && s.servers[0]) || s;
    if (!entry.address) return null;
    return { entry: entry, user: (entry.users && entry.users[0]) || entry };
  }
  function vlessUri(outbound, stream, remarks) {
    var ep = endpoint(outbound), entry = ep.entry, user = ep.user;
    var params = { encryption: String(user.encryption || "none") };
    if (user.flow) params.flow = String(user.flow);
    var sp = streamParams(stream);
    for (var k in sp) params[k] = sp[k];
    var qs = queryString(params);
    return "vless://" + (user.id || "") + "@" + hostPort(entry.address, entry.port) +
      (qs ? "?" + qs : "") + "#" + frag(remarks);
  }
  function vmessUri(outbound, stream, remarks) {
    var ep = endpoint(outbound), entry = ep.entry, user = ep.user;
    var sp = streamParams(stream);
    var security = txt(stream && stream.security);
    var net = sp.type || "tcp", type = sp.headerType || "", path = sp.path || "";
    if (net === "grpc") { path = sp.serviceName || ""; type = sp.mode || "gun"; }
    else if (net === "kcp") path = sp.seed || "";
    else if (net === "xhttp") type = sp.mode || "";
    var payload = {
      v: "2", ps: remarks,
      add: String(entry.address || ""), port: String(entry.port || ""),
      id: String(user.id || ""), aid: String(user.alterId || 0),
      scy: String(user.security || "auto"),
      net: net, type: type,
      host: sp.host || "", path: path,
      tls: (security === "tls" || security === "reality") ? security : "",
      sni: sp.sni || "", fp: sp.fp || "", alpn: sp.alpn || ""
    };
    var json = JSON.stringify(payload);
    return "vmess://" + bytesToB64(new TextEncoder().encode(json));
  }
  function trojanUri(outbound, stream, remarks) {
    var entry = endpoint(outbound).entry;
    var params = {};
    if (entry.flow) params.flow = String(entry.flow);
    var sp = streamParams(stream);
    for (var k in sp) params[k] = sp[k];
    if (!params.security) params.security = "none";  // trojan links default to TLS
    var qs = queryString(params);
    return "trojan://" + encodeURIComponentSafe(entry.password || "") + "@" +
      hostPort(entry.address, entry.port) + (qs ? "?" + qs : "") + "#" + frag(remarks);
  }
  function ssUri(outbound, remarks) {
    var entry = endpoint(outbound).entry;
    var userinfo = bytesToB64Url(new TextEncoder().encode(entry.method + ":" + entry.password));
    return "ss://" + userinfo + "@" + hostPort(entry.address, entry.port) + "#" + frag(remarks);
  }
  function socksUri(outbound, remarks) {
    var ep = endpoint(outbound), entry = ep.entry, user = ep.user;
    var userinfo = "";
    if (user.user) {
      userinfo = encodeURIComponentSafe(user.user);
      if (user.pass) userinfo += ":" + encodeURIComponentSafe(user.pass);
      userinfo += "@";
    }
    return "socks://" + userinfo + hostPort(entry.address, entry.port) + "#" + frag(remarks);
  }

  function outboundToUri(outbound, remarks) {
    if (!outbound || !endpoint(outbound)) return null;
    var proto = String(outbound.protocol || "").toLowerCase();
    var stream = outbound.streamSettings || {};
    if (proto === "vless") return vlessUri(outbound, stream, remarks);
    if (proto === "vmess") return vmessUri(outbound, stream, remarks);
    if (proto === "trojan") return trojanUri(outbound, stream, remarks);
    if (proto === "shadowsocks") return ssUri(outbound, remarks);
    if (proto === "socks" || proto === "http") return socksUri(outbound, remarks);
    return null;
  }

  // ---------------- flat profile -> outbound ----------------
  var CONFIG_TYPES = { 1: "vmess", 3: "shadowsocks", 5: "vless", 6: "trojan" };
  function flatToOutbound(profile) {
    var kind = CONFIG_TYPES[asInt(profile.configType)];
    var address = txt(profile.server);
    var port = asInt(profile.serverPort || profile.port);
    if (!address) {
      var split = splitAddress(txt(profile.address));
      address = split[0];
      port = port || split[1];
    }
    if (!kind || !address || port <= 0) return null;

    var password = txt(profile.password);
    var method = txt(profile.method);
    var flow = txt(profile.flow);
    var stream = streamSettings(profile);
    var outbound = { tag: "proxy", protocol: kind };

    if (kind === "vless") {
      var user = { id: password, encryption: method || "none" };
      if (flow) user.flow = flow;
      outbound.settings = { vnext: [{ address: address, port: port, users: [user] }] };
    } else if (kind === "vmess") {
      outbound.settings = {
        vnext: [{ address: address, port: port, users: [{
          id: password, alterId: asInt(profile.alterId), security: method || "auto"
        }] }]
      };
    } else if (kind === "trojan") {
      var server = { address: address, port: port, password: password };
      if (flow) server.flow = flow;
      outbound.settings = { servers: [server] };
    } else if (kind === "shadowsocks") {
      outbound.settings = { servers: [{ address: address, port: port, method: method, password: password }] };
      stream = { network: "tcp", tcpSettings: {} };
    }
    outbound.streamSettings = stream;
    return outbound;
  }
  function socksFlatUri(profile, remarks) {
    var host = txt(profile.server);
    var port = asInt(profile.serverPort || profile.port);
    if (!host) {
      var split = splitAddress(txt(profile.address));
      host = split[0]; port = port || split[1];
    }
    if (!host || port <= 0) return null;
    var user = txt(profile.username), pwd = txt(profile.password);
    var userinfo = (user || pwd) ? (user + ":" + pwd + "@") : "";
    var token = bytesToB64(new TextEncoder().encode(userinfo + host + ":" + port));
    return "socks://" + token + "#" + frag(remarks);
  }

  // full v2rayJson config -> proxy outbound
  function findProxyOutbound(config) {
    var obs = config.outbounds || [];
    for (var i = 0; i < obs.length; i++) if (obs[i].tag === "proxy") return obs[i];
    for (var j = 0; j < obs.length; j++)
      if (PROXY_PROTOCOLS.indexOf(String(obs[j].protocol || "").toLowerCase()) >= 0) return obs[j];
    return null;
  }

  // one {name, address, v2rayProfile} record -> URI
  function itemToUri(item) {
    if (!item || typeof item !== "object") return null;
    var profile = item.v2rayProfile;
    if (typeof profile !== "object" || !profile) {
      // maybe a bare flat profile or full config
      if (item.configType) profile = item;
      else if (item.outbounds) {
        return outboundToUri(findProxyOutbound(item), txt(item.remarks) || "config");
      } else return null;
    }
    profile = decodeProfile(profile);
    var remarks = txt(profile.remarks) || txt(item.name) || txt(profile.remarks) || "server";

    var vj = profile.v2rayJson;
    if (typeof vj === "string" && vj.trim()) {
      try {
        var config = JSON.parse(vj);
        var outb = findProxyOutbound(config);
        var uri = outboundToUri(outb, txt(config.remarks) || remarks);
        if (uri) return uri;
      } catch (e) { /* fall through to flat */ }
    }
    var ctype = asInt(profile.configType);
    if (ctype === 4) return socksFlatUri(profile, remarks);
    if (!txt(profile.server) && txt(item.address)) profile.address = txt(item.address);
    var outbound = flatToOutbound(profile);
    if (!outbound) return null;
    return outboundToUri(outbound, remarks);
  }

  // ---------------- OpenVPN .ovpn config -> ovpn:// share link ----------------
  // Extracts the profile name and remote endpoints from an OpenVPN client
  // config and emits an ovpn:// link (config base64 in the URL fragment),
  // the convention used by Hiddify and other multi-protocol clients.
  function ovpnExtract(text) {
    var name = "";
    var remotes = [];
    var lines = text.split(/\r?\n/);
    for (var i = 0; i < lines.length; i++) {
      var l = lines[i];
      var m = /^#OVPN_FRIENDLY_PROFILE_NAME=(.*)$/i.exec(l);
      if (m) { name = m[1].trim(); continue; }
      if (/^remote\s+\S+/i.test(l)) {
        var parts = l.trim().split(/\s+/);
        var host = parts[1];
        var port = parts[2] ? parseInt(parts[2], 10) : 0;
        var proto = parts[3] ? parts[3].toLowerCase() : "";
        if (host) remotes.push({ host: host, port: port, proto: proto });
      }
    }
    return { name: name, remotes: remotes };
  }
  function ovpnUri(text) {
    var info = ovpnExtract(text);
    // keep the whole original config intact: it carries certs/keys/auth
    var b64 = bytesToB64(new TextEncoder().encode(text));
    var remarks = info.name || ("openvpn-" + (info.remotes[0] ? info.remotes[0].host : "config"));
    return "ovpn://" + b64 + "#" + frag(remarks);
  }

  // ---------------- NPVT1 / NPVO1 / URI text parsing ----------------
  function parseNpvt1(text, wbaes) {
    var payload = text.replace(/^\s*NPVT1/, "").trim();
    if (/^\s*NPVTSUB1/.test(text)) payload = text.replace(/^\s*NPVTSUB1/, "").trim();
    var parts = payload.split(/\s*,\s*/);
    if (parts.length !== 3) throw new Error("ساختار فایل معتبر نیست (بخش‌ها: " + parts.length + ")");
    var dec = [];
    for (var i = 0; i < 3; i++) {
      var plain = wbaes.decrypt(b64ToBytes(parts[i]));
      var s = new TextDecoder("utf-8", { fatal: true }).decode(plain).trim();
      dec.push(s);
    }
    var servers = JSON.parse(dec[1]);
    if (typeof servers === "string") {
      // subscription payload text (uris or base64)
      return { format: "npvtsub1", textBody: servers, servers: [] };
    }
    if (!Array.isArray(servers)) servers = [];
    return { format: "npvt1", servers: servers };
  }

  // recognize an OpenVPN client config: directive-style text with a
  // `remote host [port] [proto]` line, optionally certificates in tags.
  function isOvpnConfig(text) {
    if (/[<{]/.test(text.charAt(0))) return false;
    if (text.indexOf("://") >= 0) return false;
    if (text.charAt(0) === "{" || text.charAt(0) === "[") return false;
    return /^(client|remote|proto|dev|ca|auth-user-pass|cipher|verb)\b/im.test(text)
      && /^remote\s+\S+/im.test(text)
      && /^dev\s+(tun|tap)/im.test(text);
  }

  function decodePayloadText(text, wbaes) {
    text = text.replace(/^\uFEFF/, "").trim();
    if (/^npvt:\/\//i.test(text)) text = "NPVT1\n" + text.replace(/^npvt:\/\//i, "");
    if (isOvpnConfig(text)) return { format: "ovpn", uris: [ovpnUri(text)] };
    if (/^NPVO1/i.test(text)) {
      var body = text.replace(/^NPVO1/, "").trim();
      var parsed = JSON.parse(body);
      var configs = parsed.configs || parsed;
      if (!Array.isArray(configs)) configs = [];
      return { format: "npvo1", servers: configs };
    }
    if (/^(NPVT1|NPVTSUB1)/i.test(text)) return parseNpvt1(text, wbaes);
    if (text.indexOf("://") >= 0 && text.charAt(0) !== "{" && text.charAt(0) !== "[") {
      return { format: "uris", uris: text.split(/\r?\n/).filter(function (l) {
        l = l.trim();
        return l.indexOf("://") >= 0 && l.charAt(0) !== "#";
      }) };
    }
    if (text.charAt(0) === "{" || text.charAt(0) === "[") {
      var j = JSON.parse(text);
      var cfgs = (j && j.configs) || (Array.isArray(j) ? j : null);
      if (cfgs) return { format: "json", servers: cfgs };
      if (j && j.servers) return { format: "json", servers: j.servers };
    }
    // base64 subscription body
    try {
      var decoded = new TextDecoder().decode(b64ToBytes(text));
      if (/^([a-z0-9]+):\/\//.test(decoded.trim())) return decodePayloadText(decoded, wbaes);
    } catch (e) { /* not b64 */ }
    throw new Error("فرمت ناشناخته — فایل معتبر NapsternetV یا لیست لینک نیست");
  }

  // ---------------- public API ----------------
  function Core(tablesB64) {
    this.wbaes = new WBAESCTR(b64ToBytes(tablesB64));
  }
  Core.prototype.convertText = function (text) {
    var payload = decodePayloadText(text, this.wbaes);
    var links = [], notes = [];
    var servers = payload.servers || [];
    for (var i = 0; i < servers.length; i++) {
      var item = servers[i];
      if (typeof item === "string") {
        var s = item.trim();
        if (s.indexOf("://") >= 0) links.push(s);
        continue;
      }
      var uri = itemToUri(item);
      if (uri) links.push(uri);
      else notes.push(txt(item && item.name) || "unnamed");
    }
    if (payload.uris) links = payload.uris.concat(links);
    if (payload.textBody) {
      var sub = this.convertText(payload.textBody);
      links = sub.links.concat(links);
      notes = sub.notes.concat(notes);
    }
    // dedupe, keep order
    var seen = {}, uniq = [];
    for (var k = 0; k < links.length; k++) {
      if (!seen[links[k]]) { seen[links[k]] = 1; uniq.push(links[k]); }
    }
    return { format: payload.format, links: uniq, notes: notes };
  };
  Core.prototype.convertBytes = function (bytes) {
    var head = new TextDecoder("utf-8", { fatal: false }).decode(bytes.subarray(0, 8));
    if (head.indexOf("NPVS") === 0 && !/^NPVS\s/.test(head)) {
      // Binary/encrypted NPVS envelope: handled by the Python side
      // (npvs_crypto.py) which supports Gen-1/Gen-2 decryption + passwords.
      throw new Error("NPVS_BINARY");
    }
    var text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return this.convertText(text);
  };

  global.NpvCore = Core;
  global.NpvCoreHelpers = { b64ToBytes: b64ToBytes, bytesToB64: bytesToB64 };
  if (typeof module !== "undefined" && module.exports) module.exports = Core;
})(typeof window !== "undefined" ? window : globalThis);


const fs = require("node:fs");
const Core = module.exports;
const TABLES_B64 = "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AQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEADw4NDAsKCQgICQoLDA0ODwABAgMEBQYHCQgLCg0MDw4BAAMCBQQHBgoLCAkODwwNAgMAAQYHBAULCgkIDw4NDAMCAQAHBgUEDA0ODwgJCgsEBQYHAAECAw0MDw4JCAsKBQQHBgEAAwIODwwNCgsICQYHBAUCAwABDw4NDAsKCQgHBgUEAwIBAAABAgMEBQYHCAkKCwwNDg8BAAMCBQQHBgkICwoNDA8OAgMAAQYHBAUKCwgJDg8MDQMCAQAHBgUECwoJCA8ODQwEBQYHAAECAwwNDg8ICQoLBQQHBgEAAwINDA8OCQgLCgYHBAUCAwABDg8MDQoLCAkHBgUEAwIBAA8ODQwLCgkICAkKCwwNDg8AAQIDBAUGBwkICwoNDA8OAQADAgUEBwYKCwgJDg8MDQIDAAEGBwQFCwoJCA8ODQwDAgEABwYFBAwNDg8ICQoLBAUGBwABAgMNDA8OCQgLCgUEBwYBAAMCDg8MDQoLCAkGBwQFAgMAAQ8ODQwLCgkIBwYFBAMCAQAAAQIDBAUGBwgJCgsMDQ4PAQADAgUEBwYJCAsKDQwPDgIDAAEGBwQFCgsICQ4PDA0DAgEABwYFBAsKCQgPDg0MBAUGBwABAgMMDQ4PCAkKCwUEBwYBAAMCDQwPDgkICwoGBwQFAgMAAQ4PDA0KCwgJBwYFBAMCAQAPDg0MCwoJCAgJCgsMDQ4PAAECAwQFBgcJCAsKDQwPDgEAAwIFBAcGCgsICQ4PDA0CAwABBgcEBQsKCQgPDg0MAwIBAAcGBQQMDQ4PCAkKCwQFBgcAAQIDDQwPDgkICwoFBAcGAQADAg4PDA0KCwgJBgcEBQIDAAEPDg0MCwoJCAcGBQQDAgEAAAECAwQFBgcICQoLDA0ODwEAAwIFBAcGCQgLCg0MDw4CAwABBgcEBQoLCAkODwwNAwIBAAcGBQQLCgkIDw4NDAQFBgcAAQIDDA0ODwgJCgsFBAcGAQADAg0MDw4JCAsKBgcEBQIDAAEODwwNCgsICQcGBQQDAgEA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";
const core = new Core(TABLES_B64);
try {
  const input = fs.readFileSync(0);
  const result = core.convertBytes(new Uint8Array(input));
  process.stdout.write(JSON.stringify(result));
} catch (err) {
  process.stderr.write(String(err && err.message ? err.message : err));
  process.exitCode = 1;
}
