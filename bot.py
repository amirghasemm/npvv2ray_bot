"""Command handlers. All methods run on one worker thread except collect jobs."""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from . import collector, convert, formats, links, npvs
from .telegram import Telegram, TelegramError

log = logging.getLogger("npvbot")

MAX_FILE_SIZE = 2 * 1024 * 1024  # real config files are a few KB
MAX_TEXT_SIZE = 256 * 1024
PENDING_TTL = 15 * 60
PENDING_MAX = 3
MAX_PASS_ATTEMPTS = 5
LINKS_AS_DOCUMENT = 30
MAX_CHANNELS = 10
SUFFIXES = {".npvt", ".npvs", ".txt", ".json", ".ovpn", ".conf"} | formats.PANTEGNOS_EXTENSIONS

HELP = """ربات تبدیل و ساخت کانفیگ

📄 فایل بفرست (.npvt .npvs .ovpn .conf .txt .json .v2box .slip .nm .hat .dark) تا لینک یا محتوایش را بگیری.
🔗 لینک vless/vmess/trojan/ss/socks/wireguard بفرست تا کانفیگ کامل Xray بسازم.

/config لینک‌ها [پورت 2080] [بلاک تبلیغات] [0.0.0.0]
/links لینک‌ها — فقط outbound ها
/pass رمز — رمز فایل در انتظار (/cancel برای حذف)
/id — آیدی عددی تو (برای ALLOWED_USERS)
/collect [@کانال‌ها] [تعداد] — فایل‌های npvt جدید کانال‌های عمومی
/configs [@کانال‌ها] — آخرین لینک‌های پروکسی کانال‌ها
/channels @ch1 @ch2 — ذخیرهٔ کانال‌ها
/collect_reset — فراموش کردن حافظهٔ جمع‌آوری

رمز حدس زده نمی‌شود و فایل‌های ارسالی روی دیسک ذخیره نمی‌شوند."""


@dataclass
class Pending:
    data: bytes
    name: str
    module: object
    expires: float
    attempts: int = 0


class Bot:
    def __init__(self, api: Telegram, data_dir: Path, allowed: set[int] | None = None):
        self.api = api
        self.data_dir = data_dir
        self.allowed = allowed or set()
        self.pending: dict[int, Pending] = {}
        self.collecting = threading.Lock()

    # ------------------------------ dispatch ------------------------------
    def handle(self, update: dict) -> None:
        message = update.get("message")
        if not message or "from" not in message:
            return
        chat, user = message["chat"]["id"], message["from"]["id"]
        text = message.get("text") or message.get("caption") or ""
        if text.split("@")[0].strip() == "/id":
            self.api.send(chat, f"آیدی عددی تو: {user}")
            return
        if self.allowed and user not in self.allowed:
            return
        self.cleanup()
        private = message["chat"].get("type", "private") == "private"
        try:
            if "document" in message:
                self.document(chat, user, message["document"], private)
            elif text.startswith("/"):
                self.command(chat, user, message, text)
            elif text:
                self.text(chat, user, text, private)
        except TelegramError as exc:
            log.warning("%s", exc)
            self.api.send(chat, "ارتباط با تلگرام یا دریافت فایل ناموفق بود؛ دوباره تلاش کن.")
        except Exception:
            log.exception("update failed")
            self.api.send(chat, "خطای داخلی رخ داد.")

    def cleanup(self) -> None:
        now = time.monotonic()
        for user in [u for u, p in self.pending.items() if p.expires <= now]:
            del self.pending[user]

    def command(self, chat: int, user: int, message: dict, text: str) -> None:
        head, *rest = text.split(maxsplit=1)
        name = head[1:].split("@")[0].lower()
        args = rest[0].strip() if rest else ""
        reply = message.get("reply_to_message") or {}
        if name in ("start", "help"):
            self.api.send(chat, HELP)
        elif name == "pass":
            self.password(chat, user, message, args)
        elif name == "cancel":
            removed = self.pending.pop(user, None)
            self.api.send(chat, "فایل از حافظه پاک شد." if removed else "فایلی در انتظار نیست.")
        elif name in ("config", "links"):
            typed, options = links.split_links(args)
            quoted = reply.get("text") or reply.get("caption") or ""
            # Options come only from what the user typed, never from quoted posts.
            body = args if typed or not quoted else quoted
            if not body:
                self.api.send(chat, "لینک را بعد از دستور بنویس یا روی پیام لینک‌دار ریپلای کن.")
                return
            self.config(chat, body, options if typed or quoted else "",
                        outbounds_only=name == "links")
        elif name in ("collect", "configs", "channels"):
            self.channels_command(chat, name, args)
        elif name == "collect_reset":
            if not self.collecting.acquire(blocking=False):
                self.api.send(chat, "یک اسکن در حال اجراست؛ کمی بعد بفرست.")
                return
            try:
                state = collector.load_state(self.state_path(chat))
                state.update(checkpoints={}, queue={}, seen=[])
                collector.save_state(self.state_path(chat), state)
            finally:
                self.collecting.release()
            self.api.send(chat, "حافظهٔ جمع‌آوری پاک شد.")
        else:
            self.api.send(chat, "دستور ناشناخته. /help")

    # ------------------------------- inputs -------------------------------
    def document(self, chat: int, user: int, doc: dict, private: bool = True) -> None:
        name = doc.get("file_name") or "input.txt"
        if Path(name).suffix.lower() not in SUFFIXES:
            if private:  # stay quiet about unrelated files in groups
                self.api.send(chat, "این پسوند پشتیبانی نمی‌شود. /help")
            return
        if doc.get("file_size", 0) > MAX_FILE_SIZE:
            self.api.send(chat, "حداکثر حجم فایل ۱۰ مگابایت است.")
            return
        self.process(chat, user, self.api.download(doc["file_id"], MAX_FILE_SIZE), name)

    def text(self, chat: int, user: int, text: str, private: bool = True) -> None:
        data = text.encode("utf-8")
        if len(data) > MAX_TEXT_SIZE:
            self.api.send(chat, "متن بیش از حد بزرگ است.")
            return
        low = text.strip().lower()
        ovpn = low.startswith("client") and "\nremote " in low
        if links.extract_links(text):  # includes base64 subscription bodies
            self.config(chat, text)
        elif (ovpn or formats.find_module("input.txt", data)
              or npvs.looks_like_binary_npvs(data)
              or any(mark in low for mark in ("npvt", "npvo1", "://"))):
            self.process(chat, user, data, "متن ارسالی")
        elif private:
            self.api.send(chat, "لینک یا فایل کانفیگ بفرست. /help")

    # ----------------------------- conversion -----------------------------
    def process(self, chat: int, user: int, data: bytes, name: str, password: str = "") -> bool:
        """Decode/convert one input. Returns True when the pending file is done with."""
        module = None
        if not npvs.looks_like_binary_npvs(data):
            module = formats.find_module(name, data)
        try:
            if module:
                output = module.decode(data, password)
            else:
                payload, creator = convert.convert(data, password)
        except (npvs.NpvPasswordRequired, formats.ConfigPasswordRequired):
            self.pending.pop(user, None)
            while len(self.pending) >= PENDING_MAX:
                del self.pending[min(self.pending, key=lambda u: self.pending[u].expires)]
            self.pending[user] = Pending(data, name, module, time.monotonic() + PENDING_TTL)
            self.api.send(chat, "این فایل رمز می‌خواهد. در چت خصوصی بفرست:\n/pass رمز\n"
                                "فایل ۱۵ دقیقه فقط در حافظه می‌ماند. حذف: /cancel")
            return False
        except (npvs.NpvInvalidPassword, formats.ConfigInvalidPassword) as exc:
            item = self.pending.get(user)
            if not item:
                self.api.send(chat, str(exc)[:500])
                return False
            item.attempts += 1
            if item.attempts >= MAX_PASS_ATTEMPTS:
                del self.pending[user]
                self.api.send(chat, "رمز اشتباه؛ تلاش‌ها تمام شد و فایل حذف شد.")
            else:
                self.api.send(chat, f"رمز اشتباه است. {MAX_PASS_ATTEMPTS - item.attempts} تلاش باقی مانده.")
            return False
        except ValueError as exc:  # includes ConfigDecodeError and bad UTF-8
            self.api.send(chat, f"تبدیل انجام نشد: {str(exc)[:700]}")
            return False
        except Exception as exc:  # damaged or hostile file
            log.warning("decode failed: %s", type(exc).__name__)
            self.api.send(chat, "فایل خراب است یا ساختارش ناشناخته است.")
            return False

        if module:
            self.deliver(chat, f"// {module.name} — {name}\n\n{output}", "decoded.txt")
            return True
        found = [str(x) for x in payload.get("links", [])]
        if not found:
            self.api.send(chat, "لینک قابل‌استخراجی پیدا نشد.")
        else:
            body = "\n".join(found)
            header = f"تبدیل شد — {name} — {len(found)} لینک"
            # A long link (ovpn://) split over messages would be unusable.
            if len(found) > LINKS_AS_DOCUMENT or len(body) > 3500:
                if not self.api.send_document(chat, "v2ray-links.txt", body.encode(), header):
                    self.api.send(chat, body)
            else:
                self.api.send(chat, f"{header}\n\n{body}")
        if creator:
            self.api.send(chat, f"پیام سازنده: {creator[:500]}")
        if payload.get("notes"):
            self.api.send(chat, "تبدیل‌نشده: " + ", ".join(map(str, payload["notes"][:30])))
        return True

    def deliver(self, chat: int, text: str, filename: str) -> None:
        if len(text) <= 3900 or not self.api.send_document(chat, filename, text.encode()):
            self.api.send(chat, text)

    def password(self, chat: int, user: int, message: dict, password: str) -> None:
        try:
            self.api.call("deleteMessage", {"chat_id": chat, "message_id": message["message_id"]})
        except TelegramError:
            self.api.send(chat, "پیام رمز حذف نشد؛ خودت پاکش کن.")
        if message["chat"].get("type") != "private":
            self.api.send(chat, "رمز را فقط در چت خصوصی بفرست.")
            return
        item = self.pending.get(user)
        if not item:
            self.api.send(chat, "فایلی در انتظار رمز نیست؛ دوباره ارسالش کن.")
        elif not password:
            self.api.send(chat, "شکل درست: /pass رمز")
        elif self.process(chat, user, item.data, item.name, password):
            self.pending.pop(user, None)

    def config(self, chat: int, text: str, options: str = "",
               outbounds_only: bool = False) -> None:
        if len(text.encode()) > MAX_TEXT_SIZE:
            self.api.send(chat, "متن بیش از حد بزرگ است.")
            return
        try:
            if outbounds_only:
                outbounds, errors = links.build_xray_outbounds(text)
                if not outbounds:
                    raise links.LinkParseError("لینک معتبری پیدا نشد. " + " | ".join(errors[:3]))
                output, filename, count = (links.outbounds_to_json(outbounds),
                                           "xray-outbounds.json", len(outbounds))
            else:
                config = links.build_config_from_text(text, options[:200])
                output, filename = links.config_to_json(config), "v2ray-config.json"
                count = len(config["outbounds"]) - 2
                listen = config["inbounds"][0]["listen"]
        except links.LinkParseError as exc:
            self.api.send(chat, f"ساخت کانفیگ ممکن نشد: {str(exc)[:500]}")
            return
        caption = f"تعداد سرور: {count}"
        if not outbounds_only:
            if count > 1:
                caption += " (انتخاب خودکار سریع‌ترین)"
            if config.get("_skipped"):
                caption += f"\nرد شد: {len(config['_skipped'])} — {config['_skipped'][0]}"
            if config.get("_insecure"):
                caption += "\n⚠️ Xray دیگر insecure ندارد؛ گواهی نامعتبر وصل نمی‌شود."
        if not outbounds_only and listen == "0.0.0.0":
            caption += "\n⚠️ پراکسی بدون رمز روی کل شبکهٔ محلی باز است."
        if not self.api.send_document(chat, filename, output.encode(), caption):
            self.api.send(chat, output)

    # ------------------------------ collector -----------------------------
    def state_path(self, chat: int) -> Path:
        return self.data_dir / f"{int(chat)}.json"

    def channels_command(self, chat: int, command: str, args: str) -> None:
        names, limit = [], None
        for token in args.split():
            if token.isdigit():
                limit = max(1, min(int(token), 20))
            elif collector.channel_name(token):
                names.append(collector.channel_name(token))
        names = list(dict.fromkeys(names))[:MAX_CHANNELS]
        # A scan takes many seconds; keep it off the worker, one at a time.
        if not self.collecting.acquire(blocking=False):
            self.api.send(chat, "یک اسکن در حال اجراست؛ کمی بعد بفرست.")
            return
        started = False
        try:
            state = collector.load_state(self.state_path(chat))
            if command == "channels":
                if names:
                    state["channels"] = names
                    collector.save_state(self.state_path(chat), state)
                self.api.send(chat, "کانال‌ها: " + (" ".join(f"@{c}" for c in state["channels"]) or "خالی"))
                return
            if names and not state["channels"]:
                state["channels"] = names
            names = names or state["channels"]
            if not names:
                self.api.send(chat, f"مثال: /{command} @channel1 @channel2")
                return
            self.api.send(chat, "در حال اسکن…")
            threading.Thread(target=self.scan_job, daemon=True,
                             args=(chat, command, names, limit, state)).start()
            started = True
        finally:
            if not started:
                self.collecting.release()

    def scan_job(self, chat: int, command: str, names: list[str], limit, state: dict) -> None:
        try:
            if command == "configs":
                found, invalid = collector.collect_links(names, (limit or 20) * 5)
                if found:
                    self.api.send_document(chat, "channel-links.txt", "\n".join(found).encode(),
                                           f"{len(found)} لینک (تست نشده‌اند)")
                else:
                    self.api.send(chat, "لینکی پیدا نشد.")
            else:
                invalid = collector.update_queue(state, names, collector.blocked_keywords())
                items = collector.peek(state, limit or 10)
                if not items:
                    self.api.send(chat, "فایل جدیدی پیدا نشد.")
                elif self.api.send(chat, collector.format_files(items), parse_mode="HTML",
                                   link_preview_options={"is_disabled": True}):
                    collector.mark_sent(state, items)
                    if state["queue"]:
                        self.api.send(chat, f"{len(state['queue'])} فایل دیگر در صف است؛ دوباره /collect بفرست.")
                collector.save_state(self.state_path(chat), state)
            if invalid:
                self.api.send(chat, "خوانده نشد: " + " ".join(f"@{c}" for c in invalid))
        except Exception:
            log.exception("scan failed")
            self.api.send(chat, "اسکن ناموفق بود.")
        finally:
            self.collecting.release()
