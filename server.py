"""Entry point: webhook (public URL set) or long polling; one bounded worker."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import queue
import secrets
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .bot import Bot
from .telegram import Telegram, TelegramError

log = logging.getLogger("npvbot")
MAX_BODY = 1024 * 1024
QUEUE_SIZE = 20


def make_handler(jobs: queue.Queue, secret: str):
    class Handler(BaseHTTPRequestHandler):
        timeout = 10  # drop slow clients

        def reply(self, code: int, body: bytes = b"") -> None:
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self):
            self.reply(200, b"ok")

        do_HEAD = do_GET

        def do_POST(self):
            given = self.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
            if self.path != "/telegram-webhook" or not secret or not secrets.compare_digest(
                    given.encode("utf-8", "replace"), secret.encode()):
                return self.reply(403)
            try:
                length = int(self.headers.get("Content-Length", ""))
                if not 0 < length <= MAX_BODY:
                    return self.reply(413)
                update = json.loads(self.rfile.read(length))
                if not isinstance(update, dict):
                    raise ValueError
            except ValueError:
                return self.reply(400)
            try:
                jobs.put_nowait(update)  # answer at once; process later
            except queue.Full:
                return self.reply(503)  # Telegram retries
            self.reply(200)

        def log_message(self, *args):
            pass

    return Handler


def worker(bot: Bot, jobs: queue.Queue) -> None:
    recent: deque = deque(maxlen=200)  # Telegram may deliver an update twice
    while True:
        try:
            update = jobs.get(timeout=60)
        except queue.Empty:
            bot.cleanup()  # expire pending files even when idle
            continue
        if update.get("update_id") not in recent:
            recent.append(update.get("update_id"))
            try:
                bot.handle(update)
            except Exception:
                log.exception("worker error")


def poll(api: Telegram, jobs: queue.Queue) -> None:
    offset, ready = 0, False
    while True:
        try:
            if not ready:
                api.call("deleteWebhook")
                ready = True
            updates = api.call("getUpdates", {"offset": offset, "timeout": 50,
                                              "allowed_updates": ["message"]}, timeout=60)
        except TelegramError as exc:  # network down, or a second instance (409)
            log.warning("%s", exc)
            time.sleep(5)
            continue
        for update in updates:
            offset = update["update_id"] + 1
            jobs.put(update)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    env = os.environ
    token = env.get("BOT_TOKEN", "").strip()
    if not token:
        raise SystemExit("BOT_TOKEN is missing.")
    url = (env.get("PUBLIC_URL") or env.get("RENDER_EXTERNAL_URL") or "").rstrip("/")
    # Derived, so nothing to configure; hex is always valid for Telegram.
    secret = hashlib.sha256(f"webhook:{token}".encode()).hexdigest()
    allowed = {int(x) for x in env.get("ALLOWED_USERS", "").replace(",", " ").split()}

    api = Telegram(token, env.get("TELEGRAM_API", "https://api.telegram.org"))
    data_dir = Path(env.get("DATA_DIR") or Path(__file__).resolve().parent.parent / "data")
    jobs: queue.Queue = queue.Queue(maxsize=QUEUE_SIZE)
    threading.Thread(target=worker, args=(Bot(api, data_dir, allowed), jobs), daemon=True).start()

    port = int(env.get("PORT") or 10000)
    if url:
        server = ThreadingHTTPServer(("0.0.0.0", port), make_handler(jobs, secret))
        # The webhook is never deleted on shutdown: a sleeping free instance
        # must still be woken by the next Telegram request.
        api.call("setWebhook", {"url": f"{url}/telegram-webhook", "secret_token": secret,
                                "allowed_updates": ["message"], "max_connections": 5})
        log.info("webhook mode on port %d", port)
        server.serve_forever()
    else:
        log.info("polling mode")
        poll(api, jobs)
