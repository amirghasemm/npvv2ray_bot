"""Minimal Telegram Bot API client (stdlib only)."""
from __future__ import annotations

import http.client
import json
import logging
import time
import urllib.error
import urllib.request
import uuid

log = logging.getLogger("npvbot.telegram")


class TelegramError(Exception):
    pass


class Telegram:
    def __init__(self, token: str, base: str = "https://api.telegram.org"):
        self._api = f"{base}/bot{token}/"
        self._files = f"{base}/file/bot{token}/"

    def call(self, method: str, params: dict | None = None,
             file: tuple[str, str, bytes] | None = None, timeout: int = 30):
        """file = (field, filename, content). Retries once or twice on 429."""
        params = {k: v for k, v in (params or {}).items() if v is not None}
        if file:
            body, ctype = _multipart(params, file)
        else:
            body, ctype = json.dumps(params).encode(), "application/json"
        for attempt in range(3):
            request = urllib.request.Request(
                self._api + method, data=body, headers={"Content-Type": ctype})
            try:
                with urllib.request.urlopen(request, timeout=timeout) as response:
                    return json.load(response)["result"]
            except urllib.error.HTTPError as exc:
                try:
                    detail = json.load(exc)
                except ValueError:
                    detail = {}
                wait = detail.get("parameters", {}).get("retry_after")
                if exc.code == 429 and wait and wait <= 60 and attempt < 2:
                    time.sleep(wait + 1)
                    continue
                # Never include the URL: it contains the bot token.
                raise TelegramError(f"{method}: {exc.code} {detail.get('description', '')}") from None
            except (OSError, ValueError, KeyError, http.client.HTTPException) as exc:
                raise TelegramError(f"{method}: {type(exc).__name__}") from None

    def send(self, chat_id, text: str, **extra) -> bool:
        """Send text, split on line breaks under Telegram's 4096 limit."""
        ok = True
        for chunk in split_text(text):
            try:
                self.call("sendMessage", {"chat_id": chat_id, "text": chunk, **extra})
            except TelegramError as exc:
                log.warning("%s", exc)
                ok = False
        return ok

    def send_document(self, chat_id, filename: str, content: bytes, caption: str = "") -> bool:
        try:
            self.call("sendDocument", {"chat_id": chat_id, "caption": caption[:1000]},
                      file=("document", filename, content), timeout=60)
            return True
        except TelegramError as exc:
            log.warning("%s", exc)
            return False

    def download(self, file_id: str, limit: int) -> bytes:
        info = self.call("getFile", {"file_id": file_id})
        try:
            with urllib.request.urlopen(self._files + info["file_path"], timeout=60) as response:
                data = response.read(limit + 1)
        except (OSError, KeyError, http.client.HTTPException):
            raise TelegramError("download failed") from None
        if len(data) > limit:
            raise TelegramError("file too large")
        return data


def split_text(text: str, size: int = 3900) -> list[str]:
    if any(ord(c) > 0xFFFF for c in text):
        size //= 2  # Telegram counts UTF-16 units; an emoji is two
    chunks, current = [], ""
    for line in text.split("\n"):
        while len(line) > size:
            if current:
                chunks.append(current)
                current = ""
            chunks.append(line[:size])
            line = line[size:]
        if current and len(current) + len(line) + 1 > size:
            chunks.append(current)
            current = line
        else:
            current = f"{current}\n{line}" if current else line
    if current.strip():
        chunks.append(current)
    return chunks


def _multipart(params: dict, file: tuple[str, str, bytes]) -> tuple[bytes, str]:
    boundary = uuid.uuid4().hex
    out = bytearray()
    for key, value in params.items():
        out += (f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"'
                f"\r\n\r\n{value}\r\n").encode()
    field, filename, content = file
    safe = filename.replace('"', "_").replace("\r", "_").replace("\n", "_")
    out += (f'--{boundary}\r\nContent-Disposition: form-data; name="{field}"; '
            f'filename="{safe}"\r\nContent-Type: application/octet-stream\r\n\r\n').encode()
    out += content + f"\r\n--{boundary}--\r\n".encode()
    return bytes(out), f"multipart/form-data; boundary={boundary}"
