"""Scan public t.me/s/<channel> pages for .npvt files and share links.

Idea from github.com/MohammadBahemmat/npvt-collector (MIT); rewritten with the
stdlib. Used by the bot (/collect) and, for scheduled posting, from GitHub
Actions:  python -m npvbot.collector
"""
from __future__ import annotations

import html
import json
import logging
import os
import re
import time
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from .links import LinkParseError, parse_single_link, split_links
from .telegram import Telegram

log = logging.getLogger("npvbot.collector")

ROOT = Path(__file__).resolve().parent.parent
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124 Safari/537.36"
MAX_PAGES = 3
MAX_PAGE_BYTES = 2 * 1024 * 1024
MAX_QUEUE = 200
MAX_SEEN = 5000
PAUSE = 1.0


@dataclass
class NpvtFile:
    channel: str
    message_id: int
    name: str
    size: str
    posted_at: str = ""

    @property
    def link(self) -> str:
        return f"https://t.me/{self.channel}/{self.message_id}"

    @property
    def key(self) -> str:
        return f"{' '.join(self.name.lower().split())}::{''.join(self.size.lower().split())}"


def channel_name(token: str) -> str | None:
    """Accept @name, name, t.me/name, https://t.me/s/name/123."""
    token = re.sub(r"^(https?://)?(t\.me|telegram\.me)/(s/)?", "", token.strip())
    token = token.lstrip("@").split("/")[0].split("?")[0]
    return token if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{3,31}", token) else None


def _normalize(text: str) -> str:
    return text.replace("ي", "ی").replace("ك", "ک").replace("\u200c", " ").lower()


def is_blocked(name: str, blocked: list[str]) -> bool:
    """Short words must match a whole word (so «شاه» does not hit «شاهین»)."""
    words = [w for w in re.split(r"[\W\d_]+", _normalize(name)) if w]
    joined = "".join(words)
    for keyword in blocked:
        needle = "".join(_normalize(keyword).split())
        if needle and (needle in words or (len(needle) >= 5 and needle in joined)):
            return True
    return False


# ------------------------------- page parsing -------------------------------
_POST_RE = re.compile(r'data-post="[^"]+/(\d+)"')
_TIME_RE = re.compile(r'<time[^>]*datetime="([^"]+)"')
_DOC_RE = re.compile(
    r'class="[^"]*document_title[^"]*"[^>]*>(.*?)</div>\s*'
    r'(?:<div[^>]*class="[^"]*document_extra[^"]*"[^>]*>(.*?)</div>)?', re.S)
_TEXT_RE = re.compile(r'class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', re.S)


def _plain(fragment: str) -> str:
    fragment = re.sub(r"<br\s*/?>", "\n", fragment)
    return html.unescape(re.sub(r"<[^>]+>", "", fragment)).strip()


def parse_page(page: str) -> list[tuple[int, str]]:
    marks = list(_POST_RE.finditer(page))
    ends = [m.start() for m in marks[1:]] + [len(page)]
    return [(int(m.group(1)), page[m.start():end]) for m, end in zip(marks, ends)]


def files_in(block: str, channel: str, message_id: int) -> list[NpvtFile]:
    when = _TIME_RE.search(block)
    found = []
    for title, extra in _DOC_RE.findall(block):
        name = _plain(title)
        if name.lower().endswith(".npvt"):
            found.append(NpvtFile(channel, message_id, name, _plain(extra),
                                  when.group(1) if when else ""))
    return found


def links_in(block: str) -> list[str]:
    links: list[str] = []
    for fragment in _TEXT_RE.findall(block):
        links += split_links(_plain(fragment))[0]
    return links


def fetch(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read(MAX_PAGE_BYTES).decode("utf-8", errors="replace")


def scan(channel: str, last_id: int = 0, pages: int = MAX_PAGES):
    """Return (blocks newer than last_id, new checkpoint), or None if unreadable."""
    blocks: list[tuple[int, str]] = []
    newest, before = last_id, None
    for page in range(pages):
        url = f"https://t.me/s/{channel}" + (f"?before={before}" if before else "")
        try:
            found = parse_page(fetch(url))
        except Exception as exc:
            log.warning("%s: %s", channel, type(exc).__name__)
            # Keep the old checkpoint so the missed pages are retried later.
            return (blocks, last_id) if page else None
        if not found:
            return (blocks, newest) if page else None
        ids = [i for i, _ in found]
        newest = max(newest, *ids)
        blocks += [(i, b) for i, b in found if i > last_id]
        before = min(ids)
        if before <= last_id:
            break
        if page < pages - 1:
            time.sleep(PAUSE)
    return blocks, newest


# ---------------------------------- state -----------------------------------
# {"channels": [], "checkpoints": {}, "queue": {key: file}, "seen": [key]}
def load_state(path: Path) -> dict:
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {}
    for key, empty in (("channels", []), ("checkpoints", {}), ("queue", {}), ("seen", [])):
        state.setdefault(key, empty)
    return state


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(state, ensure_ascii=False, indent=1), encoding="utf-8")
    temp.replace(path)


def _too_old(posted_at: str, max_age_days: float) -> bool:
    if not (max_age_days and posted_at):
        return False
    try:
        posted = datetime.fromisoformat(posted_at.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - posted).total_seconds() > max_age_days * 86400
    except (ValueError, TypeError):
        return False


def update_queue(state: dict, channels: list[str], blocked: list[str],
                 max_age_days: float = 0) -> list[str]:
    """Scan channels, queue unseen files, return unreadable channels."""
    seen, invalid = set(state["seen"]), []
    for index, channel in enumerate(channels):
        if index:
            time.sleep(PAUSE)
        result = scan(channel, int(state["checkpoints"].get(channel, 0)))
        if result is None:
            invalid.append(channel)
            continue
        blocks, state["checkpoints"][channel] = result
        for message_id, block in blocks:
            for item in files_in(block, channel, message_id):
                if (item.key not in seen and not is_blocked(item.name, blocked)
                        and not _too_old(item.posted_at, max_age_days)):
                    state["queue"].setdefault(item.key, asdict(item))
    newest = sorted(state["queue"].items(), key=lambda kv: kv[1]["posted_at"], reverse=True)
    state["queue"] = dict(newest[:MAX_QUEUE])
    return invalid


def peek(state: dict, limit: int) -> list[NpvtFile]:
    return [NpvtFile(**v) for v in list(state["queue"].values())[:limit]]


def mark_sent(state: dict, items: list[NpvtFile]) -> None:
    """Call only after delivery succeeded, so failed sends are retried."""
    for item in items:
        state["queue"].pop(item.key, None)
        state["seen"].append(item.key)
    state["seen"] = state["seen"][-MAX_SEEN:]


def format_files(items: list[NpvtFile]) -> str:
    return "\n".join(
        f'{n}. <a href="{f.link}">{html.escape(f.name)}</a>'
        + (f" | {html.escape(f.size)}" if f.size else "") + f"  <i>(@{f.channel})</i>"
        for n, f in enumerate(items, 1))


def _server_key(link: str) -> str:
    """Same server under another name is a duplicate (vmess hides it in base64)."""
    try:
        outbound = parse_single_link(link)
    except LinkParseError:
        return link.split("#")[0]
    outbound.pop("_remarks", None)
    return json.dumps(outbound, sort_keys=True)


def collect_links(channels: list[str], limit: int = 100) -> tuple[list[str], list[str]]:
    """Latest unique share links from each channel (one page, newest first)."""
    per_channel, invalid = [], []
    for index, channel in enumerate(channels):
        if index:
            time.sleep(PAUSE)
        result = scan(channel, pages=1)
        if result is None:
            invalid.append(channel)
            continue
        per_channel.append([link for _, block in sorted(result[0], reverse=True)
                            for link in links_in(block)])
    unique: dict[str, str] = {}
    # Round-robin so one busy channel does not take every slot.
    for rank in range(max(map(len, per_channel), default=0)):
        for links in per_channel:
            if rank < len(links):
                unique.setdefault(_server_key(links[rank]), links[rank])
    return list(unique.values())[:limit], invalid


def load_lines(path: Path) -> list[str]:
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return []
    return [x.strip() for x in lines if x.strip() and not x.strip().startswith("#")]


def blocked_keywords() -> list[str]:
    path = ROOT / "config" / "blocked_keywords.txt"
    return load_lines(path)


def main() -> None:
    """Scheduled run: post new files to TARGET_CHANNEL (for GitHub Actions)."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    token, target = os.environ.get("BOT_TOKEN"), os.environ.get("TARGET_CHANNEL")
    channels = [c for c in map(channel_name, load_lines(ROOT / "config" / "channels.txt")) if c]
    if not (token and target and channels):
        log.info("Set BOT_TOKEN, TARGET_CHANNEL and config/channels.txt; nothing to do.")
        return
    path = ROOT / "data" / "collector_state.json"
    state = load_state(path)
    invalid = update_queue(state, channels, blocked_keywords(),
                           float(os.environ.get("MAX_AGE_DAYS") or 3))
    if invalid:
        log.warning("unreadable channels: %s", ", ".join(invalid))
    items = peek(state, int(os.environ.get("MAX_FILES", "10")))
    sent = bool(items) and Telegram(token).send(
        target, "<b>فایل‌های NPVT جدید 👇</b>\n\n" + format_files(items),
        parse_mode="HTML", link_preview_options={"is_disabled": True})
    if sent:
        mark_sent(state, items)
    save_state(path, state)
    report = f"sent={len(items) if sent else 0} queued={len(state['queue'])}"
    log.info(report)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:  # shown on the run page; nothing extra committed to the repo
        with open(summary, "a", encoding="utf-8") as out:
            out.write(f"{report} channels={len(channels)} unreadable: {', '.join(invalid) or '-'}\n")
    if items and not sent:
        raise SystemExit("sending failed; files stay queued")


if __name__ == "__main__":
    main()
