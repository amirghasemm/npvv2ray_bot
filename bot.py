import asyncio
import json
import os
import secrets
import subprocess
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters

from npvs_crypto import NpvInvalidPassword, NpvPasswordRequired, looks_like_binary_npvs
from npvs_recovery import decrypt_npvs_bytes, inspect_npvs_bytes

BOT_TOKEN = os.environ.get("BOT_TOKEN", "").strip()
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "").strip()
if not BOT_TOKEN:
    raise RuntimeError("BOT_TOKEN is missing. Set it in the service environment.")
if len(WEBHOOK_SECRET) < 16:
    raise RuntimeError("WEBHOOK_SECRET must contain at least 16 characters.")

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MiB: deliberate limit for the 512 MiB plan
MAX_TEXT_SIZE = 256 * 1024
NODE_TIMEOUT = 45
NODE_HEAP_MB = 96
NODE_SCRIPT = Path(__file__).with_name("npv_core.js")
ALLOWED_SUFFIXES = {".npvt", ".npvs", ".txt", ".json", ".ovpn", ".conf"}
PENDING_TTL = 15 * 60
PENDING_MAX_USERS = 3
MAX_WEBHOOK_BODY = 1024 * 1024

# Render Free has 0.1 CPU / 512 MB RAM. One conversion at a time avoids
# multiplying the Python + Node working sets under webhook bursts.
CONVERSION_LOCK = asyncio.Lock()
# process_update() is called directly by FastAPI (not through PTB update_queue),
# so an explicit lock is required to serialize webhook deliveries.
WEBHOOK_UPDATE_LOCK = asyncio.Lock()
PENDING: OrderedDict[int, tuple[bytes, str, float]] = OrderedDict()

telegram_app = (
    Application.builder()
    .token(BOT_TOKEN)
    .concurrent_updates(False)
    .connection_pool_size(4)
    .pool_timeout(10)
    .build()
)


class _NpvsBinary(Exception):
    """Signal that the Node parser should not handle this binary envelope."""


async def _send_chat_message(message, text: str) -> None:
    await message.get_bot().send_message(chat_id=message.chat_id, text=text)


def _cleanup_pending() -> None:
    now = time.monotonic()
    expired = [uid for uid, (_, _, expires) in PENDING.items() if expires <= now]
    for uid in expired:
        PENDING.pop(uid, None)


def _expire_pending(user_id: int, expected_expiry: float) -> None:
    current = PENDING.get(user_id)
    # A previous timer must not erase a newer file for the same user.
    if current and current[2] == expected_expiry:
        PENDING.pop(user_id, None)


def _store_pending(user_id: int, data: bytes, source_name: str) -> bool:
    _cleanup_pending()
    PENDING.pop(user_id, None)
    if len(PENDING) >= PENDING_MAX_USERS:
        return False
    expires = time.monotonic() + PENDING_TTL
    PENDING[user_id] = (data, source_name, expires)
    asyncio.get_running_loop().call_later(PENDING_TTL, _expire_pending, user_id, expires)
    return True


def _drop_pending(user_id: int) -> None:
    PENDING.pop(user_id, None)


def convert_bytes(data: bytes) -> dict:
    """Run the original JS converter with a capped heap and bounded runtime."""
    result = subprocess.run(
        ["node", f"--max-old-space-size={NODE_HEAP_MB}", str(NODE_SCRIPT)],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=NODE_TIMEOUT,
        check=False,
        env={**os.environ, "NODE_OPTIONS": "--max-old-space-size=96"},
    )
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", errors="replace").strip()
        if message == "NPVS_BINARY":
            raise _NpvsBinary()
        raise ValueError(message[:700] or "فرمت ورودی قابل تبدیل نیست.")
    try:
        payload = json.loads(result.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("پاسخ مبدل معتبر نیست.") from exc
    if not isinstance(payload, dict):
        raise ValueError("ساختار خروجی مبدل معتبر نیست.")
    return payload


def _convert_decrypted_plaintext(plaintext: str) -> dict:
    return convert_bytes(plaintext.encode("utf-8"))


def convert_npvs_binary(data: bytes, password: str = "") -> tuple[dict, str]:
    """Inspect/decrypt supported NPVS formats, then reuse the existing parser."""
    recovered = decrypt_npvs_bytes(data, password=password)
    payload = _convert_decrypted_plaintext(recovered.plaintext)
    return payload, recovered.creator_message


def convert_smart(data: bytes, password: str = "") -> tuple[dict, str]:
    """Select the conservative NPVS path or the legacy text/NPVT converter."""
    if looks_like_binary_npvs(data):
        return convert_npvs_binary(data, password)
    try:
        return convert_bytes(data), ""
    except _NpvsBinary:
        return convert_npvs_binary(data, password)


async def send_result(
    update: Update,
    data: bytes,
    source_name: str = "متن ارسالی",
    password: str = "",
    *,
    from_pending: bool = False,
) -> bool:
    message = update.effective_message
    user_id = update.effective_user.id if update.effective_user else 0
    try:
        async with CONVERSION_LOCK:
            result = await asyncio.to_thread(convert_smart, data, password)
        payload, creator_msg = result
    except NpvPasswordRequired as exc:
        if from_pending:
            await _send_chat_message(message, 
                "برای این فایل رمز عبور لازم است. رمز را با دستور /pass دوباره بفرست؛ "
                "فایل تا پایان مهلت در حافظه می‌ماند."
            )
            return False
        stored = _store_pending(user_id, data, source_name)
        if not stored:
            await _send_chat_message(message, 
                "ظرفیت فایل‌های منتظر رمز پر است. برای آزادسازی حافظه، یکی از فایل‌های قبلی را با /cancel پاک کن."
            )
            return False
        extra = str(exc).strip()
        await _send_chat_message(message, 
            "این فایل NPVS رمز عبور می‌خواهد. رمز صحیح را با دستور زیر بفرست:\n"
            "/pass رمز-عبور\n\n"
            "فایل حداکثر ۱۵ دقیقه فقط در حافظهٔ بات نگه داشته می‌شود. "
            "برای حذف فایل منتظر رمز از حافظه: /cancel\n"
            "نکتهٔ امنیتی: رمز را فقط در گفت‌وگوی خصوصی با بات بفرست."
            + (f"\n{extra[:300]}" if extra and "پیام سازنده" in extra else "")
        )
        return False
    except NpvInvalidPassword as exc:
        await _send_chat_message(message, 
            f"{str(exc)}\nفایل هنوز در حافظه و در مهلت ۱۵ دقیقه‌ای باقی است؛ رمز را دوباره با /pass بفرست."
        )
        return False
    except (ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        await _send_chat_message(message, f"تبدیل انجام نشد: {str(exc)[:700]}")
        return False
    except Exception:
        await _send_chat_message(message, "خطای داخلی هنگام تبدیل رخ داد. بعداً دوباره تلاش کن.")
        return False

    if from_pending:
        _drop_pending(user_id)

    links = payload.get("links", [])
    notes = payload.get("notes", [])
    if not links:
        extra = "\nموارد تبدیل‌نشده: " + ", ".join(notes[:20]) if notes else ""
        await _send_chat_message(message, "لینک قابل‌استخراجی پیدا نشد." + extra)
        if creator_msg:
            await _send_chat_message(message, f"پیام سازنده: {creator_msg[:500]}")
        return True

    header = f"تبدیل انجام شد\nفایل: {source_name}\nتعداد لینک: {len(links)}\n\n"
    chunks = []
    current = header
    for link in links:
        line = str(link) + "\n"
        if len(current) + len(line) > 3500:
            chunks.append(current.rstrip())
            current = ""
        current += line
    if current.strip():
        chunks.append(current.rstrip())

    for chunk in chunks:
        await _send_chat_message(message, chunk)
    if creator_msg:
        await _send_chat_message(message, f"پیام سازنده: {creator_msg[:500]}")
    if notes:
        await _send_chat_message(message, "برخی موارد قابل تبدیل نبودند: " + ", ".join(map(str, notes[:30])))
    return True


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.effective_message.reply_text(
        "ربات تبدیل NapsternetV به V2Ray\n\n"
        "فایل‌های .npvt، .npvs، .txt، .json و .ovpn/.conf را ارسال کن؛ "
        "متن یا لینک npvt:// هم مستقیم قابل ارسال است.\n\n"
        "فرمت‌های خروجی شامل VLESS، VMess، Shadowsocks، Trojan و ovpn:// هستند.\n\n"
        "بازیابی NPVS رمزدار: نسخه‌های 0، 1 و 5 با AppKey مجاز یا رمز صحیح پشتیبانی می‌شوند. "
        "اگر رمز لازم باشد، دستور /pass رمز را بفرست.\n\n"
        "دستورات: /inspect (در پاسخ به فایل NPVS)، /pass، /cancel و /help\n"
        "این بات brute-force یا حدس‌زدن رمز انجام نمی‌دهد و فایل‌ها را روی دیسک ذخیره نمی‌کند."
    )


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await start(update, context)


async def inspect_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Inspect a replied-to NPVS document without decrypting or persisting it."""
    message = update.effective_message
    replied = message.reply_to_message if message else None
    doc = replied.document if replied else None
    if not doc:
        await message.reply_text("برای بررسی، روی پیامِ حاوی فایل .npvs ریپلای کن و /inspect را بفرست.")
        return
    filename = doc.file_name or "input.npvs"
    if Path(filename).suffix.lower() not in {".npvs", ".txt"}:
        await message.reply_text("/inspect فقط فایل .npvs یا متن Base64 آن را بررسی می‌کند.")
        return
    if doc.file_size and doc.file_size > MAX_FILE_SIZE:
        await message.reply_text("حداکثر حجم فایل برای این پلن ۱۰ مگابایت است.")
        return
    tg_file = await context.bot.get_file(doc.file_id)
    data = bytes(await tg_file.download_as_bytearray())
    if len(data) > MAX_FILE_SIZE:
        await message.reply_text("حداکثر حجم فایل برای این پلن ۱۰ مگابایت است.")
        return
    info = inspect_npvs_bytes(data)
    status = "پشتیبانی می‌شود" if info.supported_by_engine else "پشتیبانی نمی‌شود"
    wrapped = "\nپاکت داخل فایل به‌شکل Base64 بوده است." if info.is_base64_wrapped else ""
    note = f"\nتوضیح: {info.reason}" if info.reason else ""
    await message.reply_text(
        f"نتیجهٔ بررسی NPVS\nفرمت: {info.label}\nوضعیت: {status}\nحجم: {len(data):,} بایت"
        + wrapped + note
    )
    del data


async def pass_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Supply the known passphrase for the last pending NPVS file."""
    message = update.effective_message
    user = update.effective_user
    user_id = user.id if user else 0
    raw_text = message.text or ""
    command_parts = raw_text.split(maxsplit=1)
    args = command_parts[1].strip() if len(command_parts) == 2 else ""
    # Best-effort cleanup: command arguments otherwise remain visible in chat history.
    deleted = False
    try:
        await message.delete()
        deleted = True
    except Exception:
        pass
    if getattr(message.chat, "type", "private") != "private":
        warning = "رمز را فقط در گفت‌وگوی خصوصی با بات بفرست."
        if not deleted:
            warning += " حذف پیام گروهی ناموفق بود؛ آن رمز را افشاشده فرض کن و دیگر استفاده نکن."
        await _send_chat_message(message, warning)
        return
    if not deleted:
        await _send_chat_message(message, "حذف خودکار پیام رمز ممکن نشد؛ برای امنیت، پیام /pass را دستی پاک کن.")

    _cleanup_pending()
    pending = PENDING.get(user_id)
    if not args:
        await _send_chat_message(message, 
            "رمز را همراه دستور بفرست: /pass رمز-عبور\n"
            "ابتدا فایل NPVS رمزدار را ارسال کن."
        )
        return
    if not pending:
        await _send_chat_message(message, 
            "فایلی در انتظار رمز نیست یا مهلت ۱۵ دقیقه‌ای تمام شده است. فایل NPVS را دوباره بفرست."
        )
        return

    data, source_name, _expires = pending
    await send_result(update, data, source_name, password=args, from_pending=True)


async def cancel_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_id = update.effective_user.id if update.effective_user else 0
    existed = PENDING.pop(user_id, None) is not None
    await update.effective_message.reply_text(
        "فایل منتظر رمز از حافظه پاک شد." if existed else "فایلی در انتظار رمز وجود ندارد."
    )


async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    doc = update.effective_message.document
    filename = doc.file_name or "input.txt"
    suffix = Path(filename).suffix.lower()
    if suffix not in ALLOWED_SUFFIXES:
        await update.effective_message.reply_text(
            "فقط فایل‌های .npvt، .npvs، .txt، .json و .ovpn/.conf پذیرفته می‌شوند."
        )
        return
    if doc.file_size and doc.file_size > MAX_FILE_SIZE:
        await update.effective_message.reply_text("حداکثر حجم فایل برای پلن رایگان ۱۰ مگابایت است.")
        return

    tg_file = await context.bot.get_file(doc.file_id)
    data = bytes(await tg_file.download_as_bytearray())
    if len(data) > MAX_FILE_SIZE:
        await update.effective_message.reply_text("حداکثر حجم فایل برای پلن رایگان ۱۰ مگابایت است.")
        return
    await send_result(update, data, filename)
    del data


async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    text = update.effective_message.text or ""
    if len(text.encode("utf-8")) > MAX_TEXT_SIZE:
        await update.effective_message.reply_text("متن ورودی بیش از حد بزرگ است؛ حداکثر ۲۵۶ کیلوبایت.")
        return
    lowered = text.lower()
    ovpn_like = text.lstrip().startswith("client\n") and "\nremote " in text
    if not any(marker in lowered for marker in ("npvt://", "npvt1", "npvtsub1", "://", "npvo1")) and not ovpn_like:
        await update.effective_message.reply_text(
            "متن یا لینک کانفیگ را بفرست، یا فایل .npvt/.npvs/.ovpn را آپلود کن."
        )
        return
    await send_result(update, text.encode("utf-8"))


telegram_app.add_handler(CommandHandler("start", start))
telegram_app.add_handler(CommandHandler("help", help_command))
telegram_app.add_handler(CommandHandler("pass", pass_command))
telegram_app.add_handler(CommandHandler("cancel", cancel_command))
telegram_app.add_handler(CommandHandler("inspect", inspect_command))
telegram_app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
telegram_app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text))


@asynccontextmanager
async def lifespan(_: FastAPI):
    await telegram_app.initialize()
    await telegram_app.start()
    base_url = os.environ.get("RENDER_EXTERNAL_URL", "").rstrip("/")
    if not base_url:
        raise RuntimeError("RENDER_EXTERNAL_URL is missing. Set it in the hosting environment.")
    await telegram_app.bot.set_webhook(
        url=f"{base_url}/telegram-webhook",
        secret_token=WEBHOOK_SECRET,
        allowed_updates=Update.ALL_TYPES,
        max_connections=5,
    )
    try:
        yield
    finally:
        await telegram_app.bot.delete_webhook()
        await telegram_app.stop()
        await telegram_app.shutdown()


app = FastAPI(lifespan=lifespan)


@app.get("/")
async def health():
    return {"status": "ok", "service": "npv-telegram-bot", "npvs": [0, 1, 5]}


@app.post("/telegram-webhook")
async def telegram_webhook(
    request: Request,
    x_telegram_bot_api_secret_token: str | None = Header(default=None),
):
    if not x_telegram_bot_api_secret_token or not secrets.compare_digest(
        x_telegram_bot_api_secret_token, WEBHOOK_SECRET
    ):
        raise HTTPException(status_code=403, detail="Forbidden")
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > MAX_WEBHOOK_BODY:
        raise HTTPException(status_code=413, detail="Update payload too large")

    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_WEBHOOK_BODY:
            raise HTTPException(status_code=413, detail="Update payload too large")
    try:
        payload = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON update") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid update shape")

    update = Update.de_json(payload, telegram_app.bot)
    async with WEBHOOK_UPDATE_LOCK:
        await telegram_app.process_update(update)
    return {"ok": True}
