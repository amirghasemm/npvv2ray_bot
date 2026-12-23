import asyncio
import json
import os
import secrets
import subprocess
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters

BOT_TOKEN = os.environ["BOT_TOKEN"]
WEBHOOK_SECRET = os.environ["WEBHOOK_SECRET"]
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB
NODE_SCRIPT = Path(__file__).with_name("npv_core.js")

telegram_app = Application.builder().token(BOT_TOKEN).build()


def convert_bytes(data: bytes) -> dict:
    """Run the original JavaScript converter without writing user data to disk."""
    result = subprocess.run(
        ["node", str(NODE_SCRIPT)],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=25,
        check=False,
    )
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(message or "فرمت ورودی قابل تبدیل نیست.")
    return json.loads(result.stdout.decode("utf-8"))


async def send_result(update: Update, data: bytes, source_name: str = "متن ارسالی") -> None:
    message = update.effective_message
    try:
        result = await asyncio.to_thread(convert_bytes, data)
    except (ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        await message.reply_text(f"تبدیل انجام نشد: {str(exc)[:700]}")
        return
    except Exception:
        await message.reply_text("خطای داخلی هنگام تبدیل رخ داد. بعداً دوباره تلاش کن.")
        return

    links = result.get("links", [])
    notes = result.get("notes", [])
    if not links:
        extra = "\nموارد تبدیل‌نشده: " + ", ".join(notes[:20]) if notes else ""
        await message.reply_text("لینک قابل‌استخراجی پیدا نشد." + extra)
        return

    header = f"تبدیل انجام شد\nفایل: {source_name}\nتعداد لینک: {len(links)}\n\n"
    # Keep each link intact and comfortably below Telegram's message limit.
    chunks = []
    current = header
    for link in links:
        line = link + "\n"
        if len(current) + len(line) > 3500:
            chunks.append(current.rstrip())
            current = ""
        current += line
    if current.strip():
        chunks.append(current.rstrip())

    for chunk in chunks:
        await message.reply_text(chunk)
    if notes:
        await message.reply_text("برخی موارد قابل تبدیل نبودند: " + ", ".join(notes[:30]))


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.effective_message.reply_text(
        "ربات تبدیل NapsternetV به V2Ray\n\n"
        "فایل‌های .npvt، .npvs، .txt یا .json را ارسال کن؛ "
        "همچنین می‌توانی متن یا لینک npvt:// را مستقیم بفرستی.\n\n"
        "فرمت‌های خروجی شامل VLESS، VMess، Shadowsocks و Trojan هستند.\n"
        "فایل‌های باینری/رمزدار NPVS در نسخه فعلی پشتیبانی نمی‌شوند."
    )


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await start(update, context)


async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    doc = update.effective_message.document
    filename = doc.file_name or "input.txt"
    suffix = Path(filename).suffix.lower()
    if suffix not in {".npvt", ".npvs", ".txt", ".json"}:
        await update.effective_message.reply_text("فقط فایل‌های .npvt، .npvs، .txt و .json پذیرفته می‌شوند.")
        return
    if doc.file_size and doc.file_size > MAX_FILE_SIZE:
        await update.effective_message.reply_text("حداکثر حجم فایل ۱۰ مگابایت است.")
        return

    tg_file = await context.bot.get_file(doc.file_id)
    data = bytes(await tg_file.download_as_bytearray())
    if len(data) > MAX_FILE_SIZE:
        await update.effective_message.reply_text("حداکثر حجم فایل ۱۰ مگابایت است.")
        return
    await send_result(update, data, filename)
    del data


async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    text = update.effective_message.text or ""
    if len(text.encode("utf-8")) > 2 * 1024 * 1024:
        await update.effective_message.reply_text("متن ورودی بیش از حد بزرگ است.")
        return
    if not any(marker in text.lower() for marker in ("npvt://", "npvt1", "npvtsub1", "://", "npvo1")):
        await update.effective_message.reply_text("متن یا لینک کانفیگ را بفرست، یا فایل .npvt/.npvs را آپلود کن.")
        return
    await send_result(update, text.encode("utf-8"))


telegram_app.add_handler(CommandHandler("start", start))
telegram_app.add_handler(CommandHandler("help", help_command))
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
    return {"status": "ok", "service": "npv-telegram-bot"}


@app.post("/telegram-webhook")
async def telegram_webhook(
    request: Request,
    x_telegram_bot_api_secret_token: str | None = Header(default=None),
):
    if not x_telegram_bot_api_secret_token or not secrets.compare_digest(
        x_telegram_bot_api_secret_token, WEBHOOK_SECRET
    ):
        raise HTTPException(status_code=403, detail="Forbidden")
    payload = await request.json()
    update = Update.de_json(payload, telegram_app.bot)
    await telegram_app.process_update(update)
    return {"ok": True}
