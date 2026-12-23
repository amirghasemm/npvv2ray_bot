# NPV Telegram Bot

A low-resource Telegram bot that converts NapsternetV and proxy configuration inputs into shareable V2Ray-compatible links. It supports in-memory NPVS recovery for versions 0, 1, and 5 with a known passphrase or supported AppKey route.

**Persian documentation:** [README-fa.md](README-fa.md)  
**Change history:** [CHANGELOG-fa.md](CHANGELOG-fa.md)

## Quick start

1. Install Python 3.12+ and Node.js 18+.
2. Install Python dependencies: `pip install -r requirements.txt`.
3. Set `BOT_TOKEN` and `WEBHOOK_SECRET` as environment variables (never commit real secrets).
4. Run: `uvicorn bot:app --host 0.0.0.0 --port 10000 --workers 1`.

For Docker and Render Free deployment, see [README-fa.md](README-fa.md).

## Upload this project to GitHub

- Create an **empty** GitHub repository (do not initialize it with a README, license, or `.gitignore`).
- Extract the ZIP and open the `npv-telegram-bot` folder.
- On Windows, either run `UPLOAD_TO_GITHUB_WINDOWS.bat` and paste the repository URL, or use GitHub Desktop to publish this local folder.
- The browser upload route is also available through **Add file → Upload files**. Upload the contents of this folder, keeping the directory structure intact.

The repository intentionally contains no `.env` file or Telegram token. Set secrets in the hosting provider's environment settings.
