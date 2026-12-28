# ربات تبدیل کانفیگ + جمع‌آور NPVT

ربات تلگرام سبک: فایل‌های کانفیگ را به لینک تبدیل می‌کند، از لینک کانفیگ Xray می‌سازد و از کانال‌های عمومی فایل `.npvt` جمع می‌کند. دستورها: `/help`

## ساختار

    npvbot/    کد ربات
    config/    کانال‌ها و کلمه‌های فیلتر (فقط همین را ویرایش کن)
    tests/     تست‌ها
    .github/   اجرای زمان‌بندی‌شدهٔ جمع‌آور

## اجرای ربات

- **VPS یا کامپیوتر** (Python 3.12 و Node 18 به بالا):

      pip install -r requirements.txt
      BOT_TOKEN=... python -m npvbot

- **Render رایگان:** New → Blueprint → همین مخزن → `BOT_TOKEN` را وارد کن.

متغیرها در `.env.example` هستند (ربات فایل `.env` را خودش نمی‌خواند). برای کم‌مصرف ماندن `ALLOWED_USERS` را روی آیدی خودت (دستور `/id`) بگذار.

## ارسال خودکار فایل‌های جدید به کانال

1. کانال‌های مبدأ را در `config/channels.txt` بنویس.
2. ربات را ادمین کانال مقصد کن.
3. یکی از این دو:
   - **روی VPS با cron** (پیشنهادی):

         45 */3 * * * cd /path/to/repo && BOT_TOKEN=... TARGET_CHANNEL=@mychannel python3 -m npvbot.collector

   - **GitHub Actions:** دو secret به نام `BOT_TOKEN` و `TARGET_CHANNEL` بساز و گردش‌کار «NPVT collector» را یک بار دستی اجرا کن. توجه: قوانین GitHub استفاده از Actions برای کاری خارج از ساخت و تست پروژه را مجاز نمی‌داند و ممکن است Actions یا مخزن بسته شود.

فقط فایل‌های ۳ روز اخیر فرستاده می‌شوند (`MAX_AGE_DAYS`).

## نکته‌ها

- توکن را هرگز داخل فایل‌های مخزن نگذار.
- کانفیگ ساخته‌شده برای Xray نسخهٔ 25.10 به بالاست؛ کلاینت قدیمی را به‌روز کن.
- لینک‌های جمع‌شده از کانال‌ها تست نمی‌شوند و ممکن است ناامن باشند.

## تست

    python -m unittest discover -s tests -t .

## منابع

- پایه: amirghasemm/npvv2ray_bot
- ایدهٔ جمع‌آور: MohammadBahemmat/npvt-collector (MIT)
- قالب‌های V2Box/SlipNet/NetMod/HAT/Dark: FrontierTM/Pantegnos (MIT)
- رفتار پارس لینک‌ها: QW-AI-Code/Aether_Desktop (Apache-2.0)
