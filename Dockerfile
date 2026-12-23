FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends nodejs ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system app \
    && useradd --system --gid app --home-dir /app app

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --no-compile -r requirements.txt
COPY --chown=app:app . .

USER app
EXPOSE 10000
CMD ["sh", "-c", "uvicorn bot:app --host 0.0.0.0 --port ${PORT:-10000} --workers 1 --loop asyncio --http h11 --limit-concurrency 8 --timeout-keep-alive 5"]
