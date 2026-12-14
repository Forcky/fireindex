# Slash-command listener (/cve, /ioc) over Slack Socket Mode. Outbound connections only.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

# Pick up Debian security fixes the base image hasn't shipped yet.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt requirements-bot.txt ./
RUN pip install --no-cache-dir -r requirements-bot.txt

COPY config.yaml ./
COPY fireindex ./fireindex

RUN useradd --create-home --uid 10001 bot
USER bot

CMD ["python", "-m", "fireindex.bot"]
