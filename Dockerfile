FROM python:3.11-alpine

# tzdata: local time in logs and the web UI (the Deeper password is encrypted in pure Python)
RUN apk add --no-cache tzdata \
    && adduser -D -u 1000 watchdog \
    && mkdir -p /app /data \
    && chown -R watchdog:watchdog /app /data

WORKDIR /app
COPY --chown=watchdog:watchdog deeper_watchdog.py /app/deeper_watchdog.py

# Settings, rules backups, event log and history live here: mount it to keep them across updates
VOLUME ["/data"]
EXPOSE 8787

ENV PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    TZ=Europe/Moscow

USER watchdog

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('WEB_PORT', '8787') + '/api/auth', timeout=4).read()" || exit 1

ENTRYPOINT ["python", "-u", "/app/deeper_watchdog.py", "--daemon"]
