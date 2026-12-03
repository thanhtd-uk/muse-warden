FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Non-root UID/GID 1000 matches default Oracle ARM host user & allows clean /data bind mounts
RUN groupadd --gid 1000 warden \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash warden \
    && mkdir -p /app /data \
    && chown -R warden:warden /app /data

WORKDIR /app

# Install vendored muse-cli from relative path first for clean layer caching
COPY vendor/muse-cli ./vendor/muse-cli
RUN pip install --no-cache-dir ./vendor/muse-cli

COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir . \
    && chown -R warden:warden /app /data

USER warden
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3).read() == b'ok'"

CMD ["python", "-m", "muse_warden", "serve"]
