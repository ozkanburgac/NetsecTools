# Hardened Self-Hosted CDR & Malware Analysis Sandbox Worker
# Strictly defensive static inspection, YARA matching, and Content Disarm & Reconstruction (CDR).
# Uploaded files are NEVER executed inside this container.

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CDR_WORKER_PORT=8090 \
    CDR_MAX_FILE_BYTES=52428800 \
    YARA_RULES_PATH=/app/rules/core_malware.yar

# Install minimal runtime deps; attempt yara-python wheel with safe fallback to built-in rule engine
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      libmagic1 \
    && rm -rf /var/lib/apt/lists/* \
    && (pip install --no-cache-dir --only-binary=:all: yara-python || true)

# Create unprivileged non-root sandbox user with no login shell
RUN groupadd --system --gid 10001 sandbox \
    && useradd --system --uid 10001 --gid sandbox --no-create-home --shell /usr/sbin/nologin sandbox

WORKDIR /app

COPY --chown=sandbox:sandbox rules/ /app/rules/
COPY --chown=sandbox:sandbox worker.py /app/worker.py

RUN chmod 0555 /app/worker.py && chmod 0444 /app/rules/core_malware.yar

USER 10001:10001

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/health', timeout=3)" || exit 1

ENTRYPOINT ["python3", "/app/worker.py"]
