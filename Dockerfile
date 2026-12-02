# owctl container image — see docs/DOCKER.md for the full guide.
#
# Build:            docker build -t owctl .
# Build + tests:    docker build --target test .   (runs the full e2e +
#                  checks suite inside the image before you trust it)
# Run:            docker compose up -d   (or the docker run in docs/DOCKER.md)
#
# Verified 2026-12-02 on Docker Engine 29.10.1 + compose v5.8.1 (linux/amd64):
# image builds, container starts healthy, smoke contract 5/5, state survives
# restart.
#
# Stage order matters: 'runtime' is LAST, so it is the default build
# target; the suite-running 'test' stage must be requested via --target.
#
# Arch note: plain `docker build` on your own machine produces that machine's
# architecture. All deps (fastapi, uvicorn, paramiko, bcrypt, cryptography)
# ship wheels for linux/amd64, linux/arm64 and linux/arm/v7, so Raspberry Pi
# class boards build directly without cross-compilation.

FROM python:3.13-slim AS deps

# Pin the pip install to the versions owctl was built and tested against.
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Optional proof-before-run stage: `docker build --target test .` runs the
# repo's own gate (in-process mock OpenWrt e2e + every checks_*.py) inside
# the image. Exits non-zero if anything fails, aborting that build.
# (Checks that shell out to `node` skip gracefully in-image — the node
# syntax checks run on any dev machine that has node.)
FROM deps AS test
COPY owctl.py gen_selfsigned_cert.py ./
COPY owctl/ ./owctl/
COPY static/ ./static/
COPY tests/ ./tests/
# checks_docs_auth verifies README claims against the routes table:
COPY README.md ./
# checks_ipv6.py is pytest-based; dev-only dep, only needed for the proof stage.
RUN pip install --no-cache-dir pytest
RUN for f in tests/test_e2e.py tests/checks_*.py; do \
        echo "== $f =="; \
        python "$f" || exit 1; \
    done

# Default build target: the runtime image.
FROM deps AS runtime

# Explicit allowlist — nothing else (especially data/) can enter the image.
COPY owctl.py gen_selfsigned_cert.py ./
COPY owctl/ ./owctl/
COPY static/ ./static/

# All state (sqlite DB, server SSH keypair, TLS cert, backups, log) lives in
# one directory -> mount one volume. Non-root for defense in depth.
RUN useradd --uid 10001 --create-home owctl \
    && mkdir -p /data \
    && chown -R owctl:owctl /app /data
USER owctl
ENV OWCTL_DATA=/data

EXPOSE 8090

# /api/health is one of the two auth-exempt endpoints, so the healthcheck
# needs no credentials. urllib is stdlib — slim images have no curl.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import os, ssl, urllib.request; urllib.request.urlopen('https://127.0.0.1:' + os.environ.get('OWCTL_PORT', '8090') + '/api/health', context=ssl._create_unverified_context(), timeout=4)"]

CMD ["python", "owctl.py"]
