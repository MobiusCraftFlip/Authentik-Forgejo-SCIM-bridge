# SPDX-License-Identifier: GPL-3.0-or-later
# syntax=docker/dockerfile:1

# Pinned by digest so Dependabot proposes Alpine/Python rebuilds; keep both stages identical.
FROM python:3.15-alpine@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd AS builder
# Build toolchain for any dependency without a musllinux wheel (asyncpg, uvloop, httptools, ...).
RUN apk add --no-cache build-base libffi-dev postgresql-dev
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --upgrade pip \
 && /opt/venv/bin/pip install --no-cache-dir .

FROM python:3.15-alpine@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd
LABEL org.opencontainers.image.title="authentik-forgejo-scim-bridge" \
      org.opencontainers.image.description="SCIM 2.0 bridge from authentik to Forgejo" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"
RUN apk add --no-cache libpq \
 && addgroup -S -g 10001 app \
 && adduser -S -u 10001 -G app -h /app app
COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status == 200 else 1)"
CMD ["uvicorn", "scim_bridge.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-access-log"]
