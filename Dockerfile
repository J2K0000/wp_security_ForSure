# wp_security_ForSure: passive, read-only external security audit for WordPress.
#
# Build:
#   docker build -t wp-security-forsure .
# Run (the report is written to the mounted folder, the cache to a volume):
#   docker run --rm --cap-drop ALL --security-opt no-new-privileges \
#     -v wpsf-cache:/home/audit/.cache/wp-security-forsure \
#     -v "$PWD/reports:/reports" \
#     wp-security-forsure audit https://example.com --output /reports/audit.html
#
# The image ships the optional rendering pass (--render): Playwright and its
# Chromium, installed system-wide, run by the unprivileged "audit" user.
# For a reproducible build, pin the base image by digest
# (PYTHON_IMAGE=python:3.12-slim-bookworm@sha256:...).

ARG PYTHON_IMAGE=python:3.12-slim-bookworm

# ── Build stage: install the package and its [render] extra in a venv ──────
FROM ${PYTHON_IMAGE} AS build

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY wp_security_forsure ./wp_security_forsure
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install ".[render]"

# ── Runtime stage ──────────────────────────────────────────────────────────
FROM ${PYTHON_IMAGE}

LABEL org.opencontainers.image.title="wp_security_ForSure" \
      org.opencontainers.image.description="Passive, read-only external security audit for WordPress sites" \
      org.opencontainers.image.source="https://github.com/J2K0000/wp_security_ForSure" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="0.2.0"

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright \
    WP_SECURITY_FORSURE_CACHE_DIR=/home/audit/.cache/wp-security-forsure

COPY --from=build /opt/venv /opt/venv

# Chromium and its system libraries (root is needed for apt only), then an
# unprivileged user that owns nothing but its cache and the reports folder.
RUN python -m playwright install --with-deps chromium \
 && rm -rf /var/lib/apt/lists/* /root/.cache \
 && chmod -R a+rX /opt/ms-playwright \
 && useradd --create-home --uid 10001 --user-group --shell /usr/sbin/nologin audit \
 && mkdir -p /home/audit/.cache/wp-security-forsure /reports \
 && chown -R audit:audit /home/audit /reports

USER 10001:10001
WORKDIR /reports

ENTRYPOINT ["wp-security-forsure"]
CMD ["--help"]
