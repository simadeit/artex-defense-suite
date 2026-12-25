# ARTEX Defense Suite v0.5.0 — One-Click Shadow Mode Multi-Stage Image
# - Rust artex-log-matcher: external crates 0 (offline release build)
# - Python artex-shield: stdlib only (external pip packages 0)
# - Non-root user (10001:10001), loopback-published via docker-compose.yml (127.0.0.1:8787)

FROM rust:1.83-slim AS rust-builder

WORKDIR /build/rust/artex-log-matcher
COPY rust/artex-log-matcher/Cargo.toml rust/artex-log-matcher/Cargo.lock ./
COPY rust/artex-log-matcher/src ./src
RUN cargo build --release --offline \
 && strip target/release/artex-log-matcher || true

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/artex \
    ARTEX_LOG_MATCHER_BIN=/usr/local/bin/artex-log-matcher \
    ARTEX_ALLOW_CONTAINER_BIND=1

WORKDIR /opt/artex

RUN groupadd --system --gid 10001 artex \
 && useradd --system --uid 10001 --gid artex --home-dir /opt/artex --shell /usr/sbin/nologin artex \
 && mkdir -p /data/logs /data/state \
 && chown -R artex:artex /data

COPY --from=rust-builder --chown=root:root /build/rust/artex-log-matcher/target/release/artex-log-matcher /usr/local/bin/artex-log-matcher
COPY --chown=root:root pyproject.toml README.md LICENSE NOTICE ./
COPY --chown=root:root artex_shield ./artex_shield
COPY --chown=root:root artex-shield ./artex-shield
COPY --chown=root:root leakledger ./leakledger

USER 10001:10001

EXPOSE 8787
VOLUME ["/data/logs", "/data/state"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/health', timeout=3)"]

CMD ["python3", "-m", "artex_shield", "dashboard", "--host", "0.0.0.0", "--port", "8787", "--alerts", "/data/state/alerts.jsonl", "--state-file", "/data/state/state.json", "--triage", "/data/state/triage.json"]
