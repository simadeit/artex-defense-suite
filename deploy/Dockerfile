# ARTEX-Shield / 유출장부 사용자 환경용 배포 이미지 (정적 작성 — 빌드 박스에 Docker 미설치)
# 런타임 외부 의존성 0건: Python 표준 라이브러리만 사용하므로 pip 설치 단계가 없다.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/artex

WORKDIR /opt/artex

# 비루트 사용자
RUN groupadd --system --gid 10001 artex \
 && useradd --system --uid 10001 --gid artex --home-dir /opt/artex --shell /usr/sbin/nologin artex \
 && mkdir -p /data && chown artex:artex /data

COPY --chown=root:root pyproject.toml README.md LICENSE NOTICE ./
COPY --chown=root:root leakledger ./leakledger
COPY --chown=root:root artex_shield ./artex_shield
COPY --chown=root:root artex-shield ./artex-shield

ENV ARTEX_ALLOW_CONTAINER_BIND=1

USER 10001:10001

# 컨테이너 내부에서는 모든 인터페이스에 바인딩해야 포트 매핑이 되지만,
# 호스트 측 공개는 docker-compose.lab.yml의 "127.0.0.1:포트:포트"로 루프백에만 제한한다.
# 기본 명령: 유출장부 로컬 웹 UI
EXPOSE 8765
VOLUME ["/data"]
CMD ["python3", "-m", "leakledger", "--db", "/data/ledger.db", "serve", "--host", "0.0.0.0", "--port", "8765"]
