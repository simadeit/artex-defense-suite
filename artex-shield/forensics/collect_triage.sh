#!/usr/bin/env bash
# ARTEX-Shield 리눅스 레거시 서버용 비파괴 초동 포렌식 수집 스크립트
# 원칙: 읽기 전용 수집, 서비스 중단·파일 삭제 금지, SHA-256 매니페스트 및 Chain of Custody JSON 자동 생성
set -euo pipefail

DRY_RUN=0
TEST_ROOT=""
OUT_DIR="/tmp/artex-triage"
WEB_ROOT="/var/www"
OPERATOR="${USER:-unknown}"

usage() {
  cat <<'EOF'
사용법: collect_triage.sh [옵션]
  --out-dir DIR      산출물 저장 디렉터리 (기본: /tmp/artex-triage)
  --web-root DIR     웹루트 점검 대상 경로 (기본: /var/www)
  --test-root DIR    테스트용 격리 루트 디렉터리(로컬 검증 전용)
  --dry-run          실제 파일 수집 없이 수집 계획만 출력
  -h, --help         도움말 출력
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --web-root) WEB_ROOT="$2"; shift 2 ;;
    --test-root) TEST_ROOT="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "알 수 없는 옵션: $1" >&2; usage; exit 1 ;;
  esac
done

TS_UTC="$(date -u +%Y%m%dT%H%M%SZ)"
HOST_NAME="$(hostname 2>/dev/null || echo unknown-host)"
BUNDLE_NAME="triage_${HOST_NAME}_${TS_UTC}"
WORK_DIR="${OUT_DIR}/${BUNDLE_NAME}"

if [[ -n "$TEST_ROOT" ]]; then
  WEB_ROOT="${TEST_ROOT}/var/www"
  CRON_DIR="${TEST_ROOT}/etc/cron.d"
  SYSTEMD_DIR="${TEST_ROOT}/etc/systemd/system"
  SSH_DIR="${TEST_ROOT}/root/.ssh"
else
  CRON_DIR="/etc/cron.d"
  SYSTEMD_DIR="/etc/systemd/system"
  SSH_DIR="/root/.ssh"
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[DRY-RUN] 수집 번들: ${WORK_DIR}.tar.gz"
  echo "[DRY-RUN] 점검 대상: 프로세스 계보(ps), 활성 소켓(ss/netstat), 웹루트(${WEB_ROOT}), 지속성(${CRON_DIR}, ${SYSTEMD_DIR}, ${SSH_DIR})"
  exit 0
fi

mkdir -p "${WORK_DIR}/artifacts"

# 1. 프로세스 계보 (읽기 전용)
ps -efww > "${WORK_DIR}/artifacts/processes.txt" 2>&1 || true

# 2. 활성 네트워크 소켓 (읽기 전용)
if command -v ss >/dev/null 2>&1; then
  ss -tulnp > "${WORK_DIR}/artifacts/sockets.txt" 2>&1 || true
elif command -v netstat >/dev/null 2>&1; then
  netstat -tulnp > "${WORK_DIR}/artifacts/sockets.txt" 2>&1 || true
else
  echo "ss/netstat 미설치" > "${WORK_DIR}/artifacts/sockets.txt"
fi

# 3. 최근 변경 웹루트 파일 목록 및 SHA-256 해시
: > "${WORK_DIR}/artifacts/webroot_hashes.sha256"
if [[ -d "$WEB_ROOT" ]]; then
  find "$WEB_ROOT" -type f -mtime -7 2>/dev/null | sort | while IFS= read -r f; do
    sha256sum "$f" >> "${WORK_DIR}/artifacts/webroot_hashes.sha256" 2>/dev/null || true
  done
fi

# 4. 지속성 설정 파일 목록 점검 (읽기 전용)
{
  echo "=== CRON: ${CRON_DIR} ==="
  [[ -d "$CRON_DIR" ]] && ls -la "$CRON_DIR" 2>/dev/null || echo "(없음)"
  echo "=== SYSTEMD: ${SYSTEMD_DIR} ==="
  [[ -d "$SYSTEMD_DIR" ]] && ls -la "$SYSTEMD_DIR" 2>/dev/null || echo "(없음)"
  echo "=== SSH: ${SSH_DIR} ==="
  [[ -d "$SSH_DIR" ]] && ls -la "$SSH_DIR" 2>/dev/null || echo "(없음)"
} > "${WORK_DIR}/artifacts/persistence_listing.txt"

# 5. 아티팩트 SHA-256 매니페스트 생성
(
  cd "${WORK_DIR}"
  find artifacts -type f | sort | xargs sha256sum > manifest.sha256
)

# 6. Chain of Custody JSON 생성
cat > "${WORK_DIR}/chain_of_custody.json" <<EOF
{
  "bundle_name": "${BUNDLE_NAME}",
  "collected_at_utc": "${TS_UTC}",
  "host": "${HOST_NAME}",
  "operator": "${OPERATOR}",
  "mode": "read_only_non_destructive",
  "web_root_inspected": "${WEB_ROOT}",
  "legal_notice": "[외부 변호사 최종 확인 필요] 증거 능력 보존을 위해 생성 직후 WORM 저장소로 사본을 이관하고 원본 해시를 대조하십시오."
}
EOF

# 7. tar.gz 아카이브 및 아카이브 SHA-256 생성
TAR_PATH="${OUT_DIR}/${BUNDLE_NAME}.tar.gz"
tar -czf "${TAR_PATH}" -C "${OUT_DIR}" "${BUNDLE_NAME}"
sha256sum "${TAR_PATH}" > "${TAR_PATH}.sha256"

echo "수집 완료: ${TAR_PATH}"
echo "해시 파일: ${TAR_PATH}.sha256"
