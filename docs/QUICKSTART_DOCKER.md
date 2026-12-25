# 5분 원클릭 Shadow Mode 시작 가이드 (Docker Compose)

ARTEX Defense Suite `v0.5.0`은 외부 크레이트 0건의 Rust 초고속 탐지 코어(`artex-log-matcher`)와 표준 라이브러리 기반 로컬 DFIR Inspector 대시보드(`artex-shield`)를 단일 컨테이너로 패키징해, **`docker compose up -d` 한 줄로 5분 안에 섀도 모드**를 체험할 수 있습니다.

> **안전·프라이버시 기본값**
> - **100% 오프라인 기본(AI OFF):** 기본 네트워크는 `internal: true`이며 외부 전송이 없습니다.
> - **루프백 전용 게시:** 호스트 포트는 `127.0.0.1:8787`에만 열립니다.
> - **자동 차단 비활성화:** 모든 격리·차단·키 회전은 사용자 승인(HITL) 후 수동으로만 진행합니다.
> - **평문 IP 0건 보장:** 영속 상태(`.salt` `0600` + 3일 자동 순환)와 AI Triage 페이로드 모두 Fail-closed 검증을 거칩니다.

---

## 1. 1분 실행 (원클릭 섀도 대시보드)

```bash
mkdir -p logs state
docker compose up -d
```

브라우저에서 `http://127.0.0.1:8787` 을 열면 **DFIR Inspector + Shadow Mode Live 패널**이 바로 표시됩니다.

상태 확인:
```bash
curl -s http://127.0.0.1:8787/api/health
curl -s http://127.0.0.1:8787/api/summary
```

---

## 2. 로그 리플레이 → 경보·영속 상태 누적

`./logs/` 폴더에 읽기 전용으로 로그 파일(예: `auth.log`, `cloudtrail.json`, `access.log`)을 복사한 뒤 컨테이너 내부의 Rust 코어로 리플레이합니다:

```bash
docker compose exec artex-shadow-dashboard sh -c \
  'python3 -m artex_shield normalize --input /data/logs/sample.log --format auto \
   | artex-log-matcher stream --rules /opt/artex/artex-shield/rules/sigma --state-file /data/state/state.json \
   >> /data/state/alerts.jsonl'
```

대시보드(`http://127.0.0.1:8787`)는 5초마다 `/api/summary`·`/api/alerts`·`/api/receipts`를 자동 갱신합니다.

---

## 3. 결정론적 증거 영수증 & 옵트인 AI Triage

### A. 오프라인 기본 모드 (네트워크 0건 · 권장)
`HIGH`, `CRITICAL`, `CORR-*` 경보만 자동 선별해 **결정론적 SHA-256 증거 영수증(Evidence Receipt)**, 한국어 3줄 요약, 즉시 대응 체크리스트를 생성합니다.

```bash
docker compose --profile triage run --rm artex-shadow-triage
```

또는 로컬 CLI로 직접 실행:
```bash
python3 -m artex_shield triage --alerts ./state/alerts.jsonl --provider offline --out ./state/triage.json --markdown ./state/triage.md
```

### B. 로컬 LLM 모드 (Ollama · 루프백 전용)
호스트에서 Ollama가 `127.0.0.1:11434`로 실행 중일 때, 평문 IP·이메일·키가 제거된 **익명 요약 JSON만** 전달합니다.

```bash
python3 -m artex_shield triage \
  --alerts ./state/alerts.jsonl \
  --provider ollama \
  --model llama3.2:3b \
  --out ./state/triage.json
```
*(Ollama 연결 실패 또는 응답 스키마 오류 시 자동으로 `offline` 결정론 결과로 안전 폴백합니다.)*

### C. 외부 LLM 모드 (명시적 옵트인 필수)
외부 OpenAI-compatible 엔드포인트는 `--allow-external-llm` 플래그 + `--endpoint` + 환경변수(`ARTEX_LLM_API_KEY`) 3가지가 모두 지정되지 않으면 즉시 거부(`rc=2`)됩니다.

```bash
export ARTEX_LLM_API_KEY='your-key-here'
python3 -m artex_shield triage \
  --alerts ./state/alerts.jsonl \
  --provider openai-compatible \
  --allow-external-llm \
  --endpoint https://your-approved-gateway.example/v1/chat/completions \
  --out ./state/triage.json
```

> **법무 안내:** 침해사고 신고 기한(정보통신망법 등) 및 개인정보 유출 통지 여부는 각 조직의 법무 검토를 거쳐야 합니다(`[법무 확인 필요]`).
