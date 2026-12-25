# ARTEX-Shield v0.5.0 원클릭 Shadow Mode · 60초 단발 진단 Quickstart

> **`127.0.0.1 ONLY · READ-ONLY · ZERO OUTBOUND · HITL ENFORCED`**

---

## 0단계 (가장 빠른 검증): 60초 `--network=none` 단발 로컬 진단 (복사-붙여넣기 3줄)

어제자 Nginx / SSH / CloudTrail / Railway 로그 파일 1개만 넣고, 네트워크가 완전히 차단된 컨테이너에서 **A4 1장 HTML 보안 건강검진표**를 즉시 뽑아보세요.

```bash
docker build -t artex-shield:local .
mkdir -p logs out && cp /path/to/your-yesterday.log ./logs/
docker run --rm --network=none --read-only --cap-drop=ALL -v "$(pwd)/logs:/data/logs:ro" -v "$(pwd)/out:/data/out" artex-shield:local python3 -m artex_shield audit-once --input /data/logs --format auto --out-html /data/out/health-report.html --out-json /data/out/health-report.json
```

- 생성물: `./out/health-report.html` (외부 CDN 0건, 브라우저 인쇄 → A4 1장 PDF) + `./out/health-report.json` (평문 IP·호스트명 0건 검증 완료)
- **완전 철수 (흔적 0 삭제):** `docker compose down -v && rm -rf ./out`

---

## 1단계: 원클릭 14일 Shadow Mode + 실시간 DFIR 대시보드

```bash
mkdir -p logs state
docker compose up -d
# 브라우저에서 http://127.0.0.1:8787 열기 (경보 0건이어도 [샘플 공격 체인 체험] 1-클릭 DEMO 지원)
```

### 완전 철수 (흔적 0 삭제)
```bash
docker compose down -v
```

---

## 보안·프라이버시 불변식 (기본 강제)

| 항목 | 기본값 | 설명 |
|---|---|---|
| 바인딩 | `127.0.0.1:8787` | 호스트 외부 노출 차단 (루프백 전용) |
| 컨테이너 권한 | non-root (`10001:10001`), `read_only: true`, `cap_drop: ALL` | 루트 권한·파일시스템 변조 불가 |
| 네트워크 | `shadow-internal (internal: true)` / `--network=none` | 외부 아웃바운드 전송 **0B** |
| 자동 차단 | **영구 OFF (HITL 필수)** | 프로덕션 트래픽·방화벽 영향 **0건** |
| AI Triage | **OFF (`provider=offline`)** | 옵트인 전까지 외부 LLM 호출 0건, 매 실행 Evidence Receipt(SHA-256) 기록 |

---

## Opt-in AI Triage (선택 실행, 기본 오프라인)

```bash
# 100% 오프라인 규칙 기반 요약 + Evidence Receipt 생성
docker compose --profile triage run --rm artex-shadow-triage
```

- 공개 데이터셋 95만 건 실측 벤치마크: [`docs/BENCHMARKS.md`](./BENCHMARKS.md)
- 외부 파일럿 법무·개인정보 고지 및 집계 전용 피드백 폼: [`docs/PILOT_NOTICE.md`](./PILOT_NOTICE.md)

> 법적 고지: 침해사고 신고 기한·개인정보 유출 통지 여부는 `[법무 확인 필요]`이며 모든 법정 의무는 운영자 본인에게 있습니다.
