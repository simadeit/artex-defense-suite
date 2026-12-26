# ARTEX-Shield 재현 벤치마크 & 14일 섀도 익명 집계 요약

> **127.0.0.1 ONLY · READ-ONLY · ZERO OUTBOUND · NO AUTO-BLOCK (HITL)**
> 외부 크레이트 0건(Rust `std` 전용 Zero-Dep) · 외부 데이터셋 저장소 미포함

---

## 1. 공개 데이터셋 ~95만 건 Before / After 실측 (v1 → v2)

- **측정 일시:** 2026-12-25 (KST)
- **검증 코퍼스:**
  - **Loghub-2.0** (OpenSSH 28.4일 · Linux 263.9일 · Apache `error.log` 263.9일 — 총 407,907건 네이티브 파싱; 전체 코퍼스 ~714k 라인)
  - **flaws.cloud AWS CloudTrail** 3개 샤드 (`shard19` 39,207건 · `shard03` 100,000건 · `shard10` 100,000건 — 총 239,207건)
  - **Splunk Attack Data** MITRE ATT&CK 30개 시나리오 (CloudTrail 10 · Linux auditd 10 · Kubernetes Audit 5 · Falco 1 · Nginx Web Access 4)
  - **자사 익명 운영 샘플 (Self-Operated Sample, Masked)** 2,000건 오탐 회귀

| 지표 / 시나리오 | v1 (수정 전) | v2 (수정 후) | 개선 폭 / 판정 |
|---|---:|---:|---|
| CLI `normalize --format auditd/falco` 크래시 | 11/30건 | **0/30건** | **100% 해소** |
| Loghub OpenSSH 10k (기본 24h, `eval=32`) | 362.6 lps (27.58s) | **47,505.9 lps** (0.21s) | **131.0× 향상** |
| Loghub OpenSSH 전체 28.4일 (네이티브 `auto`, 353,047건) | 1,588.3 lps (133.45s) | **47,044.1 lps** (7.50s) | **29.6× 향상** |
| Loghub Linux 전체 263.9일 (네이티브 `auto`, 2,882건) | 29,403.8 lps | **44,338.5 lps** | **1.5× 향상** |
| Loghub Apache `error.log` 263.9일 (네이티브 `auto`) | 0건 파싱(드롭) | **51,978건 · 99,785.0 lps · 오탐 0건** | **파서 갭 해소** |
| flaws.cloud `shard19` (39,207건, 1h, `eval=32`) | 325.8 lps (120.33s) | **44,057.8 lps** (0.89s) | **135.2× 향상** |
| flaws.cloud `shard03` (100,000건, 1h, `eval=32`) | 1,120.4 lps (89.25s) | **48,887.8 lps** (2.05s) | **43.6× 향상** |
| flaws.cloud `shard10` (100,000건, 1h, `eval=32`) | 69,405.9 lps (1.44s) | **82,719.8 lps** (1.21s) | **1.2× 향상** |
| Splunk Attack Data 30종 ATT&CK 탐지율 (TP) | 9/30 (30.0%) | **26/30 (86.7%)** | **+56.7%p (회귀 0건)** |
| 단독 Max RSS (전 시나리오) | 12.2 ~ 50.7 MB | **11.0 ~ 114.1 MB** | `<= 256 MB` **PASS** |
| State 파일 크기 / `.salt` 권한 / 평문 IP | 0.6~380.5 KB / `0600` / 0건 | **0.4~321.3 KB / `0600` / 0건** | **불변식 100% 유지** |

### Splunk Attack Data 30종 포맷별 상세

| 포맷 | 파싱 성공 | v1 탐지(TP) | v2 탐지(TP) | 비고 |
|---|---:|---:|---:|---|
| AWS CloudTrail | 10/10 | 5/10 (50%) | **10/10 (100%)** | `R02`·`R09`·`R12`·`R13` 신규 탐지 |
| Linux auditd | 10/10 | 4/10 (40%) | **10/10 (100%)** | `R04`·`R07`·`R13`·`R19` 신규 탐지, CLI 크래시 0 |
| Kubernetes Audit | 5/5 | 0/5 (0%) | **3/5 (60%)** | Privileged Pod·CronJob·DaemonSet(`R23`) 탐지 |
| Falco (텍스트) | 1/1 | 0/1 (0%) | **1/1 (100%)** | 컨테이너 셸 실행(`R23`) 탐지 |
| Nginx Web Access | 4/4 | 0/4 (0%) | **2/4 (50%)** | Log4Shell JNDI·LFI(`R25`) 탐지 |

---

## 2. 14일 실운영 섀도 모드 익명 집계 요약표 (템플릿 및 자사 0호 실측)

> 원본 로그·IP·도메인·서비스명은 포함하지 않으며, 순수 익명 집계 수치만 기록합니다.

| Day | 대상 라벨 | 처리 이벤트 | 총 경보 | HIGH / CRIT 오탐 | Max RSS (MB) | State (KB) | `.salt` 권한 | 평문 IP | 판정 |
|---:|---|---:|---:|---:|---:|---:|---|---:|---|
| 1/14 | Self-Operated Sample (Masked) | 2,000 | 5 (`R03` med) | **0** | 11.61 | 0.91 | `0600` | **0** | **PASS** |
| 2~7/14 | Self-Operated Sample (Masked) | *(일일 자동 누적 중)* | - | - | - | - | `0600` | 0 | *진행 중* |
| 8~14/14 | Self-Operated Sample (Masked) | *(일일 자동 누적 예정)* | - | - | - | - | `0600` | 0 | *예정* |

---

## 3. 누구나 따라 돌리는 재현 명령어

### A. 60초 `--network=none` 단발 로컬 진단 (어제자 Nginx/SSH/CloudTrail 로그 1개)
```bash
# 1) Rust 단일 바이너리 오프라인 빌드 (외부 크레이트 0건)
(cd rust/artex-log-matcher && cargo build --release --offline)

# 2) 로컬 로그 1개 파일로 A4 1장 HTML 건강검진 리포트 + 익명 JSON 생성 (외부 전송 0B)
python3 -m artex_shield audit-once \
  --input /path/to/your-access.log \
  --format auto \
  --label "Self-Operated Sample (Masked)" \
  --out-html ./artex-health-report.html \
  --out-json ./artex-health-report.json
```

Docker 환경에서 네트워크를 완전히 차단(`--network=none`)하고 실행하려면:
```bash
docker build -t artex-shield:local .
docker run --rm --network=none --read-only --cap-drop=ALL \
  -v "$(pwd)/logs:/data/logs:ro" -v "$(pwd)/out:/data/out" \
  artex-shield:local python3 -m artex_shield audit-once \
  --input /data/logs --format auto \
  --out-html /data/out/health-report.html --out-json /data/out/health-report.json
```

### B. Rust 고속 엔진 단독 처리량 벤치마크
```bash
rust/artex-log-matcher/target/release/artex-log-matcher bench \
  --rules artex-shield/rules/sigma \
  --events /path/to/normalized.jsonl \
  --thresholds artex-shield/config/thresholds.example.yaml \
  --repeat 5
```

---

## 4. 외부 데이터셋 미포함 및 다운로드 제약 안내 (투명성 고지)

- **저장소 미커밋 원칙:** Loghub-2.0, flaws.cloud, Splunk Attack Data 등 외부 대용량 데이터셋은 라이선스·용량·프라이버시 위생을 위해 이 공개 저장소에 포함하지 않습니다. 각 공식 배포처에서 직접 내려받아 위 명령어로 동일하게 재현할 수 있습니다.
- **Zenodo HTTP 403 / 레이트 리밋 안내:** 일부 Loghub-2.0 대용량 아카이브는 Zenodo 자동화 다운로드 시 `HTTP 403` 또는 레이트 리밋이 발생할 수 있어 자동 스크립트에 포함하지 않았습니다. 브라우저로 공식 Zenodo 레코드에서 직접 받거나 Loghub GitHub 미러를 사용하세요.
