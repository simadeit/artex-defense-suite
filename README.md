# ARTEX 오픈소스 방어 제품군 MVP (LeakLedger · ARTEX-Shield)

> **원칙:** "AI는 AI로 맞선다" — 엔진과 일반 행위 룰은 오픈소스로 공개하고, 조직별 세부 임계치·실제 미끼 경로·내부 예외 목록은 비공개로 분리합니다.
> **상태:** 로컬 제품화 MVP (Apache-2.0 초안 — `[외부 변호사 최종 확인 필요]`, 외부 공개 전 법무·승인 게이트 대상)

## 1. 제품 구성

| 제품 | 대상 | 핵심 기능 | 외부 의존성 |
|---|---|---|---|
| **유출장부 (`leakledger/`)** | 개인 · 소상공인 | 온디바이스 SQLite 원장, 민감정보 자동 마스킹, 로컬 웹 UI(`127.0.0.1:8765`), `S1~S3` 공식 안내 가이드, 별도 영세기업 문답형 체크리스트(`smallbiz_qa.py`) | Python 3 표준 라이브러리만 사용 (0건) |
| **ARTEX-Shield (`artex-shield/`)** | 기업 · 보안팀 | 일반 행위 Sigma YAML 룰 24종(`R01~R15·R17~R25`, `R16` 디셉션 예약), 탐지·상관 엔진(HITL 강제), 6단계 피해규모 추정 엔진(`T+1h/24h/72h`), 비파괴 리눅스 포렌식 수집 키트, 1계층 디셉션 모듈, 예방적 실행 통제 템플릿 4종, 격리 랩 E2E 데모 | Python 3 표준 라이브러리 + Bash (선택: PyYAML) |

## 2. 빠른 시작 (Quick Start)

### 유출장부 (LeakLedger)
```bash
# 사건 등록 (메모의 전화번호·이메일·주민번호·카드번호 자동 마스킹)
python3 -m leakledger.cli --db /tmp/my_ledger.db add --org "예시쇼핑몰" --items "이메일,전화번호" --memo "공지 확인"

# S1~S3 공식 대응 가이드 조회
python3 -m leakledger.cli guide S3

# 로컬 웹 UI 실행 (외부 통신 0건, 127.0.0.1 전용)
python3 -m leakledger.cli --db /tmp/my_ledger.db serve --port 8765

# 별도 모듈: 영세기업 문답형 체크리스트 (영향 건수 참고 구간 + 초기 30분 체크리스트만 출력)
python3 -m leakledger.cli smallbiz --band 100_to_1000 --scope part_of_files --logs no
```

### ARTEX-Shield
```bash
# 격리 랩 End-to-End 자동 검증 데모 (가상 서버 4대 · 8개 합성 공격 시나리오)
python3 artex-shield/lab/run_e2e_demo.py

# 리눅스 비파괴 초동 포렌식 수집 (드라이런)
bash artex-shield/forensics/collect_triage.sh --dry-run
```

## 3. 공개 vs 비공개 분리 아키텍처
- **공개 영역(이 저장소):** 탐지·추정 엔진, 일반 행위 Sigma 룰(`rules/sigma/*.yml`), 예방 통제 템플릿(`guardrails/`), 1계층 디셉션 모듈, 초동 포렌식 수집 스크립트, 유출장부 앱.
- **비공개 영역(각 조직 내부 유지):** 실제 운영 임계치(`config/thresholds.example.yaml` 복사본), 실제 미끼 경로(`config/deception.example.yaml` 복사본), 사내 자산·예외 목록, 실환경 로그.

## 4. 법무·안전 경계 및 면책
- **`[외부 변호사 최종 확인 필요]`:** 본 소프트웨어의 Apache-2.0 라이선스 초안, 법정 신고·통지 기한(정보통신망법 24시간·개인정보 보호법 72시간·제34조 제2항 가능성 통지) 체크리스트는 기술적 참고 도구이며 법률 자문이 아닙니다.
- **유출장부 경계:** 개인 원장에는 피해 추정 기능이 없으며, 별도 `smallbiz_qa.py` 모듈도 **피해 금액·과징금·법정 신고 의무 여부를 절대 산출하지 않습니다.**
- **1계층 디셉션 경계:** 가짜 경로 탐지·경보·JSONL 로깅(4KB 절단·메타데이터 전용)만 수행하며 역공격·타르핏·명령 실행형 미끼를 금지합니다.
- **결과의 한계:** 본 도구의 결과는 추정치이며 파싱 오류·오탐/미탐이 있을 수 있고, 소송·분쟁조정·신고에 쓸 수 있는 공식 증빙을 보장하지 않습니다. 법률 자문이나 손해사정 자문이 아니며, 법정 신고 의무 여부를 판단하지 않습니다.
- **번역 우선순위:** 한국어 번역과 영문 원문이 다를 경우 영문 `LICENSE`가 우선합니다.
- **디셉션 로그:** 1계층 디셉션 로그와 디셉션 서버 접근 로그의 접속 출발지 IP(`src_ip`)는 기본적으로 프로세스별 임시 솔트 기반 SHA-256 단축 해시(`anon:<16hex>`)로 익명화해 기록합니다. 원문 IP 기록은 운영자가 명시적으로 선택할 때(`deception --record-raw-src-ip` 또는 환경변수 `ARTEX_DECEPTION_RECORD_RAW_SRC_IP=1`)만 허용됩니다. 요청 바디 원문은 저장하지 않고 4KB 상한 기준 길이·SHA-256 해시 메타데이터만 기록하며, 쿼리스트링의 민감 파라미터 값은 마스킹합니다. 로그 보관·파기(개인정보 보호법 제21조)와 수사기관·KISA 제공 근거는 `SECURITY.md`를 참고하십시오. `[외부 변호사 최종 확인 필요]`

## 5. 2단계: 패키지·CLI·로컬 웹 UI·샌드박스 랩

### 설치형 CLI (선택)
```bash
# 빌드에는 setuptools가 필요합니다(런타임 의존성 아님). 설치 후:
pip install .            # 또는 휠 빌드: python -m build
leakledger --help
artex-shield --help
```
설치 없이 소스 트리에서 바로 실행할 수도 있습니다.
```bash
python3 -m leakledger --help
python3 -m artex_shield --help
```

### ARTEX-Shield CLI 서브커맨드
```bash
python3 -m artex_shield lab                                   # 로컬 샌드박스 실전 랩(원커맨드)
python3 -m artex_shield detect --logs events.jsonl --ecs      # Sigma 탐지·상관 + ECS/Wazuh JSONL
python3 -m artex_shield estimate --logs events.jsonl          # 6단계 피해규모 추정(과징금 공란)
python3 -m artex_shield deception --port 8780                 # 1계층 디셉션 로컬 서버(127.0.0.1 전용)
python3 -m artex_shield dashboard --port 8770                 # 로컬 대시보드(127.0.0.1 전용)
python3 -m artex_shield export-ecs --alerts detect_result.json
```

### 로컬 샌드박스 실전 랩 (Docker 불필요)
`python3 artex-shield/lab/run_sandbox_lab.py` 한 번으로 ① 디셉션 HTTP 서버를 별도 프로세스에서 루프백 임시 포트에 기동 → ② 합성 공격 트래픽(웹 스캔·SQLi 의심·미끼 경로)을 실제 HTTP로 전송 → ③ 디셉션 JSONL·접근 로그·합성 서버 로그를 탐지·상관(R16↔R03/R06/R21) → ④ 6단계 피해 추정 → ⑤ `collect_triage.sh --test-root` 실행 및 SHA-256 검증 → ⑥ ECS/Wazuh 호환 JSONL 내보내기까지 수행합니다. 결과는 `artex-shield/lab/sandbox_output/sandbox_report.json`에 저장됩니다.

### 유출장부 로컬 웹 UI (2단계)
요약 카드(총 등록·미완료 조치·완료율), 탭 4개(등록·목록 검색/필터·조치 토글 / S1·S2·S3 가이드 / 영세기업 문답 / 내보내기), 보안 헤더(CSP·nosniff·X-Frame-Options DENY), 127.0.0.1 바인딩 강제.

### 표준 연동 출력
ECS/Wazuh 호환 JSONL: `artex-shield/integrations/README.md` 참고.

### Docker 배포 (사용자 환경용)
```bash
docker compose -f deploy/docker-compose.lab.yml up --build
# 접속: http://127.0.0.1:8765 (유출장부), http://127.0.0.1:8770 (대시보드)
```
비루트 사용자, read-only rootfs, 호스트 포트는 127.0.0.1에만 게시합니다. 컨테이너 내부 바인딩만 `ARTEX_ALLOW_CONTAINER_BIND=1` 예외를 사용합니다. (작성 환경에 Docker가 없어 이미지 빌드·실행은 미검증이며 정적 점검만 수행)

### 자체 보안 점검
```bash
python3 tools/security_static_check.py
```


## 6. Rust 고속 로그·룰 매칭 CLI (`artex-log-matcher`)

Python `detector.py`·`ecs_export.py`와 동일한 판정(24종 Sigma 룰, R16↔R03/R06/R21 → `CORR-R16` 상관, 고위험 경보 `requires_hitl: true` 강제)과 ECS/Wazuh JSONL 출력을 **순수 Rust 표준 라이브러리(외부 크레이트 0건)** 단일 바이너리로 제공합니다. Python 코어는 레퍼런스로 그대로 유지합니다.

```bash
cd rust/artex-log-matcher
cargo build --release --offline          # 결과: target/release/artex-log-matcher
cargo test --offline
./target/release/artex-log-matcher --version
./target/release/artex-log-matcher match --rules ../../artex-shield/rules/sigma \
  --events events.jsonl --out alerts.json --ecs-out alerts.ecs.jsonl
./target/release/artex-log-matcher bench --rules ../../artex-shield/rules/sigma --events events.jsonl --repeat 20
```

- 선택 옵션 `--thresholds <yaml>`: 비공개 임계치 파일(미지정 시 Python 기본값과 동일한 예시 출발값).
- 동등성 검증: `pytest tests/test_rust_matcher.py` (E2E 데모 18건, 24종 룰 전 분기를 포함한 확장 합성 이벤트, 10,008건 반복 이벤트에서 경보 전체·룰 ID·`requires_hitl`·ECS JSONL이 Python과 완전 일치).

### 실측 벤치마크 (2026-12-24, 합성 이벤트 10,008건 = E2E 데모 18건 반복, 경보 6,677건/회)

| 항목 | Python `detector.py` | Rust `artex-log-matcher` |
|---|---|---|
| 탐지만 20회 반복 최단 | 3,970.8 ms (약 50,400 events/sec) | 495.6 ms (약 403,900 events/sec) |
| 프로세스 1회 실행(파일 읽기·파싱·탐지·JSON/ECS 쓰기 포함) | 417~431 ms | 137~154 ms |
| 최대 메모리(RSS) | 약 37 MB | 약 37 MB |
| 배포 크기 | Python 3.11+ 런타임 필요 | 단일 바이너리 719,824 bytes (약 0.72 MB, strip 시 616,880 bytes) |

※ 박스 공유 환경 실측치로 실행마다 편차가 있으며(Rust 20회 반복 495.6~626.4 ms), 탐지 연산 기준 약 6~8배 빠릅니다. 메모리는 이 규모에서 차이가 없었습니다.


## 7. 유출장부 Rust 단일 바이너리 (`leakledger-rs`)

개인·소상공인용 유출장부를 **Python 설치 없이 실행파일 1개**로 쓸 수 있도록 순수 Rust 표준 라이브러리(외부 크레이트 0건)로 구현했습니다. Python `leakledger`는 레퍼런스로 그대로 유지합니다.

```bash
cd rust/leakledger-rs
cargo build --release --offline          # 결과: target/release/leakledger-rs (약 0.69 MB)
cargo test --offline
B=./target/release/leakledger-rs
$B --version
$B --data ~/ledger.json add --org "○○쇼핑몰" --items "이메일,전화번호" --memo "공식 앱 공지에서 확인"
$B --data ~/ledger.json list
$B --data ~/ledger.json check --id 1 --key pw_change
$B --data ~/ledger.json export --format csv
$B guide S3
$B smallbiz --band over_10000 --scope db_or_admin
$B --data ~/ledger.json serve            # http://127.0.0.1:8765 (루프백 전용)
```

- 원장: SQLite 대신 로컬 JSON 파일. 임시 파일 작성 → `rename` 원자적 교체, Unix 권한 `0600`. 기본 경로 `~/.leakledger/ledger.json`.
- 기능: 전화번호·이메일·주민등록번호·카드번호 자동 마스킹(Python과 동일 규칙), `S1·S2·S3` 공식 대응 가이드(공식 URL 안내 전용), 영세기업 문답형 체크리스트(영향 건수 참고 구간·초동 30분 체크리스트만 출력, 피해액·과징금·법정 신고 의무 여부 미산출, `over_10000`은 "법적 신고 기준과 무관한 참고 구간" 명시), JSON/CSV 내보내기.
- 로컬 웹 UI: Python판과 같은 한국어 화면(요약 카드 3종·진행률·4개 탭), 외부 CDN·스크립트·폰트 0건, `127.0.0.1` 바인딩 강제(비루프백 주소는 종료 코드 2로 거부), 루프백이 아닌 `Host` 헤더 거부, CSP·`nosniff`·`X-Frame-Options: DENY`, 저장 데이터는 `textContent`로만 렌더링.
- REST: `GET /`, `GET /health`, `GET|POST /api/records`, `POST /api/records/<id>/toggle`, `POST /api/smallbiz`, `GET /api/export?format=json|csv` (Python 호환 별칭 `/api/incidents`, `/api/export.json`, `/api/export.csv` 포함).
- 동등성 검증: `pytest tests/test_rust_leakledger.py` (CLI·웹 실전 검증, 가이드·영세기업 출력 Python과 완전 일치).


## 8. 배포용 단일 바이너리 내려받기·무결성 확인

`.github/workflows/release.yml`이 Linux·macOS·Windows 러너에서 빌드한 단일 바이너리 아카이브를 Draft Release로 만듭니다. 각 아카이브에는 실행파일과 `LICENSE`·`NOTICE`가 들어 있습니다.

| OS | `artex-log-matcher` | `leakledger-rs` |
|---|---|---|
| Linux x86_64 | `artex-log-matcher-linux-x86_64.tar.gz` | `leakledger-rs-linux-x86_64.tar.gz` |
| macOS arm64 | `artex-log-matcher-macos-arm64.tar.gz` | `leakledger-rs-macos-arm64.tar.gz` |
| Windows x86_64 | `artex-log-matcher-windows-x86_64.zip` | `leakledger-rs-windows-x86_64.zip` |

무결성 파일 `SHA256SUMS.txt`(위 6개 아카이브의 SHA-256)를 같은 폴더에 두고 확인합니다.

```bash
# Linux
sha256sum -c SHA256SUMS.txt
tar -xzf leakledger-rs-linux-x86_64.tar.gz
./leakledger-rs-linux-x86_64/leakledger-rs --version

# macOS
shasum -a 256 -c SHA256SUMS.txt
tar -xzf leakledger-rs-macos-arm64.tar.gz
./leakledger-rs-macos-arm64/leakledger-rs --version
```

```powershell
# Windows PowerShell: 각 줄의 해시가 SHA256SUMS.txt의 값과 같은지 확인
Get-Content SHA256SUMS.txt | ForEach-Object {
  $hash, $name = $_ -split '\s+', 2
  $actual = (Get-FileHash $name.Trim() -Algorithm SHA256).Hash.ToLower()
  "{0}: {1}" -f $name.Trim(), $(if ($actual -eq $hash) { "OK" } else { "FAILED" })
}
Expand-Archive .\leakledger-rs-windows-x86_64.zip
.\leakledger-rs-windows-x86_64\leakledger-rs.exe --version
```

※ 현재 릴리스는 비공개 저장소의 Draft 상태이므로 저장소 접근 권한이 있는 사용자만 받을 수 있습니다. 공개 배포 여부는 별도 검토·승인 후 결정합니다.

## 9. 일반 탐지 룰 24종 (`R01~R15·R17~R25`, `R16` 예약)

`artex-shield/rules/sigma/`에는 일반 행위 Sigma YAML 룰 24종이 있습니다(`R16`은 1계층 디셉션 예약 슬롯으로 `.md` 설명만 둡니다). 2026-12-24에 블루·레드팀이 합의한 차기 룰 4종을 추가했습니다.

| 룰 | 탐지 대상 | 정규화 `event_type` |
|---|---|---|
| `R22` | 클라우드 관리 플레인 원격 명령 실행 악용(AWS SSM `SendCommand`·Azure Run Command·GCP OS Config 등) | `cloud_remote_command`, `cloud_remote_command_fanout` |
| `R23` | 무인증·비인가 Kubelet API 파드 실행, 프라이빗 레지스트리 대량 pull·운영 태그 덮어쓰기 | `kubelet_unauth_exec`, `registry_bulk_pull`, `registry_tag_overwrite` |
| `R24` | AD CS 템플릿 남용(ESC1 계열), PIM·승인 절차 우회 특권 역할 활성화, Defender·EDR 제외 항목 추가 | `adcs_certificate_request_anomaly`, `privileged_role_activation_anomaly`, `security_exclusion_added` |
| `R25` | 자동화 SQLi 응답 크기 급증, 고속 URI 열거 | `sqli_response_spike`, `uri_enumeration_burst` |

- `R22~R25`는 기존 룰과 같은 스키마(`detection.selection` 단일 선택 + `condition: selection`)를 쓰며, 클라우드·쿠버네티스·ID·웹 원본 로그를 위 정규화 `event_type`으로 변환한 이벤트를 입력으로 받습니다.
- `R22~R24`와 `R25`는 정규화 단계에서 승인된 작업으로 판정된 이벤트(`approved: "true"`)를 제외합니다. 승인 주체·응답 크기 배수·URI 개수 같은 조직별 임계치와 예외 목록은 공개 룰에 넣지 않고 각 조직의 비공개 설정·정규화 단계에서 관리합니다.
- 모든 신규 룰은 `status: experimental`이며 최소 2주 섀도 모드 검증 후 승격하고, 파괴적 대응은 HITL 승인이 필수입니다.
- 합성 테스트 이벤트: `artex-shield/tests/fixtures/r22_r25_synthetic_events.jsonl` · 검증: `pytest tests/test_rules_r22_r25.py` (Python·Rust 동등성 포함).

## 10. 원본 로그 정규화 어댑터 (`normalize`)

`artex-shield/engine/normalize.py`는 원본 로그를 `detector.py`와 Rust `artex-log-matcher`가 그대로 읽는 정규화 JSONL(`event_type`, `approved`, `timestamp`, `actor`, `target`, `src_ip`, `host`, `source_format`)로 바꿉니다. Python 3.11+ 표준 라이브러리만 사용하며 외부 의존성·네트워크 통신이 없습니다.

| 입력 형식(`--format`) | 원본 로그 | 만들어지는 주요 `event_type` |
|---|---|---|
| `cloudtrail` | AWS CloudTrail JSON(`Records`·배열·JSONL), Azure Activity Log·GCP Audit Log 레코드 | `cloud_remote_command`, `cloud_remote_command_fanout`(R22), `cloud_api`(R09·R12) |
| `k8s-audit` | Kubernetes Audit JSON(`EventList`·`Event`·JSONL), 프라이빗 레지스트리 감사 레코드(JSONL) | `kubelet_unauth_exec`, `registry_bulk_pull`, `registry_tag_overwrite`(R23) |
| `web-access` | Nginx/Apache Combined Log Format(Common Log Format 포함) | `sqli_response_spike`, `uri_enumeration_burst`(R25), `web_access`(R03·R06) |
| `auto`(기본) | 파일 내용으로 위 형식을 자동 판별 | |

```bash
python3 -m artex_shield normalize --input cloudtrail.json --out normalized.jsonl
python3 -m artex_shield normalize --input k8s_audit.jsonl web.log --out normalized.jsonl \
  --approved-actor "arn:aws:iam::111122223333:user/patch-automation" --approved-src-ip 192.0.2.10
python3 -m artex_shield detect --logs normalized.jsonl --ecs
```

Rust 단일 바이너리로 탐지하려면 정규화 결과를 그대로 넘깁니다.

```bash
rust/artex-log-matcher/target/release/artex-log-matcher match --rules artex-shield/rules/sigma \
  --events normalized.jsonl --out alerts.json
```

- **승인 기본값:** `approved`는 기본 `"false"`이며, 사용자가 `--approved-actor`·`--approved-src-ip` Allowlist를 직접 넘겼고 그 값과 일치할 때만 `"true"`가 됩니다. 원본 로그 안의 `approved` 필드는 신뢰하지 않습니다.
- **마스킹:** 경로·쿼리스트링·요청 파라미터의 `token`·`password`·`api_key`·`secret`·`auth` 등 민감 값은 `[REDACTED]`로 가립니다.
- **집계 기준값:** 팬아웃 대상 VM 수, 대량 pull 수, SQLi 응답 급증 배수, URI 열거 고유 수·관찰 창의 기본값은 공개 예시 출발값(`[가정]`)이며 `--fanout-min-targets` 등 옵션으로 바꿀 수 있습니다. 조직별 실제 기준치는 비공개 설정으로 관리하십시오.
- **범위:** AD·Windows 보안 로그(R24)용 어댑터와 다중 이벤트 시간 상관 고도화는 후속 범위입니다.
- 합성 원본 로그 샘플(100% 가상, RFC 5737 IP): `artex-shield/tests/fixtures/raw_logs/` · 검증: `pytest tests/test_normalize_adapter.py`(정규화 출력 → Python·Rust 동등 탐지 포함).

## 11. 오픈소스 운영 경계 고지

- 본 저장소는 사용자가 로컬·자체 환경에서 실행하는 오픈소스 코드 배포입니다. 프로젝트 배포자는 사용자의 로그·IP·개인정보를 수집하거나 전송받지 않으며, 도구는 외부로 데이터를 보내지 않습니다.
- 실제 운영 환경에서의 개인정보 처리, 로그 보관기간, 수사기관·KISA 신고·제공 의무 준수는 최종 운영자(설치 주체)의 책임입니다. 본 도구는 법률 자문이나 법정 신고 의무를 자동으로 판정하는 도구가 아닙니다. `[외부 변호사 최종 확인 필요]`

## 12. 프로젝트 로드맵

전체 단계별 구현 현황(Phase 1 `v0.2.0` 완료 · Phase 2 `v0.3.0` 호스트 에이전트/상관 엔진/격리 검증 랩 · Phase 3 실운영 연동)은 [ROADMAP.md](./ROADMAP.md)에서 확인할 수 있습니다.
