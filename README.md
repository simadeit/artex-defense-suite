처음 오셨다면 먼저 [프로젝트 현황](docs/PROJECT_STATUS.md)을 읽어 주세요. 현재 상태, 약점, 계획, 운영 방식을 한곳에 정리했습니다.  
New here? Start with [Project Status](docs/PROJECT_STATUS.md) for the project's current state, weaknesses, plans, and how it is run.

<div align="center">

<img src="docs/assets/hero-banner.svg" alt="ARTEX Defense Suite — 유출장부(LeakLedger) · ARTEX Shield" width="100%"/>

<img src="docs/assets/demo-15s.gif" alt="ARTEX Shield 15초 데모 — 60초 --network=none 단발 진단, 0건 상태 라이브 하트비트, 샘플 공격 체인 체험 DEMO, R19 행 클릭 시 우측 공격 흐름 상세 (DFIR) 공격 체인 그래프, A4 1장 건강검진 리포트와 익명화 Diff 미리보기" width="100%"/>

<sub>15초 데모(합성 DEMO 데이터 · 로컬 127.0.0.1 실행 화면): 단발 진단 실행 → 경보 0건 상태 라이브 하트비트(<code>외부 전송 0B</code>) → <code>[샘플 공격 체인 체험]</code> → <code>R19</code> 행 클릭 → 공격 흐름 상세 (DFIR) 공격 체인 그래프 → A4 1장 건강검진 리포트</sub>

[![CI](https://img.shields.io/github/actions/workflow/status/simadeit/artex-defense-suite/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/simadeit/artex-defense-suite/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/simadeit/artex-defense-suite?style=flat-square&label=Release&color=0ea5e9)](https://github.com/simadeit/artex-defense-suite/releases/latest) ![Rust](https://img.shields.io/badge/Rust-Zero--Dep-f97316?style=flat-square&logo=rust&logoColor=white) ![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab?style=flat-square&logo=python&logoColor=white) [![License](https://img.shields.io/badge/License-Apache--2.0-22c55e?style=flat-square)](LICENSE) ![Local](https://img.shields.io/badge/100%25%20Local-127.0.0.1-6366f1?style=flat-square) ![HITL](https://img.shields.io/badge/HITL-Enforced-ef4444?style=flat-square)

**공격이 AI로 자동화되는 만큼, 방어도 기업이든 개인이든 누구나 자동화할 수 있도록.**

[English](README.en.md) · 한국어

[5분 Docker 섀도 시작](docs/QUICKSTART_DOCKER.md) · [아키텍처](#아키텍처) · [엔진 동작](#엔진-동작) · [저장소 구조](#저장소-구조) · [핵심 기능](#핵심-기능) · [빠른 시작](#빠른-시작) · [화면 미리보기](#화면-미리보기) · [로드맵](#현재-범위와-로드맵) · [참여하기](#참여하기)

</div>

> [!NOTE]
> **원칙:** "AI는 AI로 맞선다" — 엔진과 일반 행위 룰은 오픈소스로 공개하고, 조직별 세부 임계치·실제 미끼 경로·내부 예외 목록은 비공개로 분리합니다.
>
> **상태:** `v0.6.0` — 60초 `--network=none` 단발 진단 + 14일 로컬 Shadow Mode 대시보드 (Apache-2.0)

---

> **`127.0.0.1 ONLY · READ-ONLY · ZERO OUTBOUND · NO AUTO-BLOCK (HITL)`**
> 95만 건 공개 로그 실측 `362 → 47,505 lps` · ATT&CK 탐지 `30.0% → 86.7%` · 평문 IP `0건` ([재현 벤치마크](./docs/BENCHMARKS.md) · [파일럿 법무 고지](./docs/PILOT_NOTICE.md))

### 60초 `--network=none` 단발 로컬 진단 (복사-붙여넣기)
> 소요 시간: **첫 빌드 1~2분 / 진단 10초**. 네트워크가 완전히 차단된(`--network=none`) 읽기 전용 컨테이너에서 실행되며, `--rm`으로 종료 즉시 컨테이너가 자동 삭제됩니다.

```bash
# 1) 저장소 받기
git clone https://github.com/simadeit/artex-defense-suite.git && cd artex-defense-suite
# 2) 이미지 빌드 (첫 빌드 1~2분)
docker build -t artex-shield:local .
# 3-a) 내장 샘플 로그로 즉시 1줄 체험 (어제자 로그가 없어도 바로 실행 가능)
mkdir -p out && chmod 0777 out && docker run --rm --network=none --read-only --cap-drop=ALL -v "$(pwd)/samples:/data/logs:ro" -v "$(pwd)/out:/data/out" artex-shield:local python3 -m artex_shield audit-once --input /data/logs/falco_events.jsonl --format auto --out-html /data/out/health-report.html --out-json /data/out/health-report.json
```

내 어제자 로그로 돌리려면 3-a 대신:
```bash
mkdir -p logs out && chmod 0777 out && cp /path/to/your-yesterday.log ./logs/
docker run --rm --network=none --read-only --cap-drop=ALL -v "$(pwd)/logs:/data/logs:ro" -v "$(pwd)/out:/data/out" artex-shield:local python3 -m artex_shield audit-once --input /data/logs --format auto --out-html /data/out/health-report.html --out-json /data/out/health-report.json
```
- `chmod 0777 out`: 컨테이너가 비루트 사용자(uid `10001`)로 실행되므로, Linux 호스트에서 결과 폴더에 쓸 수 있도록 출력 폴더에만 쓰기 권한을 엽니다(입력 로그는 `:ro` 읽기 전용 유지). macOS/Windows Docker Desktop에서는 없어도 동작하지만 그대로 두어도 안전합니다.
- 결과: `./out/health-report.html` (A4 1장 건강검진 리포트) + `./out/health-report.json` (익명 집계)
- **14일 Shadow Mode 대시보드:** `docker compose up -d` → `http://127.0.0.1:8787` (경보 0건이어도 `[샘플 공격 체인 체험]` 1-클릭 지원 · [Docker Quickstart](./docs/QUICKSTART_DOCKER.md))
- **완전 철수 (흔적 0 삭제):** 단발 진단은 `docker run --rm`이라 종료 즉시 자동 삭제(`rm -rf ./out`로 결과 파일 삭제) · 상시 섀도는 `docker compose down -v`

### 신뢰 배지 · 첫 5분 온보딩 화면

<img src="docs/assets/dashboard-trust-badge.png" alt="ARTEX Shield 대시보드 — 상단 127.0.0.1 ONLY · READ-ONLY · ZERO OUTBOUND · NO AUTO-BLOCK (HITL) 배지, 라이브 하트비트(외부 전송 0B), DEMO MODE에서 R19·CORR-G04·log_gap 경보와 CTO 평문 1줄 번역" width="100%"/>

<sub>DEMO 모드 화면(내장 합성 데이터): 상단 고정 신뢰 배지는 README 문구와 1:1로 같고, 경보 0건이어도 라이브 하트비트가 <code>정상 감시 중 · 외부 전송 0B</code>를 표시합니다. <code>[샘플 공격 체인 체험]</code>을 누르면 <code>R19</code>·<code>CORR-G04</code>·<code>log_gap</code>이 로드되고, 보안 코드마다 CTO 평문 1줄 번역과 확인 권장 사항이 함께 표시됩니다. 이 이미지는 상단(배지·DEMO 배너·탐지 경보 표)과 하단(평문 번역·권장 점검·완전 철수 안내)의 실제 캡처 2장을 이어 붙인 것입니다.</sub>

### 14일 뒤 받는 A4 1장 건강검진 리포트 (샘플)

<img src="docs/assets/sample-health-report.png" alt="ARTEX Shield A4 1장 보안 건강검진 리포트 샘플 — 외부 전송 0B · 프로덕션 영향 0건, KPI 3칸(log_gap 비율 포함), CTO 평문 3줄 체크리스트, 익명화 Diff 미리보기, 면책 1줄" width="100%"/>

<sub>자사 익명 마스킹 샘플 로그 2,000줄로 <code>audit-once</code>를 실행해 생성한 리포트입니다. 상단 <code>외부 전송 0B · 프로덕션 영향 0건</code> 스탬프, KPI 3칸(탐지 이상 징후 · 로그 사각지대 <code>log_gap</code> 비율 · 확인 필요/오탐 후보), CTO 평문 3줄 체크리스트, 공유 전 <code>익명화 Diff 미리보기</code>(<code>평문 IP 0건 검증 PASS</code>), 하단 면책 1줄이 한 장에 담깁니다.</sub>

---

## 한눈에 보기

| | 유출장부 (LeakLedger) | ARTEX Shield |
|---|---|---|
| **누구를 위한 도구인가** | 개인 · 소상공인 | 기업 · 보안팀 · 개발자 |
| **무엇을 하나** | 유출 의심 상황을 내 기기에 기록하고, 공식 대응 절차를 따라가도록 돕습니다 | 서버·클라우드·웹 로그에서 침해 행위를 탐지·상관하고 피해 규모를 추정합니다 |
| **핵심 구성** | 온디바이스 원장, 민감정보 자동 마스킹, `S1~S3` 공식 대응 가이드, 영세기업 문답형 체크리스트, 로컬 웹 UI | 일반 행위 Sigma 룰 24종, 디셉션 상관 `CORR-R16`, 6단계 피해규모 추정, 비파괴 포렌식 수집, 1계층 디셉션, ECS/Wazuh 내보내기 |
| **실행 방식** | 로컬 웹 UI `127.0.0.1:8765` | 로컬 대시보드 `127.0.0.1:8770`, 디셉션 서버 `127.0.0.1:8780` |
| **구현** | Python (`leakledger/`) · Rust (`rust/leakledger-rs`) | Python (`artex-shield/`) · Rust 탐지 CLI (`rust/artex-log-matcher`) |
| **외부 의존성** | Python판: 표준 라이브러리만 · Rust판: 외부 크레이트 0건 | Python판: 표준 라이브러리 + Bash (선택: PyYAML) · Rust판: 외부 크레이트 0건 |

---

## 아키텍처

### 권장 배치: 분석은 서비스 서버 밖에서

ARTEX Shield는 **로그 파일을 읽어 분석하는 오프라인 분석 도구**입니다. 그래서 서비스가 실제로 돌아가는 WAS·클라우드·쿠버네티스 서버에 엔진을 직접 올리지 않고, **로그를 단방향으로 넘겨받는 별도의 분석 환경**에서 돌리는 배치를 권장합니다.

```mermaid
flowchart LR
    subgraph SRC["원본 로그가 생기는 곳"]
        WAS["WAS · 웹 서버<br/>접근 로그"]
        CLD["클라우드 감사 로그<br/>CloudTrail · Azure · GCP"]
        K8S["Kubernetes Audit<br/>레지스트리 감사"]
    end

    subgraph ANA["별도 보안 분석 환경 (권장)"]
        NORM["normalize<br/>정규화 + 민감값 마스킹"]
        MATCH["artex-log-matcher<br/>(또는 Python detector)"]
        CORR["CORR-R16 디셉션 상관<br/>+ 6단계 피해규모 추정"]
        OUT["ECS/Wazuh JSONL<br/>(로컬 파일)"]
        DASH["로컬 대시보드<br/>127.0.0.1:8770"]
        HUMAN{{"사람 승인<br/>HITL 게이트"}}
    end

    subgraph DMZ["DMZ · 경계 구간 (랩 검증 단계)"]
        DEC["1계층 디셉션 센서<br/>127.0.0.1:8780"]
    end

    WAS -- "로그 단방향 복제" --> NORM
    CLD -- "로그 단방향 복제" --> NORM
    K8S -- "로그 단방향 복제" --> NORM
    NORM --> MATCH --> CORR
    DEC -. "디셉션 JSONL" .-> CORR
    CORR --> OUT
    CORR --> DASH
    DASH --> HUMAN
    OUT -. "조직의 수집 에이전트가 읽음" .-> SIEM["Wazuh · Elastic<br/>(조직 운영)"]
```

> 유출장부(LeakLedger)는 위 흐름과 분리되어, 개인·소상공인 PC에서 `127.0.0.1:8765`로 완전히 단독 실행되며 외부로 데이터를 전송하지 않습니다.

**왜 서비스 서버에 직접 올리지 않기를 권장하나**

- **침해 시 변조 방지:** 서비스 서버가 뚫리면 그 서버 안의 탐지 엔진과 경보 기록도 함께 손댈 수 있는 위치에 놓입니다. 로그를 밖으로 한 방향으로만 복제해 두면, 분석 결과와 증거는 침해된 서버와 분리된 곳에 남습니다.
- **성능 격리:** 로그 파싱·룰 매칭·집계가 서비스 요청 처리와 CPU·디스크를 나눠 쓰지 않도록 분석 부하를 다른 환경으로 옮깁니다.
- **단방향 원칙:** 분석 도구는 원본 서버에 명령을 보내지 않고, 결과를 외부로 전송하지도 않습니다. ECS/Wazuh 출력도 로컬 파일로만 저장하며, 수집은 각 조직이 운영하는 에이전트(Filebeat, Wazuh agent 등)가 그 파일을 읽어 수행합니다.

> [!IMPORTANT]
> 위 그림은 **권장 배치 개념도**입니다. 현재 저장소에서 검증된 실행 환경은 로컬·샌드박스 랩이며, 디셉션 HTTP 서버는 **로컬 샌드박스·랩 전용(루프백 바인딩)** 으로 구현되어 있습니다. 디셉션의 실운영 서버 배치와 2·3계층 확장은 별도 법무 검토 및 승인 후 진행합니다. `[외부 변호사 최종 확인 필요]`

### 공개 영역과 비공개 영역

- **공개 영역(이 저장소):** 탐지·추정 엔진, 일반 행위 Sigma 룰(`rules/sigma/*.yml`), 예방 통제 템플릿(`guardrails/`), 1계층 디셉션 모듈, 초동 포렌식 수집 스크립트, 유출장부 앱.
- **비공개 영역(각 조직 내부 유지):** 실제 운영 임계치(`config/thresholds.example.yaml` 복사본), 실제 미끼 경로(`config/deception.example.yaml` 복사본), 사내 자산·예외 목록, 실환경 로그.

---

## 엔진 동작

### 내부 파이프라인

```mermaid
flowchart TD
    A["원본 로그<br/>CloudTrail·Azure·GCP / K8s Audit·레지스트리 / 웹 Combined"] --> B["normalize<br/>형식 자동 판별 · event_type 부여"]
    B --> C{"민감값 마스킹<br/>token · password · api_key · secret · auth → [REDACTED]"}
    C --> D["정규화 JSONL<br/>event_type · approved · timestamp · actor · target · src_ip · host · source_format"]
    D --> E["룰 매칭<br/>일반 Sigma 룰 24종 (R01~R15 · R17~R25)"]
    F["1계층 디셉션 센서<br/>미끼 경로 접근 (R16 예약 슬롯)"] --> G
    E --> G{"디셉션 상관<br/>R16 ↔ R03 / R06 / R21 → CORR-R16"}
    G --> H["경보<br/>고위험 경보 requires_hitl: true 강제"]
    H --> I["6단계 피해규모 추정<br/>T+1h / T+24h / T+72h · 과징금 공란"]
    H --> J["ECS/Wazuh JSONL 내보내기"]
    K["비파괴 포렌식 수집<br/>collect_triage.sh · SHA-256 매니페스트 · Chain of Custody"] -.-> L
    I --> L["로컬 대시보드 127.0.0.1:8770"]
    L --> M{{"사람이 검토하고 결정<br/>파괴적 대응은 HITL 승인 필수"}}
```

### 단계별 설명

| 단계 | 구성 요소 | 하는 일 |
|---|---|---|
| 1. 정규화 | `artex-shield/engine/normalize.py` (`artex-shield normalize`) | CloudTrail·Azure·GCP 감사 로그, Kubernetes Audit·레지스트리 감사, Nginx/Apache Combined 로그를 탐지 엔진이 읽는 공통 JSONL로 바꿉니다. 형식은 기본값 `auto`로 파일 내용을 보고 판별합니다. |
| 2. 마스킹·승인 판정 | 같은 어댑터 | 경로·쿼리스트링·요청 파라미터의 민감 값을 `[REDACTED]`로 가립니다. `approved`는 기본 `"false"`이고, 사용자가 `--approved-actor`·`--approved-src-ip` Allowlist를 직접 넘겼고 그 값과 일치할 때만 `"true"`가 됩니다. 원본 로그 안의 `approved` 필드는 신뢰하지 않습니다. |
| 3. 룰 매칭 | `engine/detector.py` · `rust/artex-log-matcher` | 일반 행위 Sigma 룰 24종으로 이벤트를 판정합니다. Rust 구현은 Python 레퍼런스와 같은 판정을 내도록 동등성 테스트로 검증합니다. |
| 4. 디셉션 상관 | `deception/` + 상관 로직 | `R16`은 1계층 디셉션 예약 슬롯입니다. 같은 출발지에서 디셉션 적중(`R16`)과 `R03`·`R06`·`R21`이 함께 나타나면 `CORR-R16`으로 묶어 심각도를 `high`/`critical`로 올립니다. |
| 5. 피해규모 추정 | `engine/damage_estimator.py` | 최초 침해 시점·침해 계정·영향 자산과 테이블을 집계하고, 증거 수준(기술 로그상 확정(법적 확정 아님) / 추정 / 미확인)을 구분해 `T+1h / T+24h / T+72h` 구간 리포트를 만듭니다. 과징금·손해배상액은 산출하지 않고 공란으로 둡니다. |
| 6. 증거 수집 | `forensics/collect_triage.sh` | 리눅스 서버에서 읽기 전용으로 초동 증거를 모으고, SHA-256 매니페스트와 Chain of Custody JSON을 만듭니다. 서비스 중단이나 파일 삭제는 하지 않습니다. |
| 7. 출력·검토 | `integrations/ecs_export.py` · `dashboard/server.py` | 경보를 ECS/Wazuh 호환 JSONL로 저장하고, 로컬 대시보드에서 탐지·상관·피해 추정을 한 화면으로 봅니다. 파괴적 대응은 사람이 승인해야 합니다. |

<details>
<summary><b>정규화 어댑터 입력 형식별 매핑 보기</b></summary>

| 입력 형식(`--format`) | 원본 로그 | 만들어지는 주요 `event_type` |
|---|---|---|
| `cloudtrail` | AWS CloudTrail JSON(`Records`·배열·JSONL), Azure Activity Log·GCP Audit Log 레코드 | `cloud_remote_command`, `cloud_remote_command_fanout`(R22), `cloud_api`(R09·R12) |
| `k8s-audit` | Kubernetes Audit JSON(`EventList`·`Event`·JSONL), 프라이빗 레지스트리 감사 레코드(JSONL) | `kubelet_unauth_exec`, `registry_bulk_pull`, `registry_tag_overwrite`(R23) |
| `web-access` | Nginx/Apache Combined Log Format(Common Log Format 포함) | `sqli_response_spike`, `uri_enumeration_burst`(R25), `web_access`(R03·R06) |
| `auto`(기본) | 파일 내용으로 위 형식을 자동 판별 | |

- 팬아웃 대상 VM 수, 대량 pull 수, SQLi 응답 급증 배수, URI 열거 고유 수·관찰 창의 기본값은 공개 예시 출발값(`[가정]`)이며 `--fanout-min-targets` 등 옵션으로 바꿀 수 있습니다. 조직별 실제 기준치는 비공개 설정으로 관리하십시오.
- AD·Windows 보안 로그(R24)용 어댑터와 다중 이벤트 시간 상관 고도화는 후속 범위입니다.
- 합성 원본 로그 샘플(100% 가상, RFC 5737 IP): `artex-shield/tests/fixtures/raw_logs/`

</details>

---

## 저장소 구조

```text
artex-defense-suite/
├── README.md · README.en.md        # 한국어 · 영문 안내
├── LICENSE · NOTICE                # Apache-2.0 및 출처·운영 경계 고지
├── SECURITY.md                     # 허용 사용 범위, 취약점 제보, 민감정보·로그 보관 원칙
├── pyproject.toml                  # Python 패키지 정의 (v0.6.0, 런타임 의존성 0건)
│
├── leakledger/                     # 📒 유출장부 — Python 레퍼런스 구현
│   ├── cli.py                      #   add · list · check · export · guide · smallbiz · serve
│   ├── db.py                       #   온디바이스 SQLite 원장
│   ├── masking.py                  #   전화번호·이메일·주민등록번호·카드번호 마스킹
│   ├── guides.py                   #   S1 · S2 · S3 공식 대응 가이드
│   ├── smallbiz_qa.py              #   영세기업 문답형 체크리스트 (별도 모듈)
│   ├── web.py                      #   로컬 웹 UI (127.0.0.1:8765)
│   └── tests/test_leakledger.py
│
├── artex-shield/                   # 🛡️ ARTEX Shield — Python 레퍼런스 구현
│   ├── engine/
│   │   ├── normalize.py            #   원본 로그 → 정규화 JSONL 어댑터
│   │   ├── detector.py             #   Sigma 룰 탐지 · 디셉션 상관
│   │   ├── damage_estimator.py     #   6단계 피해규모 추정
│   │   └── yaml_loader.py          #   룰·설정 YAML 로더
│   ├── rules/sigma/                #   일반 행위 룰 R01~R25 (R16은 디셉션 예약 .md)
│   ├── deception/                  #   1계층 디셉션 센서 · 루프백 HTTP 서버
│   ├── forensics/collect_triage.sh #   리눅스 비파괴 초동 포렌식 수집
│   ├── dashboard/server.py         #   로컬 대시보드 (127.0.0.1:8770)
│   ├── integrations/               #   ECS/Wazuh JSONL 내보내기 + 연동 가이드
│   ├── guardrails/                 #   예방적 실행 통제 템플릿 4종
│   ├── config/                     #   thresholds · deception 예시 설정
│   ├── lab/                        #   E2E 데모 · 로컬 샌드박스 랩
│   └── tests/                      #   테스트 + 합성 로그 fixtures
│
├── artex_shield/                   # artex-shield CLI 진입점 (python3 -m artex_shield)
│   └── cli.py                      #   detect · estimate · deception · lab · dashboard · export-ecs · normalize
│
├── rust/
│   ├── artex-log-matcher/          # ⚡ 탐지·상관·ECS 출력 Rust 단일 바이너리 (외부 크레이트 0건)
│   │   └── src/                    #   main · matcher · ecs · json · yaml
│   └── leakledger-rs/              # ⚡ 유출장부 Rust 단일 바이너리 (외부 크레이트 0건)
│       └── src/                    #   main · storage · masking · guides · smallbiz · web · ui.html
│
├── deploy/                         # Dockerfile · docker-compose.lab.yml (정적 작성, 빌드 미검증)
├── tests/                          # Rust 동등성 · 정규화 · 신규 룰 · 법무 수정 검증
├── tools/security_static_check.py  # 외부 호출 · 하드코딩 시크릿 정적 점검
└── .github/                        # CI (Linux 통합 + 3개 OS Rust) · Draft Release · 이슈/PR 템플릿
```

---

## 핵심 기능

### 📒 유출장부 (LeakLedger)

- **온디바이스 원장:** Python판은 로컬 SQLite, Rust판은 로컬 JSON 파일(임시 파일 작성 후 `rename`으로 원자적 교체, Unix 권한 `0600`)에 저장합니다.
- **자동 마스킹:** 메모에 들어온 전화번호·이메일·주민등록번호·카드번호를 자동으로 가립니다.
- **공식 대응 가이드 `S1~S3`:** 유출 통지 진위 확인, 계정 잠금·비밀번호·2FA 강화, 명의도용 방지 조회까지 공식 기관 안내 링크 중심으로 정리합니다.
- **영세기업 문답형 체크리스트:** 영향 건수 참고 구간과 초기 30분 체크리스트만 출력합니다.
- **로컬 웹 UI:** 요약 카드 3종과 탭 4개(등록·목록 / S1·S2·S3 가이드 / 영세기업 문답 / 내보내기), 보안 헤더(CSP·`nosniff`·`X-Frame-Options: DENY`), `127.0.0.1` 바인딩 강제.

### 🛡️ ARTEX Shield

- **일반 행위 탐지 룰 24종**과 **디셉션 상관 `CORR-R16`**
- **6단계 피해규모 추정** (`T+1h / T+24h / T+72h`, 과징금 공란)
- **1계층 방어형 디셉션:** 가짜 경로 탐지·경보·JSONL 로깅만 수행
- **비파괴 리눅스 포렌식 수집 키트**
- **예방적 실행 통제 템플릿 4종** (`guardrails/`)
- **격리 랩 E2E 데모**와 **Docker 없이 도는 로컬 샌드박스 랩**

<a id="탐지-룰"></a>

<details>
<summary><b>일반 탐지 룰 24종 카테고리 요약 (R01~R15 · R17~R25, R16 예약)</b></summary>

`artex-shield/rules/sigma/`에는 일반 행위 Sigma YAML 룰 24종이 있습니다(`R16`은 1계층 디셉션 예약 슬롯으로 `.md` 설명만 둡니다). 아래는 각 룰 파일의 설명에서 옮긴 **일반적인 탐지 대상**이며, 조직별 임계치와 예외 목록은 싣지 않습니다.

| 분류 | 룰 | 탐지 대상 (요약) |
|---|---|---|
| 정찰 · 스캔 | `R03` | 단일 출발지에서 오류 응답이 집중되는 자동 경로 탐색 |
| | `R04` | 계정·권한·네트워크·시스템 정보를 연쇄 조회하는 자동 정찰 명령 |
| | `R06` | 자동화 스캐너·퍼저 계열 User-Agent (보조 신호) |
| | `R21` | 여러 서브넷·다수 서비스 포트를 병렬 탐색하는 자동 에이전트 패턴 |
| 실행 · 웹 침해 | `R01` | 셸에서 단시간 다수 자식 명령이 연속 실행되는 행위 |
| | `R17` | 웹서버·웹앱 런타임이 자식 셸이나 다운로더를 생성하는 행위 |
| | `R19` | SSH `authorized_keys`·cron·systemd 변조, 웹루트 실행 스크립트 신규 쓰기 |
| | `R25` | 자동화 SQLi 응답 크기 급증, 고속 URI 열거 |
| 자격증명 · 인증 | `R02` | 로그인 실패 반복·패스워드 스프레이 |
| | `R07` | 인증 메모리·자격증명 저장소 덤프 시도 |
| | `R18` | 런타임 설정 시크릿 열람 직후 DB 대량 조회 |
| 이동 · 중계 | `R08` | 단일 호스트가 다수 내부 서버의 원격 관리 포트로 확산 연결 |
| | `R20` | 비인가 내부 프록시·포트포워딩, 피어 서버 경유 외부 중계 |
| 클라우드 · 컨테이너 | `R09` | 클라우드 읽기 API 대량 호출을 통한 자산 열거 |
| | `R12` | 클라우드 IAM 사용자·액세스 키·신뢰 공급자 연속 생성 |
| | `R22` | 클라우드 관리 플레인 원격 명령 실행 악용 |
| | `R23` | 무인증·비인가 Kubelet API 실행, 레지스트리 대량 pull·운영 태그 덮어쓰기 |
| 권한 · 신뢰 관계 | `R13` | 특권 그룹 추가·관리자 정책 부여 등 권한 상승 |
| | `R15` | 협력사·MSP 계정의 다중 테넌트 접근, 교차 계정 신뢰 정책 변경 |
| | `R24` | AD CS 템플릿 남용, 승인 우회 특권 역할 활성화, 보안 도구 제외 항목 추가 |
| 유출 · 수집 | `R10` | 임시 디렉터리의 대용량 압축 파일 생성 (유출 스테이징) |
| | `R11` | 서버 대역에서 외부로 향하는 비정상 대용량 송신 |
| 보조 신호 | `R05` | 승인되지 않은 서버의 외부 LLM API 도메인 DNS 조회 (상관 입력) |
| | `R14` | 공개 보도에 인용된 자동화 도구 흔적 문자열 (보조 헌팅, 단독 차단 금지) |
| 디셉션 (예약) | `R16` | 1계층 디셉션 적중 — 실제 미끼 경로는 조직별 비공개 설정에서만 관리 |

- 모든 룰은 `status: experimental`입니다. 신규 룰 `R22~R25`는 최소 2주 섀도 모드 검증 후 승격하며, 파괴적 대응은 HITL 승인이 필수입니다.
- `R22~R25`는 정규화 단계에서 승인된 작업으로 판정된 이벤트(`approved: "true"`)를 제외합니다.

</details>

<a id="rust-단일-바이너리"></a>

### ⚡ 외부 의존성 0개 순수 Rust 단일 바이너리

핵심 엔진 두 가지를 **Rust 표준 라이브러리만으로** 옮겼습니다. 두 크레이트 모두 `Cargo.toml`의 `[dependencies]`가 비어 있고, Python 구현은 레퍼런스로 그대로 유지합니다.

| | `artex-log-matcher` | `leakledger-rs` |
|---|---|---|
| 역할 | 24종 Sigma 룰 매칭, `CORR-R16` 상관, `requires_hitl` 강제, ECS/Wazuh JSONL 출력 | 유출장부 CLI + 로컬 웹 UI |
| 버전 | `0.3.0` | `0.3.0` |
| 배포 크기 (Linux 빌드) | 719,824 bytes (약 0.72 MB) | 약 0.69 MB |
| 단위 테스트 | `cargo test --offline` 12건 통과 | `cargo test --offline` 20건 통과 |
| 동등성 검증 | `pytest tests/test_rust_matcher.py` | `pytest tests/test_rust_leakledger.py` |
| 크로스 플랫폼 | Linux · macOS · Windows CI 매트릭스 | Linux · macOS · Windows CI 매트릭스 |

<details>
<summary><b>artex-log-matcher 실측 벤치마크 (2026-12-24, 합성 이벤트 10,008건)</b></summary>

합성 이벤트 10,008건(E2E 데모 18건 반복), 경보 6,677건/회 기준입니다.

| 항목 | Python `detector.py` | Rust `artex-log-matcher` |
|---|---|---|
| 탐지만 20회 반복 최단 | 3,970.8 ms (약 50,400 events/sec) | 495.6 ms (약 403,900 events/sec) |
| 프로세스 1회 실행(파일 읽기·파싱·탐지·JSON/ECS 쓰기 포함) | 417~431 ms | 137~154 ms |
| 최대 메모리(RSS) | 약 37 MB | 약 37 MB |
| 배포 크기 | Python 3.11+ 런타임 필요 | 단일 바이너리 719,824 bytes (약 0.72 MB, strip 시 616,880 bytes) |

※ 박스 공유 환경 실측치로 실행마다 편차가 있으며(Rust 20회 반복 495.6~626.4 ms), 탐지 연산 기준 약 6~8배 빠릅니다. 메모리는 이 규모에서 차이가 없었습니다.

동등성 검증: E2E 데모 18건, 24종 룰 전 분기를 포함한 확장 합성 이벤트, 10,008건 반복 이벤트에서 경보 전체·룰 ID·`requires_hitl`·ECS JSONL이 Python과 완전 일치.

</details>

---

## 빠른 시작

**요구 사항:** Python 3.11 이상 (Python판) · Rust 툴체인 (Rust판을 소스에서 빌드할 때) · Bash (포렌식 스크립트)

```bash
git clone https://github.com/simadeit/artex-defense-suite.git
cd artex-defense-suite
```

### 유출장부 (Python)

```bash
# 사건 등록 (메모의 전화번호·이메일·주민번호·카드번호 자동 마스킹)
python3 -m leakledger.cli --db /tmp/my_ledger.db add --org "예시쇼핑몰" --items "이메일,전화번호" --memo "공지 확인"

# S1~S3 공식 대응 가이드 조회
python3 -m leakledger.cli guide S3

# 로컬 웹 UI 실행 (외부 통신 0건, 127.0.0.1 전용)
python3 -m leakledger.cli --db /tmp/my_ledger.db serve --port 8765
# → http://127.0.0.1:8765

# 별도 모듈: 영세기업 문답형 체크리스트 (영향 건수 참고 구간 + 초기 30분 체크리스트만 출력)
python3 -m leakledger.cli smallbiz --band 100_to_1000 --scope part_of_files --logs no
```

### 유출장부 (Rust 단일 바이너리, Python 불필요)

```bash
cd rust/leakledger-rs
cargo build --release --offline          # 결과: target/release/leakledger-rs
B=./target/release/leakledger-rs
$B --data ~/ledger.json add --org "○○쇼핑몰" --items "이메일,전화번호" --memo "공식 앱 공지에서 확인"
$B --data ~/ledger.json list
$B --data ~/ledger.json check --id 1 --key pw_change
$B --data ~/ledger.json export --format csv
$B guide S3
$B smallbiz --band over_10000 --scope db_or_admin
$B --data ~/ledger.json serve            # http://127.0.0.1:8765 (루프백 전용)
cd ../..
```

### ARTEX Shield: 원본 로그 정규화 → 탐지

```bash
# 1) 원본 로그를 정규화 JSONL로 (CloudTrail · K8s Audit/레지스트리 · 웹 Combined)
python3 -m artex_shield normalize \
  --input artex-shield/tests/fixtures/raw_logs/cloudtrail_synthetic.json \
          artex-shield/tests/fixtures/raw_logs/k8s_audit_registry_synthetic.jsonl \
          artex-shield/tests/fixtures/raw_logs/web_access_combined_synthetic.log \
  --out normalized.jsonl

# 2-a) Python으로 탐지·상관 + ECS/Wazuh JSONL
python3 -m artex_shield detect --logs normalized.jsonl --ecs

# 2-b) 또는 Rust 단일 바이너리로 탐지
cd rust/artex-log-matcher && cargo build --release --offline && cd ../..
rust/artex-log-matcher/target/release/artex-log-matcher match --rules artex-shield/rules/sigma \
  --events normalized.jsonl --out alerts.json --ecs-out alerts.ecs.jsonl
```

### ARTEX Shield: 실시간 스트림 감시 · SSE 라이브 대시보드 (v0.3.0)

```bash
# 1) stdin 파이프 실시간 감시 (프리셋: jsonl | railway | falco | auditd)
cat samples/falco_events.jsonl | python3 -m artex_shield watch --preset falco --dry-run

# 2) 로컬 HTTP 수신 서버 + 실시간 SSE 대시보드 (127.0.0.1 루프백 전용)
python3 -m artex_shield serve --host 127.0.0.1 --port 8790 --preset falco --dry-run
# → 브라우저: http://127.0.0.1:8790/ (SSE: /events · 상태: /health · 지표: /metrics · 수신: POST /ingest)

# 3) [Opt-in] 마스킹 웹훅 활성화 (기본 OFF — 명시적 URL 지정 시 허용 8개 필드만 전송)
python3 -m artex_shield serve --preset railway --webhook-url https://hooks.example.invalid/services/XXX
# ※ --mask-pii 기본 ON(IPv4 /24 · 시크릿/PII 자동 마스킹). 원본 로그·cmdline은 외부 전송하지 않습니다.

# 4) Rust 단일 바이너리 실시간 스트리밍 (외부 크레이트 0건, std 전용)
./rust/artex-log-matcher/target/release/artex-log-matcher stream --rules artex-shield/rules/sigma --stdin
```

- **실시간 SSE 대시보드 (`127.0.0.1` 전용):** 상단 단일 상태 스트립(`● LIVE` / `RECONNECTING` / `BATCH`, `EPS` · 드롭 · 마지막 이벤트 시각), 1000ms 배치 DOM 플러시·최대 200행 캡·스크롤 시 `AUTO-PAUSE` 및 수동 일시정지/재개, 하단 Webhook Opt-in 상태·HITL 1줄 고지를 외부 CDN/폰트 없이 제공합니다.
- **HITL 원칙:** 실시간 모드도 탐지·알림·로컬 증거 기록 전용이며 자동 차단·보복 조치를 수행하지 않습니다. 모든 대응·외부 신고 판단은 운영자·법무 최종 확인이 필요합니다.
- **상표 고지:** Falco™ is a trademark of the Cloud Native Computing Foundation (CNCF). ARTEX Shield의 `--preset falco` 파서는 CNCF·Falco와 무관한 독립 비제휴 클린룸 구현입니다.

### ARTEX Shield: 랩 · 포렌식 · 대시보드

```bash
# 격리 랩 End-to-End 자동 검증 데모 (가상 서버 4대 · 8개 합성 공격 시나리오)
python3 artex-shield/lab/run_e2e_demo.py

# 로컬 샌드박스 실전 랩 (Docker 불필요, 원커맨드)
python3 -m artex_shield lab
# 결과: artex-shield/lab/sandbox_output/sandbox_report.json

# 리눅스 비파괴 초동 포렌식 수집 (드라이런)
bash artex-shield/forensics/collect_triage.sh --dry-run

# 6단계 피해규모 추정
python3 -m artex_shield estimate --logs events.jsonl

# 로컬 대시보드 (127.0.0.1 전용)
python3 -m artex_shield dashboard --port 8770 --report artex-shield/lab/sandbox_output/sandbox_report.json
# → http://127.0.0.1:8770

# 1계층 디셉션 로컬 서버 (127.0.0.1 전용)
python3 -m artex_shield deception --port 8780
```

로컬 샌드박스 랩은 한 번 실행으로 ① 디셉션 HTTP 서버를 별도 프로세스에서 루프백 임시 포트에 기동 → ② 합성 공격 트래픽(웹 스캔·SQLi 의심·미끼 경로)을 실제 HTTP로 전송 → ③ 디셉션 JSONL·접근 로그·합성 서버 로그를 탐지·상관(R16↔R03/R06/R21) → ④ 6단계 피해 추정 → ⑤ `collect_triage.sh --test-root` 실행 및 SHA-256 검증 → ⑥ ECS/Wazuh 호환 JSONL 내보내기까지 수행합니다.

### ARTEX Shield: 선택형 AI Triage (로컬 LLM, 기본 오프라인)

AI Triage는 기본적으로 오프라인입니다. 사용자가 직접 활성화하면 `--provider ollama`로 LM Studio(기본 포트 1234), llama.cpp(8080), Ollama(11434)의 OpenAI 호환 서버를 루프백(127.0.0.1)으로 사용할 수 있습니다. AI는 결정론적 경보 심각도를 바꾸지 않으며 자동 조치도 하지 않습니다.

```bash
python3 -m artex_shield triage --alerts alerts.jsonl --provider ollama \
  --endpoint http://127.0.0.1:1234/v1/chat/completions --model "MODEL_ID" --timeout 120 --no-think
```

- 서버가 `json_object` 응답 형식을 HTTP 400으로 거부하면 `json_schema`로, 이마저 HTTP 400이면 형식 지정 없이 다시 요청합니다(최대 3회). 모두 실패하면 오프라인 결정론적 요약을 사용합니다.
- 속도를 위해 모델의 추론(thinking/reasoning) 모드를 끄는 것을 권장합니다. `--no-think`(기본 OFF)는 요청의 시스템 프롬프트에 `/no_think` 힌트를 추가하며, **이 힌트를 따르는 모델에서만 동작하는 최선의 노력(best-effort) 옵션**입니다. 테스트에서 LM Studio의 Qwen 모델은 `--no-think`로 추론 모드가 꺼지지 않았습니다. 추론 모드는 서버 또는 모델 설정에서 직접 꺼야 하며, LM Studio에서는 모델 설정의 thinking 토글을 끄십시오.
- 지연시간은 모델과 하드웨어에 따라 다릅니다. CLI 기본 타임아웃은 15초이므로 느린 모델에서는 `--timeout`을 늘리십시오.
  - **[측정값, 1회, 합성 경보 25건]** 24GB M 시리즈 Mac, LM Studio의 Qwen 35B-A3B IQ3_XXS, 추론 모드 OFF: p50 약 5.9초, p95 약 6.8초. 안전 불변식 25/25 유지. JSON 파싱 실패 0건.
  - **[측정값, 1회]** 같은 환경에서 추론 모드 ON: 합성 경보당 p50 약 48초(25건 중 22건의 부분 실행).

<details>
<summary><b>설치형 CLI · Docker 배포 · 자체 보안 점검</b></summary>

```bash
# 설치형 CLI (선택). 빌드에는 setuptools가 필요합니다(런타임 의존성 아님).
pip install .            # 또는 휠 빌드: python -m build
leakledger --help
artex-shield --help

# 설치 없이 소스 트리에서 바로 실행
python3 -m leakledger --help
python3 -m artex_shield --help

# Docker 배포 (사용자 환경용)
docker compose -f deploy/docker-compose.lab.yml up --build
# 접속: http://127.0.0.1:8765 (유출장부), http://127.0.0.1:8770 (대시보드)

# 자체 보안 점검
python3 tools/security_static_check.py
```

Docker 구성은 비루트 사용자, read-only rootfs, 호스트 포트는 127.0.0.1에만 게시합니다. 컨테이너 내부 바인딩만 `ARTEX_ALLOW_CONTAINER_BIND=1` 예외를 사용합니다. (작성 환경에 Docker가 없어 이미지 빌드·실행은 미검증이며 정적 점검만 수행)

</details>

<a id="배포용-바이너리"></a>

<details>
<summary><b>배포용 단일 바이너리 내려받기 · 무결성 확인</b></summary>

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

※ 공식 공개 릴리스(`simadeit/artex-defense-suite`)는 [GitHub Releases](https://github.com/simadeit/artex-defense-suite/releases/latest)에서 누구나 다운로드할 수 있으며, `SHA256SUMS.txt`로 무결성을 검증할 수 있습니다.

</details>

<a id="테스트와-검증"></a>

<details>
<summary><b>테스트와 검증</b></summary>

```bash
python3 -m pytest                                   # Python 전체 + Rust 동등성
(cd rust/artex-log-matcher && cargo test --offline)
(cd rust/leakledger-rs && cargo test --offline)
python3 tools/security_static_check.py
```

| 검증 | 결과 (2026-12-24, 커밋 `1043dac` 기준 로컬 재실행) |
|---|---|
| `pytest` (leakledger · artex-shield · tests) | 74 passed |
| `cargo test` `artex-log-matcher` | 12 passed |
| `cargo test` `leakledger-rs` | 20 passed |
| 로컬 샌드박스 랩 | `SANDBOX LAB RESULT: PASS` |
| 보안 정적 점검 | `SECURITY STATIC CHECK: PASS` (외부 리소스 로드 0건) |

</details>

---

## 화면 미리보기

<table>
  <tr>
    <td width="50%" align="center" valign="top"><img src="docs/assets/01-leakledger-tab1.png" alt="유출장부 — 유출 건 등록·목록"/><br/><sub>유출장부 · 등록·목록과 조치 체크리스트</sub></td>
    <td width="50%" align="center" valign="top"><img src="docs/assets/05-artex-shield-dashboard.png" alt="ARTEX Shield 로컬 대시보드"/><br/><sub>ARTEX Shield · 로컬 대시보드 (검증 체크 · 탐지 경보 · HITL 표시 · 6단계 피해규모 추정)</sub></td>
  </tr>
</table>

<details>
<summary>유출장부 세부 탭 더 보기 (가이드 · 체크리스트 · 내보내기)</summary>

<table>
  <tr>
    <td width="33%" align="center" valign="top"><img src="docs/assets/02-leakledger-tab2.png" alt="유출장부 — S1·S2·S3 공식 대응 가이드"/><br/><sub>유출장부 · S1·S2·S3 공식 대응 가이드</sub></td>
    <td width="33%" align="center" valign="top"><img src="docs/assets/03-leakledger-tab3.png" alt="유출장부 — 영세기업 문답형 체크리스트"/><br/><sub>유출장부 · 영세기업 문답형 체크리스트</sub></td>
    <td width="33%" align="center" valign="top"><img src="docs/assets/04-leakledger-tab4.png" alt="유출장부 — 내보내기"/><br/><sub>유출장부 · 내보내기</sub></td>
  </tr>
</table>

</details>

> 화면은 모두 합성 데이터로 캡처했습니다. 이미지 파일은 저장소의 `docs/assets/`에 함께 넣어야 표시됩니다.

---

## 현재 범위와 로드맵

| 구분 | 항목 | 상태 |
|---|---|---|
| **v0.2.0 (1단계)** | 유출장부: 온디바이스 원장, 마스킹, S1~S3 가이드, 영세기업 문답, 로컬 웹 UI | ✅ 구현 |
| | ARTEX Shield: 일반 룰 24종 + R16 디셉션 예약, 상관, 6단계 피해 추정, 포렌식 수집, 1계층 디셉션, 대시보드 | ✅ 구현 |
| | 원본 로그 정규화 어댑터 (CloudTrail·Azure·GCP / K8s Audit·레지스트리 / 웹 Combined) | ✅ 구현 |
| | Rust 단일 바이너리 2종, 3개 OS CI, 공개 릴리스 + SHA-256 체크섬 | ✅ 구현 (공개 릴리스) |
| | Apache License 2.0 공개 릴리스 및 저장소 공개 전환 (`v0.5.0`) | ✅ 완료 (`simadeit/artex-defense-suite`) |
| **v0.3.0 (2단계)** | ARTEX Shield 실시간 방어: Rust Zero-Dep 실시간 스트리밍 코어, Falco·auditd·Railway 파서, `watch`/`serve` CLI, Opt-in 마스킹 웹훅, SSE 라이브 대시보드 | ✅ 구현 (제3자 UI/UX QA·레드팀 검증 통과) |
| **후속 (2단계 이후)** | AD·Windows 보안 로그(R24)용 정규화 어댑터 | 🗓️ 후속 범위 |
| | 다중 이벤트 시간 상관 고도화 | 🗓️ 후속 범위 |
| | O8 · S4 영세기업 30분 읽기 전용 보안 점검 | 🗓️ 파일럿 다음 순위 (계획) |
| | 호스트 측 수집 연계 (auditd/FIM 등) 및 SIEM 연동 실환경 검증 | 🗓️ 검토 단계 — 현재는 ECS/Wazuh 로컬 파일 형식 검증만 완료 |
| | 디셉션 실운영 서버 배치, 2·3계층 확장 | 🗓️ 별도 법무 검토·승인 후 |

> 로드맵은 계획이며 일정이나 제공을 약속하지 않습니다.

---

## 참여하기

저는 보안 전문가가 아니라서 혼자 완성도를 끌어올리는 데 한계가 있습니다. 보안 전문가의 냉정한 리뷰도, 보안을 전공하지 않은 분들의 손길도 똑같이 반갑습니다.

① 보안 탐지 룰 검토, ② Rust·Python 개발, ③ 60초 진단 체험 후 피드백으로 참여할 수 있습니다. 첫 단계와 기여 규칙은 [CONTRIBUTING.md](CONTRIBUTING.md)를 확인해 주세요. AI 코딩 에이전트를 사용한다면 [AGENTS.md](AGENTS.md)도 읽어 주세요. 공개 이슈에는 실제 로그, 개인정보, 자격증명을 올리지 마세요.

---

## 보안·법무 및 운영 경계 고지

### 법무·안전 경계 및 면책

- **일반 법무 고지:** 본 소프트웨어는 Apache License 2.0(AS-IS)으로 배포되며, 법정 신고·통지 기한(정보통신망법 제48조의3 24시간·개인정보 보호법 제34조 72시간 및 제2항 가능성 통지) 체크리스트는 기술적 참고 도구입니다. 본 문서와 도구는 정보 제공 목적의 일반 고지이며 개별 법률 자문이 아니므로, 조직별 적용 시 자체 법무·보안 검토를 권장합니다.
- **유출장부 경계:** 개인 원장에는 피해 추정 기능이 없으며, 별도 `smallbiz_qa.py` 모듈도 **피해 금액·과징금·법정 신고 의무 여부를 절대 산출하지 않습니다.**
- **1계층 디셉션 경계:** 가짜 경로 탐지·경보·JSONL 로깅(4KB 절단·메타데이터 전용)만 수행하며 역공격·타르핏·명령 실행형 미끼를 금지합니다.
- **결과의 한계:** 본 도구의 결과는 추정치이며 파싱 오류·오탐/미탐이 있을 수 있고, 소송·분쟁조정·신고에 쓸 수 있는 공식 증빙을 보장하지 않습니다. 법률 자문이나 손해사정 자문이 아니며, 법정 신고 의무 여부를 판단하지 않습니다.
- **번역 우선순위:** 한국어 번역과 영문 원문이 다를 경우 영문 `LICENSE`가 우선합니다.
- **디셉션 로그:** 1계층 디셉션 로그와 디셉션 서버 접근 로그의 접속 출발지 IP(`src_ip`)는 기본적으로 프로세스별 임시 솔트 기반 SHA-256 단축 해시(`anon:<16hex>`)로 익명화해 기록합니다. 원문 IP 기록은 운영자가 명시적으로 선택할 때(`deception --record-raw-src-ip` 또는 환경변수 `ARTEX_DECEPTION_RECORD_RAW_SRC_IP=1`)만 허용됩니다. 요청 바디 원문은 저장하지 않고 4KB 상한 기준 길이·SHA-256 해시 메타데이터만 기록하며, 쿼리스트링의 민감 파라미터 값은 마스킹합니다. 로그 보관·파기(개인정보 보호법 제21조)와 수사기관·KISA 제공 근거는 `SECURITY.md`를 참고하십시오.

### 오픈소스 운영 경계 고지

- 본 저장소는 사용자가 로컬·자체 환경에서 실행하는 오픈소스 코드 배포입니다. 프로젝트 배포자는 사용자의 로그·IP·개인정보를 수집하거나 전송받지 않으며, 도구는 외부로 데이터를 보내지 않습니다.
- 실제 운영 환경에서의 개인정보 처리, 로그 보관기간, 수사기관·KISA 신고·제공 의무 준수는 최종 운영자(설치 주체)의 책임입니다. 본 도구는 법률 자문이나 법정 신고 의무를 자동으로 판정하는 도구가 아닙니다. 실제 조직 적용 시 자체 법무 검토를 권장합니다.

---

## 라이선스

본 프로젝트는 [Apache License 2.0](LICENSE)에 따라 배포됩니다.

출처와 참고 관계, 운영 경계는 [NOTICE](NOTICE)를 참고하세요.

> 전체 단계별 로드맵 상세 문서: [ROADMAP.md](./ROADMAP.md) | [ROADMAP.en.md](./ROADMAP.en.md)
