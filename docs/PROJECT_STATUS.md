# ARTEX Defense Suite 프로젝트 현황

최종 갱신: 2026-12-31 · 릴리스마다 갱신  
메인테이너: simadeit 메인테이너 (@Daesung-Kwon)

**한 줄 목표:** 공격이 AI로 자동화된 만큼 방어도 누구나 AI로 자동화할 수 있게.

## 현실적인 현재 위치
보안 전문가가 아닌 개인 개발자가 운영하는 초기 프로젝트입니다. 현재 검증은 메인테이너의 익명화 로그를 하루 2,000건씩 다시 실행한 자체 섀도 테스트, [공개 로그 벤치마크](BENCHMARKS.md), 합성 경보로 한 로컬 AI 경보 분류 검증뿐입니다. 1일 차는 MEDIUM 경보 5건, 2일 차는 0건이었고, 이틀 모두 HIGH/CRITICAL 경보와 평문 IP는 0건이었습니다. 공개 공격 데이터 30개 시나리오 중 26개를 탐지했습니다. AI 경보 분류는 합성 경보 25건으로 로컬 LLM에서 1회 검증했습니다 [측정값, 1회, 합성 경보 25건]. **외부 사용자로 검증한 적은 아직 없습니다.**

## 약점
- 탐지는 규칙 기반이라 오탐과 미탐이 있습니다. AI는 사용자가 직접 켜는 경보 분류에만 쓰여, 목표에 비해 실제 AI 비중이 작습니다.
- 기기 안에서 처리하고 외부 라이브러리를 쓰지 않기 때문에 외부 위협 정보 연동 같은 기능이 제한됩니다.
- 유출장부(LeakLedger)와 ARTEX Shield 두 제품을 혼자 관리하면 집중력이 분산될 수 있습니다.
- 소규모 팀이 실제로 실행하고 결과에 따라 조치할지는 아직 확인하지 못했습니다.

## 지금까지 구현된 것
- **[v0.5.0 릴리스](https://github.com/simadeit/artex-defense-suite/releases/tag/v0.5.0):** 인터넷을 끊은 60초 단발 진단(첫 Docker 빌드는 1~2분 별도), A4 건강검진 리포트, 14일 Docker Compose 모니터링 대시보드, 선택형 AI 경보 분류와 그 입력 기록, 탐지 규칙의 쉬운 설명. Linux·macOS·Windows 및 Docker CI를 실행합니다.
- **[v0.6.0 릴리스](https://github.com/simadeit/artex-defense-suite/releases/tag/v0.6.0)** (2026-12-31 공개):
  - OWASP Agentic Top 10·CWE·OpenCRE 표준 식별자 연결(참고용이며 인증 아님), AI 경보 분류에 들어가는 로그 텍스트 정제, 선택형 오프라인 `--asn-db` 조회
  - 합성 샘플 기반 AI 에이전트·MCP 로그 정규화 프리셋(`agent-mcp`)과 실험 탐지 규칙 4종(`AGENT-01`~`AGENT-04`, Python·Rust 동등성 검증 완료)
  - A4 건강검진 리포트와 대시보드 경보 상세의 선택형 표준 식별자(`--show-standards`, 기본 OFF) 및 오프라인 ASN 요약 표시(비인증 고지 포함)
  - AI 경보 분류의 로컬 LLM 호환성 개선: 응답 형식 자동 전환(`json_object` → `json_schema` → 형식 없음), 응답의 추론 텍스트 제거, 선택형 `--no-think`

## 단기 완료 예정 (일정 미정)
- **[예정]** 섀도 실행 결과로 `AGENT-*` 탐지 규칙의 임계값 보정
- **[예정]** AI 경보 분류 입력 정제에서 한국어 프롬프트 인젝션 문구 무력화
- **[예정]** 확인된 로컬 LLM 서버에는 처음부터 `json_schema` 형식으로 요청

## 검증 지표
- 60초 진단을 실행하고 집계 피드백을 남긴 외부 사용자 수
- 결과를 보고 실제 조치를 했다고 알린 외부 사용자 수
- 머지된 외부 기여자 PR 수

## 운영 방식
**원칙:** 방어 목적으로만 만들며 역공격·실제 타깃 스캔은 하지 않습니다. 원본 로그와 실제 피해 데이터는 받지 않고, 사람 승인 없이 자동 차단하지 않습니다.  
CC BY-SA·GPL·AGPL 자료와 규칙은 포함하거나 이식하지 않으며, 인증을 주장하거나 피해액·과징금·법적 의무를 판정하지 않습니다(결과는 **추정**). `[법무 확인 필요]`  
이 **1단계 원칙**은 제안으로 바뀌지 않습니다.  
**2단계 전략 가설**(보안 인력이 없는 소규모 팀 대상, 두 제품 구성, 외부 의존성 없음, 기기 내 처리, 선택형 AI 경보 분류, Docker 우선 시작)은 제안으로 논의할 수 있습니다. 메인테이너가 변경을 결정하면 이유를 기록합니다. 자세한 내용은 [GOVERNANCE](../GOVERNANCE.md#프로젝트-원칙과-전략)에 있습니다.

- 메인테이너가 최종 결정합니다. 기여자는 fork 후 PR로만 변경을 제안하며, 모든 머지와 릴리스는 메인테이너가 승인합니다(CODEOWNERS와 브랜치 보호 적용).
- AI 운영 보조는 분류, 1회 기술 검토, 답장 초안만 맡습니다. 이슈·PR은 주 1회 모아 처리하며 답변 기한은 보장하지 않습니다.
- 방향을 제안하려면 [Discussions → Ideas](https://github.com/simadeit/artex-defense-suite/discussions/categories/ideas)에 제목을 **`[방향 제안]`** 으로 시작하고 문제, 근거, 제안을 적어 주세요.

## 어떻게 참여하나
[기여 안내](../CONTRIBUTING.md)(규칙 검토·개발·진단 피드백 중 선택) · [비공개 취약점 제보](../SECURITY.md) · [행동강령](../CODE_OF_CONDUCT.md) · [AI 에이전트 기여 규칙](../AGENTS.md) · [Discussions](https://github.com/simadeit/artex-defense-suite/discussions)

이 방향이 맞지 않다면 참여하지 않으셔도 괜찮습니다. 2단계 전략을 바꾸자는 제안은 언제든 환영합니다.

**처음이라면:** [60초 진단을 샘플 로그로 돌려](../README.md#60초---networknone-단발-로컬-진단-복사-붙여넣기) 보고, 집계 결과만 Discussions([Q&A](https://github.com/simadeit/artex-defense-suite/discussions/categories/q-a) 또는 [Ideas](https://github.com/simadeit/artex-defense-suite/discussions/categories/ideas))에 남겨 주세요.

## English summary
An early-stage project run by an individual developer who is not a security expert. It has been tested only on the maintainer's own anonymized logs, public-log benchmarks, and a single local-LLM run on 25 synthetic alerts, with no external user validation yet. Detection is rule-based; AI is optional triage. v0.6.0 is released. The maintainer approves all merges and releases. Fixed safety principles are separate from strategy choices, which are open to proposals in Discussions → Ideas with a `[방향 제안]` title prefix. To start, run the 60-second audit on the sample log and share only aggregate results in Discussions.
