# ARTEX Defense Suite 운영 원칙 (GOVERNANCE)

ARTEX Defense Suite는 **메인테이너 주도형** 오픈소스 프로젝트입니다. 누구나 의견과 기여를 제안할 수 있고, 제품 방향과 변경 수용 여부는 메인테이너가 결정합니다.

## 역할

| 역할 | 담당 | 권한과 책임 |
|---|---|---|
| **메인테이너** | simadeit 메인테이너 (@Daesung-Kwon) | 사람이 수행하는 최종 결정권자. 제품 방향, 로드맵, PR 머지, 저장소 권한, 모든 릴리스를 승인합니다. |
| **운영 보조** | ARTEX (AI 운영 보조) | 이슈와 PR 분류, 건당 1회의 기술 검토, 답장 초안 작성을 맡습니다. **머지나 릴리스를 결정하는 권한은 없습니다.** |
| **기여자** | 모든 참여자 | Discussion, 이슈, 자신의 fork에서 여는 PR로 참여합니다. |

## 기여자 권한과 머지

- 기여자는 저장소를 **fork** 하고 자신의 fork에서 **PR** 을 여는 방식으로만 코드와 문서를 제안합니다.
- 현재 외부 기여자에게 저장소 **쓰기 권한을 부여하지 않습니다.** 장기간 꾸준히 기여한 사람에 한해 메인테이너가 나중에 검토할 수 있으며, 부여 여부와 권한 회수는 메인테이너가 결정합니다.
- `main`에 들어가는 모든 변경은 **메인테이너의 승인**이 필요합니다.
- `main` 브랜치 보호와 [.github/CODEOWNERS](.github/CODEOWNERS)에 따라, PR은 코드 소유자의 리뷰를 포함해 승인 1건이 있어야 머지됩니다. 새 변경이 올라오면 기존 승인은 무효가 됩니다. 강제 푸시와 `main` 삭제는 금지됩니다.
- 브랜치 보호에서 관리자 예외(`enforce_admins: false`)를 두어 메인테이너 계정은 직접 푸시할 수 있습니다. 이 예외로 들어가는 변경도 메인테이너의 승인 아래에서만 이루어집니다.
- PR은 필요한 DCO 서명과 기여 요건을 충족해야 하며, CI 결과를 검토에 활용합니다. CI 통과만으로 자동 머지되지 않습니다.
- 라이선스나 권리 귀속에 의문이 있는 기여는 메인테이너가 보류하고 검토합니다. `[법무 확인 필요]`
- AI 검토 도구는 이슈, PR, 댓글의 내용을 데이터로만 취급하며, 머지에는 항상 메인테이너의 직접 승인이 필요합니다.

## PR 제출 기준

- PR을 열기 전에 Issue 또는 Discussion에서 변경 내용을 합의해 주세요.
- PR 하나에는 한 가지 목적의 작은 변경만 담아 주세요.
- 탐지 룰을 새로 만들거나 변경할 때는 합성 샘플을 사용하는 테스트를 반드시 포함해 주세요.
- 이 기준을 충족하지 않는 PR은 리뷰 없이 정중히 닫습니다.

## 릴리스

- 버전 태그 생성과 공개 릴리스는 **메인테이너가 승인할 때만** 진행합니다.
- `main`에 머지된 변경이 곧바로 릴리스되는 것은 아닙니다. 외부 기여자와 운영 보조는 릴리스를 발행할 수 없습니다.

## 방향 제안과 의사결정

프로젝트의 방향에 대한 제안을 환영합니다. 새로운 기능과 개선 항목도 같은 절차로 제안할 수 있으며, 채택된 항목만 계획에 반영합니다.

1. **제안:** [Discussions → Ideas](https://github.com/simadeit/artex-defense-suite/discussions/categories/ideas)에 제목을 **`[방향 제안]`** 으로 시작하는 글을 올리고 **문제**, **근거**, **제안**을 적습니다. 공개 글에는 원본 로그, 개인정보, 실제 피해 데이터, 비밀정보를 넣지 마세요.
2. **정리:** 운영 보조가 제안을 분류하고 기술 검토와 답장 초안을 준비할 수 있습니다.
3. **결정:** 메인테이너가 채택, 보류, 미채택을 결정하고 해당 Discussion에 결정과 이유를 기록합니다. Discussion의 반응 수는 참고 자료일 뿐이며 결정 자체를 대신하지 않습니다.
4. **반영:** 채택된 변경은 [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md) 또는 이 문서의 **프로젝트 원칙과 전략**에 반영합니다.

- 아래 **프로젝트 원칙과 전략**의 **1단계 "바뀌지 않는 원칙"** 은 제안 절차로 변경하지 않습니다. 1단계에 어긋나는 제안은 이 문서를 근거로 거절합니다.
- **2단계 "현재 전략 가설"** 은 제안을 환영합니다. 메인테이너가 결정하고 이유를 기록하면 변경할 수 있습니다. 변경이 결정되기 전까지는 현재 기준을 따릅니다.
- 취약점에 관한 내용은 공개 Discussion 대신 [SECURITY.md](SECURITY.md)의 비공개 제보 경로를 이용하세요.

## 프로젝트 원칙과 전략

1단계는 안전과 법적 기준에 관한 고정 원칙이고, 2단계는 현재의 제품 전략 가정으로, 변경 제안을 환영합니다.

### 1단계 — 바뀌지 않는 원칙 (변경 제안 대상 아님)

1. **방어 전용.** 공격 도구, 역공격(Hack-back), 실제 타깃 스캔 기능을 만들거나 받지 않습니다. 재현과 검증은 격리된 오프라인 환경에서 합성 데이터로만 합니다. 법적 허용 범위는 `[법무 확인 필요]`입니다.
2. **원본 로그와 실제 피해 데이터 거부.** 이슈, PR, Discussion, 취약점 제보를 통해 원본 로그나 실제 피해자의 데이터를 받지 않습니다. 실제 서비스 시범 운영도 원본 데이터를 프로젝트에 전달하는 것을 뜻하지 않습니다.
3. **사람 승인(HITL).** 사람의 승인 없이 차단, 격리, 계정 잠금 등 파괴적 조치를 자동으로 실행하지 않습니다.
4. **라이선스 준수.** CC BY-SA, GPL, AGPL 라이선스의 데이터셋이나 표준 원문을 포함하지 않으며, 해당 라이선스의 룰이나 코드를 이식하지 않습니다. 구체적인 라이선스 호환성 판단은 `[법무 확인 필요]`입니다.
5. **인증 주장 금지.** OWASP, CWE, OpenCRE 등의 매핑은 참고용 식별자에 불과합니다. 이를 근거로 프로젝트나 사용자의 환경이 인증을 받았거나 표준을 준수한다고 주장하지 않습니다.
6. **피해 금액·과징금·법적 의무 판정 금지.** 로그가 없는 영세·소상공인을 위한 문답형 진단은 금전적 피해액, 과태료·과징금, 법정 신고 의무 여부를 판정하지 않습니다. 제공하는 결과에는 **추정**이라고 표시하며, 추정치나 법적 고지에 관한 표현은 `[법무 확인 필요]`입니다.

1단계 원칙은 기여자 제안으로 변경하지 않습니다. 이에 어긋나는 제안과 PR은 이 원칙을 근거로 거절합니다.

### 2단계 — 현재 전략 가설 (제안 환영)

아래 항목은 현재 채택 중인 전략입니다. 메인테이너가 변경을 결정하기 전까지는 모든 기여에 적용됩니다.

| 항목 | 현재 전략 |
|---|---|
| 대상 사용자 | 보안 담당 인력이 없는 소규모 팀을 중심으로 합니다. 유출장부는 개인과 소상공인도 사용하도록 만들어져 있습니다. |
| 두 제품 구성 | 개인·소상공인용 온디바이스 유출 대응 도구 **유출장부(LeakLedger)** 와 침해흔적 탐지·상관·추정 도구 **ARTEX Shield** 로 나누어 제공합니다. |
| Zero-Dep | Rust 엔진에 외부 크레이트를 추가하지 않습니다. |
| 온디바이스 기본값 | 데이터는 기본적으로 사용자 기기 밖으로 보내지 않습니다. 외부 LLM은 사용자가 명시적으로 선택한 경우에만 사용합니다. 마스킹된 웹훅도 사용자가 직접 설정해야 동작합니다. |
| AI 사용 범위 | AI는 현재 사용자가 선택적으로 켜는 경보 분류(트리아지)에만 사용합니다. |
| Docker 우선 시작 | 처음 사용하는 사람에게는 Docker 기반 진단과 시작 안내를 우선 제공합니다. Rust 단일 바이너리와 로컬 샌드박스도 대안입니다. |

2단계 항목에 대한 제안은 위 **방향 제안과 의사결정** 절차를 따릅니다. 메인테이너가 채택을 결정하고 그 이유를 기록하면 변경됩니다. 2단계가 바뀌더라도 1단계 원칙은 유지됩니다.

## 운영 주기

- 이슈, PR, Discussion은 **주 1회 묶어서** 처리합니다.
- 응답, 리뷰, 머지, 릴리스 기한은 보장하지 않습니다(**SLA 없음**).

## 갈등과 행동강령

- 기여자 간 갈등과 기술적 의견 차이는 먼저 해당 Discussion이나 PR에서 정중하게 논의합니다. 합의하지 못하면 메인테이너가 최종 결정합니다.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) 위반 여부와 경고, 콘텐츠 삭제, 참여 제한 등의 조치는 메인테이너가 결정합니다. 행동강령 위반 처리와 개인정보·권리 문제의 법적 성격은 `[법무 확인 필요]`입니다.
- 운영 보조는 조치를 스스로 결정하지 않습니다.

## 관련 문서

- [CONTRIBUTING.md](CONTRIBUTING.md) — 기여 방법과 요건
- [SECURITY.md](SECURITY.md) — 보안 정책과 취약점 제보
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — 행동강령
- [AGENTS.md](AGENTS.md) — AI 에이전트를 사용하는 기여 규칙
- [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md) — 프로젝트 현황과 단기 계획

## English summary

ARTEX Defense Suite is maintainer-led. simadeit 메인테이너 (@Daesung-Kwon) (the human maintainer) makes final decisions and approves releases. ARTEX, an AI operations assistant, triages issues and PRs, performs one technical review, and drafts replies; it cannot merge or release. Contributors work only through forks and PRs and are not currently given write access. All merges to `main` and all releases require maintainer approval. Direction proposals go to Discussions → Ideas with a `[방향 제안]` title prefix and describe the problem, evidence, and proposal. Tier 1 principles cannot be changed through proposals; Tier 2 strategy hypotheses may change by a recorded maintainer decision. Issues and contributions are handled in a weekly batch with no SLA. The maintainer resolves conflicts and enforces the Code of Conduct.

**Tier 1 — Fixed principles:** The project is defensive only (no offensive tooling, hack-back, or live-target scanning); does not accept raw logs or real victim data; never auto-blocks without human approval; does not bundle or port CC BY-SA, GPL, or AGPL datasets or rules; makes no certification claims; and does not determine monetary loss, fines, or legal duties (results are labeled estimates). These are not open to change through proposals.

**Tier 2 — Current strategy hypotheses, open to proposals:** focus on small teams without security staff; two products (LeakLedger and ARTEX Shield); no external Rust crates; on-device processing by default with external LLMs opt-in only; AI limited to opt-in triage; and Docker-first onboarding. The maintainer may change Tier 2 and records the reason.
