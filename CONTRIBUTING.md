# 참여하기 (Contributing)

ARTEX Defense Suite에 관심을 가져 주셔서 감사합니다. 문의와 기여는 [GitHub Issues](https://github.com/simadeit/artex-defense-suite/issues/new/choose)와 Pull Request로 부탁드립니다.

## 공개 참여 방식

| 참여 방식 | 첫 단계 |
|---|---|
| ① 보안 탐지 룰 검토 | [Sigma 탐지 룰](artex-shield/rules/sigma/)에서 룰 하나를 골라 설명, 오탐·미탐 가능성을 살펴보고 [룰 검토 이슈](https://github.com/simadeit/artex-defense-suite/issues/new?template=rule_proposal.md)를 열어 주세요. |
| ② Rust·Python 개발 | 저장소를 포크하고 로컬에서 `pytest -q` 또는 `rust/artex-log-matcher`에서 `cargo test --offline`을 실행해 보세요. 고치고 싶은 버그·개발 제안은 [버그/개발 이슈](https://github.com/simadeit/artex-defense-suite/issues/new?template=bug_report.md)로 알리고, 작은 변경부터 PR로 보내 주세요. |
| ③ 60초 진단 체험 후 피드백 | [README의 60초 `--network=none` 단발 로컬 진단](README.md#60초---networknone-단발-로컬-진단-복사-붙여넣기)을 내장 샘플 로그로 실행한 뒤, [60초 진단 체험 피드백](https://github.com/simadeit/artex-defense-suite/issues/new?template=feedback.md) 템플릿으로 이슈를 열어 주세요. 집계 결과와 사용하며 막힌 점만 적어 주시면 됩니다. |

실서비스 시범 운영은 별도 신청(메인테이너에게 문의) 후 데이터 처리 범위 검토를 거쳐서만 진행합니다.

## PR 제출 기준

- PR을 열기 전에 Issue 또는 Discussion에서 변경 내용을 합의해 주세요.
- PR 하나에는 한 가지 목적의 작은 변경만 담아 주세요.
- 탐지 룰을 새로 만들거나 변경할 때는 합성 샘플을 사용하는 테스트를 반드시 포함해 주세요.
- 이 기준을 충족하지 않는 PR은 리뷰 없이 정중히 닫습니다.

## 커밋 서명 (DCO)

CLA(기여 라이선스 계약) 대신 [Developer Certificate of Origin 1.1](https://developercertificate.org/)을 사용합니다. DCO에 따르면 기여자는 직접 작성했거나 제출할 권리가 있는 기여물임을 확인합니다.

```bash
git commit -s -m "변경 내용"
```

모든 커밋에 `Signed-off-by: 이름 <이메일>` 줄이 있어야 하며, 없는 커밋이 하나라도 있으면 PR의 DCO 검사가 실패합니다. 가장 최근 커밋에 빠졌다면 `git commit --amend -s --no-edit`로 추가할 수 있습니다.

서명에 사용한 이름과 이메일은 Git 기록에 **공개되고 영구적으로 남습니다**. 실명 대신 가명을 쓰거나 GitHub noreply 이메일을 사용해도 됩니다. AI 코딩 에이전트를 사용하더라도 제출하는 사람이 직접 확인하고 서명해야 합니다. 자세한 내용은 [AGENTS.md](AGENTS.md)를 참고하세요.

AI 에이전트가 작성했거나 AI 에이전트를 활용해 작성한 PR에는 [AGENTS.md의 필수 근거](AGENTS.md#ai-에이전트로-작성한-pr의-필수-근거)와 충분한 설명을 포함해야 합니다. 근거나 설명이 부족한 PR에는 보완을 요청하며, 보완되지 않으면 리뷰 없이 닫을 수 있습니다.

## 데이터 규칙

- **원본 로그는 어떤 경우에도 받지 않습니다.** 서비스 로그, AI 에이전트 로그, MCP 로그, 프롬프트와 응답이 모두 해당합니다. 이슈, PR, 댓글, 첨부파일, 커밋 어디에도 올리지 마세요.
- 공유할 수 있는 것은 다음뿐입니다.
  - **합성 샘플**: 실제 데이터 없이 직접 만든 데이터
  - **익명화 샘플**: IP, 이메일, 전화번호, 계정 ID, 이름, 토큰·키, 내부 호스트·도메인, 경로에 포함된 사용자명, 세션 ID, 사용자를 식별할 수 있는 User-Agent를 제거하거나 `<REDACTED>`로 바꾼 데이터. 항목 간 일관성이 필요하면 HMAC 대체 토큰을 쓸 수 있지만 키는 공유하지 마세요.
  - **집계 수치**: 처리 건수, 경보 수 등
- **AI 에이전트·MCP 로그 샘플은 합성 데이터만 받습니다.**
- 원본 데이터가 이슈나 PR에 올라오면 메인테이너가 삭제합니다. 조직별 실제 임계치와 미끼 경로도 포함하지 마세요.

## 회사 관련 코드와 데이터

업무 시간 중 작성했거나 회사 자원·기밀을 사용한 코드, 또는 고용계약상 회사에 권리가 귀속되는 코드는 **소속 회사의 서면 허락을 받은 경우에만** 제출하세요. 회사 기밀, 내부 탐지 룰, 고객 데이터는 제출하지 마세요.

## 라이선스와 외부 자료

- 제출한 기여물은 [Apache License 2.0](LICENSE)에 따라 배포됩니다.
- GPL, AGPL, RPL 라이선스의 코드나 룰을 이식하지 마세요. 외부에서 가져온 코드나 룰이 있으면 [PR 템플릿](.github/PULL_REQUEST_TEMPLATE.md)에 출처와 라이선스를 적어 주세요.

## 방어 목적의 기여만 받습니다

레드팀 성격의 기여는 **오프라인 샌드박스 재현**만 받습니다. 실제 타깃을 공격하는 코드나 허가 없이 수행한 스캔 결과는 받지 않습니다. 허용 사용 범위는 [SECURITY.md](SECURITY.md)를 확인하세요.

## 무상 참여와 상표

- 기여는 무상 자원봉사입니다. 기여에 대한 보수, 고용, 직책이나 지위를 약속하지 않습니다.
- `simadeit` 또는 프로젝트명을 자신의 제품 홍보에 사용하지 마세요.

## 문의 연락처

문의 과정에서 받은 연락처는 해당 문의에 응대하는 목적으로만 사용하며, 마지막 연락 후 6개월이 지나면 삭제합니다.

## 행동강령과 취약점 제보

- 참여자는 [행동강령](CODE_OF_CONDUCT.md)을 따라 주세요.
- 보안 취약점은 공개 이슈에 올리지 말고 [SECURITY.md](SECURITY.md)의 비공개 경로로만 제보해 주세요. 가능한 범위에서 응답하며 응답 기한은 보장하지 않습니다. 실제 피해 시스템의 데이터는 보내지 마세요.

## English summary

Public contribution tracks: (1) security detection rule review, (2) Rust/Python development, and (3) feedback after trying the 60-second offline audit. Sign every commit with `git commit -s` under [DCO 1.1](https://developercertificate.org/); your sign-off name and email are public and permanent (pseudonyms and GitHub noreply emails are allowed). Never submit raw logs, prompts, or responses; only synthetic data, properly anonymized samples, and aggregate numbers are accepted, and agent/MCP samples must be synthetic. Employer-owned code requires the employer's written permission. Contributions are unpaid volunteer work licensed under Apache-2.0; GPL/AGPL/RPL ports are not accepted. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
