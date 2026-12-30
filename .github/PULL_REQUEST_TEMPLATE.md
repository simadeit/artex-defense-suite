## 변경 요약 / Summary

## 변경 이유 / Motivation

## 외부 자료의 출처와 라이선스 / Ported sources and license
<!-- 외부 코드나 룰을 이식했다면 출처 URL과 라이선스를 적고, 없으면 "없음"이라고 적어 주세요. GPL, AGPL, RPL 이식은 받지 않습니다. -->

- 출처 / Source:
- 라이선스 / License:

## 검증 / Verification
<!-- 실행한 테스트 명령과 결과를 적어 주세요. -->

## AI 에이전트로 작성한 PR의 필수 체크리스트 / Required checklist for AI-assisted PRs

AI 에이전트가 작성했거나 AI 에이전트를 활용해 작성한 PR은 아래 항목을 모두 PR 본문에 작성하고 체크해 주세요. AI를 사용하지 않았다면 아래 항목은 필수가 아닙니다.

- [ ] 1. 연결된 Issue/Discussion 링크와 이 변경이 필요한 이유
- [ ] 2. 무엇을 왜 바꿨는지에 대한 설명
- [ ] 3. 검증 근거: 실행한 테스트와 결과. 탐지 룰이면 합성 샘플을 기준으로 한 탐지 전후 비교
- [ ] 4. 외부 코드·룰의 출처와 라이선스(사용하지 않았다면 "없음")
- [ ] 5. AI 사용 여부, 사용한 도구, 사람이 직접 확인한 범위
- [ ] 6. 알려진 한계(알려진 한계가 없다면 "없음")

- 연결된 Issue/Discussion:
- AI 사용 여부·사용 도구와 사람이 직접 확인한 범위:
- 알려진 한계:

근거나 설명이 부족한 PR에는 보완을 요청하며, 보완되지 않으면 리뷰 없이 닫을 수 있습니다.

## 체크리스트 / Checklist
- [ ] 모든 커밋에 DCO 서명을 했습니다(`git commit -s`). / All commits are signed off under the DCO.
- [ ] 원본 로그, 개인정보, 자격증명이 없습니다. 에이전트·MCP 로그 샘플은 합성 데이터만 사용했습니다. / No raw logs, PII, or credentials.
- [ ] 이 기여물을 제출할 권리가 있으며 회사 기밀이 포함되어 있지 않습니다. 회사 관련 코드라면 회사의 서면 허락을 받았습니다. / I have the right to submit this, and it does not contain employer-confidential material.
- [ ] 외부에서 이식한 코드나 룰의 출처와 라이선스를 적었거나, 해당 사항이 없습니다. / Ported sources and licenses are noted, or not applicable.
- [ ] [AGENTS.md](https://github.com/simadeit/artex-defense-suite/blob/main/AGENTS.md)의 테스트를 실행했습니다(`pytest -q`, `cargo test --offline`, 보안 정적 점검, 버전 동기화 점검). / Tests were run.
- [ ] 외부 런타임 의존성(새 Rust 크레이트 포함)과 새로운 외부 네트워크 호출을 추가하지 않았습니다. / No new runtime dependencies or outbound network calls.
- [ ] Python↔Rust 출력 동등성을 유지했거나, 해당 사항이 없습니다. / Python–Rust output parity preserved or not applicable.
- [ ] 법적 판단 문구는 기존 검토 표기를 유지했습니다. / Existing legal review markers are preserved.
- [ ] OWASP 표준이나 그 밖의 CC BY-SA 문서의 원문을 복사하지 않았고 CSA MAESTRO를 재현·번역하지 않았습니다. 표준 매핑은 참고용으로만 표시했으며, 기본으로 켜진 외부 API 호출(opencre.org 등)을 추가하지 않았습니다.
