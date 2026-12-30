## 변경 요약 / Summary

## 변경 이유 / Motivation

## 외부 자료의 출처와 라이선스 / Ported sources and license
<!-- 외부 코드나 룰을 이식했다면 출처 URL과 라이선스를 적고, 없으면 "없음"이라고 적어 주세요. GPL, AGPL, RPL 이식은 받지 않습니다. -->

- 출처 / Source:
- 라이선스 / License:

## 검증 / Verification
<!-- 실행한 테스트 명령과 결과를 적어 주세요. -->

## 체크리스트 / Checklist
- [ ] 모든 커밋에 DCO 서명을 했습니다(`git commit -s`). / All commits are signed off under the DCO.
- [ ] 원본 로그, 개인정보, 자격증명이 없습니다. 에이전트·MCP 로그 샘플은 합성 데이터만 사용했습니다. / No raw logs, PII, or credentials.
- [ ] 이 기여물을 제출할 권리가 있으며 회사 기밀이 포함되어 있지 않습니다. 회사 관련 코드라면 회사의 서면 허락을 받았습니다. / I have the right to submit this, and it does not contain employer-confidential material.
- [ ] 외부에서 이식한 코드나 룰의 출처와 라이선스를 적었거나, 해당 사항이 없습니다. / Ported sources and licenses are noted, or not applicable.
- [ ] [AGENTS.md](https://github.com/simadeit/artex-defense-suite/blob/main/AGENTS.md)의 테스트를 실행했습니다(`pytest -q`, `cargo test --offline`, 보안 정적 점검, 버전 동기화 점검). / Tests were run.
- [ ] 외부 런타임 의존성(새 Rust 크레이트 포함)과 새로운 외부 네트워크 호출을 추가하지 않았습니다. / No new runtime dependencies or outbound network calls.
- [ ] Python↔Rust 출력 동등성을 유지했거나, 해당 사항이 없습니다. / Python–Rust output parity preserved or not applicable.
- [ ] 법적 판단 문구는 기존 검토 표기를 유지했습니다. / Existing legal review markers are preserved.
