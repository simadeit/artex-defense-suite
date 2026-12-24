## 변경 요약 / Summary

## 변경 이유 / Motivation

## 검증 / Verification
- [ ] `python -m pytest` 통과 / passes
- [ ] `python tools/security_static_check.py` 통과 / passes
- [ ] `cargo test --offline` (rust/artex-log-matcher, rust/leakledger-rs) 통과 / passes
- [ ] Python↔Rust 출력 동등성 유지 / Python–Rust output parity preserved

## 체크리스트 / Checklist
- [ ] 외부 런타임 의존성 추가 없음(또는 사유 기재) / No new runtime dependency (or reason stated)
- [ ] 실제 개인정보·로그 원문·자격증명·미검증 IoC 미포함 / No real personal data, raw logs, credentials, or unverified IoCs
- [ ] 법적 판단 문구는 `[외부 변호사 최종 확인 필요]` 유지 / Legal statements keep the external-counsel review marker
