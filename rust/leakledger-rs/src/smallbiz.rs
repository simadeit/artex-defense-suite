//! 영세기업·소상공인용 문답형 초기 대응 체크리스트 (Python `leakledger/smallbiz_qa.py`와 동일 출력, 별도 분리 모듈).
//!
//! 절대 법무 경계:
//! - 유출장부 개인 원장과 분리된 별도 모듈로 운영한다.
//! - (1) 영향 건수 참고 구간(추정) (2) 초기 30분 대응 체크리스트만 출력한다.
//! - 피해 금액, 과징금, 법정 신고 의무 여부는 절대 산출하거나 출력하지 않는다.

use std::collections::HashMap;

use crate::json::{self, Json};

pub const LEGAL_DISCLAIMER: &str = "[외부 변호사 최종 확인 필요] 이 결과는 로그가 없는 초기 상황의 참고용 추정 구간과 기술적 초동 점검 목록이며, 법률 자문이나 법정 신고 의무 판단이 아닙니다. 정확한 신고·통지 요건은 개인정보보호위원회·KISA(118) 및 외부 변호사를 통해 확인하세요.";

pub struct Question {
    pub id: &'static str,
    pub prompt: &'static str,
    pub choices: &'static [(&'static str, &'static str)],
}

pub const QUESTIONS: [Question; 6] = [
    Question {
        id: "customer_records_band",
        prompt: "1. 현재 운영 중인 고객·회원·주문 레코드 대략 규모는 어느 정도인가요?",
        choices: &[
            ("under_100", "100건 미만"),
            ("100_to_1000", "100 ~ 1,000건"),
            ("1000_to_10000", "1,000 ~ 10,000건"),
            ("over_10000", "10,000건 이상"),
            ("unknown", "정확히 모름"),
        ],
    },
    Question {
        id: "exposure_scope",
        prompt: "2. 의심되는 침해·노출 범위는 어디에 가까운가요?",
        choices: &[
            ("single_account", "직원·관리자 계정 1개 이상 징후"),
            ("part_of_files", "특정 폴더·게시판·일부 파일 노출"),
            ("db_or_admin", "관리자 페이지 전체 또는 DB 접근 의심"),
            ("unknown", "범위를 아직 알 수 없음"),
        ],
    },
    Question {
        id: "has_access_logs",
        prompt: "3. 최근 7~30일 웹/접속 로그나 관리자 로그인 기록이 남아 있나요?",
        choices: &[("yes", "예"), ("partial", "일부만 있음"), ("no", "없음/모름")],
    },
    Question {
        id: "sensitive_fields_present",
        prompt: "4. 저장된 데이터에 연락처·주소 외 고유식별정보나 결제 관련 정보가 포함되어 있나요?",
        choices: &[("yes", "포함됨"), ("no", "포함 안 됨"), ("unknown", "확인 필요")],
    },
    Question {
        id: "shared_admin_password",
        prompt: "5. 관리자 비밀번호를 여러 서비스·직원이 함께 사용 중인가요?",
        choices: &[("yes", "예"), ("no", "아니오")],
    },
    Question {
        id: "backup_available",
        prompt: "6. 침해 의심 시점 이전의 정상 백업(오프라인 또는 분리 저장)이 있나요?",
        choices: &[("yes", "예"), ("no", "없음/모름")],
    },
];

fn band_range(band: &str) -> (i64, Option<i64>) {
    match band {
        "under_100" => (1, Some(100)),
        "100_to_1000" => (100, Some(1000)),
        "1000_to_10000" => (1000, Some(10000)),
        "over_10000" => (10000, None),
        "unknown" => (1, None),
        _ => (1, None),
    }
}

/// Python `{:,}` 천 단위 구분.
pub fn comma(n: i64) -> String {
    let neg = n < 0;
    let digits = n.abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    if neg {
        format!("-{}", out)
    } else {
        out
    }
}

pub struct SmallBizAssessment {
    pub affected_range_label: String,
    pub confidence_level: String,
    pub checklist_30min: Vec<String>,
    pub next_verification_steps: Vec<String>,
    pub disclaimer: String,
}

impl SmallBizAssessment {
    pub fn to_json(&self) -> Json {
        json::obj(vec![
            ("affected_range_label", json::s(self.affected_range_label.clone())),
            ("confidence_level", json::s(self.confidence_level.clone())),
            ("checklist_30min", json::arr_str(&self.checklist_30min)),
            ("next_verification_steps", json::arr_str(&self.next_verification_steps)),
            ("disclaimer", json::s(self.disclaimer.clone())),
        ])
    }
}

pub fn questions_json() -> Json {
    Json::Array(
        QUESTIONS
            .iter()
            .map(|q| {
                json::obj(vec![
                    ("id", json::s(q.id)),
                    ("prompt", json::s(q.prompt)),
                    (
                        "choices",
                        Json::Object(q.choices.iter().map(|(k, v)| (k.to_string(), json::s(*v))).collect()),
                    ),
                ])
            })
            .collect(),
    )
}

pub fn evaluate_smallbiz_qa(answers: &HashMap<String, String>) -> SmallBizAssessment {
    let get = |k: &str, d: &str| answers.get(k).cloned().unwrap_or_else(|| d.to_string());
    let band = get("customer_records_band", "unknown");
    let scope = get("exposure_scope", "unknown");
    let has_logs = get("has_access_logs", "no");
    let sensitive = get("sensitive_fields_present", "unknown");
    let shared_pw = get("shared_admin_password", "yes");
    let backup = get("backup_available", "no");

    let (low, high) = band_range(&band);

    let mut range_label = match scope.as_str() {
        "single_account" => {
            let hi = match high {
                Some(h) => h.min(50),
                None => 50,
            };
            format!("추정 참고 구간: 1 ~ {}건 내외 (단일 계정 열람 범위 확인 전 잠정치)", hi)
        }
        "part_of_files" => match high {
            Some(h) => {
                let est_low = 1.max(low / 10);
                let est_high = est_low.max(h / 2);
                format!("추정 참고 구간: 약 {} ~ {}건 (일부 파일·게시판 기준 잠정치)", comma(est_low), comma(est_high))
            }
            None => "추정 참고 구간: 일부 노출(전체 모수 미확인 — 파일 목록 우선 집계 필요)".to_string(),
        },
        "db_or_admin" => match high {
            Some(h) => format!(
                "추정 참고 구간: 최대 {} ~ {}건 전체 가능 (DB·관리자 전체 접근 의심)",
                comma(low),
                comma(h)
            ),
            None => "추정 참고 구간: 보유 레코드 전체 가능 (모수 즉시 확인 필요)".to_string(),
        },
        _ => "추정 참고 구간: 미확인 (침해 범위·로그 확인 전 수치 단정 불가)".to_string(),
    };

    if band == "over_10000" {
        range_label.push_str(" [1만 건 초과 구간: 법적 신고 기준과 무관한 참고 구간]");
    }
    let confidence = if has_logs == "yes" || has_logs == "partial" {
        "추정(로그 일부 확보)"
    } else {
        "미확인(로그 부재 · 참고용)"
    };

    let mut checklist: Vec<String> = [
        "[0~5분] 서버 전원 차단·파일 삭제 금지 — 현재 상태와 남은 로그·스크린샷을 먼저 별도 매체에 복사해 보존하세요.",
        "[5~10분] 관리자·호스팅·DB·클라우드 비밀번호를 즉시 변경하고 2단계 인증(OTP)을 켜세요.",
        "[10~15분] 불필요한 외부 관리 포트(SSH/RDP/DB 포트)와 미사용 관리자 계정을 임시 차단하세요.",
        "[15~20분] 호스팅사·웹에이전시에 최근 접속 로그·파일 변경 이력 보존을 요청하세요.",
        "[20~30분] KISA 인터넷침해대응센터(국번 없이 118) 기술 지원 상담을 통해 초동 점검을 요청하세요.",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if shared_pw == "yes" {
        checklist.push("[추가] 공용 관리자 비밀번호를 쓰던 외부 서비스(메일·쇼핑몰·호스팅) 비밀번호도 모두 분리 변경하세요.".to_string());
    }
    if sensitive == "yes" || sensitive == "unknown" {
        checklist.push("[추가] 고유식별정보·결제정보 포함 여부를 확인하고, 확인 즉시 공식 기관 및 외부 변호사 안내를 받으세요 [외부 변호사 최종 확인 필요].".to_string());
    }
    if backup == "no" {
        checklist.push("[추가] 복구 작업 전 현재 디스크·DB 스냅샷을 읽기 전용으로 1부 백업해 증거 훼손을 막으세요.".to_string());
    }

    let next_steps = vec![
        "호스팅/클라우드 로그를 확보해 '확정 / 추정 / 미확인' 3단계로 영향 범위를 다시 정리합니다.".to_string(),
        "고객 안내문 발송·관계 기관 문의 여부는 공식 기관(KISA 118 · 개인정보포털)과 외부 변호사 검토 후 결정합니다 [외부 변호사 최종 확인 필요].".to_string(),
    ];

    SmallBizAssessment {
        affected_range_label: range_label,
        confidence_level: confidence.to_string(),
        checklist_30min: checklist,
        next_verification_steps: next_steps,
        disclaimer: LEGAL_DISCLAIMER.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ans(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn legal_boundary_never_outputs_fines_or_obligation() {
        let cases = [
            ans(&[
                ("customer_records_band", "under_100"),
                ("exposure_scope", "single_account"),
                ("has_access_logs", "no"),
                ("sensitive_fields_present", "no"),
                ("shared_admin_password", "no"),
                ("backup_available", "yes"),
            ]),
            ans(&[
                ("customer_records_band", "over_10000"),
                ("exposure_scope", "db_or_admin"),
                ("has_access_logs", "no"),
                ("sensitive_fields_present", "yes"),
                ("shared_admin_password", "yes"),
                ("backup_available", "no"),
            ]),
        ];
        for c in cases.iter() {
            let res = evaluate_smallbiz_qa(c);
            let serialized = json::dumps(&res.to_json());
            assert!(res.disclaimer.contains("[외부 변호사 최종 확인 필요]"));
            assert!(res.checklist_30min.len() >= 5);
            for kw in ["과징금", "원 예상", "피해액", "신고 의무 있음", "신고 면제", "법정 신고 필수"] {
                assert!(!serialized.contains(kw), "금지 출력 포함됨: {}", kw);
            }
        }
        let over = evaluate_smallbiz_qa(&cases[1]);
        assert!(over.affected_range_label.contains("법적 신고 기준과 무관한 참고 구간"));
        assert_eq!(over.checklist_30min.len(), 8);
    }

    #[test]
    fn comma_format() {
        assert_eq!(comma(1), "1");
        assert_eq!(comma(1000), "1,000");
        assert_eq!(comma(10000), "10,000");
    }

    #[test]
    fn defaults_match_python() {
        let r = evaluate_smallbiz_qa(&HashMap::new());
        assert_eq!(r.affected_range_label, "추정 참고 구간: 미확인 (침해 범위·로그 확인 전 수치 단정 불가)");
        assert_eq!(r.confidence_level, "미확인(로그 부재 · 참고용)");
        assert_eq!(r.checklist_30min.len(), 8);
    }
}
