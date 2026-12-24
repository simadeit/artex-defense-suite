//! S1·S2·S3 개인 대응 내장 가이드 (Python `leakledger/guides.py`와 동일 데이터).
//!
//! 원칙: 공식 URL 안내만 제공하며 대신 입력·자동 로그인·외부 호출을 수행하지 않는다.

use crate::json::{self, Json};

pub struct Link {
    pub name: &'static str,
    pub url: &'static str,
    pub note: &'static str,
}

pub struct Guide {
    pub id: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub never_do: &'static [&'static str],
    pub steps: &'static [&'static str],
    pub official_links: &'static [Link],
}

pub const GUIDES: [Guide; 3] = [
    Guide {
        id: "S1",
        title: "유출 통지 분류·진위 확인 및 우선순위 정리",
        summary: "유출 안내 메일·문자를 받았을 때 사칭 피싱과 공식 안내를 구분하고, 오늘 할 일부터 순서대로 정리합니다.",
        never_do: &[
            "메일·문자 안의 링크를 눌러 로그인하거나 비밀번호·인증번호를 입력하지 않습니다.",
            "유출장부 원장에 주민등록번호·카드번호·비밀번호 원문을 기록하지 않습니다.",
        ],
        steps: &[
            "1. 발신자 주소와 안내 채널을 확인하고, 해당 서비스 공식 앱 또는 주소창 직접 입력으로 접속해 공지사항을 대조합니다.",
            "2. 유출 항목(아이디·이메일·비밀번호·전화번호 등)을 확인해 유출장부에 기록합니다.",
            "3. 비밀번호·결제정보 포함 시 '오늘', 연락처·이메일만 포함 시 '이번 주' 우선순위로 조치합니다.",
        ],
        official_links: &[
            Link { name: "보호나라 (KISA)", url: "https://www.boho.or.kr", note: "주소창에 직접 입력해 보안 공지·피싱 신고 안내 확인" },
            Link { name: "개인정보 포털", url: "https://www.privacy.go.kr", note: "개인정보 침해 안내 및 공식 기관 확인" },
        ],
    },
    Guide {
        id: "S2",
        title: "계정 잠금·비밀번호·2FA 강화 및 피싱·스미싱 차단",
        summary: "동일 비밀번호 재사용 계정까지 한 번에 하나씩 안전하게 변경하고 2차 사칭 공격을 차단합니다.",
        never_do: &[
            "안내 메일·문자 링크를 통해 비밀번호를 변경하지 않습니다.",
            "기존 비밀번호에 숫자만 살짝 바꾼 패턴을 재사용하지 않습니다.",
        ],
        steps: &[
            "1. 가장 중요한 대표 이메일 계정과 유출된 서비스부터 공식 앱/직접 입력 주소로 접속해 비밀번호를 변경합니다.",
            "2. 2단계 인증(OTP 앱·패스키 등)을 켜고, '모든 기기에서 로그아웃(세션 정리)'을 실행합니다.",
            "3. 유출 기관을 사칭한 보상금·환불·긴급 확인 문자/전화(스미싱·보이스피싱)에 응하지 않고 공식 고객센터로만 확인합니다.",
        ],
        official_links: &[Link {
            name: "경찰청 전기통신금융사기 통합신고대응센터",
            url: "https://www.counterscam112.go.kr",
            note: "사칭 의심 문자·전화 확인 및 신고(주소창 직접 접속)",
        }],
    },
    Guide {
        id: "S3",
        title: "명의도용 방지 공식 조회 및 가입제한 안내",
        summary: "본인 명의 계좌·통신 가입 현황을 공식 기관에서 직접 확인하고 필요 시 가입제한을 신청합니다.",
        never_do: &[
            "주민등록번호·계좌번호·카드번호·인증번호를 제3자 도구나 대행업체에 맡기지 않습니다.",
            "메일·문자 링크로 명의도용 서비스를 열거나 비공식 설치 파일을 받지 않습니다.",
            "유료 복구 대행·'복구 해커' 등의 제안을 신뢰하지 않습니다.",
        ],
        steps: &[
            "1. '털린 내 정보 찾기'에 주소창 직접 입력으로 접속해 아이디·비밀번호·이메일 유출 여부를 본인 직접 조회합니다.",
            "2. 'M-Safer 명의도용방지서비스'(또는 PASS 앱 공식 메뉴)에서 본인 명의 통신 가입 현황을 확인하고 가입제한을 검토합니다.",
            "3. 금융정보 유출이 의심되면 거래 은행 공식 앱/고객센터에서 계좌·카드 일괄지급정지 또는 이상거래 알림을 설정합니다.",
        ],
        official_links: &[
            Link { name: "털린 내 정보 찾기", url: "https://kidc.eprivacy.go.kr", note: "본인 직접 조회 전용(주소 변경 가능 — 검색 시 공식 기관명 확인)" },
            Link { name: "M-Safer 명의도용방지서비스", url: "https://www.msafer.or.kr", note: "본인 명의 통신 가입 조회·가입제한 신청(대신 입력 불가)" },
        ],
    },
];

fn strs(items: &[&str]) -> Json {
    Json::Array(items.iter().map(|s| json::s(*s)).collect())
}

impl Guide {
    pub fn to_json(&self) -> Json {
        json::obj(vec![
            ("id", json::s(self.id)),
            ("title", json::s(self.title)),
            ("summary", json::s(self.summary)),
            ("never_do", strs(self.never_do)),
            ("steps", strs(self.steps)),
            (
                "official_links",
                Json::Array(
                    self.official_links
                        .iter()
                        .map(|l| json::obj(vec![("name", json::s(l.name)), ("url", json::s(l.url)), ("note", json::s(l.note))]))
                        .collect(),
                ),
            ),
        ])
    }
}

pub fn list_guides() -> Json {
    Json::Array(GUIDES.iter().map(|g| g.to_json()).collect())
}

pub fn get_guide(guide_id: &str) -> Result<&'static Guide, String> {
    let key = guide_id.trim().to_uppercase();
    GUIDES
        .iter()
        .find(|g| g.id == key)
        .ok_or_else(|| format!("지원하지 않는 가이드 ID입니다: {} (가능: S1, S2, S3)", guide_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guides_s1_s2_s3_present_and_https_only() {
        let ids: Vec<&str> = GUIDES.iter().map(|g| g.id).collect();
        assert_eq!(ids, vec!["S1", "S2", "S3"]);
        let s3 = get_guide(" s3 ").unwrap();
        let urls: Vec<&str> = s3.official_links.iter().map(|l| l.url).collect();
        assert!(urls.contains(&"https://kidc.eprivacy.go.kr"));
        assert!(urls.contains(&"https://www.msafer.or.kr"));
        for g in GUIDES.iter() {
            for l in g.official_links.iter() {
                assert!(l.url.starts_with("https://"));
            }
        }
        assert!(get_guide("S9").is_err());
    }
}
