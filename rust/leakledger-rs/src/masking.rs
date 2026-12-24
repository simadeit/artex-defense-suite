#![allow(dead_code)]
//! 민감정보 패턴 자동 마스킹 및 금지 입력 탐지 (Python `leakledger/masking.py`와 동일 규칙, std 전용).
//!
//! Python 정규식 대응:
//! - RE_RRN   = \b(\d{6})[-\s]?([1-4]\d{6})\b            → "[주민번호-마스킹됨]"
//! - RE_CARD  = \b(?:\d{4}[-\s]?){3}\d{4}\b               → "[카드번호-마스킹됨]"
//! - RE_PHONE = \b(01[016789]|02|0[3-6]\d)[-\s]?(\d{3,4})[-\s]?(\d{4})\b → "{g1}-****-{g3}"
//! - RE_EMAIL = \b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b → 앞 2글자 + "***@" + 도메인
//! Python 3 `\b`는 유니코드 단어 문자(영숫자·'_'·한글 등) 기준이며, `\s`는 유니코드 공백 기준이다.

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn is_digit(c: char) -> bool {
    c.is_ascii_digit()
}

/// `[-\s]?` : '-' 또는 공백 1개(선택). 소비한 문자 수(0 또는 1)를 반환.
fn opt_sep(ch: &[char], i: usize) -> usize {
    if i < ch.len() && (ch[i] == '-' || ch[i].is_whitespace()) {
        1
    } else {
        0
    }
}

fn digits_at(ch: &[char], i: usize, n: usize) -> bool {
    i + n <= ch.len() && ch[i..i + n].iter().all(|c| is_digit(*c))
}

fn boundary_before(ch: &[char], i: usize) -> bool {
    let left = if i == 0 { false } else { is_word(ch[i - 1]) };
    let right = if i < ch.len() { is_word(ch[i]) } else { false };
    left != right
}

fn boundary_after(ch: &[char], end: usize) -> bool {
    let left = if end == 0 { false } else { is_word(ch[end - 1]) };
    let right = if end < ch.len() { is_word(ch[end]) } else { false };
    left != right
}

/// 주민번호: (시작, 끝)
fn match_rrn(ch: &[char], s: usize) -> Option<usize> {
    if !boundary_before(ch, s) || !digits_at(ch, s, 6) {
        return None;
    }
    let mut i = s + 6;
    i += opt_sep(ch, i);
    if i + 7 > ch.len() || !digits_at(ch, i, 7) {
        return None;
    }
    if !('1'..='4').contains(&ch[i]) {
        return None;
    }
    let end = i + 7;
    if boundary_after(ch, end) {
        Some(end)
    } else {
        None
    }
}

fn match_card(ch: &[char], s: usize) -> Option<usize> {
    if !boundary_before(ch, s) {
        return None;
    }
    let mut i = s;
    for _ in 0..3 {
        if !digits_at(ch, i, 4) {
            return None;
        }
        i += 4;
        i += opt_sep(ch, i);
    }
    if !digits_at(ch, i, 4) {
        return None;
    }
    let end = i + 4;
    if boundary_after(ch, end) {
        Some(end)
    } else {
        None
    }
}

/// 전화번호: (끝, 앞자리, 뒷자리)
fn match_phone(ch: &[char], s: usize) -> Option<(usize, String, String)> {
    if !boundary_before(ch, s) || s >= ch.len() || ch[s] != '0' {
        return None;
    }
    // 접두 후보: 3자리(01[016789], 0[3-6]\d) 우선, 그다음 2자리(02) — 정규식 대안 순서와 동일
    let mut prefixes: Vec<usize> = Vec::new();
    if digits_at(ch, s, 3) {
        let a = ch[s + 1];
        let b = ch[s + 2];
        if (a == '1' && "016789".contains(b)) || ('3'..='6').contains(&a) {
            prefixes.push(3);
        }
    }
    if s + 1 < ch.len() && ch[s + 1] == '2' {
        prefixes.push(2);
    }
    for plen in prefixes {
        let prefix: String = ch[s..s + plen].iter().collect();
        let mut i = s + plen;
        i += opt_sep(ch, i);
        // \d{3,4} 탐욕: 4자리 먼저
        for mlen in [4usize, 3usize] {
            if !digits_at(ch, i, mlen) {
                continue;
            }
            let mut j = i + mlen;
            j += opt_sep(ch, j);
            if !digits_at(ch, j, 4) {
                continue;
            }
            let end = j + 4;
            if boundary_after(ch, end) {
                let last: String = ch[j..end].iter().collect();
                return Some((end, prefix, last));
            }
        }
    }
    None
}

fn is_local(c: char) -> bool {
    c.is_ascii_alphanumeric() || "._%+-".contains(c)
}
fn is_domain(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '.' || c == '-'
}

/// 이메일: (끝, 로컬파트, 도메인)
fn match_email(ch: &[char], s: usize) -> Option<(usize, String, String)> {
    if !boundary_before(ch, s) || s >= ch.len() || !is_local(ch[s]) {
        return None;
    }
    let mut i = s;
    while i < ch.len() && is_local(ch[i]) && i - s < 64 {
        i += 1;
    }
    // 로컬파트 최대 64자. 64자 뒤에도 로컬 문자가 이어지면 백트래킹해도 '@'가 아니므로 실패.
    if i < ch.len() && is_local(ch[i]) {
        return None;
    }
    // '@' 앞까지 백트래킹
    let mut local_end = i;
    loop {
        if local_end > s && local_end < ch.len() && ch[local_end] == '@' {
            break;
        }
        if local_end <= s + 1 {
            if local_end == s + 1 && local_end < ch.len() && ch[local_end] == '@' && local_end > s {
                break;
            }
            return None;
        }
        local_end -= 1;
    }
    let local: String = ch[s..local_end].iter().collect();
    let dstart = local_end + 1;
    let mut d = dstart;
    while d < ch.len() && is_domain(ch[d]) {
        d += 1;
    }
    // [A-Za-z0-9.-]+\.[A-Za-z]{2,} : 뒤에서부터 '.' 위치를 찾고 그 뒤가 영문 2자 이상인지 확인(탐욕)
    let mut dot = d; // exclusive end candidate
    loop {
        if dot <= dstart + 1 {
            return None;
        }
        dot -= 1;
        if ch[dot] != '.' || dot == dstart {
            continue;
        }
        // 끝 위치 e: dot+1 이후 영문만, 최소 2자. 도메인 끝은 백트래킹 가능.
        let mut e = d;
        while e > dot + 1 {
            let tail_ok = ch[dot + 1..e].iter().all(|c| c.is_ascii_alphabetic());
            if tail_ok && e - (dot + 1) >= 2 && boundary_after(ch, e) {
                let domain: String = ch[dstart..e].iter().collect();
                return Some((e, local, domain));
            }
            e -= 1;
        }
    }
}

fn replace_all<F>(text: &str, mut m: F) -> String
where
    F: FnMut(&[char], usize) -> Option<(usize, String)>,
{
    let ch: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < ch.len() {
        if let Some((end, rep)) = m(&ch, i) {
            if end > i {
                out.push_str(&rep);
                i = end;
                continue;
            }
        }
        out.push(ch[i]);
        i += 1;
    }
    out
}

pub fn mask_rrn(text: &str) -> String {
    replace_all(text, |ch, i| match_rrn(ch, i).map(|e| (e, "[주민번호-마스킹됨]".to_string())))
}

pub fn mask_card(text: &str) -> String {
    replace_all(text, |ch, i| match_card(ch, i).map(|e| (e, "[카드번호-마스킹됨]".to_string())))
}

pub fn mask_phone(text: &str) -> String {
    replace_all(text, |ch, i| {
        match_phone(ch, i).map(|(e, p, l)| (e, format!("{}-****-{}", p, l)))
    })
}

pub fn mask_email(text: &str) -> String {
    replace_all(text, |ch, i| {
        match_email(ch, i).map(|(e, local, domain)| {
            let lc: Vec<char> = local.chars().collect();
            let prefix: String = if lc.len() >= 2 { lc[..2].iter().collect() } else { lc[..1].iter().collect() };
            (e, format!("{}***@{}", prefix, domain))
        })
    })
}

pub fn mask_sensitive_text(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let out = mask_rrn(text);
    let out = mask_card(&out);
    let out = mask_phone(&out);
    mask_email(&out)
}

/// 내보내기 전 모든 텍스트 필드(배열 내부 문자열 포함)에 마스킹을 재적용한다.
pub fn sanitize_record_strings(v: &crate::json::Json) -> crate::json::Json {
    use crate::json::Json;
    match v {
        Json::Str(s) => Json::Str(mask_sensitive_text(s)),
        Json::Array(a) => Json::Array(a.iter().map(sanitize_record_strings).collect()),
        Json::Object(o) => Json::Object(o.iter().map(|(k, x)| (k.clone(), sanitize_record_strings(x))).collect()),
        other => other.clone(),
    }
}

pub fn detect_prohibited_secrets(text: &str) -> Vec<&'static str> {
    let mut found = Vec::new();
    if text.is_empty() {
        return found;
    }
    if mask_rrn(text) != text {
        found.push("resident_registration_number");
    }
    if mask_card(text) != text {
        found.push("payment_card_number");
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_phone_email_rrn_card_like_python() {
        let raw = "연락처 010-1234-5678, 메일 alice@example.com, 주민번호 900101-1234567, 카드 1234-5678-9012-3456";
        let masked = mask_sensitive_text(raw);
        assert!(masked.contains("010-****-5678"), "{}", masked);
        assert!(masked.contains("al***@example.com"), "{}", masked);
        assert!(!masked.contains("900101-1234567"));
        assert!(!masked.contains("1234-5678-9012-3456"));
        let found = detect_prohibited_secrets(raw);
        assert!(found.contains(&"resident_registration_number"));
        assert!(found.contains(&"payment_card_number"));
    }

    #[test]
    fn handles_variants_and_edges() {
        assert_eq!(mask_phone("02-123-4567 / 031 123 4567 / 01612345678"), "02-****-4567 / 031-****-4567 / 016-****-5678");
        assert_eq!(mask_email("a@b.kr bob.smith+x@sub.example.co.kr"), "a***@b.kr bo***@sub.example.co.kr");
        assert_eq!(mask_rrn("900101 1234567"), "[주민번호-마스킹됨]");
        assert_eq!(mask_rrn("900101-5234567"), "900101-5234567");
        assert_eq!(mask_card("1234567890123456"), "[카드번호-마스킹됨]");
        assert_eq!(mask_sensitive_text(""), "");
        // 단어 경계: 앞에 영숫자가 붙으면 매칭하지 않음
        assert_eq!(mask_phone("x010-1234-5678"), "x010-1234-5678");
    }
}
