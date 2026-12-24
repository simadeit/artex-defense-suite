//! 경량 YAML 서브셋 파서 (std 전용).
//!
//! Python 레퍼런스 `artex-shield/engine/yaml_loader.py`의 `_parse_yaml_subset`과 동일한
//! 규칙(주석 제거, 들여쓰기 기반 매핑/스칼라 리스트, 스칼라 타입 추론)을 따른다.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Yaml {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<Yaml>),
    Map(Vec<(String, Yaml)>),
}

impl Yaml {
    pub fn get(&self, key: &str) -> Option<&Yaml> {
        match self {
            Yaml::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Python `str(value)`와 동일한 문자열화(룰 매칭 비교용).
    pub fn py_str(&self) -> String {
        match self {
            Yaml::Null => "None".to_string(),
            Yaml::Bool(true) => "True".to_string(),
            Yaml::Bool(false) => "False".to_string(),
            Yaml::Int(i) => i.to_string(),
            Yaml::Float(f) => crate::json::py_float_str(*f),
            Yaml::Str(s) => s.clone(),
            other => format!("{:?}", other),
        }
    }

    pub fn is_truthy(&self) -> bool {
        match self {
            Yaml::Null => false,
            Yaml::Bool(b) => *b,
            Yaml::Int(i) => *i != 0,
            Yaml::Float(f) => *f != 0.0,
            Yaml::Str(s) => !s.is_empty(),
            Yaml::List(l) => !l.is_empty(),
            Yaml::Map(m) => !m.is_empty(),
        }
    }
}

fn parse_scalar(raw: &str) -> Yaml {
    let val = raw.trim();
    if val.is_empty() {
        return Yaml::Str(String::new());
    }
    if val == "true" || val == "True" {
        return Yaml::Bool(true);
    }
    if val == "false" || val == "False" {
        return Yaml::Bool(false);
    }
    if val == "null" || val == "None" || val == "~" {
        return Yaml::Null;
    }
    let chars: Vec<char> = val.chars().collect();
    if chars.len() >= 2 {
        let (first, last) = (chars[0], chars[chars.len() - 1]);
        if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
            let inner: String = chars[1..chars.len() - 1].iter().collect();
            if first == '"' {
                if let Ok(crate::json::Json::Str(s)) = crate::json::parse(&val) {
                    return Yaml::Str(s);
                }
            }
            return Yaml::Str(inner);
        }
    }
    if let Ok(i) = val.parse::<i64>() {
        return Yaml::Int(i);
    }
    if let Ok(f) = val.parse::<f64>() {
        if !val.eq_ignore_ascii_case("nan") && !val.eq_ignore_ascii_case("inf") {
            return Yaml::Float(f);
        }
    }
    Yaml::Str(val.to_string())
}

fn strip_comment(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut in_single = false;
    let mut in_double = false;
    for (idx, &ch) in chars.iter().enumerate() {
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '#' && !in_single && !in_double && (idx == 0 || chars[idx - 1].is_whitespace()) {
            let s: String = chars[..idx].iter().collect();
            return s.trim_end().to_string();
        }
    }
    line.trim_end().to_string()
}

struct Line {
    indent: usize,
    content: String,
}

fn parse_block(lines: &[Line], mut index: usize, min_indent: usize) -> (Yaml, usize) {
    if index >= lines.len() {
        return (Yaml::Map(Vec::new()), index);
    }
    let first_indent = lines[index].indent;
    let first_content = lines[index].content.clone();
    if first_content.starts_with("- ") {
        let mut arr = Vec::new();
        while index < lines.len() {
            let ind = lines[index].indent;
            let content = &lines[index].content;
            if ind < min_indent || !content.starts_with("- ") {
                break;
            }
            arr.push(parse_scalar(content[2..].trim()));
            index += 1;
        }
        return (Yaml::List(arr), index);
    }
    let mut mapping: Vec<(String, Yaml)> = Vec::new();
    while index < lines.len() {
        let ind = lines[index].indent;
        let content = lines[index].content.clone();
        if ind < min_indent {
            break;
        }
        if ind > first_indent {
            break;
        }
        let Some(colon) = content.find(':') else {
            index += 1;
            continue;
        };
        let key = content[..colon].trim().to_string();
        let rest = content[colon + 1..].trim().to_string();
        index += 1;
        let value = if !rest.is_empty() {
            parse_scalar(&rest)
        } else if index < lines.len() && lines[index].indent > ind {
            let (child, next) = parse_block(lines, index, lines[index].indent);
            index = next;
            child
        } else {
            Yaml::Null
        };
        if let Some(slot) = mapping.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value;
        } else {
            mapping.push((key, value));
        }
    }
    (Yaml::Map(mapping), index)
}

pub fn parse_yaml(text: &str) -> Result<Yaml, String> {
    // Windows 편집기가 붙이는 UTF-8 BOM 제거(JSON 파서와 동일 처리). CRLF는 str::lines()가 처리한다.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = Vec::new();
    for raw in text.lines() {
        let cleaned = strip_comment(raw);
        if cleaned.trim().is_empty() {
            continue;
        }
        let indent = cleaned.len() - cleaned.trim_start_matches(' ').len();
        lines.push(Line { indent, content: cleaned.trim().to_string() });
    }
    let (result, _) = parse_block(&lines, 0, 0);
    match result {
        Yaml::Map(_) => Ok(result),
        _ => Err("최상위 YAML 구조는 매핑이어야 합니다.".to_string()),
    }
}

/// 임계치 설정 파일에서 정수 값만 추출한다(Python load_thresholds와 동일).
pub fn int_entries(doc: &Yaml) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    if let Yaml::Map(m) = doc {
        for (k, v) in m {
            match v {
                Yaml::Int(i) => {
                    out.insert(k.clone(), *i);
                }
                Yaml::Float(f) => {
                    out.insert(k.clone(), *f as i64);
                }
                _ => {}
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn handles_crlf_and_utf8_bom() {
        let lf = "id: R01\ndetection:\n  selection:\n    n: 5\n";
        let crlf_bom = format!("\u{feff}{}", lf.replace('\n', "\r\n"));
        assert_eq!(parse_yaml(lf).unwrap(), parse_yaml(&crlf_bom).unwrap());
    }

    #[test]
    fn parses_nested_map_list_and_scalars() {
        let doc = parse_yaml("id: R01\nlevel: medium\nrequires_hitl: true\ndetection:\n  selection:\n    n: 5\n    parent_image:\n      - \"/bin/sh\"\n      - '/bin/bash' # comment\n    flag: \"false\"\n").unwrap();
        assert_eq!(doc.get("id").unwrap().py_str(), "R01");
        assert_eq!(doc.get("requires_hitl"), Some(&Yaml::Bool(true)));
        let sel = doc.get("detection").unwrap().get("selection").unwrap();
        assert_eq!(sel.get("n"), Some(&Yaml::Int(5)));
        assert_eq!(sel.get("flag"), Some(&Yaml::Str("false".into())));
        match sel.get("parent_image").unwrap() {
            Yaml::List(l) => assert_eq!(l.len(), 2),
            _ => panic!("list expected"),
        }
    }

    #[test]
    fn loads_all_24_sigma_rule_files() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../artex-shield/rules/sigma");
        let mut ids = Vec::new();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let p = entry.unwrap().path();
            if p.extension().and_then(|e| e.to_str()) == Some("yml") {
                let doc = parse_yaml(&std::fs::read_to_string(&p).unwrap()).unwrap();
                let id = doc.get("id").expect("id").py_str();
                assert!(doc.get("detection").and_then(|d| d.get("selection")).is_some(), "{}", id);
                assert!(doc.get("level").is_some());
                ids.push(id);
            }
        }
        ids.sort();
        assert_eq!(ids.len(), 24, "{:?}", ids);
        assert!(!ids.contains(&"R16".to_string()));
    }
}
