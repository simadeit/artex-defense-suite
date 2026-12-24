//! JSON / JSONL 파서 및 출력기 (std 전용).
//!
//! - 입력: JSONL 이벤트(객체 단위 한 줄).
//! - 출력: Python `json.dumps(..., ensure_ascii=False)` 및 `indent=2`와 동일한 형식
//!   (구분자 `, ` / `: `, 비ASCII 원문 유지, 제어문자 `\u00xx` 이스케이프).

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    /// 정수 리터럴은 원문 보존, 그 외 숫자는 Float.
    Int(i128),
    Float(f64),
    Str(String),
    Array(Vec<Json>),
    /// 입력 순서 보존(Python dict 순서와 동일).
    Object(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Python `str(value)` 규칙.
    pub fn py_str(&self) -> String {
        match self {
            Json::Null => "None".to_string(),
            Json::Bool(true) => "True".to_string(),
            Json::Bool(false) => "False".to_string(),
            Json::Int(i) => i.to_string(),
            Json::Float(f) => py_float_str(*f),
            Json::Str(s) => s.clone(),
            Json::Array(a) => {
                let items: Vec<String> = a.iter().map(|v| v.py_repr()).collect();
                format!("[{}]", items.join(", "))
            }
            Json::Object(o) => {
                let items: Vec<String> = o.iter().map(|(k, v)| format!("'{}': {}", k, v.py_repr())).collect();
                format!("{{{}}}", items.join(", "))
            }
        }
    }

    fn py_repr(&self) -> String {
        match self {
            Json::Str(s) => format!("'{}'", s),
            other => other.py_str(),
        }
    }

    /// Python `int(value)` 규칙(정수·실수 절단·정수 문자열).
    pub fn py_int(&self) -> Result<i128, String> {
        match self {
            Json::Int(i) => Ok(*i),
            Json::Float(f) => Ok(f.trunc() as i128),
            Json::Bool(b) => Ok(if *b { 1 } else { 0 }),
            Json::Str(s) => s.trim().replace('_', "").parse::<i128>().map_err(|_| format!("invalid literal for int(): '{}'", s)),
            _ => Err("int() argument type error".to_string()),
        }
    }
}

pub fn py_float_str(f: f64) -> String {
    if f.is_nan() {
        return "nan".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf".to_string() } else { "-inf".to_string() };
    }
    if f == f.trunc() && f.abs() < 1e16 {
        return format!("{:.1}", f);
    }
    format!("{}", f)
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
}

impl Parser {
    fn skip_ws(&mut self) {
        while self.pos < self.chars.len() && matches!(self.chars[self.pos], ' ' | '\t' | '\n' | '\r') {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn expect(&mut self, c: char) -> Result<(), String> {
        if self.peek() == Some(c) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at position {}", c, self.pos))
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        let w: Vec<char> = word.chars().collect();
        if self.pos + w.len() <= self.chars.len() && self.chars[self.pos..self.pos + w.len()] == w[..] {
            self.pos += w.len();
            Ok(value)
        } else {
            Err(format!("invalid literal at position {}", self.pos))
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.pos + 4 > self.chars.len() {
            return Err("truncated \\u escape".to_string());
        }
        let s: String = self.chars[self.pos..self.pos + 4].iter().collect();
        self.pos += 4;
        u32::from_str_radix(&s, 16).map_err(|_| format!("invalid \\u escape '{}'", s))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect('"')?;
        let mut out = String::new();
        loop {
            let Some(c) = self.peek() else {
                return Err("unterminated string".to_string());
            };
            self.pos += 1;
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let Some(e) = self.peek() else {
                        return Err("unterminated escape".to_string());
                    };
                    self.pos += 1;
                    match e {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{8}'),
                        'f' => out.push('\u{c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                // 서로게이트 쌍
                                if self.chars.get(self.pos) == Some(&'\\') && self.chars.get(self.pos + 1) == Some(&'u') {
                                    self.pos += 2;
                                    let low = self.hex4()?;
                                    if (0xDC00..0xE000).contains(&low) {
                                        let full = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                                        out.push(char::from_u32(full).ok_or("invalid surrogate pair")?);
                                        continue;
                                    }
                                }
                                out.push('\u{FFFD}');
                            } else if (0xDC00..0xE000).contains(&cp) {
                                out.push('\u{FFFD}');
                            } else {
                                out.push(char::from_u32(cp).ok_or("invalid unicode escape")?);
                            }
                        }
                        other => return Err(format!("invalid escape '\\{}'", other)),
                    }
                }
                c if (c as u32) < 0x20 => return Err("control character in string".to_string()),
                c => out.push(c),
            }
        }
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.pos += 1;
        }
        let mut is_float = false;
        while let Some(c) = self.peek() {
            match c {
                '0'..='9' => self.pos += 1,
                '.' | 'e' | 'E' | '+' | '-' => {
                    if c == '.' || c == 'e' || c == 'E' {
                        is_float = true;
                    }
                    self.pos += 1;
                }
                _ => break,
            }
        }
        let s: String = self.chars[start..self.pos].iter().collect();
        if s.is_empty() || s == "-" {
            return Err(format!("invalid number at position {}", start));
        }
        if !is_float {
            if let Ok(i) = s.parse::<i128>() {
                return Ok(Json::Int(i));
            }
        }
        s.parse::<f64>().map(Json::Float).map_err(|_| format!("invalid number '{}'", s))
    }

    fn parse_value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > 256 {
            return Err("nesting too deep".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some('{') => {
                self.pos += 1;
                let mut obj = Vec::new();
                self.skip_ws();
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Ok(Json::Object(obj));
                }
                loop {
                    self.skip_ws();
                    let key = self.parse_string()?;
                    self.skip_ws();
                    self.expect(':')?;
                    let val = self.parse_value(depth + 1)?;
                    if let Some(slot) = obj.iter_mut().find(|(k, _): &&mut (String, Json)| *k == key) {
                        slot.1 = val;
                    } else {
                        obj.push((key, val));
                    }
                    self.skip_ws();
                    match self.peek() {
                        Some(',') => self.pos += 1,
                        Some('}') => {
                            self.pos += 1;
                            return Ok(Json::Object(obj));
                        }
                        _ => return Err(format!("expected ',' or '}}' at position {}", self.pos)),
                    }
                }
            }
            Some('[') => {
                self.pos += 1;
                let mut arr = Vec::new();
                self.skip_ws();
                if self.peek() == Some(']') {
                    self.pos += 1;
                    return Ok(Json::Array(arr));
                }
                loop {
                    arr.push(self.parse_value(depth + 1)?);
                    self.skip_ws();
                    match self.peek() {
                        Some(',') => self.pos += 1,
                        Some(']') => {
                            self.pos += 1;
                            return Ok(Json::Array(arr));
                        }
                        _ => return Err(format!("expected ',' or ']' at position {}", self.pos)),
                    }
                }
            }
            Some('"') => self.parse_string().map(Json::Str),
            Some('t') => self.literal("true", Json::Bool(true)),
            Some('f') => self.literal("false", Json::Bool(false)),
            Some('n') => self.literal("null", Json::Null),
            Some(c) if c == '-' || c.is_ascii_digit() => self.parse_number(),
            Some(c) => Err(format!("unexpected character '{}' at position {}", c, self.pos)),
            None => Err("unexpected end of input".to_string()),
        }
    }
}

pub fn parse(text: &str) -> Result<Json, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut p = Parser { chars: text.chars().collect(), pos: 0 };
    let v = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.chars.len() {
        return Err(format!("trailing data at position {}", p.pos));
    }
    Ok(v)
}

/// JSONL 텍스트를 줄 단위로 파싱한다(빈 줄 무시, strict 모드).
pub fn parse_jsonl(text: &str) -> Result<Vec<Json>, String> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let val = parse(line).map_err(|e| format!("JSONL {}행 파싱 오류: {}", idx + 1, e))?;
        if !matches!(val, Json::Object(_)) {
            return Err(format!("JSONL {}행 파싱 오류: JSON 객체가 아님", idx + 1));
        }
        out.push(val);
    }
    Ok(out)
}

/// JSONL 텍스트를 관대 모드로 파싱한다: 깨진 줄은 건너뛰고 경고 목록을 기록한다.
pub fn parse_jsonl_lenient(text: &str) -> (Vec<Json>, Vec<String>) {
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match parse(line) {
            Ok(Json::Object(o)) => out.push(Json::Object(o)),
            Ok(_) => warnings.push(format!("JSONL {}행 오류: JSON 객체가 아님", idx + 1)),
            Err(e) => warnings.push(format!("JSONL {}행 파싱 오류: {}", idx + 1, e)),
        }
    }
    (out, warnings)
}

pub fn escape_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write(v: &Json, out: &mut String, indent: Option<usize>, level: usize) {
    let nl_indent = |out: &mut String, lvl: usize| {
        if let Some(n) = indent {
            out.push('\n');
            for _ in 0..n * lvl {
                out.push(' ');
            }
        }
    };
    match v {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Int(i) => out.push_str(&i.to_string()),
        Json::Float(f) => out.push_str(&py_float_repr(*f)),
        Json::Str(s) => escape_string(s, out),
        Json::Array(a) => {
            if a.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                    if indent.is_none() {
                        out.push(' ');
                    }
                }
                nl_indent(out, level + 1);
                write(item, out, indent, level + 1);
            }
            nl_indent(out, level);
            out.push(']');
        }
        Json::Object(o) => {
            if o.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (i, (k, val)) in o.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                    if indent.is_none() {
                        out.push(' ');
                    }
                }
                nl_indent(out, level + 1);
                escape_string(k, out);
                out.push_str(": ");
                write(val, out, indent, level + 1);
            }
            nl_indent(out, level);
            out.push('}');
        }
    }
}

fn py_float_repr(f: f64) -> String {
    py_float_str(f)
}

/// Python `json.dumps(v, ensure_ascii=False)` 동일 형식.
pub fn dumps(v: &Json) -> String {
    let mut out = String::new();
    write(v, &mut out, None, 0);
    out
}

/// Python `json.dumps(v, ensure_ascii=False, indent=2)` 동일 형식.
pub fn dumps_pretty(v: &Json) -> String {
    let mut out = String::new();
    write(v, &mut out, Some(2), 0);
    out
}

// 편의 생성자
#[allow(dead_code)]
pub fn s(v: impl Into<String>) -> Json {
    Json::Str(v.into())
}
#[allow(dead_code)]
pub fn i(v: i128) -> Json {
    Json::Int(v)
}
pub fn obj(pairs: Vec<(&str, Json)>) -> Json {
    Json::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}
pub fn arr_str(items: &[String]) -> Json {
    Json::Array(items.iter().map(|x| Json::Str(x.clone())).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scalars_nested_and_unicode() {
        let v = parse(r#"{"a": [1, -2, 3.5, true, false, null], "한": "글\n\"q\" \u0041 \ud83d\ude00", "e": {}}"#).unwrap();
        assert_eq!(v.get("a").unwrap(), &Json::Array(vec![Json::Int(1), Json::Int(-2), Json::Float(3.5), Json::Bool(true), Json::Bool(false), Json::Null]));
        assert_eq!(v.get("한").unwrap(), &Json::Str("글\n\"q\" A 😀".to_string()));
        assert_eq!(v.get("e").unwrap(), &Json::Object(vec![]));
    }

    #[test]
    fn escapes_like_python() {
        let v = obj(vec![("m", s("a\"b\\c\nd\te\u{1}f\u{7f} 한글")), ("n", Json::Array(vec![]))]);
        assert_eq!(dumps(&v), r#"{"m": "a\"b\\c\nd\te\u0001f 한글", "n": []}"#);
        assert_eq!(dumps_pretty(&obj(vec![("a", Json::Array(vec![i(1), i(2)])), ("b", obj(vec![]))])), "{\n  \"a\": [\n    1,\n    2\n  ],\n  \"b\": {}\n}");
    }

    #[test]
    fn jsonl_skips_blank_lines_and_reports_errors() {
        let evs = parse_jsonl("{\"x\": 1}\n\n  \n{\"x\": 2}\n").unwrap();
        assert_eq!(evs.len(), 2);
        assert!(parse_jsonl("{\"x\": }").unwrap_err().contains("1행"));
        assert!(parse("[1, 2").is_err());
    }

    #[test]
    fn py_str_rules() {
        assert_eq!(Json::Bool(false).py_str(), "False");
        assert_eq!(Json::Null.py_str(), "None");
        assert_eq!(Json::Int(404).py_str(), "404");
        assert_eq!(Json::Float(2.0).py_str(), "2.0");
    }
}
