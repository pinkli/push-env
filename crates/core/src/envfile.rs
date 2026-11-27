//! `.env` 文件的解析与渲染。
//!
//! 三条硬性约束：
//!
//! 1. **未修改的行逐字节保留**（注释、空行、缩进、未知行、原始引号风格），
//!    因此对任意输入都有 `EnvFile::parse(s).render() == s`，写入产生的 diff 最小。
//! 2. **修改的行按目标格式规范化编码**，编码结果必须能被本模块自己的解析器读回。
//! 3. **解析永不失败**：无法识别的行按原文保留，只是不参与 key 查找。
//!    解析失败只发生在调用方用错 API（非法 key、值里含 NUL）时。
//!
//! 支持三种输出格式：
//!
//! | 格式 | 引用规则 | 行内注释 | `$` 处理 |
//! |---|---|---|---|
//! | [`Format::Dotenv`] | 安全字符裸写；含 `$` 且无引号冲突时用单引号；其余双引号 + `\n \" \\` 转义 | 支持（`#` 前有空白） | 双引号内写 `\$` |
//! | [`Format::Systemd`] | 双引号 + C 转义 | 不支持 | 写 `$$` |
//! | [`Format::Shell`] | 单引号，内部 `'` 写成 `'\''` | 支持 | 单引号内原样 |
//!
//! 不同应用的 dotenv 实现细节有差异（尤其 `$` 展开和 `\n` 转义）。默认按
//! dotenv 规范编码，并在 [`Format`] 上提供 systemd / shell 两个明确变体；
//! 如需第三种方言，宁可在 `Format` 上加枚举，也不要在调用处手拼字符串。

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 目标文件格式，决定变更行如何编码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// 标准 dotenv（dotenvy / godotenv / docker compose 的常见子集）。
    #[default]
    Dotenv,
    /// systemd `EnvironmentFile=` 文件。
    Systemd,
    /// 可被 shell `source` 的 `export KEY=...` 文件。
    Shell,
}

impl Format {
    pub const fn as_str(self) -> &'static str {
        match self {
            Format::Dotenv => "dotenv",
            Format::Systemd => "systemd",
            Format::Shell => "shell",
        }
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EnvError {
    #[error("invalid environment variable key: {0:?}")]
    InvalidKey(String),
    #[error("value must not contain a NUL byte")]
    NulByte,
}

/// [`EnvFile::set`] 的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SetOutcome {
    /// 文件内容是否发生变化。
    pub changed: bool,
    /// 因重复定义而被删除的旧行数量（总是保留最后一行）。
    pub deduplicated: usize,
}

/// 一行成功解析出的赋值。
#[derive(Debug, Clone)]
struct ParsedLine {
    export: bool,
    key: String,
    value: String,
    /// 行内注释，包含 `#`；systemd 格式下恒为 None。
    comment: Option<String>,
    leading_ws: String,
}

#[derive(Debug, Clone)]
struct Line {
    /// 不含行尾换行的原始内容。
    raw: String,
    /// 该行是否以 CRLF 结尾（仅当后面确实有换行时才有意义）。
    crlf: bool,
    parsed: Option<ParsedLine>,
}

/// 一个 `.env` 文件的内存表示。
#[derive(Debug, Clone)]
pub struct EnvFile {
    format: Format,
    /// 文件最后一行是否以换行结束。
    final_newline: bool,
    lines: Vec<Line>,
}

impl EnvFile {
    /// 按 dotenv 格式解析。
    pub fn parse(input: &str) -> Self {
        Self::parse_with(input, Format::Dotenv)
    }

    /// 按指定格式解析（影响行内注释、`$` 转义、`;` 注释等细节）。
    pub fn parse_with(input: &str, format: Format) -> Self {
        let mut lines = Vec::new();
        let mut final_newline = false;

        for chunk in input.split_inclusive('\n') {
            let (body, has_newline) = match chunk.strip_suffix('\n') {
                Some(body) => (body, true),
                None => (chunk, false),
            };
            // 只有 `\r` 紧跟 `\n` 时才按 CRLF 处理；末尾孤立的 `\r` 属于内容。
            let (raw, crlf) = match body.strip_suffix('\r') {
                Some(stripped) if has_newline => (stripped, true),
                _ => (body, false),
            };
            final_newline = has_newline;
            lines.push(Line {
                raw: raw.to_string(),
                crlf,
                parsed: parse_line(raw, format),
            });
        }

        Self {
            format,
            final_newline,
            lines,
        }
    }

    /// 渲染为文本。未修改的文件与输入逐字节一致（包括混合换行风格）。
    pub fn render(&self) -> String {
        let mut out = String::new();
        for (i, line) in self.lines.iter().enumerate() {
            out.push_str(&line.raw);
            let terminated = if i + 1 < self.lines.len() {
                true
            } else {
                self.final_newline
            };
            if terminated {
                out.push_str(if line.crlf { "\r\n" } else { "\n" });
            }
        }
        out
    }

    pub fn format(&self) -> Format {
        self.format
    }

    /// 读取 key 的解码值。重复定义时以最后一行为准。
    pub fn get(&self, key: &str) -> Option<&str> {
        self.lines.iter().rev().find_map(|line| {
            line.parsed
                .as_ref()
                .and_then(|p| (p.key == key).then_some(p.value.as_str()))
        })
    }

    /// 按首次出现顺序返回去重后的 key 名。
    pub fn keys(&self) -> Vec<&str> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for line in &self.lines {
            if let Some(p) = &line.parsed {
                if seen.insert(p.key.as_str()) {
                    out.push(p.key.as_str());
                }
            }
        }
        out
    }

    /// 值的 sha256 前 8 位十六进制，用于跨主机比对而不泄漏值。
    pub fn value_hash8(&self, key: &str) -> Option<String> {
        let value = self.get(key)?;
        let digest = Sha256::digest(value.as_bytes());
        Some(digest.iter().take(4).map(|b| format!("{b:02x}")).collect())
    }

    /// 设置 key。
    ///
    /// - key 不存在：追加到文件末尾。
    /// - key 已存在：更新**最后一行**，删除更早的重复行（`.env` 语义为后者生效，
    ///   删掉旧行可以避免不同解析器之间的行为差异）。
    /// - 值未变化：原样保留该行（包括原始引号风格、缩进、行内注释）。
    pub fn set(&mut self, key: &str, value: &str) -> Result<SetOutcome, EnvError> {
        if !is_valid_key(key) {
            return Err(EnvError::InvalidKey(key.to_string()));
        }
        if value.contains('\0') {
            return Err(EnvError::NulByte);
        }

        let format = self.format;
        let last_idx = self
            .lines
            .iter()
            .rposition(|line| matches!(&line.parsed, Some(p) if p.key == key));

        let Some(last_idx) = last_idx else {
            let raw = encode_assignment(key, value, format, false, None);
            let parsed = parse_line(&raw, format);
            // 沿用文件最后一行的换行风格；空文件默认 LF。
            let crlf = self.lines.last().is_some_and(|line| line.crlf);
            self.lines.push(Line { raw, crlf, parsed });
            self.final_newline = true;
            return Ok(SetOutcome {
                changed: true,
                deduplicated: 0,
            });
        };

        let mut changed = false;
        let mut deduplicated = 0usize;
        let mut rebuilt = Vec::with_capacity(self.lines.len());

        for (i, line) in std::mem::take(&mut self.lines).into_iter().enumerate() {
            if !matches!(&line.parsed, Some(p) if p.key == key) {
                rebuilt.push(line);
                continue;
            }

            if i != last_idx {
                deduplicated += 1;
                changed = true;
                continue;
            }

            let (unchanged, export, comment, leading_ws, crlf) = {
                let p = line.parsed.as_ref().expect("key line");
                (
                    p.value == value,
                    p.export,
                    p.comment.clone(),
                    p.leading_ws.clone(),
                    line.crlf,
                )
            };

            if unchanged {
                rebuilt.push(line);
            } else {
                let raw = format!(
                    "{}{}",
                    leading_ws,
                    encode_assignment(key, value, format, export, comment.as_deref())
                );
                let parsed = parse_line(&raw, format);
                rebuilt.push(Line { raw, crlf, parsed });
                changed = true;
            }
        }

        self.lines = rebuilt;
        Ok(SetOutcome {
            changed,
            deduplicated,
        })
    }

    /// 删除 key 的所有行，返回删除数量。
    pub fn unset(&mut self, key: &str) -> usize {
        let before = self.lines.len();
        self.lines
            .retain(|line| !matches!(&line.parsed, Some(p) if p.key == key));
        before - self.lines.len()
    }
}

/// key 语法：`[A-Za-z_][A-Za-z0-9_]*`。
pub fn is_valid_key(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_line(raw: &str, format: Format) -> Option<ParsedLine> {
    let trimmed = raw.trim_start_matches([' ', '\t']);
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    if format == Format::Systemd && trimmed.starts_with(';') {
        return None;
    }

    let leading_ws = raw[..raw.len() - trimmed.len()].to_string();
    let mut rest = trimmed;

    let mut export = false;
    if let Some(after) = rest.strip_prefix("export") {
        if after.starts_with(' ') || after.starts_with('\t') {
            export = true;
            rest = after.trim_start_matches([' ', '\t']);
        }
    }

    let eq = rest.find('=')?;
    let key = rest[..eq].trim_end_matches([' ', '\t']);
    if !is_valid_key(key) {
        return None;
    }

    let value_part = rest[eq + 1..].trim_start_matches([' ', '\t']);
    let (value, comment) = parse_value(value_part, format)?;

    Some(ParsedLine {
        export,
        key: key.to_string(),
        value,
        comment,
        leading_ws,
    })
}

fn parse_value(s: &str, format: Format) -> Option<(String, Option<String>)> {
    if let Some(rest) = s.strip_prefix('"') {
        let (value, consumed) = scan_double(rest, format)?;
        let comment = parse_tail(&rest[consumed..], format)?;
        return Some((value, comment));
    }
    if let Some(rest) = s.strip_prefix('\'') {
        let (value, consumed) = scan_single(rest)?;
        let comment = parse_tail(&rest[consumed..], format)?;
        return Some((value, comment));
    }
    Some(split_unquoted(s, format))
}

/// 扫描双引号内部，返回解码值与此前消耗的字节数。
fn scan_double(s: &str, format: Format) -> Option<(String, usize)> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.char_indices().peekable();

    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, i + 1)),
            '\\' => match chars.next() {
                Some((_, 'n')) => out.push('\n'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, 't')) => out.push('\t'),
                Some((_, '\\')) => out.push('\\'),
                Some((_, '"')) => out.push('"'),
                Some((_, '$')) => out.push('$'),
                Some((_, other)) => {
                    out.push('\\');
                    out.push(other);
                }
                None => return None,
            },
            '$' if format == Format::Systemd => {
                if matches!(chars.peek(), Some((_, '$'))) {
                    chars.next();
                }
                out.push('$');
            }
            _ => out.push(c),
        }
    }

    None
}

/// 扫描单引号内部。兼容 shell 的 `'a'\''b'` 转义写法。
fn scan_single(s: &str) -> Option<(String, usize)> {
    let mut out = String::with_capacity(s.len());
    let mut idx = 0usize;

    while idx < s.len() {
        let c = s[idx..].chars().next()?;
        if c == '\'' {
            let rest = &s[idx + 1..];
            if let Some(after) = rest.strip_prefix("\\'") {
                if after.starts_with('\'') {
                    out.push('\'');
                    idx += 4;
                    continue;
                }
            }
            return Some((out, idx + 1));
        }
        out.push(c);
        idx += c.len_utf8();
    }

    None
}

/// 引号结束之后只允许空白，或（dotenv/shell）空白 + 行内注释。
fn parse_tail(tail: &str, format: Format) -> Option<Option<String>> {
    let tail = tail.trim_start_matches([' ', '\t']);
    if tail.is_empty() {
        return Some(None);
    }
    if format == Format::Systemd {
        return None;
    }
    if tail.starts_with('#') {
        return Some(Some(tail.to_string()));
    }
    None
}

fn split_unquoted(s: &str, format: Format) -> (String, Option<String>) {
    if format == Format::Systemd {
        let value = s.trim_end_matches([' ', '\t']);
        return (unescape_systemd_unquoted(value), None);
    }

    let mut cut = s.len();
    for (i, c) in s.char_indices() {
        if c == '#' {
            // 只有「空白之后的 #」才是行内注释；`KEY=#tag` 视为值本身。
            let preceded_by_ws = i > 0
                && s[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|p| p == ' ' || p == '\t');
            if preceded_by_ws {
                cut = i;
                break;
            }
        }
    }

    let value = s[..cut].trim_end_matches([' ', '\t']).to_string();
    let comment = if cut < s.len() {
        Some(s[cut..].to_string())
    } else {
        None
    };
    (value, comment)
}

fn unescape_systemd_unquoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' && chars.peek() == Some(&'$') {
            chars.next();
            out.push('$');
        } else {
            out.push(c);
        }
    }
    out
}

fn encode_assignment(
    key: &str,
    value: &str,
    format: Format,
    export: bool,
    comment: Option<&str>,
) -> String {
    let mut out = String::with_capacity(key.len() + value.len() + 16);
    if export {
        out.push_str("export ");
    }
    out.push_str(key);
    out.push('=');
    match format {
        Format::Dotenv => out.push_str(&encode_dotenv_value(value)),
        Format::Systemd => out.push_str(&encode_systemd_value(value)),
        Format::Shell => out.push_str(&encode_shell_value(value)),
    }
    if format != Format::Systemd {
        if let Some(comment) = comment {
            if !comment.is_empty() {
                out.push(' ');
                out.push_str(comment);
            }
        }
    }
    out
}

fn is_safe_unquoted(value: &str) -> bool {
    !value.is_empty()
        && value.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '_' | '-' | '.' | '/' | ':' | '@' | '%' | '+' | ',' | '=')
        })
}

fn encode_dotenv_value(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    if is_safe_unquoted(value) {
        return value.to_string();
    }
    // 单引号在 dotenv 与 docker compose 中都是「字面量」，最适合含 `$` 的值。
    if value.contains('$')
        && !value.contains('\'')
        && !value.contains('\n')
        && !value.contains('\r')
    {
        return format!("'{}'", value);
    }

    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '$' => out.push_str("\\$"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn encode_systemd_value(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    if is_safe_unquoted(value) {
        return value.to_string();
    }

    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '$' => out.push_str("$$"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn encode_shell_value(value: &str) -> String {
    if value.is_empty() {
        return "''".to_string();
    }
    if is_safe_unquoted(value) {
        return value.to_string();
    }

    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for c in value.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_preserves_bytes() {
        let cases = [
            "",
            "\n",
            "A=1\n",
            "# comment\n\nA=1\nB=\"x y\"  # tail\n",
            "export A=1\n",
            "A=1\r\nB=2\r\n",
            "A=1\r\nB=2\nC=3\r\n",
            "  A = 1  \n",
            "MALFORMED LINE\nA=1",
            "A='x y'\n",
            "A=\"a\\nb\"\n",
        ];
        for input in cases {
            assert_eq!(
                EnvFile::parse(input).render(),
                input,
                "round-trip failed for {input:?}"
            );
        }
    }

    #[test]
    fn parses_quoted_and_unquoted() {
        let file = EnvFile::parse("A=1\nB='x y'\nC=\"a\\nb\"\nD=1 # note\nE=\n");
        assert_eq!(file.get("A"), Some("1"));
        assert_eq!(file.get("B"), Some("x y"));
        assert_eq!(file.get("C"), Some("a\nb"));
        assert_eq!(file.get("D"), Some("1"));
        assert_eq!(file.get("E"), Some(""));
        assert_eq!(file.get("missing"), None);
    }

    #[test]
    fn hash_is_literal_unless_preceded_by_whitespace() {
        let file = EnvFile::parse("URL=https://x/#frag\nHASH=a#b\nCOMMENT=1 # gone\n");
        assert_eq!(file.get("URL"), Some("https://x/#frag"));
        assert_eq!(file.get("HASH"), Some("a#b"));
        assert_eq!(file.get("COMMENT"), Some("1"));
    }

    #[test]
    fn leading_hash_is_part_of_value() {
        let file = EnvFile::parse("TAG=#rust\n");
        assert_eq!(file.get("TAG"), Some("#rust"));
        assert_eq!(file.render(), "TAG=#rust\n");
    }

    #[test]
    fn comments_and_malformed_lines_are_preserved() {
        let input = "# top\nBROKEN\nnot an assignment\n\nA=1\n";
        let file = EnvFile::parse(input);
        assert_eq!(file.render(), input);
        assert_eq!(file.keys(), vec!["A"]);
    }

    #[test]
    fn export_prefix_is_preserved() {
        let mut file = EnvFile::parse("export A=1\n");
        let outcome = file.set("A", "2").unwrap();
        assert!(outcome.changed);
        assert_eq!(file.render(), "export A=2\n");
    }

    #[test]
    fn leading_whitespace_is_preserved() {
        let mut file = EnvFile::parse("  A=1\n");
        file.set("A", "2").unwrap();
        assert_eq!(file.render(), "  A=2\n");
    }

    #[test]
    fn inline_comment_is_preserved() {
        let mut file = EnvFile::parse("A=\"x\"  # note\n");
        file.set("A", "y").unwrap();
        assert_eq!(file.render(), "A=y # note\n");
    }

    #[test]
    fn set_appends_new_key() {
        let mut file = EnvFile::parse("A=1\n");
        let outcome = file.set("B", "2").unwrap();
        assert!(outcome.changed);
        assert_eq!(file.render(), "A=1\nB=2\n");
    }

    #[test]
    fn set_appends_without_trailing_newline() {
        let mut file = EnvFile::parse("A=1");
        file.set("B", "2").unwrap();
        assert_eq!(file.render(), "A=1\nB=2\n");
    }

    #[test]
    fn set_on_empty_file() {
        let mut file = EnvFile::parse("");
        file.set("A", "1").unwrap();
        assert_eq!(file.render(), "A=1\n");
    }

    #[test]
    fn set_updates_last_occurrence_and_dedupes() {
        let mut file = EnvFile::parse("A=1\nB=2\nA=3\n");
        let outcome = file.set("A", "9").unwrap();
        assert!(outcome.changed);
        assert_eq!(outcome.deduplicated, 1);
        assert_eq!(file.render(), "B=2\nA=9\n");
        assert_eq!(file.get("A"), Some("9"));
    }

    #[test]
    fn set_noop_keeps_raw_line() {
        let mut file = EnvFile::parse("A = \"x\"\n");
        let outcome = file.set("A", "x").unwrap();
        assert!(!outcome.changed);
        assert_eq!(outcome.deduplicated, 0);
        assert_eq!(file.render(), "A = \"x\"\n");
    }

    #[test]
    fn unset_removes_all_occurrences() {
        let mut file = EnvFile::parse("A=1\nA=2\nB=3\n");
        assert_eq!(file.unset("A"), 2);
        assert_eq!(file.render(), "B=3\n");
        assert_eq!(file.unset("A"), 0);
    }

    #[test]
    fn encodes_tricky_values() {
        let mut file = EnvFile::parse("");
        file.set("A", "a b").unwrap();
        file.set("B", "x#y").unwrap();
        file.set("C", "line1\nline2").unwrap();
        file.set("D", "$HOME").unwrap();
        file.set("E", "it's").unwrap();
        assert_eq!(
            file.render(),
            "A=\"a b\"\nB=\"x#y\"\nC=\"line1\\nline2\"\nD='$HOME'\nE=\"it's\"\n"
        );
    }

    #[test]
    fn encoded_values_roundtrip() {
        let values = [
            "a b",
            "x#y",
            "line1\nline2",
            "$HOME",
            "it's",
            "back\\slash",
            "\"quoted\"",
            "  padded  ",
            "a=b",
            "",
            "trailing ",
        ];
        for value in values {
            let mut file = EnvFile::parse("");
            file.set("K", value).unwrap();
            let rendered = file.render();
            let reparsed = EnvFile::parse(&rendered);
            assert_eq!(
                reparsed.get("K"),
                Some(value),
                "value {value:?} rendered as {rendered:?}"
            );
        }
    }

    #[test]
    fn preserves_crlf() {
        let mut file = EnvFile::parse("A=1\r\nB=2\r\n");
        file.set("A", "9").unwrap();
        assert_eq!(file.render(), "A=9\r\nB=2\r\n");
    }

    #[test]
    fn systemd_dollar_is_doubled_and_restored() {
        let mut file = EnvFile::parse_with("", Format::Systemd);
        file.set("K", "$HOME").unwrap();
        assert_eq!(file.render(), "K=\"$$HOME\"\n");

        let reparsed = EnvFile::parse_with(&file.render(), Format::Systemd);
        assert_eq!(reparsed.get("K"), Some("$HOME"));
    }

    #[test]
    fn systemd_does_not_treat_hash_as_comment() {
        let file = EnvFile::parse_with("K=a#b\n", Format::Systemd);
        assert_eq!(file.get("K"), Some("a#b"));
        assert_eq!(file.render(), "K=a#b\n");
    }

    #[test]
    fn shell_single_quote_escaping_roundtrips() {
        let mut file = EnvFile::parse_with("", Format::Shell);
        file.set("K", "it's").unwrap();
        assert_eq!(file.render(), "K='it'\\''s'\n");

        let reparsed = EnvFile::parse_with(&file.render(), Format::Shell);
        assert_eq!(reparsed.get("K"), Some("it's"));
    }

    #[test]
    fn shell_keeps_dollar_literal() {
        let mut file = EnvFile::parse_with("", Format::Shell);
        file.set("K", "$HOME and `id`").unwrap();
        let rendered = file.render();
        assert_eq!(rendered, "K='$HOME and `id`'\n");
        assert_eq!(
            EnvFile::parse_with(&rendered, Format::Shell).get("K"),
            Some("$HOME and `id`")
        );
    }

    #[test]
    fn rejects_invalid_keys_and_nul_values() {
        let mut file = EnvFile::parse("");
        for bad in ["1BAD", "BAD KEY", "A-B", "", "A.B"] {
            assert!(
                matches!(file.set(bad, "x"), Err(EnvError::InvalidKey(_))),
                "key {bad:?} should be rejected"
            );
        }
        assert_eq!(file.set("A", "x\0y"), Err(EnvError::NulByte));
    }

    #[test]
    fn keys_are_unique_in_first_appearance_order() {
        let file = EnvFile::parse("B=1\nA=2\nB=3\n");
        assert_eq!(file.keys(), vec!["B", "A"]);
    }

    #[test]
    fn value_hash_is_sha256_prefix() {
        let file = EnvFile::parse("A=1\n");
        assert_eq!(file.value_hash8("A").as_deref(), Some("6b86b273"));
        assert_eq!(file.value_hash8("missing"), None);
    }

    #[test]
    fn trailing_newline_is_optional_and_preserved() {
        assert_eq!(EnvFile::parse("A=1").render(), "A=1");
        assert_eq!(EnvFile::parse("A=1\n").render(), "A=1\n");
        assert_eq!(EnvFile::parse("A=1\r\n").render(), "A=1\r\n");
    }
}
