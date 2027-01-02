//! Minimal strict flat JSON object parser and JSON string emitter (zero dependencies).

use crate::CoordError;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Flat JSON scalar value accepted in coordinator RPC messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonVal {
    /// JSON `null`.
    Null,
    /// JSON boolean (`true` or `false`).
    Bool(bool),
    /// Signed 64-bit integer.
    Int(i64),
    /// Decoded UTF-8 string.
    Str(String),
}

/// Escape a string according to RFC 8259 and wrap it in double quotes.
#[must_use]
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < '\x20' => {
                let code = u32::from(c);
                let _ = write!(out, "\\u{code:04x}");
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Format a slice of string references as a JSON string array.
#[must_use]
pub fn json_str_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&json_str(item));
    }
    out.push(']');
    out
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos = self.pos.saturating_add(1);
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, CoordError> {
        if self.next_byte() != Some(b'"') {
            return Err(CoordError::new("EINVAL", "expected JSON string"));
        }
        let mut out = String::new();
        while let Some(b) = self.next_byte() {
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = self
                    .next_byte()
                    .ok_or_else(|| CoordError::new("EINVAL", "unterminated JSON escape"))?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                            CoordError::new("EINVAL", "unsupported UTF-16 surrogate escape")
                        })?;
                        out.push(ch);
                    }
                    _ => return Err(CoordError::new("EINVAL", "invalid JSON escape sequence")),
                }
            } else if b < 0x20 {
                return Err(CoordError::new("EINVAL", "unescaped control char in JSON string"));
            } else if b < 0x80 {
                out.push(char::from(b));
            } else {
                // F-7: O(1) bounded UTF-8 sequence decode (never scan the remainder of input).
                let seq_len = match b {
                    0xc2..=0xdf => 2usize,
                    0xe0..=0xef => 3usize,
                    0xf0..=0xf4 => 4usize,
                    _ => return Err(CoordError::new("EINVAL", "invalid UTF-8 lead byte in JSON string")),
                };
                let start = self.pos.saturating_sub(1);
                let end = start.saturating_add(seq_len);
                let seq = self
                    .bytes
                    .get(start..end)
                    .ok_or_else(|| CoordError::new("EINVAL", "truncated UTF-8 in JSON string"))?;
                let s = core::str::from_utf8(seq)
                    .map_err(|_| CoordError::new("EINVAL", "invalid UTF-8 in JSON string"))?;
                let ch = s
                    .chars()
                    .next()
                    .ok_or_else(|| CoordError::new("EINVAL", "truncated UTF-8"))?;
                out.push(ch);
                self.pos = end;
            }
        }
        Err(CoordError::new("EINVAL", "unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, CoordError> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self
                .next_byte()
                .ok_or_else(|| CoordError::new("EINVAL", "truncated \\uXXXX escape"))?;
            let nibble: u16 = match b {
                b'0'..=b'9' => u16::from(b.saturating_sub(b'0')),
                b'a'..=b'f' => u16::from(b.saturating_sub(b'a')).saturating_add(10),
                b'A'..=b'F' => u16::from(b.saturating_sub(b'A')).saturating_add(10),
                _ => return Err(CoordError::new("EINVAL", "invalid hex in \\uXXXX escape")),
            };
            val = val.wrapping_shl(4) | nibble;
        }
        Ok(val)
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), CoordError> {
        for &expected in lit {
            if self.next_byte() != Some(expected) {
                return Err(CoordError::new("EINVAL", "invalid JSON literal"));
            }
        }
        Ok(())
    }

    fn parse_int(&mut self) -> Result<i64, CoordError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos = self.pos.saturating_add(1);
        }
        let digit_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
        if self.pos == digit_start {
            return Err(CoordError::new("EINVAL", "invalid JSON integer"));
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(CoordError::new("EINVAL", "floating-point numbers are not supported"));
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| CoordError::new("EINVAL", "integer slice out of range"))?;
        let text = core::str::from_utf8(slice)
            .map_err(|_| CoordError::new("EINVAL", "invalid UTF-8 in integer"))?;
        text.parse::<i64>()
            .map_err(|_| CoordError::new("EINVAL", "JSON integer out of i64 range"))
    }

    fn parse_value(&mut self) -> Result<JsonVal, CoordError> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => Ok(JsonVal::Str(self.parse_string()?)),
            Some(b't') => {
                self.expect_lit(b"true")?;
                Ok(JsonVal::Bool(true))
            }
            Some(b'f') => {
                self.expect_lit(b"false")?;
                Ok(JsonVal::Bool(false))
            }
            Some(b'n') => {
                self.expect_lit(b"null")?;
                Ok(JsonVal::Null)
            }
            Some(b'-' | b'0'..=b'9') => Ok(JsonVal::Int(self.parse_int()?)),
            _ => Err(CoordError::new(
                "EINVAL",
                "expected flat JSON scalar (string, integer, bool, or null)",
            )),
        }
    }
}

/// Parse a strict flat JSON object (`{"key": scalar, ...}`) with no nested containers.
///
/// # Errors
/// Returns `CoordError("EINVAL", ...)` if input is not a valid flat JSON object.
pub fn parse_flat_object(input: &str) -> Result<BTreeMap<String, JsonVal>, CoordError> {
    let mut p = Parser::new(input);
    p.skip_ws();
    if p.next_byte() != Some(b'{') {
        return Err(CoordError::new("EINVAL", "request must be a JSON object"));
    }
    let mut map = BTreeMap::new();
    p.skip_ws();
    if p.peek() == Some(b'}') {
        p.pos = p.pos.saturating_add(1);
        p.skip_ws();
        if p.peek().is_some() {
            return Err(CoordError::new("EINVAL", "trailing tokens after JSON object"));
        }
        return Ok(map);
    }
    loop {
        p.skip_ws();
        let key = p.parse_string()?;
        p.skip_ws();
        if p.next_byte() != Some(b':') {
            return Err(CoordError::new("EINVAL", "expected ':' after JSON key"));
        }
        let val = p.parse_value()?;
        map.insert(key, val);
        p.skip_ws();
        match p.next_byte() {
            Some(b',') => {}
            Some(b'}') => break,
            _ => return Err(CoordError::new("EINVAL", "expected ',' or '}' in JSON object")),
        }
    }
    p.skip_ws();
    if p.peek().is_some() {
        return Err(CoordError::new("EINVAL", "trailing tokens after JSON object"));
    }
    Ok(map)
}
