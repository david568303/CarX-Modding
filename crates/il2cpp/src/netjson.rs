//! The two `System.Text.Json` behaviours the managed bootstrap relies on:
//!
//! * [`write_indented`]: `JsonSerializer.Serialize(value, new JsonSerializerOptions
//!   { WriteIndented = true })`. Two-space indentation, `": "` after property
//!   names, `[]`/`{}` for empty containers, and `Environment.NewLine` (CRLF on
//!   Windows) between lines. Strings use the default `JavaScriptEncoder`.
//! * [`parse`]: the `Utf8JsonReader` grammar the deserializer accepts with
//!   default options (no comments, no trailing commas, maximum depth 64,
//!   whitespace limited to space, tab, CR and LF, RFC 8259 numbers and escapes).
//!
//! Pure functions, no `unsafe`, standard library only.

/// The newline `Utf8JsonWriter` uses when indenting: `Environment.NewLine`.
pub const NEWLINE: &str = if cfg!(windows) { "\r\n" } else { "\n" };

/// A JSON value. Objects keep their property order (anonymous types are
/// serialized in declaration order, dictionaries in insertion order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    /// An integral number (every number the bootstrap writes is an `int` or `long`).
    Int(i64),
    /// A number as written in the source text (reader only).
    Number(String),
    Str(String),
    /// A string whose escapes form invalid UTF-16 (a lone surrogate). The
    /// reader skips it; reading it as a `string` fails.
    InvalidStr,
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    /// Builds an object from `(&str, Value)` pairs.
    pub fn obj(fields: Vec<(&str, Value)>) -> Value {
        Value::Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    /// A string value.
    pub fn str(text: &str) -> Value {
        Value::Str(text.to_string())
    }
}

/// A string literal as the default `JavaScriptEncoder` writes it: `\b \t \n
/// \f \r \\` use short escapes; other control characters, `"`, `&`, `'`, `+`,
/// `<`, `>`, `` ` ``, DEL and every non-ASCII UTF-16 unit become `\uXXXX`
/// with uppercase hex.
pub fn string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7E || "\"&'+<>`".contains(c) => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04X}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn indent(depth: usize, out: &mut String) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn write(value: &Value, depth: usize, newline: &str, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(n) => out.push_str(&n.to_string()),
        Value::Number(n) => out.push_str(n),
        Value::Str(s) => out.push_str(&string_literal(s)),
        Value::InvalidStr => out.push_str("\"\\uFFFD\""),
        Value::Arr(items) if items.is_empty() => out.push_str("[]"),
        Value::Arr(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(newline);
                indent(depth + 1, out);
                write(item, depth + 1, newline, out);
            }
            out.push_str(newline);
            indent(depth, out);
            out.push(']');
        }
        Value::Obj(fields) if fields.is_empty() => out.push_str("{}"),
        Value::Obj(fields) => {
            out.push('{');
            for (i, (key, item)) in fields.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(newline);
                indent(depth + 1, out);
                out.push_str(&string_literal(key));
                out.push_str(": ");
                write(item, depth + 1, newline, out);
            }
            out.push_str(newline);
            indent(depth, out);
            out.push('}');
        }
    }
}

/// `JsonSerializer.Serialize(value, WriteIndented = true)` with the given
/// newline. No trailing newline.
pub fn write_indented_with(value: &Value, newline: &str) -> String {
    let mut out = String::new();
    write(value, 0, newline, &mut out);
    out
}

/// `JsonSerializer.Serialize(value, WriteIndented = true)` on this platform
/// ([`NEWLINE`]). No trailing newline.
pub fn write_indented(value: &Value) -> String {
    write_indented_with(value, NEWLINE)
}

/// Maximum nesting depth of `JsonReaderOptions` by default.
const MAX_DEPTH: usize = 64;

/// Parses `text` with the default `Utf8JsonReader` rules. `None` is a
/// `JsonException`. A UTF-8 byte order mark is not skipped (the deserializer
/// receives a string, which has none after `File.ReadAllText`).
pub fn parse(text: &str) -> Option<Value> {
    let mut r = Reader { b: text.as_bytes(), i: 0 };
    r.ws();
    let v = r.value(0)?;
    r.ws();
    (r.i == r.b.len()).then_some(v)
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl Reader<'_> {
    fn ws(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.i += 1;
        }
    }

    fn literal(&mut self, word: &[u8], v: Value) -> Option<Value> {
        if self.b[self.i..].starts_with(word) {
            self.i += word.len();
            Some(v)
        } else {
            None
        }
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        match *self.b.get(self.i)? {
            b'{' => self.object(depth + 1),
            b'[' => self.array(depth + 1),
            b'"' => self.string().map(|s| s.map_or(Value::InvalidStr, Value::Str)),
            b't' => self.literal(b"true", Value::Bool(true)),
            b'f' => self.literal(b"false", Value::Bool(false)),
            b'n' => self.literal(b"null", Value::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn object(&mut self, depth: usize) -> Option<Value> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.i += 1;
        let mut fields = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Some(Value::Obj(fields));
        }
        loop {
            self.ws();
            if self.b.get(self.i) != Some(&b'"') {
                return None;
            }
            let key = self.string()?.unwrap_or_else(|| "\u{FFFD}".to_string());
            self.ws();
            if self.b.get(self.i) != Some(&b':') {
                return None;
            }
            self.i += 1;
            self.ws();
            let v = self.value(depth)?;
            fields.push((key, v));
            self.ws();
            match *self.b.get(self.i)? {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Some(Value::Obj(fields));
                }
                _ => return None,
            }
        }
    }

    fn array(&mut self, depth: usize) -> Option<Value> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b']') {
            self.i += 1;
            return Some(Value::Arr(items));
        }
        loop {
            self.ws();
            items.push(self.value(depth)?);
            self.ws();
            match *self.b.get(self.i)? {
                b',' => self.i += 1,
                b']' => {
                    self.i += 1;
                    return Some(Value::Arr(items));
                }
                _ => return None,
            }
        }
    }

    fn hex4(&mut self) -> Option<u16> {
        let h = self.b.get(self.i..self.i + 4)?;
        let mut v = 0u16;
        for &c in h {
            v = v * 16 + (c as char).to_digit(16)? as u16;
        }
        self.i += 4;
        Some(v)
    }

    /// `Some(None)` for a well-formed literal that unescapes to invalid UTF-16.
    fn string(&mut self) -> Option<Option<String>> {
        self.i += 1;
        let mut units: Vec<u16> = Vec::new();
        loop {
            let c = *self.b.get(self.i)?;
            match c {
                b'"' => {
                    self.i += 1;
                    return Some(String::from_utf16(&units).ok());
                }
                b'\\' => {
                    self.i += 1;
                    let e = *self.b.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'"' => units.push(0x22),
                        b'\\' => units.push(0x5C),
                        b'/' => units.push(0x2F),
                        b'b' => units.push(0x08),
                        b'f' => units.push(0x0C),
                        b'n' => units.push(0x0A),
                        b'r' => units.push(0x0D),
                        b't' => units.push(0x09),
                        b'u' => units.push(self.hex4()?),
                        _ => return None,
                    }
                }
                c if c < 0x20 => return None,
                _ => {
                    // Copy one UTF-8 scalar (the input is a valid `str`).
                    let len = match c {
                        0x00..=0x7F => 1,
                        0xC0..=0xDF => 2,
                        0xE0..=0xEF => 3,
                        _ => 4,
                    };
                    let s = std::str::from_utf8(&self.b[self.i..self.i + len]).ok()?;
                    let mut buf = [0u16; 2];
                    for ch in s.chars() {
                        units.extend_from_slice(ch.encode_utf16(&mut buf));
                    }
                    self.i += len;
                }
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
            self.i += 1;
        }
        self.i - start
    }

    fn number(&mut self) -> Option<Value> {
        let start = self.i;
        if self.b[self.i] == b'-' {
            self.i += 1;
        }
        match self.b.get(self.i)? {
            b'0' => self.i += 1,
            b'1'..=b'9' => {
                self.digits();
            }
            _ => return None,
        }
        if self.b.get(self.i) == Some(&b'.') {
            self.i += 1;
            if self.digits() == 0 {
                return None;
            }
        }
        if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                return None;
            }
        }
        // A number must be followed by a delimiter.
        if let Some(c) = self.b.get(self.i)
            && !matches!(c, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
        {
            return None;
        }
        Some(Value::Number(String::from_utf8_lossy(&self.b[start..self.i]).into_owned()))
    }
}

/// `Utf8JsonReader.TryGetInt32` on a number token: the text must be an
/// integer (no fraction or exponent) within `int` range.
pub fn number_as_i32(text: &str) -> Option<i32> {
    if text.contains(['.', 'e', 'E']) {
        return None;
    }
    text.parse::<i32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indented_layout() {
        let v = Value::obj(vec![
            ("a", Value::Int(1)),
            ("b", Value::Arr(vec![Value::str("x"), Value::obj(vec![("c", Value::Int(-2))])])),
            ("e", Value::Arr(vec![])),
            ("f", Value::obj(vec![])),
        ]);
        assert_eq!(
            write_indented_with(&v, "\r\n"),
            "{\r\n  \"a\": 1,\r\n  \"b\": [\r\n    \"x\",\r\n    {\r\n      \"c\": -2\r\n    }\r\n  ],\r\n  \"e\": [],\r\n  \"f\": {}\r\n}"
        );
    }

    #[test]
    fn escapes_like_default_encoder() {
        assert_eq!(string_literal("a\"b\\c\n<+>&'`\u{7f}\u{e9}/"), r#""a\u0022b\\c\n\u003C\u002B\u003E\u0026\u0027\u0060\u007F\u00E9/""#);
        assert_eq!(string_literal("\u{1F600}"), r#""\uD83D\uDE00""#);
    }

    #[test]
    fn reader_grammar() {
        assert!(parse(" {\"a\" : [1, -0, 2.5e+3, true, false, null, \"\\u0041\\/\"]}\r\n").is_some());
        for bad in [
            "", "{", "{,}", "{\"a\":1,}", "[1,]", "01", "1.", "-", "+1", "1e", "{'a':1}", "/*c*/{}", "{} x",
            "\"\\x\"", "\"\u{1}\"", "\u{feff}{}", "tru", "{\"a\" 1}", "1x",
        ] {
            assert!(parse(bad).is_none(), "{bad:?}");
        }
        assert_eq!(parse("\"\\uD83D\\uDE00\""), Some(Value::Str("\u{1F600}".into())));
        assert_eq!(parse("\"\\uD800\""), Some(Value::InvalidStr));
        let deep = "[".repeat(64) + &"]".repeat(64);
        assert!(parse(&deep).is_some());
        let deeper = "[".repeat(65) + &"]".repeat(65);
        assert!(parse(&deeper).is_none());
        assert_eq!(number_as_i32("3"), Some(3));
        assert_eq!(number_as_i32("-0"), Some(0));
        assert_eq!(number_as_i32("3.0"), None);
        assert_eq!(number_as_i32("2147483648"), None);
    }
}
