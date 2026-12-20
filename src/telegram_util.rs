// Pure helpers for Telegram Bot API request/response handling.
// No external dependencies (core only) so this file is host-testable:
//   rustc --test --edition 2021 src/telegram_util.rs -o /tmp/tutil && /tmp/tutil
// Also included by build.rs (via include!) for build-time size validation.

/// Minimal fixed-capacity UTF-8 string buffer (no_std, no heapless dependency).
pub struct Buf<const N: usize> {
    data: [u8; N],
    len: usize,
}

impl<const N: usize> Buf<N> {
    pub const fn new() -> Self {
        Self {
            data: [0; N],
            len: 0,
        }
    }

    pub fn push_str(&mut self, s: &str) -> Result<(), ()> {
        if self.len + s.len() > N {
            return Err(());
        }
        self.data[self.len..self.len + s.len()].copy_from_slice(s.as_bytes());
        self.len += s.len();
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        // Only ever filled via push_str with valid UTF-8.
        core::str::from_utf8(&self.data[..self.len]).unwrap_or("")
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

/// Escape a string for embedding inside a JSON string value.
/// Returns Err(()) if the escaped output would exceed the buffer capacity.
pub fn json_escape_into<const N: usize>(out: &mut Buf<N>, s: &str) -> Result<(), ()> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\"")?,
            '\\' => out.push_str("\\\\")?,
            '\n' => out.push_str("\\n")?,
            '\r' => out.push_str("\\r")?,
            '\t' => out.push_str("\\t")?,
            c if (c as u32) < 0x20 => {
                let v = c as u32;
                let seq = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(v >> 4) as usize & 0xf],
                    HEX[v as usize & 0xf],
                ];
                out.push_str(core::str::from_utf8(&seq).map_err(|_| ())?)?;
            }
            c => {
                let mut buf = [0u8; 4];
                out.push_str(c.encode_utf8(&mut buf))?;
            }
        }
    }
    Ok(())
}

/// Exact byte length of `s` after JSON string escaping (must match
/// json_escape_into). Used by build.rs (via include!) to validate config
/// sizes; not called by the firmware itself.
#[allow(dead_code)]
pub fn json_escaped_len(s: &str) -> usize {
    s.chars()
        .map(|c| match c {
            '"' | '\\' | '\n' | '\r' | '\t' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        })
        .sum()
}

// ---------------------------------------------------------------------------
// Bounded JSON parser (M4 round 2): validates the ENTIRE input — matching
// delimiters, separators, complete values, valid string escapes and number
// grammar — instead of tracking depth alone. The previous scanner accepted
// malformed inputs such as `{"ok":true,}`, `{"ok":true]` and
// `{"ok":true,"result":}`.
// ---------------------------------------------------------------------------

/// Nesting depth cap so hostile input cannot exhaust the stack.
const MAX_DEPTH: usize = 32;

#[derive(PartialEq, Eq, Debug, Clone, Copy)]
enum JsonValue {
    Null,
    Bool(bool),
    Number,
    String,
    Array,
    Object,
}

struct JsonParser<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, i: 0, depth: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.i += 1;
        }
    }

    fn expect(&mut self, c: u8) -> Option<()> {
        if self.peek() == Some(c) {
            self.i += 1;
            Some(())
        } else {
            None
        }
    }

    fn literal(&mut self, s: &str) -> Option<()> {
        if self.b[self.i..].starts_with(s.as_bytes()) {
            self.i += s.len();
            Some(())
        } else {
            None
        }
    }

    fn parse_string(&mut self) -> Option<()> {
        self.expect(b'"')?;
        while let Some(c) = self.peek() {
            match c {
                b'"' => {
                    self.i += 1;
                    return Some(());
                }
                b'\\' => {
                    self.i += 1;
                    let e = self.peek()?;
                    self.i += 1;
                    match e {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            for _ in 0..4 {
                                match self.peek()? {
                                    h if h.is_ascii_hexdigit() => self.i += 1,
                                    _ => return None,
                                }
                            }
                        }
                        _ => return None,
                    }
                }
                // Raw control characters are invalid inside JSON strings.
                0x00..=0x1f => return None,
                _ => self.i += 1,
            }
        }
        None // unterminated string
    }

    fn parse_number(&mut self) -> Option<()> {
        // -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek()? {
            b'0' => self.i += 1,
            b'1'..=b'9' => {
                self.i += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        Some(())
    }

    fn parse_value(&mut self) -> Option<JsonValue> {
        self.ws();
        match self.peek()? {
            b'{' => {
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    return None;
                }
                let mut unused = None;
                let r = self.parse_object(&mut unused, false);
                self.depth -= 1;
                r.map(|_| JsonValue::Object)
            }
            b'[' => {
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    return None;
                }
                let r = self.parse_array();
                self.depth -= 1;
                r.map(|_| JsonValue::Array)
            }
            b'"' => {
                self.parse_string()?;
                Some(JsonValue::String)
            }
            b't' => {
                self.literal("true")?;
                Some(JsonValue::Bool(true))
            }
            b'f' => {
                self.literal("false")?;
                Some(JsonValue::Bool(false))
            }
            b'n' => {
                self.literal("null")?;
                Some(JsonValue::Null)
            }
            b'-' | b'0'..=b'9' => {
                self.parse_number()?;
                Some(JsonValue::Number)
            }
            _ => None,
        }
    }

    /// Parse `{ ... }`. When `is_root`, record the last top-level "ok" value
    /// in `root_ok` (duplicate keys: last wins, like serde_json); `None`
    /// means the key was not seen.
    fn parse_object(&mut self, root_ok: &mut Option<JsonValue>, is_root: bool) -> Option<()> {
        self.expect(b'{')?;
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Some(());
        }
        loop {
            self.ws();
            let key_start = self.i;
            self.parse_string()?;
            let key = &self.b[key_start..self.i]; // includes the quotes
            self.ws();
            self.expect(b':')?;
            let value = self.parse_value()?;
            if is_root && key == b"\"ok\"" {
                *root_ok = Some(value);
            }
            self.ws();
            match self.peek()? {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    fn parse_array(&mut self) -> Option<()> {
        self.expect(b'[')?;
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Some(());
        }
        loop {
            self.parse_value()?;
            self.ws();
            match self.peek()? {
                b',' => self.i += 1,
                b']' => {
                    self.i += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }
}

/// Tri-state classification of a Telegram Bot API JSON response (M7 round 3):
/// distinguishes an explicit Telegram rejection (`ok:false`) from malformed
/// or incomplete JSON, which the boolean `telegram_ok` cannot.
#[derive(PartialEq, Eq, Debug)]
pub enum TelegramReply {
    /// Valid JSON, root object, top-level `"ok"` is the boolean `true`.
    Accepted,
    /// Valid JSON, root object, top-level `"ok"` is the boolean `false`
    /// (explicit Telegram rejection, e.g. bad chat_id).
    Rejected,
    /// Unparseable JSON, non-object root, missing/non-boolean top-level
    /// `"ok"`, or trailing garbage — the reply cannot be trusted.
    Malformed,
}

/// Parse the root object and return the top-level `"ok"` value:
/// `None` = malformed input, `Some(None)` = no top-level `"ok"` key,
/// `Some(Some(v))` = top-level `"ok"` has value `v`.
fn parse_root_ok(body: &str) -> Option<Option<JsonValue>> {
    let mut p = JsonParser::new(body.as_bytes());
    p.ws();
    // The root value must be an object.
    if p.peek() != Some(b'{') {
        return None;
    }
    p.depth = 1;
    let mut root_ok: Option<JsonValue> = None;
    if p.parse_object(&mut root_ok, true).is_none() {
        return None;
    }
    p.ws();
    // Only whitespace may follow the root value.
    if p.i != p.b.len() {
        return None;
    }
    Some(root_ok)
}

/// Classify a Telegram Bot API JSON response (M7 round 3).
pub fn telegram_reply(body: &str) -> TelegramReply {
    match parse_root_ok(body) {
        Some(Some(JsonValue::Bool(true))) => TelegramReply::Accepted,
        Some(Some(JsonValue::Bool(false))) => TelegramReply::Rejected,
        _ => TelegramReply::Malformed,
    }
}

/// Check the top-level `"ok"` field of a Telegram Bot API JSON response.
/// Returns true only when the ENTIRE input is valid JSON, the root value is
/// an object, and its top-level `"ok"` is the boolean `true`. Nested `"ok"`
/// fields, `"ok": false`, non-boolean values, malformed JSON (trailing
/// commas, mismatched delimiters, missing values, bad escapes), depth bombs
/// and trailing garbage all return false. HTTP status must be checked
/// separately by the caller. Equivalent to
/// `telegram_reply(body) == TelegramReply::Accepted`.
///
/// Not called by the firmware (which uses the tri-state `telegram_reply`);
/// exercised by the host test suite, hence the allow.
#[allow(dead_code)]
pub fn telegram_ok(body: &str) -> bool {
    matches!(telegram_reply(body), TelegramReply::Accepted)
}

// ---------------------------------------------------------------------------
// M7 round 4: honest body-read failure classification.
//
// reqwless 0.14 collapses several distinct body-read failures into the same
// public error values (verified against the cached 0.14.0 sources,
// src/response/chunked.rs + src/response/mod.rs):
//
// - EOF in the chunk-size line  -> Error::Network(ErrorKind::ConnectionAborted)
// - EOF in the chunk-ending CRLF -> Error::ConnectionAborted
// - EOF mid-chunk-DATA          -> the raw read returns Ok(0), read_to_end
//                                  stops, is_done() is false, and the catch-all
//                                  arm returns Error::BufferTooSmall
// - buffer genuinely full with more data pending (any framing) ->
//                                  Error::BufferTooSmall
//
// So for CHUNKED bodies, BufferTooSmall is genuinely ambiguous between
// "capacity exhausted" and "peer truncated mid-chunk": the public API cannot
// distinguish them. We classify that combination honestly as
// CapacityOrIncomplete instead of guessing. For the other framings the
// library's behavior makes BufferTooSmall unambiguous:
//
// - FixedLength: the caller slices the buffer to the pre-checked content
//   length, so capacity exhaustion is impossible by construction and
//   BufferTooSmall can only mean premature EOF -> Incomplete.
// - CloseDelimited (ToEnd): the library probes one byte beyond the buffer
//   cap; BufferTooSmall only fires when more data is actually pending, so
//   it unambiguously means capacity exhaustion -> Capacity.
// ---------------------------------------------------------------------------

/// HTTP response body framing, determined from reqwless's public
/// `response::BodyReader` enum before reading.
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub enum Framing {
    FixedLength,
    Chunked,
    CloseDelimited,
}

/// The reqwless error categories that can surface from a body read,
/// collapsed to what the classification table needs.
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub enum BodyReadErrorKind {
    BufferTooSmall,
    /// Error::ConnectionAborted (EOF in the chunk-ending CRLF).
    ConnectionAborted,
    /// Error::Network(ErrorKind::ConnectionAborted) (EOF in the chunk-size
    /// line).
    NetworkConnectionAborted,
    Codec,
    Network,
    Other,
}

/// Honest classification of a body-read failure.
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub enum BodyReadFailure {
    Capacity,
    Incomplete,
    Malformed,
    Transport,
    /// Chunked + BufferTooSmall: the public API cannot distinguish genuine
    /// capacity exhaustion from a peer that truncated mid-chunk-data.
    CapacityOrIncomplete,
}

pub fn classify_body_read_failure(framing: Framing, kind: BodyReadErrorKind) -> BodyReadFailure {
    match kind {
        BodyReadErrorKind::BufferTooSmall => match framing {
            Framing::FixedLength => BodyReadFailure::Incomplete,
            Framing::CloseDelimited => BodyReadFailure::Capacity,
            Framing::Chunked => BodyReadFailure::CapacityOrIncomplete,
        },
        BodyReadErrorKind::ConnectionAborted | BodyReadErrorKind::NetworkConnectionAborted => {
            BodyReadFailure::Incomplete
        }
        BodyReadErrorKind::Codec => BodyReadFailure::Malformed,
        BodyReadErrorKind::Network | BodyReadErrorKind::Other => BodyReadFailure::Transport,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_basic() {
        let mut b = Buf::<64>::new();
        json_escape_into(&mut b, "C++ & tea").unwrap();
        assert_eq!(b.as_str(), "C++ & tea"); // & and + need no JSON escaping
        let mut b = Buf::<64>::new();
        json_escape_into(&mut b, "a\"b\\c\nd").unwrap();
        assert_eq!(b.as_str(), "a\\\"b\\\\c\\nd");
        assert_eq!(json_escaped_len("a\"b\\c\nd"), b.as_str().len());
    }

    #[test]
    fn escape_control_and_capacity() {
        let mut b = Buf::<16>::new();
        json_escape_into(&mut b, "\u{1}\u{1f}").unwrap();
        assert_eq!(b.as_str(), "\\u0001\\u001f");
        assert_eq!(json_escaped_len("\u{1}\u{1f}"), 12);
        let mut small = Buf::<4>::new();
        assert!(json_escape_into(&mut small, "toolong").is_err());
    }

    #[test]
    fn ok_top_level_true() {
        assert!(telegram_ok("{\"ok\":true}"));
        assert!(telegram_ok("{\"ok\": true}"));
        assert!(telegram_ok("{ \"ok\" : true , \"result\": {} }"));
        assert!(telegram_ok(
            "{\"result\":{\"text\":\"say \\\"ok\\\":true\"},\"ok\":true}"
        ));
        // Leading/trailing whitespace is fine.
        assert!(telegram_ok("  { \"ok\" : true }  "));
        // Mixed nesting, numbers, null, unicode escapes.
        assert!(telegram_ok("{\"a\":[1,2,{\"b\":null}],\"ok\":true}"));
        assert!(telegram_ok("{\"ok\":true,\"n\":-1.5e+10}"));
        assert!(telegram_ok("{\"ok\":true,\"s\":\"\\u0041\"}"));
        assert!(telegram_ok("{\"ok\":true,\"r\":{\"message\":{}}}"));
    }

    #[test]
    fn ok_rejections() {
        assert!(!telegram_ok("{\"ok\":false}"));
        assert!(!telegram_ok("{\"ok\":false,\"nested\":{\"ok\":true}}"));
        assert!(!telegram_ok("{\"nested\":{\"ok\":true}}"));
        assert!(!telegram_ok("{\"ok\":truex}"));
        assert!(!telegram_ok("{\"ok\":1}"));
        assert!(!telegram_ok("not json"));
        assert!(!telegram_ok("{\"ok\":true")); // unterminated
        assert!(!telegram_ok("{\"ok\":true} garbage")); // trailing data
        assert!(!telegram_ok(""));
        assert!(!telegram_ok("[{\"ok\":true}]")); // ok inside array, not root object
    }

    #[test]
    fn ok_rejects_malformed_reviewer_cases() {
        // The five malformed inputs the round-2 review reproduced.
        assert!(!telegram_ok("{\"ok\":true,}")); // trailing comma
        assert!(!telegram_ok("{\"ok\":true]")); // mismatched delimiter
        assert!(!telegram_ok("{\"ok\":true,\"result\":}")); // missing value
        assert!(!telegram_ok("[\"ok\":true]")); // colon inside array / root not object
        assert!(!telegram_ok("{\"ok\":true bad}")); // missing comma
    }

    #[test]
    fn reply_tri_state_classification() {
        // M7 round 3: explicit rejection is distinguishable from malformed.
        assert_eq!(telegram_reply("{\"ok\":true}"), TelegramReply::Accepted);
        assert_eq!(
            telegram_reply("{\"ok\":false,\"error_code\":400,\"description\":\"Bad Request\"}"),
            TelegramReply::Rejected
        );
        // Malformed inputs (incl. the round-2 reviewer cases).
        assert_eq!(telegram_reply("{\"ok\":true,}"), TelegramReply::Malformed);
        assert_eq!(telegram_reply("{\"ok\":true]"), TelegramReply::Malformed);
        assert_eq!(telegram_reply("not json"), TelegramReply::Malformed);
        assert_eq!(telegram_reply("{\"ok\":true"), TelegramReply::Malformed);
        assert_eq!(telegram_reply(""), TelegramReply::Malformed);
        // Valid JSON but no usable top-level ok.
        assert_eq!(telegram_reply("{\"result\":{}}"), TelegramReply::Malformed);
        assert_eq!(telegram_reply("{\"ok\":1}"), TelegramReply::Malformed);
        assert_eq!(
            telegram_reply("{\"nested\":{\"ok\":true}}"),
            TelegramReply::Malformed
        );
        assert_eq!(telegram_reply("[{\"ok\":true}]"), TelegramReply::Malformed);
        // telegram_ok remains equivalent to Accepted.
        assert!(telegram_ok("{\"ok\":true}"));
        assert!(!telegram_ok("{\"ok\":false}"));
        assert!(!telegram_ok("{\"ok\":true,}"));
    }

    #[test]
    fn ok_rejects_structural_abuse() {
        // Trailing commas in nested structures.
        assert!(!telegram_ok("{\"ok\":true,\"a\":[1,]}"));
        assert!(!telegram_ok("{\"ok\":true,\"a\":{\"b\":1,}}"));
        // Invalid string escapes and raw control characters.
        assert!(!telegram_ok("{\"ok\":true,\"s\":\"bad\\u12\"}"));
        assert!(!telegram_ok("{\"ok\":true,\"s\":\"bad\\q\"}"));
        assert!(!telegram_ok("{\"ok\":true,\"s\":\"a\nb\"}"));
        // Invalid number grammar.
        assert!(!telegram_ok("{\"ok\":true,\"n\":01}"));
        assert!(!telegram_ok("{\"ok\":true,\"n\":1.}"));
        assert!(!telegram_ok("{\"ok\":true,\"n\":-}"));
        // Depth bomb beyond MAX_DEPTH.
        let mut deep = String::from("{\"ok\":true,\"a\":");
        for _ in 0..MAX_DEPTH + 2 {
            deep.push('[');
        }
        for _ in 0..MAX_DEPTH + 2 {
            deep.push(']');
        }
        deep.push('}');
        assert!(!telegram_ok(&deep));
        // Root value that is not an object.
        assert!(!telegram_ok("true"));
        assert!(!telegram_ok("\"ok\""));
        assert!(!telegram_ok("{\"ok\":true}{\"ok\":true}")); // two root values
    }

    #[test]
    fn m7_chunked_buffer_too_small_is_ambiguous() {
        // The reviewer's reproduced case: a chunked response truncated
        // mid-chunk-data surfaces as BufferTooSmall, exactly like a genuinely
        // full buffer. The public API cannot distinguish them, so the honest
        // classification is CapacityOrIncomplete — NOT Capacity.
        assert_eq!(
            classify_body_read_failure(Framing::Chunked, BodyReadErrorKind::BufferTooSmall),
            BodyReadFailure::CapacityOrIncomplete
        );
    }

    #[test]
    fn m7_fixed_length_buffer_too_small_is_incomplete() {
        // Buffer sliced to the pre-checked content length: capacity
        // exhaustion is impossible by construction, so BufferTooSmall means
        // the peer closed early.
        assert_eq!(
            classify_body_read_failure(Framing::FixedLength, BodyReadErrorKind::BufferTooSmall),
            BodyReadFailure::Incomplete
        );
    }

    #[test]
    fn m7_close_delimited_buffer_too_small_is_capacity() {
        // The library probes one byte beyond the cap; BufferTooSmall only
        // fires when more data is actually pending.
        assert_eq!(
            classify_body_read_failure(Framing::CloseDelimited, BodyReadErrorKind::BufferTooSmall),
            BodyReadFailure::Capacity
        );
    }

    #[test]
    fn m7_connection_aborted_is_incomplete() {
        for framing in [
            Framing::FixedLength,
            Framing::Chunked,
            Framing::CloseDelimited,
        ] {
            assert_eq!(
                classify_body_read_failure(framing, BodyReadErrorKind::ConnectionAborted),
                BodyReadFailure::Incomplete
            );
            assert_eq!(
                classify_body_read_failure(framing, BodyReadErrorKind::NetworkConnectionAborted),
                BodyReadFailure::Incomplete
            );
        }
    }

    #[test]
    fn m7_codec_is_malformed_and_network_is_transport() {
        for framing in [
            Framing::FixedLength,
            Framing::Chunked,
            Framing::CloseDelimited,
        ] {
            assert_eq!(
                classify_body_read_failure(framing, BodyReadErrorKind::Codec),
                BodyReadFailure::Malformed
            );
            assert_eq!(
                classify_body_read_failure(framing, BodyReadErrorKind::Network),
                BodyReadFailure::Transport
            );
            assert_eq!(
                classify_body_read_failure(framing, BodyReadErrorKind::Other),
                BodyReadFailure::Transport
            );
        }
    }
}
