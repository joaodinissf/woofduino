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
        Self { data: [0; N], len: 0 }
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
                let seq = [b'\\', b'u', b'0', b'0', HEX[(v >> 4) as usize & 0xf], HEX[v as usize & 0xf]];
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

/// Check the top-level `"ok"` field of a Telegram Bot API JSON response.
/// Returns true only for a top-level boolean `"ok": true` (whitespace
/// tolerant). Nested `"ok"` fields, `"ok": false`, non-boolean values,
/// malformed JSON and lookalikes like `"ok":truex` all return false.
/// HTTP status must be checked separately by the caller.
pub fn telegram_ok(body: &str) -> bool {
    let b = body.as_bytes();
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut found = false;
    let mut root_closed = false;
    while i < b.len() {
        // After the root value closes, only whitespace may follow.
        if root_closed && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
            return false;
        }
        match b[i] {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
                if depth == 0 {
                    root_closed = true;
                }
                i += 1;
            }
            b'"' => {
                // Parse the whole string token (escape-aware).
                let start = i + 1;
                let mut j = start;
                let mut esc = false;
                while j < b.len() {
                    if esc {
                        esc = false;
                    } else if b[j] == b'\\' {
                        esc = true;
                    } else if b[j] == b'"' {
                        break;
                    }
                    j += 1;
                }
                if j >= b.len() {
                    return false; // unterminated string
                }
                let tok = &body[start..j];
                let mut k = j + 1;
                while k < b.len() && matches!(b[k], b' ' | b'\t' | b'\r' | b'\n') {
                    k += 1;
                }
                if depth == 1 && tok == "ok" && k < b.len() && b[k] == b':' {
                    k += 1;
                    while k < b.len() && matches!(b[k], b' ' | b'\t' | b'\r' | b'\n') {
                        k += 1;
                    }
                    let rest = &body[k..];
                    if rest.starts_with("true") {
                        let end = k + 4;
                        // Boundary check: reject "truex", "true1", ...
                        if end < b.len()
                            && !matches!(b[end], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
                        {
                            return false;
                        }
                        // Keep scanning: the root value must still close
                        // cleanly (malformed/truncated JSON is rejected).
                        found = true;
                        i = end;
                        continue;
                    }
                    // Top-level "ok" that is false or non-boolean decides the result.
                    return false;
                }
                i = j + 1;
            }
            _ => i += 1,
        }
    }
    found && root_closed && depth == 0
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
        assert!(telegram_ok("{\"result\":{\"text\":\"say \\\"ok\\\":true\"},\"ok\":true}"));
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
}
