//! Application-level HTTPS send sequencing (A2/A4/A6).
//!
//! This module owns the ORDER of operations for one Telegram send:
//!
//! ```text
//! clock gate -> DNS/TCP connect -> authenticated TLS handshake
//! -> absolute-deadline check -> build request -> ONE POST write
//! -> bounded response read -> status/reply classification
//! -> absolute-deadline check -> success
//! ```
//!
//! It is deliberately free of embassy, reqwless and embedded-tls types and
//! of logging macros, so the host test suite can include this exact file
//! (via `#[path]`) and drive it with a recording mock transport (A4): the
//! tests then prove that no application byte is written before
//! authentication succeeds, that the POST is never replayed, and that the
//! absolute deadline is enforced (A6) — properties that verifier-level
//! tests alone cannot demonstrate. The production adapter lives in
//! src/tls.rs.
//!
//! Delivery after the POST bytes are written is UNCERTAIN on several
//! error paths; this flow never retries the POST.

use crate::telegram_util::{Buf, TelegramReply, json_escape_into, telegram_reply};
use crate::tls_gate::{TlsPrecondition, check_tls_precondition};

/// Errors from the send flow. Variants mirror `TelegramError` in
/// src/tls.rs, which maps them one-to-one at the production boundary.
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub enum FlowError {
    /// Refusing to connect: no trustworthy clock yet (C2 gate).
    NoTrustworthyClock,
    /// DNS or TCP connect failure.
    Connect,
    /// Certificate chain, hostname or validity verification failed.
    Authentication,
    /// Another TLS handshake failure.
    Tls,
    /// Transport failure (write/read). Delivery of the POST is UNCERTAIN
    /// if this happens after the write — never auto-retry.
    Transport,
    /// Absolute deadline exceeded (A6).
    Timeout,
    /// Buffer capacity exhausted.
    Capacity,
    /// JSON encoding failure.
    Encode,
    /// Non-2xx HTTP status.
    Http(u16),
    /// Explicit Telegram rejection (ok:false).
    Rejected,
    /// Malformed or untrustworthy response (framing or JSON).
    Malformed,
    /// Clean end of stream before the response framing completed.
    /// Delivery of the POST is UNCERTAIN — never auto-retry.
    Incomplete,
    /// Chunked body read failed in a way the underlying library cannot
    /// distinguish between capacity exhaustion and truncation.
    CapacityOrIncomplete,
}

/// Credentials for one send. Host tests use dummy values only.
pub struct Credentials<'a> {
    pub bot_token: &'a str,
    pub chat_id: &'a str,
    pub message: &'a str,
}

/// Response metadata returned by [`SendIo::read_response`].
pub struct ResponseInfo {
    pub status: u16,
    pub body_len: usize,
}

/// Minimal async reader abstraction over a response body. Implemented for
/// reqwless's public `BodyReader` in src/tls.rs and by scripted mocks in
/// the host tests.
///
/// `is_complete` reports whether the framing's own terminal condition has
/// been reached (fixed-length: remaining == 0; chunked: terminal chunk
/// seen). Close-delimited bodies never report complete — clean EOF is
/// their completion signal, which the read loop treats separately.
///
/// The `async_fn_in_trait` lint is allowed deliberately: the firmware
/// executor is single-threaded and no auto-trait bounds are needed.
#[allow(async_fn_in_trait)]
pub trait BodyRead {
    type Error;
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error>;
    fn is_complete(&self) -> bool;
}

/// Outcome of a bounded body read (A2).
#[derive(PartialEq, Eq, Debug)]
pub enum BodyOutcome<E> {
    /// Complete body of `len` bytes.
    Complete(usize),
    /// Buffer filled and more data is pending.
    Capacity,
    /// Clean end of stream before the framing completed.
    Incomplete,
    /// Error from the reader. Never treated as EOF (fail closed).
    Read(E),
}

/// Read a response body into `buf` with an explicit completion signal per
/// framing (A2). Unlike reqwless 0.14's `read_to_end`:
///
/// - a read ERROR is never treated as EOF (the library's close-delimited
///   one-byte probe swallows errors as end-of-stream);
/// - completion requires the framing's own terminal signal
///   (`is_complete()`), or clean EOF for close-delimited bodies — so a
///   fixed-length or chunked body truncated by the peer is `Incomplete`,
///   not a short "success";
/// - at the buffer cap a one-byte probe distinguishes an exactly-full
///   VALID body (accepted) from overflow (rejected) — reqwless 0.14
///   returns BufferTooSmall for a chunked body of exactly the buffer
///   size because it tries to read past the cap before parsing the
///   terminal chunk;
/// - a probe ERROR fails closed.
pub async fn read_body_bounded<R: BodyRead>(
    reader: &mut R,
    buf: &mut [u8],
    close_delimited: bool,
) -> BodyOutcome<R::Error> {
    let mut len = 0usize;
    loop {
        if len == buf.len() {
            // At the cap: probe one byte to distinguish an exactly-full
            // valid body from overflow.
            let mut probe = [0u8; 1];
            match reader.read(&mut probe).await {
                Ok(0) => {
                    if close_delimited || reader.is_complete() {
                        return BodyOutcome::Complete(len);
                    }
                    return BodyOutcome::Incomplete;
                }
                Ok(_) => return BodyOutcome::Capacity,
                Err(e) => return BodyOutcome::Read(e),
            }
        }
        match reader.read(&mut buf[len..]).await {
            Ok(0) => {
                if close_delimited || reader.is_complete() {
                    return BodyOutcome::Complete(len);
                }
                return BodyOutcome::Incomplete;
            }
            Ok(n) => len += n,
            Err(e) => return BodyOutcome::Read(e),
        }
    }
}

/// Transport + clock abstraction for the send flow. The production
/// implementation lives in src/tls.rs; host tests use a recording mock
/// whose handshake can run the REAL certificate verifier against fixture
/// chains (A4).
///
/// The `async_fn_in_trait` lint is allowed here deliberately: the
/// firmware executor is single-threaded and no auto-trait bounds
/// (Send/Sync) are needed on the returned futures.
#[allow(async_fn_in_trait)]
pub trait SendIo {
    /// Monotonic milliseconds for absolute-deadline enforcement (A6).
    fn now_ms(&self) -> u64;
    /// Whether the clock has been synchronized this boot (C2 gate).
    fn clock_synchronized(&self) -> bool;
    /// DNS + TCP connect.
    async fn connect(&mut self, host: &str, port: u16) -> Result<(), FlowError>;
    /// TLS handshake with full certificate verification. On success the
    /// transport is authenticated; on failure the flow returns before any
    /// application byte is written.
    async fn handshake(&mut self, server_name: &str) -> Result<(), FlowError>;
    /// Write all bytes (the POST). Called at most once per flow.
    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), FlowError>;
    /// Flush the authenticated stream so the complete request is
    /// transmitted before any response read (B1). embedded-tls buffers
    /// application data in its record write buffer and embedded-io-async's
    /// `write_all` only loops writes — without this flush the peer may
    /// never receive the request. On failure, delivery is UNCERTAIN: the
    /// flow returns without reading the response or retrying the POST.
    async fn flush(&mut self) -> Result<(), FlowError>;
    /// Read the response head into `head_buf` and the body into
    /// `body_buf`, enforcing framing and capacity rules (A2).
    async fn read_response(
        &mut self,
        head_buf: &mut [u8],
        body_buf: &mut [u8],
    ) -> Result<ResponseInfo, FlowError>;
}

/// Write `s` at `pos`, failing with Capacity when it does not fit.
fn put_str(buf: &mut [u8], pos: &mut usize, s: &str) -> Result<(), FlowError> {
    if *pos + s.len() > buf.len() {
        return Err(FlowError::Capacity);
    }
    buf[*pos..*pos + s.len()].copy_from_slice(s.as_bytes());
    *pos += s.len();
    Ok(())
}

/// Write a usize as decimal digits at `pos` (no alloc).
fn put_usize(buf: &mut [u8], pos: &mut usize, mut v: usize) -> Result<(), FlowError> {
    let mut digits = [0u8; 20];
    let mut n = 0usize;
    loop {
        digits[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while n > 0 {
        n -= 1;
        if *pos >= buf.len() {
            return Err(FlowError::Capacity);
        }
        buf[*pos] = digits[n];
        *pos += 1;
    }
    Ok(())
}

/// Build the POST request into `buf`. The wire shape matches reqwless
/// 0.14's RequestBuilder output for this request: request line, Host,
/// Content-Type, Content-Length, blank line, then the JSON body (built
/// with the same verified escaping helper the firmware has always used).
/// Returns the total request length.
pub fn build_request<const BODY_CAP: usize>(
    buf: &mut [u8],
    creds: &Credentials<'_>,
    host: &str,
) -> Result<usize, FlowError> {
    // Body first, reusing the verified escaping helper (M3/M6: sizes are
    // validated at build time; the runtime checks stay as defense in
    // depth).
    let mut body = Buf::<BODY_CAP>::new();
    body.push_str("{\"chat_id\":\"")
        .map_err(|_| FlowError::Capacity)?;
    json_escape_into(&mut body, creds.chat_id).map_err(|_| FlowError::Encode)?;
    body.push_str("\",\"text\":\"")
        .map_err(|_| FlowError::Capacity)?;
    json_escape_into(&mut body, creds.message).map_err(|_| FlowError::Encode)?;
    body.push_str("\"}").map_err(|_| FlowError::Capacity)?;
    let body_bytes = body.as_bytes();

    let mut pos = 0usize;
    put_str(buf, &mut pos, "POST /bot")?;
    put_str(buf, &mut pos, creds.bot_token)?;
    put_str(buf, &mut pos, "/sendMessage HTTP/1.1\r\nHost: ")?;
    put_str(buf, &mut pos, host)?;
    put_str(
        buf,
        &mut pos,
        "\r\nContent-Type: application/json\r\nContent-Length: ",
    )?;
    put_usize(buf, &mut pos, body_bytes.len())?;
    put_str(buf, &mut pos, "\r\n\r\n")?;
    if pos + body_bytes.len() > buf.len() {
        return Err(FlowError::Capacity);
    }
    buf[pos..pos + body_bytes.len()].copy_from_slice(body_bytes);
    pos += body_bytes.len();
    Ok(pos)
}

/// Execute the complete send sequence (A4/A6). `scratch` holds the
/// request while writing and is then reused by `read_response` as the
/// response header buffer (sequential reuse, exactly like the previous
/// monolithic implementation used its rx buffer).
///
/// The POST is written at most once and never retried: on any error
/// after the write, delivery is UNCERTAIN.
pub async fn run_send_flow<IO: SendIo, const BODY_CAP: usize>(
    io: &mut IO,
    creds: &Credentials<'_>,
    host: &str,
    port: u16,
    timeout_ms: u64,
    scratch: &mut [u8],
    body_buf: &mut [u8],
) -> Result<(), FlowError> {
    // C2 fail-closed gate, before any network I/O or credentials.
    match check_tls_precondition(io.clock_synchronized()) {
        TlsPrecondition::Permitted => {}
        TlsPrecondition::RefusedNoTrustworthyClock => {
            return Err(FlowError::NoTrustworthyClock);
        }
    }

    let deadline = io.now_ms().wrapping_add(timeout_ms);

    io.connect(host, port).await?;
    io.handshake(host).await?;

    let req_len = build_request::<BODY_CAP>(scratch, creds, host)?;

    // A6: embassy-time's timeout polls the future FIRST, so synchronous
    // work (certificate verification, TRNG draws) can overrun the deadline
    // while making progress. Check the absolute deadline explicitly
    // immediately before the first application byte is written.
    if io.now_ms() >= deadline {
        return Err(FlowError::Timeout);
    }

    // The single POST. Never retried.
    io.write_all(&scratch[..req_len]).await?;

    // B1: flush the authenticated stream before the first response read.
    // embedded-tls buffers application bytes in its record write buffer
    // (asynch.rs write() appends; flush() sends the record), and
    // embedded-io-async 0.7's write_all only loops writes — the previous
    // reqwless send() explicitly flushed here. This await stays inside the
    // deadline via the production with_timeout wrapper, and the pre-success
    // deadline check below still applies. A flush failure propagates as an
    // error: delivery is UNCERTAIN and the POST is never replayed.
    io.flush().await?;

    let info = io.read_response(scratch, body_buf).await?;

    if !(200..300).contains(&info.status) {
        return Err(FlowError::Http(info.status));
    }
    let body_str =
        core::str::from_utf8(&body_buf[..info.body_len]).map_err(|_| FlowError::Malformed)?;
    match telegram_reply(body_str) {
        TelegramReply::Accepted => {}
        TelegramReply::Rejected => return Err(FlowError::Rejected),
        TelegramReply::Malformed => return Err(FlowError::Malformed),
    }

    // A6: never report success after the absolute deadline.
    if io.now_ms() >= deadline {
        return Err(FlowError::Timeout);
    }
    Ok(())
}
