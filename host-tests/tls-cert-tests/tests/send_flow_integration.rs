//! Host-side integration tests for the production send sequencing
//! (src/send_flow.rs — the EXACT file the firmware compiles, included via
//! `#[path]`) — evidence for review findings A2 (HTTP framing), A4
//! (authentication sequencing) and A6 (absolute deadlines).
//!
//! # What these tests prove
//!
//! - A4: the flow writes ZERO application bytes when authentication
//!   fails (scripted handshake errors AND handshakes that run the REAL
//!   production CertVerifier against fixture chains), stops before
//!   connecting when the clock is unsynchronized, writes exactly one POST
//!   on success, never replays the POST after an uncertain outcome, and
//!   recovers on a later attempt within one boot.
//! - A6: the absolute deadline is enforced before the first write and
//!   before returning success, even when the (mocked) clock advances
//!   across the deadline during the handshake or during response
//!   processing.
//! - A2: `read_body_bounded` distinguishes complete / capacity /
//!   incomplete / transport-error outcomes per framing, including the
//!   exactly-full valid body (4096 bytes) that reqwless 0.14's
//!   `read_to_end` misreports as BufferTooSmall, and read errors at the
//!   EOF probe (which `read_to_end` swallows as end-of-stream).
//!
//! # Scope honesty
//!
//! The mock transport replaces DNS/TCP/TLS record-layer I/O; the
//! handshake behaviors that matter for authentication run the REAL
//! `embedded_tls::webpki::CertVerifier` (same pin, same CERT_SIZE) against
//! the synthetic fixtures. Peak memory, real record-layer behavior and
//! radio timing remain hardware evidence (M2 and the R1/C2 runtime
//! validation stay open).
//!
//! # Running
//!
//! ```sh
//! cd host-tests/tls-cert-tests
//! CARGO_TARGET_DIR="$TEMP/tls-cert-tests-target" cargo test --offline
//! ```

use std::cell::Cell;
use std::collections::VecDeque;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

use embedded_tls::embassy_crypto;
use embedded_tls::webpki::CertVerifier;
use embedded_tls::{
    Aes128GcmSha256, Certificate, CertificateEntryRef, CertificateRef, CertificateVerifyRef,
    SignatureScheme, TlsClock, TlsError, TlsVerifier,
};
use rsa::pkcs8::DecodePrivateKey;

// Link the crypto drivers exactly like the firmware and the existing
// certificate suite do (unitrait linker symbols; see cert_verification.rs).
use embassy_crypto_rustcrypto as _;
use embassy_crypto_rand as _;
use embassy_crypto_stub as _;

// The REAL production files, included by path.
#[path = "../../../src/telegram_util.rs"]
mod telegram_util;
#[path = "../../../src/tls_gate.rs"]
mod tls_gate;
#[path = "../../../src/send_flow.rs"]
mod send_flow;

use send_flow::{
    BodyOutcome, BodyRead, Credentials, FlowError, ResponseInfo, SendIo, build_request,
    read_body_bounded, run_send_flow,
};

// ---------------------------------------------------------------------------
// Minimal block_on: every mock future is immediately ready.
// ---------------------------------------------------------------------------

struct NoopWake;

impl Wake for NoopWake {
    fn wake(self: Arc<Self>) {}
}

fn block_on<F: Future>(f: F) -> F::Output {
    let waker = Waker::from(Arc::new(NoopWake));
    let mut cx = Context::from_waker(&waker);
    let mut f = Box::pin(f);
    loop {
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return v,
            Poll::Pending => panic!("mock future unexpectedly pending"),
        }
    }
}

// ---------------------------------------------------------------------------
// A2: scripted body readers emulating each framing's Ok(0)/is_complete
// contract (mirrors reqwless 0.14's public BodyReader behavior).
// ---------------------------------------------------------------------------

/// Fixed-length framing: `remaining` counts down as bytes are delivered;
/// Ok(0) when remaining == 0 OR when the peer closes early (data empty).
/// Like the real reqwless reader, read() does NOT cap the caller's buffer
/// by `remaining` — production slices the buffer to the content length.
struct FixedLenBody {
    remaining: usize,
    data: VecDeque<u8>,
    err: bool,
}

impl FixedLenBody {
    fn new(declared: usize, available: usize) -> Self {
        Self {
            remaining: declared,
            data: (0..available).map(|i| (i % 251) as u8).collect(),
            err: false,
        }
    }
}

impl BodyRead for FixedLenBody {
    type Error = ();

    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        if !self.data.is_empty() {
            let n = buf.len().min(self.data.len());
            for slot in buf.iter_mut().take(n) {
                *slot = self.data.pop_front().unwrap();
            }
            self.remaining = self.remaining.saturating_sub(n);
            return Ok(n);
        }
        // No more peer data: transport error, or clean EOF (which may
        // arrive before `remaining` reaches 0 — a truncated body).
        if self.err {
            return Err(());
        }
        Ok(0)
    }

    fn is_complete(&self) -> bool {
        self.remaining == 0
    }
}

/// Chunked framing: data bytes, then an optional terminal chunk. Ok(0)
/// when the terminal chunk is consumed (is_complete) or at clean EOF
/// before it (not complete).
struct ChunkedBody {
    data: VecDeque<u8>,
    terminal_pending: bool,
    seen_terminal: bool,
    err: bool,
}

impl ChunkedBody {
    fn new(available: usize, terminal: bool) -> Self {
        Self {
            data: (0..available).map(|i| (i % 251) as u8).collect(),
            terminal_pending: terminal,
            seen_terminal: false,
            err: false,
        }
    }
}

impl BodyRead for ChunkedBody {
    type Error = ();

    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        if !self.data.is_empty() {
            let n = buf.len().min(self.data.len());
            for slot in buf.iter_mut().take(n) {
                *slot = self.data.pop_front().unwrap();
            }
            return Ok(n);
        }
        if self.err {
            return Err(());
        }
        if self.terminal_pending && !self.seen_terminal {
            self.seen_terminal = true;
            return Ok(0); // terminal chunk parsed, no more body bytes
        }
        Ok(0) // clean EOF (with or without terminal)
    }

    fn is_complete(&self) -> bool {
        self.seen_terminal
    }
}

/// Close-delimited framing: is_complete is always false; clean EOF is
/// the completion signal (the loop's `close_delimited` flag).
struct CloseBody {
    data: VecDeque<u8>,
    err: bool,
}

impl BodyRead for CloseBody {
    type Error = ();

    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        if !self.data.is_empty() {
            let n = buf.len().min(self.data.len());
            for slot in buf.iter_mut().take(n) {
                *slot = self.data.pop_front().unwrap();
            }
            return Ok(n);
        }
        if self.err {
            return Err(());
        }
        Ok(0)
    }

    fn is_complete(&self) -> bool {
        false
    }
}

fn body_bytes(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

#[test]
fn a2_fixed_length_outcomes() {
    let mut buf = [0u8; 4096];

    // 4095 of 4095 declared: complete.
    let mut r = FixedLenBody::new(4095, 4095);
    assert_eq!(
        block_on(read_body_bounded(&mut r, &mut buf, false)),
        BodyOutcome::Complete(4095)
    );

    // Exactly 4096 declared and delivered into a 4096 buffer (production
    // slices to the content length): the cap probe sees remaining == 0.
    let mut r = FixedLenBody::new(4096, 4096);
    assert_eq!(
        block_on(read_body_bounded(&mut r, &mut buf[..4096], false)),
        BodyOutcome::Complete(4096)
    );

    // Declared 100, peer delivers 50 then closes: Incomplete, NOT a
    // short success.
    let mut r = FixedLenBody::new(100, 50);
    assert_eq!(
        block_on(read_body_bounded(&mut r, &mut buf, false)),
        BodyOutcome::Incomplete
    );

    // Transport error mid-body: surfaced, never treated as EOF.
    let mut r = FixedLenBody::new(100, 50);
    r.err = true;
    assert_eq!(
        block_on(read_body_bounded(&mut r, &mut buf, false)),
        BodyOutcome::Read(())
    );

    // Error at the cap probe (buffer exactly full, remaining > 0):
    // fail closed instead of accepting.
    let mut r = FixedLenBody::new(5000, 4096);
    r.err = true;
    assert_eq!(
        block_on(read_body_bounded(&mut r, &mut buf, false)),
        BodyOutcome::Read(())
    );
}

#[test]
fn a2_chunked_outcomes() {
    let mut buf = [0u8; 4096];

    // 4095 + terminal chunk: complete.
    let mut r = ChunkedBody::new(4095, true);
    assert_eq!(
        block_on(read_body_bounded(&mut r, &mut buf, false)),
        BodyOutcome::Complete(4095)
    );

    // EXACTLY 4096 + terminal chunk into a 4096 buffer: the case
    // reqwless 0.14 read_to_end misreports as BufferTooSmall (it tries
    // to read past the cap before parsing the terminal chunk). The cap
    // probe parses the terminal chunk and accepts.
    let mut r = ChunkedBody::new(4096, true);
    assert_eq!(
        block_on(read_body_bounded(&mut r, &mut buf, false)),
        BodyOutcome::Complete(4096)
    );

    // 4096 buffered + more chunks pending: Capacity.
    let mut r = ChunkedBody::new(5000, true);
    assert_eq!(
        block_on(read_body_bounded(&mut r, &mut buf, false)),
        BodyOutcome::Capacity
    );

    // Truncated mid-body (no terminal chunk, clean EOF): Incomplete.
    let mut r = ChunkedBody::new(100, false);
    assert_eq!(
        block_on(read_body_bounded(&mut r, &mut buf, false)),
        BodyOutcome::Incomplete
    );

    // Error at the cap probe (buffer full, no terminal yet): fail closed.
    let mut r = ChunkedBody::new(4096, false);
    r.err = true;
    assert_eq!(
        block_on(read_body_bounded(&mut r, &mut buf, false)),
        BodyOutcome::Read(())
    );
}

#[test]
fn a2_close_delimited_outcomes() {
    let mut buf = [0u8; 4096];

    // 4095 then clean EOF: complete.
    let mut r = CloseBody {
        data: body_bytes(4095).into(),
        err: false,
    };
    assert_eq!(
        block_on(read_body_bounded(&mut r, &mut buf, true)),
        BodyOutcome::Complete(4095)
    );

    // EXACTLY 4096 then clean EOF: valid (the cap probe sees EOF).
    let mut r = CloseBody {
        data: body_bytes(4096).into(),
        err: false,
    };
    assert_eq!(
        block_on(read_body_bounded(&mut r, &mut buf, true)),
        BodyOutcome::Complete(4096)
    );

    // 4097: the cap probe sees one more byte: Capacity.
    let mut r = CloseBody {
        data: body_bytes(4097).into(),
        err: false,
    };
    assert_eq!(
        block_on(read_body_bounded(&mut r, &mut buf, true)),
        BodyOutcome::Capacity
    );

    // Error at the cap probe instead of clean EOF: reqwless 0.14's
    // read_to_end swallows this as end-of-stream and returns success;
    // the A2 loop fails closed.
    let mut r = CloseBody {
        data: body_bytes(4096).into(),
        err: true,
    };
    assert_eq!(
        block_on(read_body_bounded(&mut r, &mut buf, true)),
        BodyOutcome::Read(())
    );
}

// ---------------------------------------------------------------------------
// build_request
// ---------------------------------------------------------------------------

const CREDS: Credentials = Credentials {
    bot_token: "123:DUMMY",
    chat_id: "42",
    message: "hi",
};

#[test]
fn build_request_wire_shape() {
    let mut buf = [0u8; 4096];
    let n = build_request::<{ 1024 }>(&mut buf, &CREDS, "api.telegram.org").unwrap();
    let req = &buf[..n];
    let head_end = req
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header terminator");
    let head = std::str::from_utf8(&req[..head_end]).unwrap();
    assert!(head.starts_with("POST /bot123:DUMMY/sendMessage HTTP/1.1\r\n"));
    assert!(head.contains("\r\nHost: api.telegram.org\r\n"));
    assert!(head.contains("\r\nContent-Type: application/json\r\n"));
    let body = &req[head_end + 4..];
    let cl_line = head
        .lines()
        .find(|l| l.starts_with("Content-Length: "))
        .unwrap();
    let declared: usize = cl_line["Content-Length: ".len()..].parse().unwrap();
    assert_eq!(declared, body.len());
    assert_eq!(body, b"{\"chat_id\":\"42\",\"text\":\"hi\"}");
}

#[test]
fn build_request_escapes_and_capacity() {
    // Escaping matches the production json_escape_into helper.
    let creds = Credentials {
        bot_token: "t",
        chat_id: "1",
        message: "a\"b\\c\nd",
    };
    let expected_body = b"{\"chat_id\":\"1\",\"text\":\"a\\\"b\\\\c\\nd\"}";
    let mut buf = [0u8; 4096];
    let n = build_request::<{ 1024 }>(&mut buf, &creds, "h").unwrap();
    assert_eq!(&buf[n - expected_body.len()..n], expected_body);

    // Request buffer too small: Capacity, no panic.
    let mut tiny = [0u8; 32];
    assert_eq!(
        build_request::<{ 1024 }>(&mut tiny, &CREDS, "api.telegram.org"),
        Err(FlowError::Capacity)
    );

    // Body cap too small for the message: fail closed.
    let mut buf = [0u8; 4096];
    let big = Credentials {
        bot_token: "t",
        chat_id: "1",
        message: &"x".repeat(2000),
    };
    assert!(matches!(
        build_request::<{ 1024 }>(&mut buf, &big, "h"),
        Err(FlowError::Capacity) | Err(FlowError::Encode)
    ));
}

// ---------------------------------------------------------------------------
// A4/A6: recording mock transport driving the REAL production flow.
// ---------------------------------------------------------------------------

/// Handshake behavior: scripted result, or the REAL production verifier
/// run against fixture chains. The verification hostname is the
/// `server_name` forwarded through the production flow (A4) — incorrect
/// hostname forwarding fails the handshake. `signature` optionally drives
/// the full CertificateVerify step: (leaf key PEM, scheme, corrupt).
enum Handshake {
    Scripted(Result<(), FlowError>),
    Verify {
        root: &'static [u8],
        entries: Vec<&'static [u8]>,
        now: Option<u64>,
        signature: Option<(&'static str, SignatureScheme, bool)>,
    },
}

struct MockIo {
    now: u64,
    synchronized: bool,
    connect_result: Result<(), FlowError>,
    handshake: Handshake,
    write_result: Result<(), FlowError>,
    flush_result: Result<(), FlowError>,
    /// (status, body) or the read error.
    read_result: Result<(u16, Vec<u8>), FlowError>,
    /// Clock advance applied during handshake / read (A6 tests).
    advance_during_handshake: u64,
    advance_during_read: u64,
    // Buffered-transport model (B1): written bytes are PENDING until a
    // successful flush makes them visible to the peer.
    pending: Vec<u8>,
    flushed: Vec<u8>,
    // Records.
    events: Vec<&'static str>,
    writes: Vec<Vec<u8>>,
}

impl MockIo {
    fn new() -> Self {
        Self {
            now: 0,
            synchronized: true,
            connect_result: Ok(()),
            handshake: Handshake::Scripted(Ok(())),
            write_result: Ok(()),
            flush_result: Ok(()),
            read_result: Ok((200, b"{\"ok\":true}".to_vec())),
            advance_during_handshake: 0,
            advance_during_read: 0,
            pending: Vec::new(),
            flushed: Vec::new(),
            events: Vec::new(),
            writes: Vec::new(),
        }
    }
}

impl SendIo for MockIo {
    fn now_ms(&self) -> u64 {
        self.now
    }

    fn clock_synchronized(&self) -> bool {
        self.synchronized
    }

    async fn connect(&mut self, _host: &str, _port: u16) -> Result<(), FlowError> {
        self.events.push("connect");
        self.connect_result
    }

    async fn handshake(&mut self, server_name: &str) -> Result<(), FlowError> {
        self.events.push("handshake");
        self.now += self.advance_during_handshake;
        match &self.handshake {
            Handshake::Scripted(r) => *r,
            Handshake::Verify {
                root,
                entries,
                now,
                signature,
            } => {
                // A4: verification uses the hostname forwarded through the
                // production flow, so incorrect forwarding fails here.
                let result = match signature {
                    Some((key_pem, scheme, corrupt)) => verify_handshake_full(
                        root,
                        entries,
                        server_name,
                        *now,
                        key_pem,
                        *scheme,
                        *corrupt,
                    ),
                    None => verify_chain(root, entries, server_name, *now),
                };
                result.map_err(|_| FlowError::Authentication)
            }
        }
    }

    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), FlowError> {
        self.events.push("write");
        self.writes.push(bytes.to_vec());
        // Buffered transport: bytes are pending until flushed (B1).
        self.pending.extend_from_slice(bytes);
        self.write_result
    }

    async fn flush(&mut self) -> Result<(), FlowError> {
        self.events.push("flush");
        match self.flush_result {
            Ok(()) => {
                // Successful flush: pending bytes become visible to the peer.
                self.flushed.append(&mut self.pending);
                Ok(())
            }
            Err(e) => Err(e), // failed flush: bytes stay pending (not sent)
        }
    }

    async fn read_response(
        &mut self,
        _head_buf: &mut [u8],
        body_buf: &mut [u8],
    ) -> Result<ResponseInfo, FlowError> {
        self.events.push("read");
        self.now += self.advance_during_read;
        // B1 regression guard: a peer that has not received the complete
        // request (unflushed pending bytes) never responds. Reading before
        // a successful flush therefore fails — an omitted flush in the
        // production flow is detected by every flow test below.
        if !self.pending.is_empty() {
            return Err(FlowError::Transport);
        }
        match &self.read_result {
            Ok((status, body)) => {
                let n = body.len().min(body_buf.len());
                body_buf[..n].copy_from_slice(&body[..n]);
                Ok(ResponseInfo {
                    status: *status,
                    body_len: n,
                })
            }
            Err(e) => Err(*e),
        }
    }
}

const FLOW_TIMEOUT_MS: u64 = 30_000;

fn run_flow(io: &mut MockIo) -> Result<(), FlowError> {
    run_flow_host(io, "api.telegram.org")
}

fn run_flow_host(io: &mut MockIo, host: &str) -> Result<(), FlowError> {
    let mut scratch = [0u8; 4096];
    let mut body_buf = [0u8; 4096];
    block_on(run_send_flow::<_, { 1024 }>(
        io,
        &CREDS,
        host,
        443,
        FLOW_TIMEOUT_MS,
        &mut scratch,
        &mut body_buf,
    ))
}

#[test]
fn a4_unsynchronized_clock_stops_before_connecting() {
    let mut io = MockIo::new();
    io.synchronized = false;
    assert_eq!(run_flow(&mut io), Err(FlowError::NoTrustworthyClock));
    assert!(io.events.is_empty(), "no network I/O before the gate");
    assert!(io.writes.is_empty());
}

#[test]
fn a4_happy_path_single_post_in_order() {
    let mut io = MockIo::new();
    assert_eq!(run_flow(&mut io), Ok(()));
    assert_eq!(
        io.events,
        ["connect", "handshake", "write", "flush", "read"]
    );
    assert_eq!(io.writes.len(), 1, "exactly one POST");
    let written = std::str::from_utf8(&io.writes[0]).unwrap();
    assert!(written.starts_with("POST /bot123:DUMMY/sendMessage HTTP/1.1\r\n"));
    assert!(written.contains("\"chat_id\":\"42\""));
    // B1: the complete request became visible to the peer via the flush.
    assert_eq!(io.flushed, io.writes[0]);
    assert!(io.pending.is_empty());
}

#[test]
fn b1_flush_failure_means_no_read_and_no_replay() {
    let mut io = MockIo::new();
    io.flush_result = Err(FlowError::Transport);
    assert_eq!(run_flow(&mut io), Err(FlowError::Transport));
    // No response read after the failed flush, and the POST is not replayed.
    assert_eq!(io.events, ["connect", "handshake", "write", "flush"]);
    assert_eq!(io.writes.len(), 1, "no automatic POST replay");
    assert!(!io.pending.is_empty(), "unflushed bytes never reached the peer");
}

#[test]
fn b1_read_before_flush_is_detected_by_the_buffered_mock() {
    // Simulates a flow that omits the flush: the peer never receives the
    // complete request, so the response read must fail. This is the
    // regression guard for B1 — remove io.flush() from run_send_flow and
    // every flow test above fails here.
    let mut io = MockIo::new();
    let mut head = [0u8; 256];
    let mut body = [0u8; 256];
    block_on(io.write_all(b"POST /bot123:DUMMY/sendMessage HTTP/1.1\r\n\r\n")).unwrap();
    assert!(
        matches!(
            block_on(io.read_response(&mut head, &mut body)),
            Err(FlowError::Transport)
        ),
        "reading before a successful flush must fail"
    );
    // After an explicit flush the same read succeeds.
    block_on(io.flush()).unwrap();
    assert!(block_on(io.read_response(&mut head, &mut body)).is_ok());
}

#[test]
fn a4_authentication_failure_writes_zero_bytes() {
    let mut io = MockIo::new();
    io.handshake = Handshake::Scripted(Err(FlowError::Authentication));
    assert_eq!(run_flow(&mut io), Err(FlowError::Authentication));
    assert_eq!(io.events, ["connect", "handshake"]);
    assert!(io.writes.is_empty(), "zero application bytes before auth");
}

#[test]
fn a4_connect_failure_writes_zero_bytes() {
    let mut io = MockIo::new();
    io.connect_result = Err(FlowError::Connect);
    assert_eq!(run_flow(&mut io), Err(FlowError::Connect));
    assert_eq!(io.events, ["connect"]);
    assert!(io.writes.is_empty());
}

#[test]
fn a4_no_automatic_replay_after_uncertain_outcomes() {
    // Write fails: attempted exactly once, never retried.
    let mut io = MockIo::new();
    io.write_result = Err(FlowError::Transport);
    assert_eq!(run_flow(&mut io), Err(FlowError::Transport));
    assert_eq!(io.writes.len(), 1);

    // Read fails after the POST was sent: delivery uncertain, no replay.
    let mut io = MockIo::new();
    io.read_result = Err(FlowError::Incomplete);
    assert_eq!(run_flow(&mut io), Err(FlowError::Incomplete));
    assert_eq!(io.writes.len(), 1, "no automatic POST replay");

    // Telegram rejects: no replay either.
    let mut io = MockIo::new();
    io.read_result = Ok((200, b"{\"ok\":false}".to_vec()));
    assert_eq!(run_flow(&mut io), Err(FlowError::Rejected));
    assert_eq!(io.writes.len(), 1);

    // Non-2xx status.
    let mut io = MockIo::new();
    io.read_result = Ok((400, b"{\"ok\":false}".to_vec()));
    assert_eq!(run_flow(&mut io), Err(FlowError::Http(400)));
    assert_eq!(io.writes.len(), 1);

    // Malformed JSON body.
    let mut io = MockIo::new();
    io.read_result = Ok((200, b"not json".to_vec()));
    assert_eq!(run_flow(&mut io), Err(FlowError::Malformed));
    assert_eq!(io.writes.len(), 1);
}

#[test]
fn a4_recovery_after_failed_handshake_within_one_boot() {
    let mut io = MockIo::new();
    io.handshake = Handshake::Scripted(Err(FlowError::Authentication));
    assert_eq!(run_flow(&mut io), Err(FlowError::Authentication));
    assert!(io.writes.is_empty());

    // Same mock (same boot): a later attempt with a good handshake
    // succeeds and writes exactly one POST.
    io.handshake = Handshake::Scripted(Ok(()));
    assert_eq!(run_flow(&mut io), Ok(()));
    assert_eq!(io.writes.len(), 1);
}

#[test]
fn a6_deadline_during_handshake_prevents_first_write() {
    // The clock crosses the deadline inside the handshake (modelling
    // synchronous certificate verification overrunning while embassy-time
    // polls the future first). The pre-write check must catch it.
    let mut io = MockIo::new();
    io.advance_during_handshake = FLOW_TIMEOUT_MS + 1;
    assert_eq!(run_flow(&mut io), Err(FlowError::Timeout));
    assert!(io.writes.is_empty(), "no byte written after deadline");
}

#[test]
fn a6_deadline_during_response_processing_prevents_success() {
    // Response arrives and classifies fine, but the clock crossed the
    // deadline during read: success must NOT be reported.
    let mut io = MockIo::new();
    io.advance_during_read = FLOW_TIMEOUT_MS + 1;
    assert_eq!(run_flow(&mut io), Err(FlowError::Timeout));
    assert_eq!(io.writes.len(), 1, "the POST was sent before the deadline");
}

#[test]
fn a6_within_deadline_succeeds() {
    let mut io = MockIo::new();
    io.advance_during_handshake = 1_000;
    io.advance_during_read = 1_000;
    assert_eq!(run_flow(&mut io), Ok(()));
}

// ---------------------------------------------------------------------------
// A4: handshakes running the REAL production CertVerifier against the
// synthetic fixture chains (same pin, same CERT_SIZE as src/tls.rs).
// ---------------------------------------------------------------------------

macro_rules! der {
    ($name:literal) => {{
        let b: &'static [u8] = include_bytes!(concat!("../fixtures/", $name, ".der"));
        b
    }};
}

macro_rules! key {
    ($name:literal) => {
        include_str!(concat!("../fixtures/", $name, ".key"))
    };
}

thread_local! {
    static NOW: Cell<Option<u64>> = const { Cell::new(None) };
}

struct TestClock;

impl TlsClock for TestClock {
    fn now() -> Option<u64> {
        NOW.with(|c| c.get())
    }
}

fn set_now(unix_seconds: Option<u64>) {
    NOW.with(|c| c.set(unix_seconds));
}

/// 2026-07-01T00:00:00Z — inside leaf_good's validity (2026..2028).
const T_MID_2026: u64 = 1_782_864_000;

const CERT_SIZE: usize = 2048;

type Verifier = CertVerifier<'static, Aes128GcmSha256, TestClock, CERT_SIZE>;

const HANDSHAKE_BYTES: &[u8] = b"WoofDuino host-test synthetic handshake transcript v1";

fn verifier(root: &'static [u8]) -> Verifier {
    CertVerifier::new(Certificate::X509(root))
}

fn chain(entries: &[&'static [u8]]) -> CertificateRef<'static> {
    let mut c = CertificateRef::with_context(b"");
    for e in entries {
        c.add(CertificateEntryRef::X509(e)).unwrap();
    }
    c
}

fn transcript() -> embassy_crypto::Sha256 {
    let mut h = embassy_crypto::Sha256::new();
    h.update(HANDSHAKE_BYTES);
    h
}

/// The production verifier's chain + name verification for `host`.
fn verify_chain(
    root: &'static [u8],
    entries: &[&'static [u8]],
    host: &str,
    now: Option<u64>,
) -> Result<(), TlsError> {
    set_now(now);
    let mut v = verifier(root);
    v.set_hostname_verification(host)?;
    v.verify_certificate(&transcript(), chain(entries))
}

/// Deterministic test RNG for RSASSA-PSS salt generation (copied from
/// cert_verification.rs): fixed-seed xorshift64* — NOT cryptographically
/// secure, which is irrelevant for test-only signatures over synthetic
/// transcripts; determinism keeps the suite byte-for-byte reproducible.
struct DeterministicRng(u64);

impl DeterministicRng {
    fn new() -> Self {
        Self(0x9E37_79B9_7F4A_7C15)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

impl rand_core::TryRng for DeterministicRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.next_u64() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let mut chunks = dst.chunks_exact_mut(8);
        for c in &mut chunks {
            c.copy_from_slice(&self.next_u64().to_le_bytes());
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let b = self.next_u64().to_le_bytes();
            rem.copy_from_slice(&b[..rem.len()]);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for DeterministicRng {}

/// Signs the TLS 1.3 CertificateVerify content exactly as the verifier
/// reconstructs it (copied from cert_verification.rs): 64 x 0x20 ||
/// context || 0x00 || transcript hash, RSASSA-PSS with salt length =
/// digest length.
fn sign_certificate_verify(key_pem: &str, transcript: &embassy_crypto::Sha256) -> Vec<u8> {
    use rsa::sha2::Digest;
    let hash = transcript.clone().finalize();
    let mut msg = vec![0x20u8; 64];
    msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    msg.extend_from_slice(&hash);
    let digest = rsa::sha2::Sha256::digest(&msg);
    let key = rsa::RsaPrivateKey::from_pkcs8_pem(key_pem).unwrap();
    key.sign_with_rng(
        &mut DeterministicRng::new(),
        rsa::Pss::<rsa::sha2::Sha256>::new(),
        &digest,
    )
    .unwrap()
}

/// Full verifier-level handshake: chain + name, then the CertificateVerify
/// signature over the same transcript. `corrupt` tampers with the
/// signature to model a failed CertificateVerify (A4).
fn verify_handshake_full(
    root: &'static [u8],
    entries: &[&'static [u8]],
    host: &str,
    now: Option<u64>,
    key_pem: &str,
    scheme: SignatureScheme,
    corrupt: bool,
) -> Result<(), TlsError> {
    set_now(now);
    let t = transcript();
    let mut v = verifier(root);
    v.set_hostname_verification(host)?;
    v.verify_certificate(&t, chain(entries))?;
    let mut sig = sign_certificate_verify(key_pem, &t);
    if corrupt && !sig.is_empty() {
        let last = sig.len() - 1;
        sig[last] ^= 0x01;
    }
    v.verify_signature(CertificateVerifyRef {
        signature_scheme: scheme,
        signature: &sig,
    })
}

const ROOT: &[u8] = der!("root");
const ROOT_OTHER: &[u8] = der!("root_other");
const INTERMEDIATE: &[u8] = der!("intermediate");
const LEAF_GOOD: &[u8] = der!("leaf_good");
const LEAF_WRONG_SAN: &[u8] = der!("leaf_wrong_san");
const LEAF_EXPIRED: &[u8] = der!("leaf_expired");
const LEAF_NYV: &[u8] = der!("leaf_not_yet_valid");
const LEAF_GOOD_KEY: &str = key!("leaf_good");
const ROOT4096: &[u8] = der!("root4096");
const INT4096_A: &[u8] = der!("int4096_a");
const INT4096_B: &[u8] = der!("int4096_b");
const INT4096_C: &[u8] = der!("int4096_c");
const LEAF4096CHAIN: &[u8] = der!("leaf4096chain");
const LEAF_EXACT2048: &[u8] = der!("leaf_exact2048");
const LEAF_EXACT2049: &[u8] = der!("leaf_exact2049");

fn verify_handshake_mock(root: &'static [u8], entries: Vec<&'static [u8]>) -> MockIo {
    verify_handshake_mock_sig(root, entries, None)
}

fn verify_handshake_mock_sig(
    root: &'static [u8],
    entries: Vec<&'static [u8]>,
    signature: Option<(&'static str, SignatureScheme, bool)>,
) -> MockIo {
    let mut io = MockIo::new();
    io.handshake = Handshake::Verify {
        root,
        entries,
        now: Some(T_MID_2026),
        signature,
    };
    io
}

#[test]
fn a4_real_verifier_valid_chain_allows_single_post() {
    let mut io = verify_handshake_mock(ROOT, vec![LEAF_GOOD, INTERMEDIATE]);
    assert_eq!(run_flow_host(&mut io, "service.test"), Ok(()));
    assert_eq!(io.writes.len(), 1);
    let written = std::str::from_utf8(&io.writes[0]).unwrap();
    assert!(written.contains("123:DUMMY"), "dummy credentials only after auth");
}

#[test]
fn a4_real_verifier_untrusted_root_writes_zero_bytes() {
    // Chain signed by ROOT but anchored at ROOT_OTHER.
    let mut io = verify_handshake_mock(ROOT_OTHER, vec![LEAF_GOOD, INTERMEDIATE]);
    assert_eq!(
        run_flow_host(&mut io, "service.test"),
        Err(FlowError::Authentication)
    );
    assert!(io.writes.is_empty(), "zero application bytes on untrusted CA");
}

#[test]
fn a4_real_verifier_wrong_san_writes_zero_bytes() {
    let mut io = verify_handshake_mock(ROOT, vec![LEAF_WRONG_SAN, INTERMEDIATE]);
    assert_eq!(
        run_flow_host(&mut io, "service.test"),
        Err(FlowError::Authentication)
    );
    assert!(io.writes.is_empty(), "zero application bytes on wrong SAN");
}

#[test]
fn a4_real_verifier_expired_leaf_writes_zero_bytes() {
    let mut io = verify_handshake_mock(ROOT, vec![LEAF_EXPIRED, INTERMEDIATE]);
    assert_eq!(
        run_flow_host(&mut io, "service.test"),
        Err(FlowError::Authentication)
    );
    assert!(io.writes.is_empty(), "zero application bytes on expired cert");
}

#[test]
fn a4_real_verifier_not_yet_valid_leaf_writes_zero_bytes() {
    let mut io = verify_handshake_mock(ROOT, vec![LEAF_NYV, INTERMEDIATE]);
    assert_eq!(
        run_flow_host(&mut io, "service.test"),
        Err(FlowError::Authentication)
    );
    assert!(
        io.writes.is_empty(),
        "zero application bytes on not-yet-valid cert"
    );
}

#[test]
fn a4_real_verifier_recovery_after_failed_verification() {
    // One boot, two flows: the first handshake runs the real verifier
    // against an untrusted anchor and fails; the second (fresh verifier,
    // as production constructs per connection) succeeds.
    let mut io = verify_handshake_mock(ROOT_OTHER, vec![LEAF_GOOD, INTERMEDIATE]);
    assert_eq!(
        run_flow_host(&mut io, "service.test"),
        Err(FlowError::Authentication)
    );
    assert!(io.writes.is_empty());

    io.handshake = Handshake::Verify {
        root: ROOT,
        entries: vec![LEAF_GOOD, INTERMEDIATE],
        now: Some(T_MID_2026),
        signature: None,
    };
    assert_eq!(run_flow_host(&mut io, "service.test"), Ok(()));
    assert_eq!(io.writes.len(), 1);
}

#[test]
fn a4_valid_chain_failed_certverify_signature_zero_bytes() {
    // A4: valid chain, then a CORRUPTED CertificateVerify signature.
    // The handshake must fail and the flow must transmit zero HTTP
    // application bytes and never read a response.
    let mut io = verify_handshake_mock_sig(
        ROOT,
        vec![LEAF_GOOD, INTERMEDIATE],
        Some((LEAF_GOOD_KEY, SignatureScheme::RsaPssRsaeSha256, true)),
    );
    assert_eq!(
        run_flow_host(&mut io, "service.test"),
        Err(FlowError::Authentication)
    );
    assert_eq!(io.events, ["connect", "handshake"]);
    assert!(
        io.writes.is_empty(),
        "zero HTTP bytes on failed CertificateVerify"
    );
}

#[test]
fn a4_valid_signature_positive_control() {
    // Same chain and key with a VALID CertificateVerify signature: the
    // handshake succeeds and exactly one flushed POST is sent.
    let mut io = verify_handshake_mock_sig(
        ROOT,
        vec![LEAF_GOOD, INTERMEDIATE],
        Some((LEAF_GOOD_KEY, SignatureScheme::RsaPssRsaeSha256, false)),
    );
    assert_eq!(run_flow_host(&mut io, "service.test"), Ok(()));
    assert_eq!(
        io.events,
        ["connect", "handshake", "write", "flush", "read"]
    );
    assert_eq!(io.writes.len(), 1);
}

#[test]
fn a4_hostname_forwarding_through_the_flow() {
    // The verification hostname is the server_name forwarded through the
    // production flow. A wrong hostname must fail the handshake with zero
    // bytes written — detecting any forwarding bug (hardcoded, dropped or
    // mangled hostname).
    let mut io = verify_handshake_mock(ROOT, vec![LEAF_GOOD, INTERMEDIATE]);
    assert_eq!(
        run_flow_host(&mut io, "wrong.test"),
        Err(FlowError::Authentication)
    );
    assert!(io.writes.is_empty(), "wrong forwarded hostname writes nothing");
    assert_eq!(io.events, ["connect", "handshake"]);

    // Positive control: the fixture hostname forwarded correctly succeeds.
    let mut io = verify_handshake_mock(ROOT, vec![LEAF_GOOD, INTERMEDIATE]);
    assert_eq!(run_flow_host(&mut io, "service.test"), Ok(()));
    assert_eq!(io.writes.len(), 1);
}

#[test]
fn a4_four_entry_rsa4096_chain_verifies() {
    // Representative deep chain with RSA-4096 issuers:
    // root4096 -> intA -> intB -> intC -> leaf. The server presents FOUR
    // entries (leaf + 3 intermediates) — multi-entry handling well below
    // MAX_CERTIFICATE_ENTRIES (16) with RSA-4096 issuer signatures.
    assert!(
        verify_chain(
            ROOT4096,
            &[LEAF4096CHAIN, INT4096_C, INT4096_B, INT4096_A],
            "service.test",
            Some(T_MID_2026),
        )
        .is_ok()
    );
    // ...and the flow allows exactly one flushed POST on that handshake.
    let mut io = MockIo::new();
    io.handshake = Handshake::Verify {
        root: ROOT4096,
        entries: vec![LEAF4096CHAIN, INT4096_C, INT4096_B, INT4096_A],
        now: Some(T_MID_2026),
        signature: None,
    };
    assert_eq!(run_flow_host(&mut io, "service.test"), Ok(()));
    assert_eq!(io.writes.len(), 1);
}

#[test]
fn a4_cert_size_boundary_2048_verifies_2049_fails_closed() {
    // Production CERT_SIZE = 2048 (src/tls.rs): the verifier copies the
    // leaf into a fixed heapless buffer of that size. An exactly
    // 2048-byte leaf must verify; a 2049-byte leaf must fail closed with
    // TlsError::OutOfMemory (pinned webpki.rs maps the copy failure to
    // OutOfMemory). Fixtures are valid leaves (SAN service.test) whose
    // DER encoding is exactly 2048 / 2049 bytes (see fixtures/generate.sh).
    assert_eq!(LEAF_EXACT2048.len(), 2048);
    assert_eq!(LEAF_EXACT2049.len(), 2049);
    assert!(
        verify_chain(
            ROOT,
            &[LEAF_EXACT2048, INTERMEDIATE],
            "service.test",
            Some(T_MID_2026),
        )
        .is_ok(),
        "exactly-CERT_SIZE leaf must verify"
    );
    assert!(
        matches!(
            verify_chain(
                ROOT,
                &[LEAF_EXACT2049, INTERMEDIATE],
                "service.test",
                Some(T_MID_2026),
            ),
            Err(TlsError::OutOfMemory)
        ),
        "CERT_SIZE+1 leaf must fail closed with OutOfMemory"
    );
}
