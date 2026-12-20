//! TLS transport ownership (R1/C2 remediation) and the production adapter
//! for the send sequence in src/send_flow.rs (A2/A4/A6).
//!
//! The connection to Telegram is established as:
//!
//! ```text
//! DNS -> TCP -> embedded-tls handshake (WebPKI verifier, synchronized
//! clock, hardware TRNG randomness) -> on success ONLY, HTTP request/
//! response processing over the already-authenticated stream.
//! ```
//!
//! There is no plaintext fallback: the HTTP exchange happens only after
//! `TlsConnection::open()` returns `Ok(())`, so on any TLS error no
//! application credential (bot token, chat id, message) reaches an
//! unauthenticated peer. reqwless is used HTTP-only (its integrated TLS
//! provider — NoClock, Common-Name fallback — is not part of the build).
//!
//! The ORDER of operations (clock gate, connect, handshake, single POST,
//! bounded read, absolute-deadline checks) lives in src/send_flow.rs so
//! the host test suite can drive this exact sequence with a recording
//! mock transport (A4). This module is the production [`SendIo`] adapter:
//! it owns the TCP socket and TLS connection across the flow's steps and
//! maps their errors onto [`TelegramError`]. See ADR-TLS-ARCHITECTURE.md.

// Logging-disabled builds get the no-op macros from `#[macro_use]
// mod logging;` in main.rs (textual scope); enabled builds import
// defmt's macros here. Call sites are identical in both configurations.
#[cfg(feature = "defmt")]
use defmt::*;
use embassy_net::Stack;
use embassy_net::dns::DnsSocket;
use embassy_net::tcp::TcpSocket;
use embassy_time::{Duration, with_timeout};
use embedded_alloc::LlffHeap as Heap;
use embedded_nal_async::{AddrType, Dns};
use embedded_tls::webpki::CertVerifier;
use embedded_tls::{Aes128GcmSha256, Certificate, TlsConfig, TlsConnection, TlsContext, TlsError};
use reqwless::request::Method;
use reqwless::response::{BodyReader, Response};
use static_cell::ConstStaticCell;

use crate::clock::SyncedClock;
use crate::config;
use crate::send_flow::{
    BodyOutcome, BodyRead, Credentials, FlowError, ResponseInfo, SendIo, read_body_bounded,
    run_send_flow,
};
use crate::telegram_util::{
    BodyReadErrorKind, BodyReadFailure, Framing, HeaderInspection, classify_body_read_failure,
    inspect_headers,
};

const TELEGRAM_HOST: &str = "api.telegram.org";
/// H2/A6: bound the complete HTTPS operation. A timeout after the POST was
/// sent leaves delivery uncertain — we never auto-retry the POST. The
/// with_timeout below bounds every await; the flow's explicit absolute
/// deadline checks additionally bound synchronous overruns (certificate
/// verification inside the handshake polls the future first in
/// embassy-time, so it can overrun while making progress).
const HTTPS_TIMEOUT_S: u64 = 30;
// M7: the TLS record reader recommends >= 16,640 bytes for the receive
// buffer; a legal large record must not fail for buffer size.
const TLS_BUF_SIZE: usize = 16_640;
const RX_BUF_SIZE: usize = 4096;
const BODY_BUF_SIZE: usize = 4096;
// TCP socket buffers (same sizes the previous TcpClientState pool used).
const TCP_BUF_SIZE: usize = 1024;
// M3/M6: JSON request body buffer; build.rs validates that the escaped
// chat_id + message always fit.
const BODY_JSON_SIZE: usize = 1024;
/// The WebPKI verifier keeps a copy of the server's leaf certificate until
/// the CertificateVerify signature is checked. The live Telegram leaf
/// measures 1863 bytes DER (checked 2026-12-20); 2048 leaves renewal
/// headroom. A larger certificate fails closed with OutOfMemory.
const CERT_SIZE: usize = 2048;
/// Initial experimental heap budget for the RSA verifier (the `rsa` crate
/// requires a global allocator). To be sized by measurement on the first
/// authorized build — see ADR-TLS-ARCHITECTURE.md section 6.
const HEAP_SIZE: usize = 32 * 1024;

#[global_allocator]
static HEAP: Heap = Heap::empty();

static mut HEAP_MEM: [core::mem::MaybeUninit<u8>; HEAP_SIZE] =
    [core::mem::MaybeUninit::uninit(); HEAP_SIZE];

/// Initialize the heap. Call once at the top of `main()`, before any
/// allocation can occur (the RSA certificate verification allocates during
/// the handshake).
pub fn init_heap() {
    // SAFETY: called once at startup before any allocation; HEAP_MEM is a
    // static array reserved exclusively for the heap. `init` panics if
    // called twice, which would be a programming error caught at startup.
    unsafe { HEAP.init(&raw mut HEAP_MEM as usize, HEAP_SIZE) }
}

/// Reusable HTTPS/TLS resources, initialized exactly once at startup.
/// Large buffers use ConstStaticCell so they are constructed directly in
/// static memory instead of as multi-KB stack temporaries.
pub struct TelegramCtx {
    tls_read: &'static mut [u8],
    tls_write: &'static mut [u8],
    tcp_rx: &'static mut [u8],
    tcp_tx: &'static mut [u8],
    rx_buf: &'static mut [u8; RX_BUF_SIZE],
    body_buf: &'static mut [u8; BODY_BUF_SIZE],
}

impl TelegramCtx {
    pub fn new() -> Self {
        static TLS_READ: ConstStaticCell<[u8; TLS_BUF_SIZE]> =
            ConstStaticCell::new([0; TLS_BUF_SIZE]);
        static TLS_WRITE: ConstStaticCell<[u8; TLS_BUF_SIZE]> =
            ConstStaticCell::new([0; TLS_BUF_SIZE]);
        static TCP_RX: ConstStaticCell<[u8; TCP_BUF_SIZE]> =
            ConstStaticCell::new([0; TCP_BUF_SIZE]);
        static TCP_TX: ConstStaticCell<[u8; TCP_BUF_SIZE]> =
            ConstStaticCell::new([0; TCP_BUF_SIZE]);
        static RX_BUF: ConstStaticCell<[u8; RX_BUF_SIZE]> = ConstStaticCell::new([0; RX_BUF_SIZE]);
        static BODY_BUF: ConstStaticCell<[u8; BODY_BUF_SIZE]> =
            ConstStaticCell::new([0; BODY_BUF_SIZE]);
        Self {
            tls_read: TLS_READ.take(),
            tls_write: TLS_WRITE.take(),
            tcp_rx: TCP_RX.take(),
            tcp_tx: TCP_TX.take(),
            rx_buf: RX_BUF.take(),
            body_buf: BODY_BUF.take(),
        }
    }
}

// `Format` is derived only when diagnostic logging is compiled in (see
// src/logging.rs); log arguments are discarded unevaluated otherwise.
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum TelegramError {
    Timeout,
    #[cfg_attr(
        not(feature = "defmt"),
        expect(dead_code, reason = "only diagnostic builds display the HTTP status")
    )]
    Http(u16),
    /// Genuine buffer capacity exhaustion (M7).
    Capacity,
    /// The peer closed the connection before the response was complete
    /// (M7). Delivery of the POST is UNCERTAIN — never auto-retry.
    Incomplete,
    /// The response was framed but the payload was not valid, trustworthy
    /// JSON (M7).
    Malformed,
    /// Chunked body read failed with BufferTooSmall, which reqwless 0.14
    /// returns both for genuine capacity exhaustion and for a peer that
    /// truncated mid-chunk-data; the public API cannot distinguish the two
    /// (M7 round 4, see telegram_util.rs). Delivery of the POST is
    /// UNCERTAIN — never auto-retry.
    CapacityOrIncomplete,
    Rejected,
    Transport,
    Encode,
    /// Refusing to connect: no trustworthy clock yet (C2 phase 3 policy).
    NoTrustworthyClock,
    /// Certificate chain, hostname or validity verification failed (R1/C2).
    Authentication,
    /// Another TLS handshake failure.
    Tls,
}

/// M7: classify reqwless errors from the HEADER phase (Response::read) so
/// genuinely different failures stay distinguishable. BufferTooSmall here
/// means the header receive buffer filled before the headers completed —
/// genuine capacity exhaustion.
fn classify_reqwless_error(
    e: reqwless::Error,
    buffer_too_small_means_capacity: bool,
) -> FlowError {
    match e {
        reqwless::Error::BufferTooSmall => {
            if buffer_too_small_means_capacity {
                FlowError::Capacity
            } else {
                FlowError::Incomplete
            }
        }
        reqwless::Error::ConnectionAborted => FlowError::Incomplete,
        reqwless::Error::Codec => FlowError::Malformed,
        _ => FlowError::Transport,
    }
}

/// M7 round 4: map a BODY-read error through the honest classification
/// table in telegram_util.rs. Chunked + BufferTooSmall is genuinely
/// ambiguous (capacity exhaustion vs mid-chunk truncation) and is reported
/// as CapacityOrIncomplete rather than guessed. Note: with the A2 read
/// loop, BufferTooSmall can only still surface from deep inside the
/// chunked parser (e.g. an over-long chunk-size line); the loop itself
/// distinguishes capacity, truncation and transport errors directly.
fn map_body_read_error(framing: Framing, e: reqwless::Error) -> FlowError {
    let kind = match &e {
        reqwless::Error::BufferTooSmall => BodyReadErrorKind::BufferTooSmall,
        reqwless::Error::ConnectionAborted => BodyReadErrorKind::ConnectionAborted,
        reqwless::Error::Network(k) if *k == embedded_io::ErrorKind::ConnectionAborted => {
            BodyReadErrorKind::NetworkConnectionAborted
        }
        reqwless::Error::Network(_) => BodyReadErrorKind::Network,
        reqwless::Error::Codec => BodyReadErrorKind::Codec,
        _ => BodyReadErrorKind::Other,
    };
    match classify_body_read_failure(framing, kind) {
        BodyReadFailure::Capacity => FlowError::Capacity,
        BodyReadFailure::Incomplete => FlowError::Incomplete,
        BodyReadFailure::Malformed => FlowError::Malformed,
        BodyReadFailure::Transport => FlowError::Transport,
        BodyReadFailure::CapacityOrIncomplete => FlowError::CapacityOrIncomplete,
    }
}

/// Map handshake failures onto application errors. Authentication failures
/// (chain, hostname, validity) are distinct from transport and other TLS
/// failures so the log shows why the connection was refused.
fn map_tls_error(e: TlsError) -> FlowError {
    match e {
        TlsError::InvalidCertificate
        | TlsError::InvalidCertificateEntry
        | TlsError::InvalidSignature
        | TlsError::InvalidSignatureScheme
        | TlsError::MissingServerName => FlowError::Authentication,
        TlsError::Io(_) | TlsError::ConnectionClosed => FlowError::Transport,
        _ => FlowError::Tls,
    }
}

/// Map flow errors onto the public [`TelegramError`] (one-to-one except
/// Connect, which is a transport failure at this boundary).
fn map_flow_error(e: FlowError) -> TelegramError {
    match e {
        FlowError::NoTrustworthyClock => TelegramError::NoTrustworthyClock,
        FlowError::Connect => TelegramError::Transport,
        FlowError::Authentication => TelegramError::Authentication,
        FlowError::Tls => TelegramError::Tls,
        FlowError::Transport => TelegramError::Transport,
        FlowError::Timeout => TelegramError::Timeout,
        FlowError::Capacity => TelegramError::Capacity,
        FlowError::Encode => TelegramError::Encode,
        FlowError::Http(s) => TelegramError::Http(s),
        FlowError::Rejected => TelegramError::Rejected,
        FlowError::Malformed => TelegramError::Malformed,
        FlowError::Incomplete => TelegramError::Incomplete,
        FlowError::CapacityOrIncomplete => TelegramError::CapacityOrIncomplete,
    }
}

/// A2: adapt reqwless's public `BodyReader` to the flow's [`BodyRead`]
/// abstraction. `is_complete` uses only public API: the fixed-length
/// reader's pub `remaining` field and the chunked reader's pub `is_done()`
/// (the enum's own `is_done` method is private). The generic bound keeps
/// the unnameable private `BufferingReader` out of this crate's types.
impl<B: embedded_io_async::Read> BodyRead for BodyReader<B> {
    type Error = reqwless::Error;

    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        embedded_io_async::Read::read(self, buf).await
    }

    fn is_complete(&self) -> bool {
        match self {
            BodyReader::Empty => true,
            BodyReader::FixedLength(r) => r.remaining == 0,
            BodyReader::Chunked(r) => r.is_done(),
            BodyReader::ToEnd(_) => false,
        }
    }
}

/// Production [`SendIo`] adapter. Owns the TCP socket and the TLS
/// connection across the flow's steps.
///
/// embassy-net 0.9's `TcpClient::connect` ties the returned connection's
/// lifetime to the client borrow through a GAT, which cannot be stored in
/// a struct field; `TcpSocket` borrows only its buffers, so every lifetime
/// here is the adapter's own parameter and no self-referential borrows
/// arise. The buffers are taken (Option) exactly once per send.
struct ProdIo<'a> {
    stack: Stack<'static>,
    tcp_rx: Option<&'a mut [u8]>,
    tcp_tx: Option<&'a mut [u8]>,
    tls_read: Option<&'a mut [u8]>,
    tls_write: Option<&'a mut [u8]>,
    socket: Option<TcpSocket<'a>>,
    tls: Option<TlsConnection<'a, TcpSocket<'a>, Aes128GcmSha256>>,
}

impl<'a> SendIo for ProdIo<'a> {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
    }

    fn clock_synchronized(&self) -> bool {
        crate::clock::is_synchronized()
    }

    async fn connect(&mut self, host: &str, port: u16) -> Result<(), FlowError> {
        let dns = DnsSocket::new(self.stack);
        let ip = dns
            .get_host_by_name(host, AddrType::IPv4)
            .await
            .map_err(|_| FlowError::Connect)?;
        // The IPv4-only stack accepts SocketAddrV4, not a dual-stack SocketAddr.
        let core::net::IpAddr::V4(ip) = ip else {
            return Err(FlowError::Connect);
        };
        let rx = self.tcp_rx.take().ok_or(FlowError::Connect)?;
        let tx = self.tcp_tx.take().ok_or(FlowError::Connect)?;
        let mut socket = TcpSocket::new(self.stack, rx, tx);
        socket
            .connect(core::net::SocketAddrV4::new(ip, port))
            .await
            .map_err(|_| FlowError::Connect)?;
        self.socket = Some(socket);
        Ok(())
    }

    async fn handshake(&mut self, server_name: &str) -> Result<(), FlowError> {
        let socket = self.socket.take().ok_or(FlowError::Tls)?;
        let tls_read = self.tls_read.take().ok_or(FlowError::Tls)?;
        let tls_write = self.tls_write.take().ok_or(FlowError::Tls)?;
        // R1/C2: WebPKI verifier against the pinned root, SNI + SAN
        // hostname verification, validity dates against the synchronized
        // clock, hardware TRNG randomness. TlsContext is consumed by
        // `open`, so nothing borrows the local config afterwards.
        let tls_config = TlsConfig::new().with_server_name(server_name);
        let verifier: CertVerifier<Aes128GcmSha256, SyncedClock, CERT_SIZE> = CertVerifier::new(
            Certificate::X509(include_bytes!("../certs/telegram_root_ca.der")),
        );
        let mut tls: TlsConnection<'a, TcpSocket<'a>, Aes128GcmSha256> =
            TlsConnection::new(socket, tls_read, tls_write);
        if let Err(e) = tls.open(TlsContext::new(&tls_config, verifier)).await {
            warn!("TLS handshake failed: {:?}", defmt::Debug2Format(&e));
            return Err(map_tls_error(e));
        }
        self.tls = Some(tls);
        Ok(())
    }

    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), FlowError> {
        let tls = self.tls.as_mut().ok_or(FlowError::Transport)?;
        embedded_io_async::Write::write_all(tls, bytes)
            .await
            .map_err(|_| FlowError::Transport)
    }

    async fn flush(&mut self) -> Result<(), FlowError> {
        // B1: sends the buffered TLS record(s) and — with the default
        // FlushPolicy::Strict — flushes the transport, so the complete
        // request is on the wire before the response read begins.
        let tls = self.tls.as_mut().ok_or(FlowError::Transport)?;
        embedded_io_async::Write::flush(tls)
            .await
            .map_err(|_| FlowError::Transport)
    }

    async fn read_response(
        &mut self,
        head_buf: &mut [u8],
        body_buf: &mut [u8],
    ) -> Result<ResponseInfo, FlowError> {
        let tls = self.tls.as_mut().ok_or(FlowError::Transport)?;
        let response = Response::read(tls, Method::POST, head_buf)
            .await
            .map_err(|e| classify_reqwless_error(e, true))?;

        let status = response.status.0;
        // H3: log the status only — never dump response bodies (they can
        // echo request data) to the device log.
        info!("Telegram HTTP status: {}", status);

        // A2: inspect the RAW headers before consuming the body —
        // reqwless 0.14 keeps only the last Content-Length and prefers
        // FixedLength ahead of Chunked, so ambiguous framing must be
        // rejected here.
        let inspection =
            inspect_headers(response.headers()).map_err(|_| FlowError::Malformed)?;

        // M7: reject oversized bodies BEFORE reading so a capacity error
        // is distinguishable from a Telegram rejection.
        if let HeaderInspection::FixedLength(len) = inspection {
            if len > body_buf.len() {
                warn!("Telegram response too large: {} bytes", len);
                return Err(FlowError::Capacity);
            }
        }

        let framing = match inspection {
            HeaderInspection::FixedLength(_) => Framing::FixedLength,
            HeaderInspection::Chunked => Framing::Chunked,
            HeaderInspection::CloseDelimited => Framing::CloseDelimited,
        };
        let close_delimited = matches!(inspection, HeaderInspection::CloseDelimited);

        let mut reader = response.body().reader();
        // For fixed-length framing, slice the buffer to the content
        // length: FixedLengthBodyReader's read does not cap the caller's
        // buffer, so an unsliced buffer could underflow its `remaining`;
        // sliced, capacity exhaustion is impossible by construction and
        // the loop's completion signal (remaining == 0) is exact.
        let read_buf: &mut [u8] = match inspection {
            HeaderInspection::FixedLength(len) => &mut body_buf[..len],
            _ => &mut body_buf[..],
        };
        let outcome = read_body_bounded(&mut reader, read_buf, close_delimited).await;
        let body_len = match outcome {
            BodyOutcome::Complete(n) => n,
            BodyOutcome::Capacity => return Err(FlowError::Capacity),
            BodyOutcome::Incomplete => return Err(FlowError::Incomplete),
            BodyOutcome::Read(e) => return Err(map_body_read_error(framing, e)),
        };
        Ok(ResponseInfo { status, body_len })
    }
}

/// Send the Telegram message over an authenticated TLS connection.
///
/// Clock policy (C2 phase 3): refuses to connect unless the clock has been
/// synchronized, because when `TlsClock::now()` returns `None` the
/// upstream WebPKI verifier degrades date checking (latest-notBefore
/// substitution, which makes notBefore checks vacuous). The gate itself
/// lives in tls_gate/send_flow so the host suite covers it.
///
/// Randomness (C1): all handshake key material is drawn from the hardware
/// TRNG through the `embassy-crypto` RNG driver (`crate::rng`), fresh for
/// every connection including connections following failed attempts.
///
/// Sequencing (A4/A6): the order of operations — gate, connect,
/// handshake, single POST, bounded read, absolute-deadline checks — is
/// executed by `run_send_flow` in src/send_flow.rs; this function only
/// constructs the production adapter and maps the outcome.
pub async fn send_telegram_message(
    stack: &Stack<'static>,
    ctx: &mut TelegramCtx,
) -> Result<(), TelegramError> {
    let TelegramCtx {
        tls_read,
        tls_write,
        tcp_rx,
        tcp_tx,
        rx_buf,
        body_buf,
    } = ctx;

    let creds = Credentials {
        bot_token: config::TELEGRAM_BOT_TOKEN,
        chat_id: config::TELEGRAM_CHAT_ID,
        message: config::TELEGRAM_MESSAGE,
    };

    let mut io = ProdIo {
        stack: *stack,
        tcp_rx: Some(&mut **tcp_rx),
        tcp_tx: Some(&mut **tcp_tx),
        tls_read: Some(&mut **tls_read),
        tls_write: Some(&mut **tls_write),
        socket: None,
        tls: None,
    };

    info!("Sending HTTPS POST request to Telegram...");

    let result = with_timeout(Duration::from_secs(HTTPS_TIMEOUT_S), async {
        run_send_flow::<_, { BODY_JSON_SIZE }>(
            &mut io,
            &creds,
            TELEGRAM_HOST,
            443,
            HTTPS_TIMEOUT_S * 1000,
            &mut **rx_buf,
            &mut **body_buf,
        )
        .await
    })
    .await;

    match result {
        Ok(Ok(())) => {
            info!("Telegram message accepted (ok:true)");
            Ok(())
        }
        Ok(Err(e)) => {
            match e {
                FlowError::NoTrustworthyClock => warn!("refusing TLS: clock not synchronized"),
                FlowError::Rejected => {
                    warn!("Telegram explicitly rejected the message (ok:false)")
                }
                FlowError::Malformed => {
                    warn!("Telegram reply was malformed or untrustworthy JSON")
                }
                _ => {}
            }
            Err(map_flow_error(e))
        }
        Err(_) => Err(TelegramError::Timeout),
    }
}
