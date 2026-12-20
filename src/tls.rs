//! TLS transport ownership (R1/C2 remediation).
//!
//! This module takes direct ownership of TLS connection establishment.
//! The connection to Telegram is established as:
//!
//! ```text
//! DNS -> TCP -> embedded-tls handshake (WebPKI verifier, synchronized
//! clock, hardware TRNG randomness) -> on success ONLY, the already
//! authenticated stream is wrapped in reqwless' HttpConnection for HTTP
//! request/response processing.
//! ```
//!
//! There is no plaintext fallback: the `HttpConnection` is constructed only
//! after `TlsConnection::open()` returns `Ok(())`, so on any TLS error this
//! module returns before any HTTP byte is written and no application
//! credential (bot token, chat id, message) reaches an unauthenticated
//! peer. reqwless is used HTTP-only (its integrated TLS provider — NoClock,
//! Common-Name fallback — is not part of the build). See
//! ADR-TLS-ARCHITECTURE.md.

// Logging-disabled builds get the no-op macros from `#[macro_use]
// mod logging;` in main.rs (textual scope); enabled builds import
// defmt's macros here. Call sites are identical in both configurations.
#[cfg(feature = "defmt")]
use defmt::*;
use embassy_net::Stack;
use embassy_net::dns::DnsSocket;
use embassy_net::tcp::client::{TcpClient, TcpClientState};
use embassy_time::{Duration, with_timeout};
use embedded_alloc::LlffHeap as Heap;
use embedded_nal_async::{AddrType, Dns, TcpConnect};
use embedded_tls::webpki::CertVerifier;
use embedded_tls::{Aes128GcmSha256, Certificate, TlsConfig, TlsConnection, TlsContext, TlsError};
use reqwless::client::HttpConnection;
use reqwless::request::{Method, Request, RequestBuilder};
use reqwless::response::BodyReader;
use static_cell::ConstStaticCell;

use crate::clock::{self, SyncedClock};
use crate::config;
use crate::telegram_util::{
    BodyReadErrorKind, BodyReadFailure, Buf, Framing, TelegramReply, classify_body_read_failure,
    json_escape_into, telegram_reply,
};
use crate::tls_gate::{TlsPrecondition, check_tls_precondition};

const TELEGRAM_HOST: &str = "api.telegram.org";
/// H2: bound the complete HTTPS operation. A timeout after the POST was
/// sent leaves delivery uncertain — we never auto-retry the POST.
const HTTPS_TIMEOUT_S: u64 = 30;
// M7: the TLS record reader recommends >= 16,640 bytes for the receive
// buffer; a legal large record must not fail for buffer size.
const TLS_BUF_SIZE: usize = 16_640;
const RX_BUF_SIZE: usize = 4096;
const BODY_BUF_SIZE: usize = 4096;
const URL_BUF_SIZE: usize = 128;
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
    client_state: &'static mut TcpClientState<1, 1024, 1024>,
    rx_buf: &'static mut [u8; RX_BUF_SIZE],
    body_buf: &'static mut [u8; BODY_BUF_SIZE],
}

impl TelegramCtx {
    pub fn new() -> Self {
        static TLS_READ: ConstStaticCell<[u8; TLS_BUF_SIZE]> =
            ConstStaticCell::new([0; TLS_BUF_SIZE]);
        static TLS_WRITE: ConstStaticCell<[u8; TLS_BUF_SIZE]> =
            ConstStaticCell::new([0; TLS_BUF_SIZE]);
        static CLIENT_STATE: ConstStaticCell<TcpClientState<1, 1024, 1024>> =
            ConstStaticCell::new(TcpClientState::new());
        static RX_BUF: ConstStaticCell<[u8; RX_BUF_SIZE]> = ConstStaticCell::new([0; RX_BUF_SIZE]);
        static BODY_BUF: ConstStaticCell<[u8; BODY_BUF_SIZE]> =
            ConstStaticCell::new([0; BODY_BUF_SIZE]);
        Self {
            tls_read: TLS_READ.take(),
            tls_write: TLS_WRITE.take(),
            client_state: CLIENT_STATE.take(),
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

/// M7: classify reqwless errors from the HEADER phase (conn.send) so
/// genuinely different failures stay distinguishable. BufferTooSmall here
/// means the header receive buffer filled before the headers completed —
/// genuine capacity exhaustion.
fn classify_reqwless_error(
    e: reqwless::Error,
    buffer_too_small_means_capacity: bool,
) -> TelegramError {
    match e {
        reqwless::Error::BufferTooSmall => {
            if buffer_too_small_means_capacity {
                TelegramError::Capacity
            } else {
                TelegramError::Incomplete
            }
        }
        reqwless::Error::ConnectionAborted => TelegramError::Incomplete,
        reqwless::Error::Codec => TelegramError::Malformed,
        _ => TelegramError::Transport,
    }
}

/// M7 round 4: map a BODY-read error through the honest classification
/// table in telegram_util.rs. The framing is determined from reqwless's
/// public `BodyReader` enum before reading; chunked + BufferTooSmall is
/// genuinely ambiguous (capacity exhaustion vs mid-chunk truncation) and
/// is reported as CapacityOrIncomplete rather than guessed.
fn map_body_read_error(framing: Framing, e: reqwless::Error) -> TelegramError {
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
        BodyReadFailure::Capacity => TelegramError::Capacity,
        BodyReadFailure::Incomplete => TelegramError::Incomplete,
        BodyReadFailure::Malformed => TelegramError::Malformed,
        BodyReadFailure::Transport => TelegramError::Transport,
        BodyReadFailure::CapacityOrIncomplete => TelegramError::CapacityOrIncomplete,
    }
}

/// Map handshake failures onto application errors. Authentication failures
/// (chain, hostname, validity) are distinct from transport and other TLS
/// failures so the log shows why the connection was refused.
fn map_tls_error(e: TlsError) -> TelegramError {
    match e {
        TlsError::InvalidCertificate
        | TlsError::InvalidCertificateEntry
        | TlsError::InvalidSignature
        | TlsError::InvalidSignatureScheme
        | TlsError::MissingServerName => TelegramError::Authentication,
        TlsError::Io(_) | TlsError::ConnectionClosed => TelegramError::Transport,
        _ => TelegramError::Tls,
    }
}

/// Send the Telegram message over an authenticated TLS connection.
///
/// Clock policy (C2 phase 3): refuses to connect unless the clock has been
/// synchronized, because when `TlsClock::now()` returns `None` the upstream
/// WebPKI verifier degrades date checking (latest-notBefore substitution,
/// which makes notBefore checks vacuous).
///
/// Randomness (C1): all handshake key material is drawn from the hardware
/// TRNG through the `embassy-crypto` RNG driver (`crate::rng`), fresh for
/// every connection including connections following failed attempts.
pub async fn send_telegram_message(
    stack: &Stack<'static>,
    ctx: &mut TelegramCtx,
) -> Result<(), TelegramError> {
    // C2 fail-closed gate: when TlsClock::now() returns None the
    // upstream WebPKI verifier degrades date checking (it substitutes
    // the presented chain's latest notBefore as "now", which makes
    // notBefore checks vacuous — see the host test suite), so the
    // application refuses here — before any network I/O or
    // credentials — until the clock is synchronized. The decision
    // lives in tls_gate (pure, host-tested) so the gate itself is
    // covered by the host suite.
    match check_tls_precondition(clock::is_synchronized()) {
        TlsPrecondition::Permitted => {}
        TlsPrecondition::RefusedNoTrustworthyClock => {
            warn!("refusing TLS: clock not synchronized");
            return Err(TelegramError::NoTrustworthyClock);
        }
    }

    let TelegramCtx {
        tls_read,
        tls_write,
        client_state,
        rx_buf,
        body_buf,
    } = ctx;

    // Request path and JSON body (M3/M6: sizes validated at build time).
    let mut path = Buf::<URL_BUF_SIZE>::new();
    path.push_str("/bot").map_err(|_| TelegramError::Capacity)?;
    path.push_str(config::TELEGRAM_BOT_TOKEN)
        .map_err(|_| TelegramError::Capacity)?;
    path.push_str("/sendMessage")
        .map_err(|_| TelegramError::Capacity)?;

    let mut body = Buf::<BODY_JSON_SIZE>::new();
    body.push_str("{\"chat_id\":\"")
        .map_err(|_| TelegramError::Capacity)?;
    json_escape_into(&mut body, config::TELEGRAM_CHAT_ID).map_err(|_| TelegramError::Encode)?;
    body.push_str("\",\"text\":\"")
        .map_err(|_| TelegramError::Capacity)?;
    json_escape_into(&mut body, config::TELEGRAM_MESSAGE).map_err(|_| TelegramError::Encode)?;
    body.push_str("\"}").map_err(|_| TelegramError::Capacity)?;

    info!("Sending HTTPS POST request to Telegram...");

    let result = with_timeout(Duration::from_secs(HTTPS_TIMEOUT_S), async {
        // DNS (cancellable, bounded by the overall timeout).
        let dns = DnsSocket::new(*stack);
        let ip = dns
            .get_host_by_name(TELEGRAM_HOST, AddrType::IPv4)
            .await
            .map_err(|_| TelegramError::Transport)?;

        // TCP connect.
        let tcp_client = TcpClient::new(*stack, &mut **client_state);
        let tcp = tcp_client
            .connect(core::net::SocketAddr::new(ip, 443))
            .await
            .map_err(|_| TelegramError::Transport)?;

        // TLS handshake: WebPKI verifier against the pinned root, SNI +
        // SAN hostname verification, validity dates against the
        // synchronized clock, hardware TRNG randomness (R1/C2). Any error
        // returns here, before the HTTP connection is constructed.
        let tls_config = TlsConfig::new().with_server_name(TELEGRAM_HOST);
        let verifier: CertVerifier<Aes128GcmSha256, SyncedClock, CERT_SIZE> = CertVerifier::new(
            Certificate::X509(include_bytes!("../certs/telegram_root_ca.der")),
        );
        let mut tls: TlsConnection<'_, _, Aes128GcmSha256> =
            TlsConnection::new(tcp, &mut **tls_read, &mut **tls_write);
        if let Err(e) = tls.open(TlsContext::new(&tls_config, verifier)).await {
            warn!("TLS handshake failed: {:?}", defmt::Debug2Format(&e));
            return Err(map_tls_error(e));
        }

        // HTTP over the ALREADY-authenticated stream. `Plain` is only a
        // variant label: the transport is the encrypted, verified TLS
        // connection established above.
        let mut conn = HttpConnection::Plain(tls);
        let request = Request::new(Method::POST, path.as_str())
            .host(TELEGRAM_HOST)
            .headers(&[("Content-Type", "application/json")])
            .body(body.as_bytes())
            .build();
        let response = conn
            .send(request, &mut **rx_buf)
            .await
            .map_err(|e| classify_reqwless_error(e, true))?;

        let status = response.status.0;
        // H3: log the status only — never dump response bodies (they can
        // echo request data) to the device log.
        info!("Telegram HTTP status: {}", status);

        // M4: require a successful HTTP status before looking at the body.
        if !(200..300).contains(&status) {
            return Err(TelegramError::Http(status));
        }

        // M7: bounded response — reject oversized bodies BEFORE reading so a
        // capacity error is distinguishable from a Telegram rejection.
        let expected = response.content_length;
        if let Some(len) = expected {
            if len > body_buf.len() {
                warn!("Telegram response too large: {} bytes", len);
                return Err(TelegramError::Capacity);
            }
        }

        // M7 round 4: determine the framing from reqwless's public
        // BodyReader enum BEFORE reading, then classify body-read errors
        // through the honest table in telegram_util.rs. For fixed-length
        // bodies the buffer is sliced to the pre-checked content length, so
        // capacity exhaustion is impossible by construction and
        // BufferTooSmall means a TRUNCATED response (Incomplete). For
        // close-delimited bodies the library's one-byte probe makes
        // BufferTooSmall unambiguous (Capacity). For chunked bodies
        // BufferTooSmall is genuinely ambiguous — full buffer vs EOF
        // mid-chunk-data — and is reported as CapacityOrIncomplete.
        // Delivery is uncertain on any incomplete read: never auto-retry.
        let mut reader = response.body().reader();
        let framing = match &reader {
            BodyReader::FixedLength(_) | BodyReader::Empty => Framing::FixedLength,
            BodyReader::Chunked(_) => Framing::Chunked,
            BodyReader::ToEnd(_) => Framing::CloseDelimited,
        };
        let body_len = match expected {
            Some(len) => reader
                .read_to_end(&mut (**body_buf)[..len])
                .await
                .map_err(|e| map_body_read_error(framing, e))?,
            None => reader
                .read_to_end(&mut **body_buf)
                .await
                .map_err(|e| map_body_read_error(framing, e))?,
        };
        let body_str =
            core::str::from_utf8(&body_buf[..body_len]).map_err(|_| TelegramError::Malformed)?;

        // M4/M7: tri-state classification — an explicit Telegram rejection
        // (ok:false) is distinguishable from a malformed or untrustworthy
        // reply.
        match telegram_reply(body_str) {
            TelegramReply::Accepted => {
                info!("Telegram message accepted (ok:true)");
                Ok(())
            }
            TelegramReply::Rejected => {
                warn!("Telegram explicitly rejected the message (ok:false)");
                Err(TelegramError::Rejected)
            }
            TelegramReply::Malformed => {
                warn!("Telegram reply was malformed or untrustworthy JSON");
                Err(TelegramError::Malformed)
            }
        }
    })
    .await;

    match result {
        Ok(r) => r,
        Err(_) => Err(TelegramError::Timeout),
    }
}
