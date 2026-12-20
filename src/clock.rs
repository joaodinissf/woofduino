//! Clock trust for certificate validation (C2 remediation, phase 3).
//!
//! Policy: TLS is refused until an SNTP sync succeeds. After a sync, Unix
//! time is maintained from the Embassy monotonic clock, so it cannot be
//! lost in the middle of a handshake. `src/tls.rs` checks
//! `is_synchronized()` before connecting. When `TlsClock::now()` returns
//! `None`, the pinned WebPKI verifier uses the latest `notBefore` in
//! the presented chain as its verification time. That fallback can
//! accept certificates that are not yet valid at the actual time.
//!
//! SNTP is unauthenticated UDP: an on-path attacker can shift time within
//! certificate validity windows. The plausibility bounds in `ntp.rs` limit
//! but do not eliminate this; authenticated time (NTS) or provisioned time
//! would be needed for a stronger guarantee. This matches the MicroPython
//! implementation, which also uses unauthenticated SNTP and refuses to send
//! without a sync. See ADR-TLS-ARCHITECTURE.md section 5.
//!
//! Storage (R8): the sync anchor lives in a
//! `critical_section::Mutex<RefCell<Option<ClockAnchor>>>` instead of
//! atomics — `thumbv8m.main-none-eabihf` has no native 64-bit atomics
//! (`rustc --print cfg` lists target_has_atomic = 8/16/32/ptr only). The
//! anchor is `Copy`, so readers copy it out inside one short critical
//! section and do the monotonic arithmetic outside it; both fields are
//! published in a single critical section, so no reader can observe a torn
//! anchor. `None` is the explicit unsynchronized state. No critical section
//! is ever held across an await.

use core::cell::RefCell;

use critical_section::Mutex;
use embassy_net::dns::{DnsQueryType, DnsSocket};
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{IpAddress, IpEndpoint, Stack};
use embassy_time::{Duration, Instant, with_timeout};
use embedded_tls::TlsClock;

use crate::ntp;

const NTP_SERVER: &str = "pool.ntp.org";
const NTP_PORT: u16 = 123;
/// Bounded sync: at most this many attempts, each individually timed out.
const SYNC_ATTEMPTS: usize = 3;
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);

/// Coherent clock snapshot: Unix time at the monotonic tick it was sampled.
#[derive(Clone, Copy)]
struct ClockAnchor {
    unix_seconds: u64,
    ticks: u64,
}

/// `None` = not synchronized (explicit unsynchronized state).
static ANCHOR: Mutex<RefCell<Option<ClockAnchor>>> = Mutex::new(RefCell::new(None));

// `Format` is derived only when diagnostic logging is compiled in (see
// src/logging.rs); log arguments are discarded unevaluated otherwise.
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ClockError {
    Dns,
    NoAddress,
    Socket,
    Timeout,
    InvalidResponse,
    /// The UDP reply did not come from the exact server endpoint we
    /// queried (review finding A1).
    WrongEndpoint,
}

/// True once an SNTP sync has succeeded this boot.
pub fn is_synchronized() -> bool {
    critical_section::with(|cs| ANCHOR.borrow_ref(cs).is_some())
}

/// Current Unix time, or `None` until synchronized. After a sync the time
/// is derived from the monotonic clock, so it remains available throughout
/// certificate verification. The anchor is copied out under a short
/// critical section; the elapsed-time arithmetic runs outside it.
pub fn now_unix() -> Option<u64> {
    let anchor = critical_section::with(|cs| *ANCHOR.borrow_ref(cs));
    anchor.map(|a| {
        let elapsed = Instant::now().duration_since(Instant::from_ticks(a.ticks));
        a.unix_seconds + elapsed.as_secs()
    })
}

/// `TlsClock` implementation for the WebPKI verifier. Returns `None` until
/// synchronized — `src/tls.rs` refuses to connect in that state.
pub struct SyncedClock;

impl TlsClock for SyncedClock {
    fn now() -> Option<u64> {
        now_unix()
    }
}

/// Synchronize the clock via SNTP. Bounded: at most `SYNC_ATTEMPTS`
/// attempts, each wrapped in `ATTEMPT_TIMEOUT`. The caller additionally
/// bounds the whole call (DNS included) with its own timeout. On success
/// the Unix time is anchored to the monotonic clock.
pub async fn synchronize(stack: &Stack<'static>) -> Result<(), ClockError> {
    let dns = DnsSocket::new(*stack);
    let addrs = dns
        .query(NTP_SERVER, DnsQueryType::A)
        .await
        .map_err(|_| ClockError::Dns)?;
    let addr: IpAddress = *addrs.first().ok_or(ClockError::NoAddress)?;

    let mut rx_meta = [PacketMetadata::EMPTY; 1];
    let mut rx_buf = [0u8; 64];
    let mut tx_meta = [PacketMetadata::EMPTY; 1];
    let mut tx_buf = [0u8; ntp::NTP_PACKET_SIZE];
    let mut socket = UdpSocket::new(*stack, &mut rx_meta, &mut rx_buf, &mut tx_meta, &mut tx_buf);
    socket.bind(0).map_err(|_| ClockError::Socket)?;

    let mut last_err = ClockError::Timeout;
    for _ in 0..SYNC_ATTEMPTS {
        match try_once(&mut socket, addr).await {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// One bounded SNTP attempt. The transmit timestamp field carries a fresh
/// random 64-bit nonce: the server echoes it in the originate field, which
/// lets us reject responses that do not answer this exact query (full
/// 64-bit comparison, R7).
async fn try_once(socket: &mut UdpSocket<'_>, addr: IpAddress) -> Result<(), ClockError> {
    let mut nonce = [0u8; 8];
    embassy_crypto::rng_fill_bytes(&mut nonce);
    let query = ntp::build_query(&nonce);

    with_timeout(ATTEMPT_TIMEOUT, async {
        socket
            .send_to(&query, (addr, NTP_PORT))
            .await
            .map_err(|_| ClockError::Socket)?;
        let mut buf = [0u8; 64];
        let (n, meta) = core::future::poll_fn(|cx| socket.poll_recv_from(&mut buf, cx))
            .await
            .map_err(|_| ClockError::Socket)?;
        // A1: accept the sample only if it arrives from the exact endpoint
        // we queried. The socket is bound to an ephemeral port, so without
        // this check any host able to send a UDP datagram to that port
        // could supply the time sample.
        if meta.endpoint != IpEndpoint::new(addr, NTP_PORT) {
            return Err(ClockError::WrongEndpoint);
        }
        let sample =
            ntp::parse_response(&buf[..n], &nonce).map_err(|_| ClockError::InvalidResponse)?;
        // Publish both fields coherently in a single critical section.
        let anchor = ClockAnchor {
            unix_seconds: sample.unix_seconds,
            ticks: Instant::now().as_ticks(),
        };
        critical_section::with(|cs| ANCHOR.replace(cs, Some(anchor)));
        Ok(())
    })
    .await
    .map_err(|_| ClockError::Timeout)?
}
