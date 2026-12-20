//! Clock trust for certificate validation (C2 remediation, phase 3).
//!
//! Policy: TLS is refused until an SNTP sync succeeds. After a sync, Unix
//! time is maintained from the Embassy monotonic clock, so it cannot be
//! lost in the middle of a handshake. `src/tls.rs` checks
//! `is_synchronized()` before connecting because the upstream WebPKI
//! verifier skips certificate date checks when `TlsClock::now()` returns
//! `None`.
//!
//! SNTP is unauthenticated UDP: an on-path attacker can shift time within
//! certificate validity windows. The plausibility bounds in `ntp.rs` limit
//! but do not eliminate this; authenticated time (NTS) or provisioned time
//! would be needed for a stronger guarantee. This matches the MicroPython
//! implementation, which also uses unauthenticated SNTP and refuses to send
//! without a sync. See ADR-TLS-ARCHITECTURE.md section 5.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use embassy_net::dns::{DnsQueryType, DnsSocket};
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{IpAddress, Stack};
use embassy_time::{Duration, Instant, with_timeout};
use embedded_tls::TlsClock;

use crate::ntp;

const NTP_SERVER: &str = "pool.ntp.org";
const NTP_PORT: u16 = 123;
/// Bounded sync: at most this many attempts, each individually timed out.
const SYNC_ATTEMPTS: usize = 3;
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);

static SYNCHRONIZED: AtomicBool = AtomicBool::new(false);
static SYNC_UNIX_SECONDS: AtomicU64 = AtomicU64::new(0);
static SYNC_TICKS: AtomicU64 = AtomicU64::new(0);

#[derive(defmt::Format)]
pub enum ClockError {
    Dns,
    NoAddress,
    Socket,
    Timeout,
    InvalidResponse,
}

/// True once an SNTP sync has succeeded this boot.
pub fn is_synchronized() -> bool {
    SYNCHRONIZED.load(Ordering::Relaxed)
}

/// Current Unix time, or `None` until synchronized. After a sync the time
/// is derived from the monotonic clock, so it remains available throughout
/// certificate verification.
pub fn now_unix() -> Option<u64> {
    if !is_synchronized() {
        return None;
    }
    let sync_ticks = SYNC_TICKS.load(Ordering::Relaxed);
    let elapsed = Instant::now().duration_since(Instant::from_ticks(sync_ticks));
    Some(SYNC_UNIX_SECONDS.load(Ordering::Relaxed) + elapsed.as_secs())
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

/// One bounded SNTP attempt. The transmit timestamp is a random nonce: the
/// server echoes it in the originate field, which lets us reject responses
/// that do not answer this exact query.
async fn try_once(socket: &mut UdpSocket<'_>, addr: IpAddress) -> Result<(), ClockError> {
    let mut ts_bytes = [0u8; 8];
    embassy_crypto::rng_fill_bytes(&mut ts_bytes);
    let transmit_ts = u64::from_be_bytes(ts_bytes);
    let query = ntp::build_query(transmit_ts);

    with_timeout(ATTEMPT_TIMEOUT, async {
        socket
            .send_to(&query, (addr, NTP_PORT))
            .await
            .map_err(|_| ClockError::Socket)?;
        let mut buf = [0u8; 64];
        let (n, _meta) = core::future::poll_fn(|cx| socket.poll_recv_from(&mut buf, cx))
            .await
            .map_err(|_| ClockError::Socket)?;
        let sample =
            ntp::parse_response(&buf[..n], transmit_ts).map_err(|_| ClockError::InvalidResponse)?;
        SYNC_UNIX_SECONDS.store(sample.unix_seconds, Ordering::Relaxed);
        SYNC_TICKS.store(Instant::now().ticks(), Ordering::Relaxed);
        SYNCHRONIZED.store(true, Ordering::Relaxed);
        Ok(())
    })
    .await
    .map_err(|_| ClockError::Timeout)?
}
