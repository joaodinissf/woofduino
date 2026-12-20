//! Pure SNTP (RFC 4330) packet logic for the clock sync in `clock.rs`.
//!
//! No external dependencies (core only) so this file is host-testable:
//!   rustc --test --edition 2021 src/ntp.rs -o /tmp/ntp_test && /tmp/ntp_test

/// NTP epoch (1900-01-01) to Unix epoch (1970-01-01) offset, in seconds.
pub const NTP_UNIX_EPOCH_OFFSET: u64 = 2_208_988_800;

/// NTP packet size without extension fields.
pub const NTP_PACKET_SIZE: usize = 48;

/// Plausibility window for a Unix timestamp: 2024-01-01 ..= 2100-01-01.
/// Certificates this device validates are issued in this era; a clock
/// outside it is wrong regardless of what the network claims.
const MIN_PLAUSIBLE_UNIX: u64 = 1_704_067_200; // 2024-01-01T00:00:00Z
const MAX_PLAUSIBLE_UNIX: u64 = 4_102_444_800; // 2100-01-01T00:00:00Z

#[derive(Debug, PartialEq, Eq)]
pub enum NtpError {
    TooShort,
    NotServerMode,
    InvalidStratum,
    OriginateMismatch,
    ZeroTransmitTimestamp,
    ImplausibleTime,
}

/// A validated server response.
#[derive(Debug, PartialEq, Eq)]
pub struct NtpSample {
    /// Unix seconds from the server's transmit timestamp.
    pub unix_seconds: u64,
}

/// Build a client query packet. `transmit_ts` is an NTP-era timestamp
/// (seconds since 1900) placed in the transmit field; the server echoes it
/// in the originate field, which lets the client reject responses that do
/// not answer this exact query (off-path spoof resistance). Callers should
/// draw it from the hardware RNG.
pub fn build_query(transmit_ts: u64) -> [u8; NTP_PACKET_SIZE] {
    let mut pkt = [0u8; NTP_PACKET_SIZE];
    // LI = 0, version = 4, mode = 3 (client): 0b00_100_011
    pkt[0] = 0x23;
    pkt[40..48].copy_from_slice(&transmit_ts.to_be_bytes());
    pkt
}

/// Parse and validate a server response. `expected_originate_ts` must equal
/// the transmit timestamp this client sent.
pub fn parse_response(buf: &[u8], expected_originate_ts: u64) -> Result<NtpSample, NtpError> {
    if buf.len() < NTP_PACKET_SIZE {
        return Err(NtpError::TooShort);
    }
    let mode = buf[0] & 0x07;
    if mode != 4 && mode != 5 {
        // 4 = server, 5 = broadcast; anything else is not an answer to us.
        return Err(NtpError::NotServerMode);
    }
    let stratum = buf[1];
    if stratum == 0 || stratum > 15 {
        // 0 = kiss-o'-death / unsynchronized; >15 is invalid.
        return Err(NtpError::InvalidStratum);
    }
    let originate = u64::from_be_bytes(buf[24..32].try_into().map_err(|_| NtpError::TooShort)?);
    if originate != expected_originate_ts {
        return Err(NtpError::OriginateMismatch);
    }
    let transmit = u64::from_be_bytes(buf[40..48].try_into().map_err(|_| NtpError::TooShort)?);
    if transmit == 0 {
        return Err(NtpError::ZeroTransmitTimestamp);
    }
    let unix_seconds = transmit
        .checked_sub(NTP_UNIX_EPOCH_OFFSET)
        .ok_or(NtpError::ImplausibleTime)?;
    if !is_plausible_unix_time(unix_seconds) {
        return Err(NtpError::ImplausibleTime);
    }
    Ok(NtpSample { unix_seconds })
}

/// Plausibility bound for a Unix timestamp (see MIN/MAX_PLAUSIBLE_UNIX).
pub fn is_plausible_unix_time(unix_seconds: u64) -> bool {
    (MIN_PLAUSIBLE_UNIX..=MAX_PLAUSIBLE_UNIX).contains(&unix_seconds)
}

/// Civil year of a Unix timestamp (proleptic Gregorian, floor semantics).
/// Howard Hinnant's civil_from_days algorithm; used by tests and for
/// plausibility reporting.
pub fn unix_year(unix_seconds: u64) -> u64 {
    let z = (unix_seconds / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let m = mp + if mp < 10 { 3 } else { -9 }; // [1, 12]
    (y + if m <= 2 { 1 } else { 0 }) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NTP-era timestamp for a Unix time.
    fn ntp_ts(unix: u64) -> u64 {
        unix + NTP_UNIX_EPOCH_OFFSET
    }

    /// Build a synthetic server response echoing `originate` and carrying
    /// `transmit_unix` as its transmit timestamp.
    fn response(
        mode: u8,
        stratum: u8,
        originate: u64,
        transmit_unix: u64,
    ) -> [u8; NTP_PACKET_SIZE] {
        let mut pkt = [0u8; NTP_PACKET_SIZE];
        pkt[0] = 0x20 | mode; // LI=0, VN=4, mode
        pkt[1] = stratum;
        pkt[24..32].copy_from_slice(&originate.to_be_bytes());
        pkt[40..48].copy_from_slice(&ntp_ts(transmit_unix).to_be_bytes());
        pkt
    }

    #[test]
    fn query_layout() {
        let ts = 0x0123_4567_89AB_CDEF;
        let pkt = build_query(ts);
        assert_eq!(pkt[0], 0x23); // VN=4, mode=3
        assert_eq!(u64::from_be_bytes(pkt[40..48].try_into().unwrap()), ts);
        assert_eq!(pkt[1..40].iter().all(|&b| b == 0), true);
    }

    #[test]
    fn valid_response_parses() {
        let query_ts = 0xDEAD_BEEF_1234_5678;
        // 2026-01-01T00:00:00Z
        let resp = response(4, 2, query_ts, 1_767_225_600);
        let sample = parse_response(&resp, query_ts).unwrap();
        assert_eq!(sample.unix_seconds, 1_767_225_600);
        assert_eq!(unix_year(sample.unix_seconds), 2026);
        // Broadcast mode is also accepted.
        let resp = response(5, 2, query_ts, 1_767_225_600);
        assert!(parse_response(&resp, query_ts).is_ok());
    }

    #[test]
    fn rejects_wrong_originate() {
        let resp = response(4, 2, 0x1111, 1_767_225_600);
        assert_eq!(
            parse_response(&resp, 0x2222),
            Err(NtpError::OriginateMismatch)
        );
    }

    #[test]
    fn rejects_non_server_mode() {
        let resp = response(3, 2, 0x1111, 1_767_225_600); // client mode
        assert_eq!(parse_response(&resp, 0x1111), Err(NtpError::NotServerMode));
    }

    #[test]
    fn rejects_bad_stratum() {
        let resp = response(4, 0, 0x1111, 1_767_225_600); // kiss-o'-death
        assert_eq!(parse_response(&resp, 0x1111), Err(NtpError::InvalidStratum));
        let resp = response(4, 16, 0x1111, 1_767_225_600);
        assert_eq!(parse_response(&resp, 0x1111), Err(NtpError::InvalidStratum));
    }

    #[test]
    fn rejects_zero_transmit() {
        let mut resp = response(4, 2, 0x1111, 1_767_225_600);
        resp[40..48].copy_from_slice(&0u64.to_be_bytes());
        assert_eq!(
            parse_response(&resp, 0x1111),
            Err(NtpError::ZeroTransmitTimestamp)
        );
    }

    #[test]
    fn rejects_pre_1970_and_implausible_times() {
        // NTP-era timestamp before the Unix epoch offset.
        let mut resp = response(4, 2, 0x1111, 1_767_225_600);
        resp[40..48].copy_from_slice(&1_000_000u64.to_be_bytes());
        assert_eq!(
            parse_response(&resp, 0x1111),
            Err(NtpError::ImplausibleTime)
        );
        // 2023-01-01: before the plausibility window.
        let resp = response(4, 2, 0x1111, 1_672_531_200);
        assert_eq!(
            parse_response(&resp, 0x1111),
            Err(NtpError::ImplausibleTime)
        );
        // 2101-01-01: after the plausibility window.
        let resp = response(4, 2, 0x1111, 4_133_980_800);
        assert_eq!(
            parse_response(&resp, 0x1111),
            Err(NtpError::ImplausibleTime)
        );
    }

    #[test]
    fn rejects_short_buffer() {
        assert_eq!(parse_response(&[0u8; 20], 0), Err(NtpError::TooShort));
    }

    #[test]
    fn plausibility_boundaries() {
        assert!(!is_plausible_unix_time(1_704_067_199)); // 2023-12-31T23:59:59Z
        assert!(is_plausible_unix_time(1_704_067_200)); // 2024-01-01T00:00:00Z
        assert!(is_plausible_unix_time(4_102_444_800)); // 2100-01-01T00:00:00Z
        assert!(!is_plausible_unix_time(4_102_444_801));
    }

    #[test]
    fn civil_year_known_answers() {
        assert_eq!(unix_year(0), 1970);
        assert_eq!(unix_year(951_782_400), 2000); // 2000-02-29 (leap day)
        assert_eq!(unix_year(1_704_067_200), 2024);
        assert_eq!(unix_year(1_767_225_600), 2026);
        assert_eq!(unix_year(4_102_444_800), 2100);
    }
}
