//! Minimal SNTP (RFC 5905) client codec: query construction and response
//! parsing/validation, pure functions with no I/O.
//!
//! Wire format: a 48-byte packet. The transmit timestamp (bytes 40..48) is
//! an NTP fixed-point value: a 32-bit seconds word (40..44) followed by a
//! 32-bit fractional word (44..48). Seconds are counted from the NTP epoch
//! (1900-01-01) and wrap every 2^32 seconds (~136 years); the most recent
//! wrap occurred on 2036-02-07T06:28:16Z. The era is resolved against the
//! documented plausibility window (2024..=2100), which is shorter than one
//! era, so at most one era candidate can fall inside it.

/// NTP packet size in bytes (no extension fields).
pub const NTP_PACKET_SIZE: usize = 48;
/// Seconds between 1900-01-01 (NTP epoch) and 1970-01-01 (Unix epoch).
pub const NTP_UNIX_EPOCH_OFFSET: u64 = 2_208_988_800;
/// 2024-01-01T00:00:00Z in Unix seconds: below this a sample is rejected.
pub const MIN_PLAUSIBLE_UNIX: u64 = 1_704_067_200;
/// 2100-01-01T00:00:00Z in Unix seconds: above this a sample is rejected.
pub const MAX_PLAUSIBLE_UNIX: u64 = 4_102_444_800;

/// Errors from parsing an SNTP server response. All variants are
/// fail-closed: any of them aborts the synchronization attempt.
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub enum NtpError {
    TooShort,
    NotServerMode,
    InvalidStratum,
    OriginateMismatch,
    ZeroTransmitTimestamp,
    ImplausibleTime,
    /// LI = 3 (alarm condition): the server itself is not synchronized.
    ServerUnsynchronized,
    /// Version number other than 3 or 4.
    UnsupportedVersion,
}

/// A validated time sample from one SNTP exchange.
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub struct NtpSample {
    /// Whole Unix seconds of the server transmit timestamp. The fractional
    /// word is validated for presence but truncated (sub-second precision is
    /// not required for certificate validity windows).
    pub unix_seconds: u64,
}

/// Returns true when `unix` lies inside the plausibility window
/// [2024-01-01, 2100-01-01].
pub fn is_plausible_unix_time(unix: u64) -> bool {
    unix >= MIN_PLAUSIBLE_UNIX && unix <= MAX_PLAUSIBLE_UNIX
}

/// Builds a 48-byte SNTP client query (LI=0, VN=4, mode=3).
///
/// `transmit_nonce` occupies the full 64-bit transmit-timestamp field
/// (bytes 40..48). Because an unsynchronized client has no trustworthy time
/// of its own, the field carries a fresh random nonce instead; the server
/// echoes it verbatim in the originate field (bytes 24..32), and the complete
/// 64-bit comparison authenticates the response to this exact query. NTP
/// servers only echo the field; they do not validate the client's time.
pub fn build_query(transmit_nonce: &[u8; 8]) -> [u8; NTP_PACKET_SIZE] {
    let mut pkt = [0u8; NTP_PACKET_SIZE];
    pkt[0] = 0x23; // LI = 0, VN = 4, mode = 3 (client)
    pkt[40..48].copy_from_slice(transmit_nonce);
    pkt
}

/// Decodes the 32-bit seconds word of an NTP fixed-point timestamp into
/// Unix seconds, resolving the 2036 era rollover against the plausibility
/// window. Returns `None` when no era candidate falls inside the window
/// (implausible) or when more than one does (ambiguous; cannot happen
/// because the window is shorter than one era, but guarded anyway).
fn decode_unix_seconds(field: u32) -> Option<u64> {
    const ERA_SECONDS: u64 = 1 << 32;
    let mut result: Option<u64> = None;
    for era in 0..4u64 {
        let ntp_seconds = era * ERA_SECONDS + u64::from(field);
        let Some(unix) = ntp_seconds.checked_sub(NTP_UNIX_EPOCH_OFFSET) else {
            continue;
        };
        if is_plausible_unix_time(unix) {
            if result.replace(unix).is_some() {
                return None;
            }
        }
    }
    result
}

/// Parses and validates a 48-byte SNTP server response.
///
/// `expected_originate` is the full 64-bit nonce sent in the query's
/// transmit field; the response's originate field (bytes 24..32) must match
/// it exactly, binding the response to this query.
///
/// Validation order: length, leap-indicator alarm, version, mode, stratum,
/// originate echo, then the transmit timestamp. The transmit timestamp is
/// decoded as RFC 5905 fixed-point: seconds word (bytes 40..44) plus
/// fraction word (bytes 44..48), with the 2036 era rollover resolved against
/// the plausibility window. An all-zero transmit field is the "unset"
/// sentinel; it is also ambiguous with the first second after the 2036
/// rollover, so it is rejected rather than guessed.
pub fn parse_response(buf: &[u8], expected_originate: &[u8; 8]) -> Result<NtpSample, NtpError> {
    if buf.len() < NTP_PACKET_SIZE {
        return Err(NtpError::TooShort);
    }
    let li = buf[0] >> 6;
    if li == 3 {
        return Err(NtpError::ServerUnsynchronized);
    }
    let version = (buf[0] >> 3) & 0x07;
    if version != 3 && version != 4 {
        return Err(NtpError::UnsupportedVersion);
    }
    let mode = buf[0] & 0x07;
    // Only mode 4 (server) is a valid reply to our mode-3 client query.
    // Mode 5 (broadcast) is not solicited by a client query and must not
    // be accepted: an attacker able to send a broadcast packet must not be
    // able to set the clock (review finding A1).
    if mode != 4 {
        return Err(NtpError::NotServerMode);
    }
    let stratum = buf[1];
    if stratum == 0 || stratum > 15 {
        return Err(NtpError::InvalidStratum);
    }
    if buf[24..32] != expected_originate[..] {
        return Err(NtpError::OriginateMismatch);
    }
    let seconds = u32::from_be_bytes(buf[40..44].try_into().map_err(|_| NtpError::TooShort)?);
    let fraction = u32::from_be_bytes(buf[44..48].try_into().map_err(|_| NtpError::TooShort)?);
    if seconds == 0 && fraction == 0 {
        return Err(NtpError::ZeroTransmitTimestamp);
    }
    let unix_seconds = decode_unix_seconds(seconds).ok_or(NtpError::ImplausibleTime)?;
    Ok(NtpSample { unix_seconds })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exact civil year of a Unix timestamp (proleptic Gregorian calendar,
    /// days-from-civil algorithm). Test/diagnostic helper only.
    fn unix_year(unix: u64) -> u64 {
        let z = (unix / 86400) as i64 + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let m = mp as i64 + if mp < 10 { 3 } else { -9 };
        (y + if m <= 2 { 1 } else { 0 }) as u64
    }

    const NONCE: [u8; 8] = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];

    /// Builds a wire-correct server response: the transmit timestamp is
    /// written as two separate big-endian u32 words (seconds, fraction),
    /// matching RFC 5905 fixed-point encoding. `first` is the LI/VN/mode
    /// byte, e.g. 0x24 = LI 0, VN 4, mode 4 (server).
    fn response(
        first: u8,
        stratum: u8,
        originate: &[u8; 8],
        seconds: u32,
        fraction: u32,
    ) -> [u8; NTP_PACKET_SIZE] {
        let mut buf = [0u8; NTP_PACKET_SIZE];
        buf[0] = first;
        buf[1] = stratum;
        buf[24..32].copy_from_slice(originate);
        buf[40..44].copy_from_slice(&seconds.to_be_bytes());
        buf[44..48].copy_from_slice(&fraction.to_be_bytes());
        buf
    }

    fn server_response(seconds: u32, fraction: u32) -> [u8; NTP_PACKET_SIZE] {
        response(0x24, 2, &NONCE, seconds, fraction)
    }

    #[test]
    fn build_query_layout() {
        let q = build_query(&NONCE);
        assert_eq!(q.len(), NTP_PACKET_SIZE);
        assert_eq!(q[0], 0x23);
        assert_eq!(&q[40..48], &NONCE);
        assert!(q[1..40].iter().all(|&b| b == 0));
    }

    #[test]
    fn reviewer_case_2026() {
        // Correctly encoded response for 2026-01-01T00:00:00Z:
        // NTP seconds 3976214400, fraction 0 -> Unix 1767225600.
        let buf = server_response(3_976_214_400, 0);
        let sample = parse_response(&buf, &NONCE).unwrap();
        assert_eq!(sample.unix_seconds, 1_767_225_600);
        assert_eq!(unix_year(sample.unix_seconds), 2026);
    }

    #[test]
    fn nonzero_fraction_truncates_to_whole_seconds() {
        // fraction 0x80000000 = 0.5 s; sub-second precision is truncated.
        let buf = server_response(3_976_214_400, 0x8000_0000);
        let sample = parse_response(&buf, &NONCE).unwrap();
        assert_eq!(sample.unix_seconds, 1_767_225_600);
    }

    #[test]
    fn last_second_before_rollover() {
        // Era 0 maximum field: 2036-02-07T06:28:15Z.
        let buf = server_response(u32::MAX, 0);
        let sample = parse_response(&buf, &NONCE).unwrap();
        assert_eq!(sample.unix_seconds, 2_085_978_495);
        assert_eq!(unix_year(sample.unix_seconds), 2036);
    }

    #[test]
    fn first_second_after_rollover() {
        // seconds word wrapped to 0 with a nonzero fraction: era 1.
        // 2036-02-07T06:28:16Z = Unix 2085978496.
        let buf = server_response(0, 1);
        let sample = parse_response(&buf, &NONCE).unwrap();
        assert_eq!(sample.unix_seconds, 2_085_978_496);
        assert_eq!(unix_year(sample.unix_seconds), 2036);
    }

    #[test]
    fn post_rollover_2040() {
        // Era 1 field for 2040-01-01T00:00:00Z.
        let buf = server_response(123_010_304, 0);
        let sample = parse_response(&buf, &NONCE).unwrap();
        assert_eq!(sample.unix_seconds, 2_208_988_800);
        assert_eq!(unix_year(sample.unix_seconds), 2040);
    }

    #[test]
    fn small_field_resolves_to_post_rollover_era() {
        // A small seconds word cannot be era 0 (pre-1970 underflow) and
        // resolves to era 1: 2^32 + 1000000 - 2208988800 = 2086978496 (~2036).
        let buf = server_response(1_000_000, 0);
        let sample = parse_response(&buf, &NONCE).unwrap();
        assert_eq!(sample.unix_seconds, 2_086_978_496);
    }

    #[test]
    fn all_zero_transmit_rejected() {
        let buf = server_response(0, 0);
        assert_eq!(
            parse_response(&buf, &NONCE),
            Err(NtpError::ZeroTransmitTimestamp)
        );
    }

    #[test]
    fn out_of_window_high() {
        // Era 0: 1995 (too early); era 1: 2131 (too late); era 2+: later.
        let buf = server_response(3_000_000_000, 0);
        assert_eq!(parse_response(&buf, &NONCE), Err(NtpError::ImplausibleTime));
    }

    #[test]
    fn out_of_window_low() {
        // 2023-12-31T23:59:59Z era 0 -> Unix 1704067199, just below the
        // window; era 1 lands in 2160, also outside.
        let buf = server_response(3_913_055_999, 0);
        assert_eq!(parse_response(&buf, &NONCE), Err(NtpError::ImplausibleTime));
    }

    #[test]
    fn window_boundaries() {
        // 2024-01-01T00:00:00Z and 2100-01-01T00:00:00Z are both accepted.
        // Era 0 field: 1704067200 + 2208988800 = 3913056000.
        let lo = server_response(3_913_056_000, 0);
        assert_eq!(
            parse_response(&lo, &NONCE).unwrap().unix_seconds,
            1_704_067_200
        );
        // Era 1 field: 4102444800 + 2208988800 - 2^32 = 2016466304.
        let hi = server_response(2_016_466_304, 0);
        assert_eq!(
            parse_response(&hi, &NONCE).unwrap().unix_seconds,
            4_102_444_800
        );
    }

    #[test]
    fn rejects_leap_alarm() {
        let buf = response(0xE4, 2, &NONCE, 3_976_214_400, 0); // LI = 3
        assert_eq!(
            parse_response(&buf, &NONCE),
            Err(NtpError::ServerUnsynchronized)
        );
    }

    #[test]
    fn rejects_unsupported_version() {
        let buf = response(0x2C, 2, &NONCE, 3_976_214_400, 0); // VN = 5
        assert_eq!(
            parse_response(&buf, &NONCE),
            Err(NtpError::UnsupportedVersion)
        );
        let buf = response(0x04, 2, &NONCE, 3_976_214_400, 0); // VN = 0
        assert_eq!(
            parse_response(&buf, &NONCE),
            Err(NtpError::UnsupportedVersion)
        );
    }

    #[test]
    fn accepts_version_3() {
        let buf = response(0x1C, 2, &NONCE, 3_976_214_400, 0); // VN = 3, mode 4
        assert!(parse_response(&buf, &NONCE).is_ok());
    }

    #[test]
    fn rejects_non_server_mode() {
        let buf = response(0x23, 2, &NONCE, 3_976_214_400, 0); // mode 3 (client)
        assert_eq!(parse_response(&buf, &NONCE), Err(NtpError::NotServerMode));
    }

    #[test]
    fn rejects_broadcast_mode_5() {
        // Mode 5 (broadcast) is not a valid reply to a client query; a
        // broadcast packet must never set the clock (review finding A1).
        let buf = response(0x25, 2, &NONCE, 3_976_214_400, 0); // mode 5
        assert_eq!(parse_response(&buf, &NONCE), Err(NtpError::NotServerMode));
    }

    #[test]
    fn rejects_bad_stratum() {
        let buf = response(0x24, 0, &NONCE, 3_976_214_400, 0);
        assert_eq!(parse_response(&buf, &NONCE), Err(NtpError::InvalidStratum));
        let buf = response(0x24, 16, &NONCE, 3_976_214_400, 0);
        assert_eq!(parse_response(&buf, &NONCE), Err(NtpError::InvalidStratum));
    }

    #[test]
    fn rejects_originate_mismatch() {
        let other = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33];
        let buf = response(0x24, 2, &other, 3_976_214_400, 0);
        assert_eq!(
            parse_response(&buf, &NONCE),
            Err(NtpError::OriginateMismatch)
        );
    }

    #[test]
    fn originate_comparison_uses_all_64_bits() {
        // Differ only in the fraction half of the echoed nonce.
        let mut other = NONCE;
        other[7] ^= 0x01;
        let buf = response(0x24, 2, &other, 3_976_214_400, 0);
        assert_eq!(
            parse_response(&buf, &NONCE),
            Err(NtpError::OriginateMismatch)
        );
    }

    #[test]
    fn rejects_short_packet() {
        let buf = server_response(3_976_214_400, 0);
        assert_eq!(parse_response(&buf[..47], &NONCE), Err(NtpError::TooShort));
        assert_eq!(parse_response(&[], &NONCE), Err(NtpError::TooShort));
    }

    #[test]
    fn plausibility_boundaries() {
        assert!(!is_plausible_unix_time(MIN_PLAUSIBLE_UNIX - 1));
        assert!(is_plausible_unix_time(MIN_PLAUSIBLE_UNIX));
        assert!(is_plausible_unix_time(MAX_PLAUSIBLE_UNIX));
        assert!(!is_plausible_unix_time(MAX_PLAUSIBLE_UNIX + 1));
    }

    #[test]
    fn unix_year_known_answers() {
        assert_eq!(unix_year(0), 1970);
        assert_eq!(unix_year(951_782_400), 2000);
        assert_eq!(unix_year(1_704_067_200), 2024);
        assert_eq!(unix_year(1_767_225_600), 2026);
        assert_eq!(unix_year(4_102_444_800), 2100);
    }
}
