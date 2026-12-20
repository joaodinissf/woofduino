// Pure build-time configuration validation for WoofDuino.
// No external dependencies so this file is host-testable without cargo:
//   rustc --test --edition 2021 config_validate.rs -o /tmp/cv && /tmp/cv
// Included by build.rs (via include!) — keep it dependency-free.
//
// All diagnostics are field-specific and NEVER include configuration
// values (H3: credentials must not leak into build logs).

/// JSON-escaped length helper, shared with the firmware via include!.
#[allow(dead_code)]
mod telegram_util {
    include!("src/telegram_util.rs");
}

fn missing(field: &str) -> String {
    format!("field '{field}' is missing")
}

/// Validate all configuration values before constants are generated (M6).
/// `None` means the key is absent from config.toml. Wrong-type values are
/// rejected earlier by build.rs's TOML extraction. Returns Err with a
/// sanitized, field-specific message that never echoes supplied values.
pub fn validate_config_values(
    ssid: Option<&str>,
    password: Option<&str>,
    token: Option<&str>,
    chat_id: Option<&str>,
    message: Option<&str>,
) -> Result<(), String> {
    let ssid = ssid.ok_or_else(|| missing("wifi.ssid"))?;
    if ssid.is_empty() || ssid.len() > 32 {
        return Err("field 'wifi.ssid' must be 1-32 UTF-8 bytes (CYW43 limit)".to_string());
    }

    let password = password.ok_or_else(|| missing("wifi.password"))?;
    // M6 round 2: the firmware always requests an encrypted join, so WPA2
    // passphrase rules apply — empty or too-short passwords must not reach
    // the driver's fixed buffers.
    if !(8..=64).contains(&password.len()) {
        return Err(
            "field 'wifi.password' must be 8-64 bytes for the encrypted join (CYW43 limit)"
                .to_string(),
        );
    }

    let token = token.ok_or_else(|| missing("telegram.bot_token"))?;
    if token.is_empty() || token.len() > 64 {
        return Err("field 'telegram.bot_token' must be 1-64 characters".to_string());
    }

    let chat_id = chat_id.ok_or_else(|| missing("telegram.chat_id"))?;
    if chat_id.is_empty() || chat_id.len() > 32 {
        return Err("field 'telegram.chat_id' must be 1-32 characters".to_string());
    }

    let message = message.ok_or_else(|| missing("telegram.message"))?;
    // M6 round 2: an empty message is rejected outright.
    if message.is_empty() {
        return Err("field 'telegram.message' must not be empty".to_string());
    }

    // M3/M6: the JSON-escaped request body must fit the firmware's buffer
    // (BODY_JSON_SIZE = 1024 in src/main.rs, incl. JSON overhead).
    let body_len =
        32 + telegram_util::json_escaped_len(chat_id) + telegram_util::json_escaped_len(message);
    if body_len > 1024 {
        return Err(
            "field 'telegram.message' is too long once JSON-escaped for the 1024-byte request buffer"
                .to_string(),
        );
    }

    // URL buffer check (URL_BUF_SIZE = 128 in src/main.rs).
    if 28 + token.len() + 12 > 128 {
        return Err(
            "field 'telegram.bot_token' is too long for the request URL buffer".to_string(),
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_SSID: Option<&str> = Some("TestNetwork");
    const GOOD_PASSWORD: Option<&str> = Some("correct horse battery staple");
    const GOOD_TOKEN: Option<&str> = Some("1234567890:ABCdefGHIjklMNOpqrsTUVwxyz");
    const GOOD_CHAT: Option<&str> = Some("123456789");
    const GOOD_MESSAGE: Option<&str> = Some("PicoWoof!");

    fn validate(
        ssid: Option<&str>,
        password: Option<&str>,
        token: Option<&str>,
        chat_id: Option<&str>,
        message: Option<&str>,
    ) -> Result<(), String> {
        validate_config_values(ssid, password, token, chat_id, message)
    }

    #[test]
    fn valid_config_passes() {
        assert!(validate(
            GOOD_SSID,
            GOOD_PASSWORD,
            GOOD_TOKEN,
            GOOD_CHAT,
            GOOD_MESSAGE
        )
        .is_ok());
    }

    #[test]
    fn missing_fields_fail_with_field_names() {
        let err = validate(None, GOOD_PASSWORD, GOOD_TOKEN, GOOD_CHAT, GOOD_MESSAGE).unwrap_err();
        assert!(err.contains("wifi.ssid"), "{err}");
        let err = validate(GOOD_SSID, None, GOOD_TOKEN, GOOD_CHAT, GOOD_MESSAGE).unwrap_err();
        assert!(err.contains("wifi.password"), "{err}");
        let err = validate(GOOD_SSID, GOOD_PASSWORD, None, GOOD_CHAT, GOOD_MESSAGE).unwrap_err();
        assert!(err.contains("telegram.bot_token"), "{err}");
        let err = validate(GOOD_SSID, GOOD_PASSWORD, GOOD_TOKEN, None, GOOD_MESSAGE).unwrap_err();
        assert!(err.contains("telegram.chat_id"), "{err}");
        let err = validate(GOOD_SSID, GOOD_PASSWORD, GOOD_TOKEN, GOOD_CHAT, None).unwrap_err();
        assert!(err.contains("telegram.message"), "{err}");
    }

    #[test]
    fn ssid_boundaries_including_multibyte() {
        let ok = |s: &str| validate(Some(s), GOOD_PASSWORD, GOOD_TOKEN, GOOD_CHAT, GOOD_MESSAGE);
        // 32 bytes exactly: OK; 33: fail; empty: fail.
        assert!(ok(&"a".repeat(32)).is_ok());
        assert!(ok(&"a".repeat(33)).is_err());
        assert!(ok("").is_err());
        // Multibyte: 16 x 'é' = 32 UTF-8 bytes: OK; 17 x 'é' = 34 bytes: fail.
        assert!(ok(&"é".repeat(16)).is_ok());
        assert!(ok(&"é".repeat(17)).is_err());
    }

    #[test]
    fn password_boundaries() {
        let ok = |p: &str| validate(GOOD_SSID, Some(p), GOOD_TOKEN, GOOD_CHAT, GOOD_MESSAGE);
        // Empty (M6 round 2): fail — the join is always encrypted.
        assert!(ok("").is_err());
        // 7 bytes: fail (WPA2 minimum is 8); 8 bytes: OK.
        assert!(ok("1234567").is_err());
        assert!(ok("12345678").is_ok());
        // 64 bytes: OK; 65 bytes: fail.
        assert!(ok(&"p".repeat(64)).is_ok());
        assert!(ok(&"p".repeat(65)).is_err());
    }

    #[test]
    fn telegram_field_boundaries() {
        // Empty message (M6 round 2): fail.
        let err = validate(GOOD_SSID, GOOD_PASSWORD, GOOD_TOKEN, GOOD_CHAT, Some("")).unwrap_err();
        assert!(err.contains("telegram.message"), "{err}");
        // Empty token / chat_id: fail.
        assert!(validate(GOOD_SSID, GOOD_PASSWORD, Some(""), GOOD_CHAT, GOOD_MESSAGE).is_err());
        assert!(validate(GOOD_SSID, GOOD_PASSWORD, GOOD_TOKEN, Some(""), GOOD_MESSAGE).is_err());
        // Oversized escaped body: fail.
        let long = "x".repeat(2000);
        assert!(validate(GOOD_SSID, GOOD_PASSWORD, GOOD_TOKEN, GOOD_CHAT, Some(&long)).is_err());
        // Oversized token (URL buffer): fail.
        let long_token = "T".repeat(200);
        assert!(validate(
            GOOD_SSID,
            GOOD_PASSWORD,
            Some(&long_token),
            GOOD_CHAT,
            GOOD_MESSAGE
        )
        .is_err());
    }

    #[test]
    fn diagnostics_never_echo_secrets() {
        // H3 sentinel test: dummy credentials must not appear in any diagnostic.
        const SENTINEL_PASSWORD: &str = "SuperSecretSentinel123";
        const SENTINEL_TOKEN: &str = "SentinelToken999";
        // Case 1: ssid too long (password present in the same config).
        let long_ssid = "a".repeat(40);
        let err = validate(
            Some(&long_ssid),
            Some(SENTINEL_PASSWORD),
            GOOD_TOKEN,
            GOOD_CHAT,
            GOOD_MESSAGE,
        )
        .unwrap_err();
        assert!(!err.contains(SENTINEL_PASSWORD), "leaked password: {err}");
        // Case 2: oversized token (both sentinels present in the config).
        let big_token = format!("{SENTINEL_TOKEN}{}", "T".repeat(200));
        let err = validate(
            GOOD_SSID,
            Some(SENTINEL_PASSWORD),
            Some(&big_token),
            GOOD_CHAT,
            GOOD_MESSAGE,
        )
        .unwrap_err();
        assert!(!err.contains(SENTINEL_PASSWORD), "leaked password: {err}");
        assert!(!err.contains(SENTINEL_TOKEN), "leaked token: {err}");
        // Case 3: empty message with sentinel password present.
        let err = validate(
            GOOD_SSID,
            Some(SENTINEL_PASSWORD),
            GOOD_TOKEN,
            GOOD_CHAT,
            Some(""),
        )
        .unwrap_err();
        assert!(!err.contains(SENTINEL_PASSWORD), "leaked password: {err}");
    }
}
