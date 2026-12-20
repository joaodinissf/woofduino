# Configuration Setup

This project uses configuration files to manage sensitive credentials like WiFi passwords and Telegram bot tokens. **Never commit the actual config files with real credentials to version control.**

## Rust Configuration

### Setup Steps

1. **Copy the template file:**

   ```bash
   cp config.template.toml config.toml
   ```

2. **Edit `config.toml` with your credentials:**

   ```toml
   [wifi]
   ssid = "YOUR_WIFI_SSID"
   password = "YOUR_WIFI_PASSWORD"

   [telegram]
   bot_token = "YOUR_BOT_TOKEN"
   chat_id = "YOUR_CHAT_ID"
   message = "PicoWoof!"
   ```

3. **Install the ARM target and build the project:**

   ```bash
   rustup target add thumbv8m.main-none-eabihf
   cargo build --release
   ```

   The committed `.cargo/config.toml` sets `build.target = "thumbv8m.main-none-eabihf"`, so a plain `cargo build --release` cross-compiles for the Pico 2 W in a clean clone — no `--target` flag needed.

The build script (`build.rs`) will automatically read `config.toml` at compile time and generate Rust constants that are embedded into the binary. It also validates the configuration at build time (SSID ≤ 32 bytes, password ≤ 64 bytes, token/chat ID/message length limits) and fails with a sanitized error that never echoes your credential values.

### Local Cargo Configuration (optional)

The committed `.cargo/config.toml` optionally includes a gitignored local file for personal settings:

```toml
include = [
    { path = "config.local.toml", optional = true },
]

[build]
target = "thumbv8m.main-none-eabihf"
```

To use it, copy the committed template and fill in your own settings:

```bash
cp .cargo/config.local.example.toml .cargo/config.local.toml
```

`.cargo/config.local.toml` is gitignored (requires Cargo 1.93+ for native config includes). Typical contents — a flash runner and log level:

```toml
[target."thumbv8m.main-none-eabihf"]
runner = "picotool load -u -v -x -t elf"

[env]
DEFMT_LOG = "warn,woofduino=debug"
```

With a `runner` configured, `cargo run --release` flashes the board. The compiled firmware file is `target/thumbv8m.main-none-eabihf/release/woofduino` — **no `.elf` extension**.

Note: the `DEFMT_LOG` setting above only has an effect when diagnostic logging is compiled in (see the next section) — it is inert in a default build.

Alternatives that need no local file:
- Environment variables: `CARGO_TARGET_THUMBV8M_MAIN_NONE_EABIHF_RUNNER` and `DEFMT_LOG`
- Explicit flash command:

  ```bash
  picotool load -u -v -x -t elf target/thumbv8m.main-none-eabihf/release/woofduino
  ```

### Linux CI

The [Linux workflow](.github/workflows/linux-ci.yml) covers pull requests to
`main`, pushes to `main` and manual runs. Leave the Actions variable
`WOOFDUINO_LINUX_CI` unset while builds and tests are on hold. Both jobs
require the value `true`. A skipped job provides no validation evidence.

- **Host tests** run the MicroPython logic suites under CPython, six standalone
  Rust suites and the certificate and send-flow integration tests. The explicit
  Linux target overrides the test crate's Windows default and the parent ARM target.
- **Firmware** checks the default dependency graph for defmt, thiserror and
  Dalek packages before building debug and release for the Pico 2 W. It uses
  disposable credentials and leaves diagnostic logging disabled. The workflow
  neither publishes firmware nor flashes a board.

Each job fetches dependencies with its committed lockfile using `--locked`.
Subsequent Cargo commands use `--frozen` to prevent network access by Cargo
and lockfile changes. Hardware checks still require a physical board.

### Diagnostic Logging (optional, disabled by default)

Production firmware builds **without** diagnostic logging. Plain `cargo build` / `cargo build --release` produce firmware with no defmt code and no logging dependencies in the active dependency graph; log calls compile to nothing and their arguments are not even evaluated.

To compile logging in, opt in explicitly with the top-level cargo feature:

```bash
cargo build --features defmt          # debug profile with logging
cargo build --release --features defmt # release profile with logging
```

- **Cargo `defmt` feature vs `DEFMT_LOG`:** the cargo feature decides whether logging code is compiled in at all (it also enables the defmt features of the Embassy/reqwless/embedded-tls dependencies, the defmt RTT transport, and defmt's linker script). `DEFMT_LOG` (env var or `.cargo/config.local.toml`) only controls *filtering* of the compiled-in log statements — it does nothing in a default build.
- **Panic behavior:** both configurations have exactly one panic handler (`panic-probe`). Default build: the panic message is ignored and the chip triggers a HardFault. `--features defmt` build: the panic message is printed over defmt/RTT before the HardFault.
- **RTT / debug probes:** logging output goes over RTT, so viewing it requires a debug probe and an RTT client (e.g. `probe-rs`). Default builds emit nothing and need no probe for logging.
- **Wi-Fi driver logging stays excluded in both configurations:** the `defmt` features of `cyw43` and `cyw43-pio` are never enabled — not even by `--features defmt` — because cyw43's debug logging can expose the WiFi passphrase and cyw43-pio traces SPI traffic (H3). Application-level diagnostics remain available; driver-level ones do not.
- The logging abstraction lives in `src/logging.rs`; see its module documentation for the call-site contract (textual-scope macros, underscore-prefixed log-only bindings, `cfg_attr` Format derives).

### How It Works

- The `config.toml` file is **gitignored** and won't be committed
- At build time, `build.rs` reads the config and generates constants
- The constants are included in `main.rs` via the `config` module
- Your credentials are compiled into the binary but never stored in version control

## MicroPython Configuration

### Setup Steps

1. **Copy the template file:**

   ```bash
   cp micropython/config.template.py micropython/config.py
   ```

2. **Edit `micropython/config.py` with your credentials — keep every other template line:**

   ```python
   WIFI_SSID = "YOUR_WIFI_SSID"
   WIFI_PASSWORD = "YOUR_WIFI_PASSWORD"
   TELEGRAM_BOT_TOKEN = "YOUR_BOT_TOKEN"
   TELEGRAM_CHAT_ID = "YOUR_CHAT_ID"
   ```

   `main.py` imports **all** of the following from `config.py`, so the complete file must be uploaded to the device (timing constants are evaluated when functions are defined):

   ```python
   WIFI_SSID, WIFI_PASSWORD,
   TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, TELEGRAM_MESSAGE,
   DELAY_SHORT, DELAY_LONG, ERROR_BLINK_DELAY,
   WIFI_RETRY_DELAY, MAX_WIFI_RETRIES,
   WIFI_CONNECT_TIMEOUT_MS, HTTPS_TIMEOUT_S
   ```

3. **The `main.py` script imports from `config.py`:**

   ```python
   from config import WIFI_SSID, WIFI_PASSWORD, TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID
   ```

## Getting Telegram Credentials

1. **Get Bot Token:**
   - Open Telegram and search for `@BotFather`
   - Send `/newbot` and follow the instructions
   - Copy the bot token provided

2. **Get Chat ID:**
   - Send a message to your bot
   - Visit: `https://api.telegram.org/bot<YOUR_BOT_TOKEN>/getUpdates`
   - Look for the `"chat":{"id":` field in the JSON response

## TLS Certificate Verification

Both implementations verify the Telegram API certificate against a pinned root CA instead of accepting any certificate. The Rust TLS architecture is documented in detail in `ADR-TLS-ARCHITECTURE.md`.

- **Rust:** `src/tls.rs` owns TLS connection establishment using the upstream embedded-tls WebPKI verifier (rustls-webpki) against the DER root CA in `certs/telegram_root_ca.der` (Go Daddy Root Certificate Authority - G2, SHA256 fingerprint `45:14:0B:32:47:EB:9C:C8:C5:B4:F0:D7:B5:30:91:F7:32:92:08:9E:6E:5A:63:E2:74:9D:D3:AC:A9:19:8E:DA`). Verified properties: certificate chain including intermediates, server-auth extended key usage, DNS SAN hostname matching for `api.telegram.org` (RFC 9525 — no Common Name fallback), and certificate validity dates against an SNTP-synchronized clock. Verification is fail-closed: on any TLS error the connection is aborted before any HTTP byte is written, so credentials never reach an unauthenticated peer (no plaintext fallback). All handshake randomness is drawn fresh from the RP2350 hardware TRNG for every connection. The RSA verifier requires a heap, initialized at startup from a bounded static buffer (see `src/tls.rs`).
- **Clock (Rust):** after DHCP, the firmware synchronizes its clock via bounded SNTP (`src/clock.rs`) and maintains Unix time from the monotonic clock. **TLS is refused until the sync succeeds**, because certificate date checks need a trustworthy clock. Limitation: SNTP is unauthenticated UDP — an on-path attacker can shift time within certificate validity windows; see ADR-TLS-ARCHITECTURE.md section 5.
- **MicroPython:** `ussl.SSLContext(PROTOCOL_TLS_CLIENT)` with `CERT_REQUIRED` and the same CA file (`ca.der`) uploaded to the device, plus `server_hostname="api.telegram.org"`. Certificate **dates are checked**, so the RTC must be set — `main.py` synchronizes it via its own validated SNTP client (the bundled `ntptime.settime()` performs no reply validation) before sending and refuses to send if the sync fails (NTP requires internet access, which exists at that point). The client validates the reply source endpoint, the full 64-bit originate nonce echo, LI/version/mode/stratum, a nonzero transmit timestamp, and a 2024..2100 plausibility window with 2036 era rollover — mirroring the Rust client.

If Telegram ever rotates its certificate chain to a different root CA, update `certs/telegram_root_ca.der` (Rust) and the on-device `ca.der` (MicroPython) accordingly, and re-verify the live chain.

## Security Notes

⚠️ **IMPORTANT:**

- Never commit `config.toml` or `config.py` files with real credentials
- Both files are in `.gitignore` to prevent accidental commits
- If you accidentally commit credentials, you should:
  1. Revoke/regenerate the exposed credentials immediately
  2. Remove them from git history using tools like `git filter-branch` or `BFG Repo-Cleaner`

### Credential exposure outside Git

Git ignore rules only cover ordinary Git staging. Credentials can also leak through:

- **Build artifacts:** the generated `OUT_DIR/config.rs`, and the compiled ELF/UF2 images, contain your credentials in recoverable form
- **Device flash and backups:** the flashed firmware and any flash dumps/backups contain them
- **MicroPython filesystem:** `config.py` on the device is readable by anything with REPL/file access
- **Browser history:** the token-bearing URL `https://api.telegram.org/bot<TOKEN>/...` (e.g. when getting your chat ID) can remain in browser history — prefer a local client or clear history afterwards

Treat configured binaries, device backups and logs as sensitive: keep them out of shared releases, issue trackers and CI logs, and rotate credentials (WiFi password, bot token via `@BotFather`) after any unintended exposure.

## Files in This Repository

✅ **Committed (safe):**

- `config.template.toml` - Template with placeholders
- `micropython/config.template.py` - Template with placeholders
- `.cargo/config.toml` - Target selection + optional local include (no secrets)
- `.cargo/config.local.example.toml` - Template for personal Cargo settings
- `certs/telegram_root_ca.der` - Public root CA certificate (not a secret)
- `ADR-TLS-ARCHITECTURE.md` - TLS architecture decision record (R1/C2 remediation)
- `cyw43-firmware/` - Public CYW43439 firmware/NVRAM blobs
- `.gitignore` - Includes config files

❌ **Not Committed (contains secrets or personal settings):**

- `config.toml` - Your actual Rust credentials
- `micropython/config.py` - Your actual MicroPython credentials
- `.cargo/config.local.toml` - Your personal runner/log settings (gitignored)
