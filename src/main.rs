//! WoofDuino — Raspberry Pi Pico 2 W WiFi + Telegram notifier (Rust/Embassy).
//!
//! Connects to WiFi, sends a Telegram message over HTTPS, and blinks the
//! onboard LED to show progress. The MicroPython equivalent lives in
//! `micropython/`.

#![no_std]
#![no_main]

// Include the generated configuration
mod config {
    include!(concat!(env!("OUT_DIR"), "/config.rs"));
}

mod telegram_util;

use cyw43::{aligned_bytes, Control};
use cyw43_pio::{PioSpi, RM2_CLOCK_DIVIDER};
use defmt::*;
use embassy_executor::Spawner;
use embassy_net::dns::DnsSocket;
use embassy_net::tcp::client::{TcpClient, TcpClientState};
use embassy_net::{Config, Stack, StackResources};
use embassy_rp::bind_interrupts;
use embassy_rp::dma;
use embassy_rp::gpio::{Level, Output};
use embassy_rp::peripherals::{DMA_CH0, PIO0, TRNG};
use embassy_rp::pio::{InterruptHandler, Pio};
use embassy_rp::trng::{Config as TrngConfig, Trng};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use reqwless::client::{HttpClient, TlsConfig, TlsVerify};
use reqwless::request::{Method, RequestBuilder};
use static_cell::{ConstStaticCell, StaticCell};
use telegram_util::{Buf, TelegramReply, json_escape_into, telegram_reply};
use {defmt_rtt as _, panic_probe as _};

// H2: bounded waits so a missing AP / DHCP server / hung peer always ends in
// the error state instead of hanging forever.
const WIFI_JOIN_TIMEOUT_S: u64 = 20;
const DHCP_TIMEOUT_S: u64 = 30;
const HTTPS_TIMEOUT_S: u64 = 30;
// L1: dedicated rapid error pattern, distinct from the 1s stage blink.
const ERROR_BLINK_MS: u64 = 125;
// M7: embedded-tls's record reader recommends >= 16,640 bytes for the
// receive buffer; a legal large record must not return InsufficientSpace.
const TLS_BUF_SIZE: usize = 16_640;
const RX_BUF_SIZE: usize = 4096;
const BODY_BUF_SIZE: usize = 4096;
const URL_BUF_SIZE: usize = 128;
// M3/M6: JSON request body buffer; build.rs validates that the escaped
// chat_id + message always fit.
const BODY_JSON_SIZE: usize = 1024;

// Program metadata for `picotool info` (L3: identify the actual project).
#[unsafe(link_section = ".bi_entries")]
#[used]
pub static PICOTOOL_ENTRIES: [embassy_rp::binary_info::EntryAddr; 4] = [
    embassy_rp::binary_info::rp_program_name!(c"WoofDuino"),
    embassy_rp::binary_info::rp_program_description!(
        c"WoofDuino: joins WiFi and sends a Telegram message; the onboard LED shows progress."
    ),
    embassy_rp::binary_info::rp_cargo_version!(),
    embassy_rp::binary_info::rp_program_build_attribute!(),
];

bind_interrupts!(struct Irqs {
    PIO0_IRQ_0 => InterruptHandler<PIO0>;
    DMA_IRQ_0 => dma::InterruptHandler<DMA_CH0>;
    // C1: hardware TRNG interrupt for security-critical randomness.
    TRNG_IRQ => embassy_rp::trng::InterruptHandler<TRNG>;
});

#[embassy_executor::task]
async fn cyw43_task(
    runner: cyw43::Runner<'static, cyw43::SpiBus<Output<'static>, PioSpi<'static, PIO0, 0>>>,
) -> ! {
    runner.run().await
}

#[embassy_executor::task]
async fn net_task(mut runner: embassy_net::Runner<'static, cyw43::NetDriver<'static>>) -> ! {
    runner.run().await
}

/// Reusable HTTPS/TLS resources, initialized exactly once at startup (M8).
/// Calling send_telegram_message again reborrows these instead of
/// re-initializing StaticCells (which would panic). Large buffers use
/// ConstStaticCell so they are constructed directly in static memory
/// instead of as multi-KB stack temporaries.
struct TelegramCtx {
    tls_read: &'static mut [u8],
    tls_write: &'static mut [u8],
    client_state: &'static mut TcpClientState<1, 1024, 1024>,
    rx_buf: &'static mut [u8; RX_BUF_SIZE],
    body_buf: &'static mut [u8; BODY_BUF_SIZE],
    // C1 round 3: the TRNG itself is stored so EVERY connection — including
    // connections following failed attempts — draws fresh TLS randomness.
    trng: Trng<'static, TRNG>,
}

impl TelegramCtx {
    fn new(trng: Trng<'static, TRNG>) -> Self {
        static TLS_READ: ConstStaticCell<[u8; TLS_BUF_SIZE]> = ConstStaticCell::new([0; TLS_BUF_SIZE]);
        static TLS_WRITE: ConstStaticCell<[u8; TLS_BUF_SIZE]> = ConstStaticCell::new([0; TLS_BUF_SIZE]);
        static CLIENT_STATE: ConstStaticCell<TcpClientState<1, 1024, 1024>> =
            ConstStaticCell::new(TcpClientState::new());
        static RX_BUF: ConstStaticCell<[u8; RX_BUF_SIZE]> = ConstStaticCell::new([0; RX_BUF_SIZE]);
        static BODY_BUF: ConstStaticCell<[u8; BODY_BUF_SIZE]> = ConstStaticCell::new([0; BODY_BUF_SIZE]);
        Self {
            tls_read: TLS_READ.take(),
            tls_write: TLS_WRITE.take(),
            client_state: CLIENT_STATE.take(),
            rx_buf: RX_BUF.take(),
            body_buf: BODY_BUF.take(),
            trng,
        }
    }
}

#[derive(defmt::Format)]
enum TelegramError {
    Timeout,
    Http(u16),
    /// Genuine buffer capacity exhaustion (M7).
    Capacity,
    /// The peer closed the connection before the response was complete
    /// (M7 round 3). Delivery of the POST is UNCERTAIN — never auto-retry.
    Incomplete,
    /// The response was framed but the payload was not valid, trustworthy
    /// JSON (M7 round 3).
    Malformed,
    Rejected,
    Transport,
    Encode,
}

/// M7 round 3: classify reqwless errors so genuinely different failures
/// stay distinguishable — reqwless 0.14's read_to_end collapses premature
/// EOF and capacity exhaustion into the same BufferTooSmall error.
/// `buffer_too_small_means_capacity` selects the BufferTooSmall mapping:
/// true when the buffer was filled to capacity (genuine exhaustion), false
/// when capacity exhaustion was made impossible by construction (buffer
/// sliced to the pre-checked content length) and BufferTooSmall therefore
/// means the peer closed early.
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

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let p = embassy_rp::init(Default::default());

    // C1: draw all security-critical randomness from the RP2350 hardware
    // TRNG — identical boots must not reproduce handshake randomness or
    // network source-port selection. The network stack gets one draw here;
    // the TRNG itself moves into TelegramCtx so every TLS connection draws
    // a fresh seed (C1 round 3). (The locked reqwless only accepts a 64-bit
    // TLS seed; a full-strength seed interface is not available in this
    // version.)
    let mut trng = Trng::new(p.TRNG, Irqs, TrngConfig::default());
    let net_seed = trng.blocking_next_u64();

    let fw = aligned_bytes!("../cyw43-firmware/43439A0.bin");
    let clm = aligned_bytes!("../cyw43-firmware/43439A0_clm.bin");
    // H1: cyw43 0.7 writes the supplied NVRAM into chip RAM at startup and
    // has no built-in fallback — the real board NVRAM is mandatory.
    let nvram = aligned_bytes!("../cyw43-firmware/nvram_rp2040.bin");

    let pwr = Output::new(p.PIN_23, Level::Low);
    let cs = Output::new(p.PIN_25, Level::High);
    let mut pio = Pio::new(p.PIO0, Irqs);
    let spi = PioSpi::new(
        &mut pio.common,
        pio.sm0,
        // SPI communication won't work if the speed is too high, so we use a divider larger than `DEFAULT_CLOCK_DIVIDER`.
        // See: https://github.com/embassy-rs/embassy/issues/3960.
        RM2_CLOCK_DIVIDER,
        pio.irq0,
        cs,
        p.PIN_24,
        p.PIN_29,
        dma::Channel::new(p.DMA_CH0, Irqs),
    );

    static STATE: StaticCell<cyw43::State> = StaticCell::new();
    let state = STATE.init(cyw43::State::new());
    let (net_device, mut control, runner) = cyw43::new(state, pwr, spi, fw, nvram).await;
    spawner.spawn(unwrap!(cyw43_task(runner)));

    control.init(clm).await;
    control
        .set_power_management(cyw43::PowerManagementMode::PowerSave)
        .await;

    // Init network stack (C1: TRNG-derived seed)
    let config = Config::dhcpv4(Default::default());

    static RESOURCES: StaticCell<StackResources<3>> = StaticCell::new();
    let (stack, runner) = embassy_net::new(
        net_device,
        config,
        RESOURCES.init(StackResources::new()),
        net_seed,
    );

    static STACK_REF: StaticCell<Stack> = StaticCell::new();
    let stack_ref = STACK_REF.init(stack);

    spawner.spawn(unwrap!(net_task(runner)));

    // M8: reusable Telegram resources, initialized once.
    let mut telegram = TelegramCtx::new(trng);

    woofduino(&mut control, stack_ref, &mut telegram).await;
}

async fn send_telegram_message(
    stack: &Stack<'_>,
    ctx: &mut TelegramCtx,
) -> Result<(), TelegramError> {
    let TelegramCtx {
        tls_read,
        tls_write,
        client_state,
        rx_buf,
        body_buf,
        trng,
    } = ctx;

    // C1 round 3: fresh TLS randomness for EVERY connection, including
    // connections following failed attempts — no two handshakes ever share
    // key material.
    let tls_seed = trng.blocking_next_u64();

    // C2: authenticate Telegram — verify the certificate chain against the
    // embedded Go Daddy Root CA G2 and match the hostname. LIMITATION: the
    // locked reqwless provider uses NoClock, so certificate validity DATES
    // are not checked (chain + hostname are). See CONFIG_SETUP.md.
    let tls_config = TlsConfig::new(
        tls_seed,
        &mut **tls_read,
        &mut **tls_write,
        TlsVerify::Certificate {
            ca: include_bytes!("../certs/telegram_root_ca.der"),
            cert: None,
            key: None,
        },
    );

    let tcp_client = TcpClient::new(*stack, &mut **client_state);
    let dns_socket = DnsSocket::new(*stack);
    let mut client = HttpClient::new_with_tls(&tcp_client, &dns_socket, tls_config);

    let mut url = Buf::<URL_BUF_SIZE>::new();
    url.push_str("https://api.telegram.org/bot")
        .map_err(|_| TelegramError::Capacity)?;
    url.push_str(config::TELEGRAM_BOT_TOKEN)
        .map_err(|_| TelegramError::Capacity)?;
    url.push_str("/sendMessage")
        .map_err(|_| TelegramError::Capacity)?;

    // M3: JSON body with proper escaping (sizes validated at build time, M6).
    let mut body = Buf::<BODY_JSON_SIZE>::new();
    body.push_str("{\"chat_id\":\"")
        .map_err(|_| TelegramError::Capacity)?;
    json_escape_into(&mut body, config::TELEGRAM_CHAT_ID).map_err(|_| TelegramError::Encode)?;
    body.push_str("\",\"text\":\"")
        .map_err(|_| TelegramError::Capacity)?;
    json_escape_into(&mut body, config::TELEGRAM_MESSAGE).map_err(|_| TelegramError::Encode)?;
    body.push_str("\"}").map_err(|_| TelegramError::Capacity)?;

    info!("Sending HTTPS POST request to Telegram...");

    // H2: bound the complete HTTPS operation. NOTE: a timeout after the POST
    // was sent leaves delivery uncertain — we never auto-retry the POST.
    let result = with_timeout(Duration::from_secs(HTTPS_TIMEOUT_S), async {
        let request = client
            .request(Method::POST, url.as_str())
            .await
            .map_err(|_| TelegramError::Transport)?;
        let mut request = request
            .body(body.as_bytes())
            .headers(&[("Content-Type", "application/json")]);
        let response = request
            .send(&mut **rx_buf)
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

        // M7 round 3: reqwless 0.14's read_to_end returns BufferTooSmall
        // both for a genuinely oversized body AND for a fixed-length body
        // that hits raw EOF early (FixedLengthBodyReader.read returns Ok(0)
        // with bytes still remaining). Slicing the buffer to the announced
        // length makes capacity exhaustion impossible in the fixed-length
        // case (the length was pre-checked above), so BufferTooSmall there
        // can only mean a TRUNCATED response — classified Incomplete, with
        // delivery uncertain and no automatic POST retry.
        let body_len = match expected {
            Some(len) => response
                .body()
                .reader()
                .read_to_end(&mut (**body_buf)[..len])
                .await
                .map_err(|e| classify_reqwless_error(e, false))?,
            None => response
                .body()
                .reader()
                .read_to_end(&mut **body_buf)
                .await
                .map_err(|e| classify_reqwless_error(e, true))?,
        };
        let body_str =
            core::str::from_utf8(&body_buf[..body_len]).map_err(|_| TelegramError::Malformed)?;

        // M4/M7 round 3: tri-state classification — an explicit Telegram
        // rejection (ok:false) is distinguishable from a malformed or
        // untrustworthy reply (whitespace-tolerant, nested fields and
        // lookalikes rejected — see telegram_util tests).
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

async fn woofduino(
    control: &mut Control<'_>,
    stack: &'static Stack<'static>,
    telegram: &mut TelegramCtx,
) {
    let mut error = false;

    let delay_long = Duration::from_millis(1000);
    let delay_short = Duration::from_millis(250);

    // Stage 1: Initialization complete
    info!("Stage 1: Initialization complete");
    blink_n_times(control, 1, delay_short, delay_long).await;

    // WiFi credentials from config
    let ssid = config::WIFI_SSID;
    let wifi_password = config::WIFI_PASSWORD;

    // Stage 2: Attempting WiFi connection
    info!("Stage 2: Connecting to Wi-Fi...");
    blink_n_times(control, 2, delay_short, delay_long).await;

    let mut retry_count = 0;
    const MAX_RETRIES: u32 = 5;
    let mut joined = false;

    while retry_count < MAX_RETRIES && !joined {
        // H2: each join attempt is bounded — the driver can otherwise wait
        // indefinitely for firmware events.
        match with_timeout(
            Duration::from_secs(WIFI_JOIN_TIMEOUT_S),
            control.join(ssid, cyw43::JoinOptions::new(wifi_password.as_bytes())),
        )
        .await
        {
            Ok(Ok(())) => {
                info!("Joined Wi-Fi!");
                joined = true;
            }
            Ok(Err(e)) => {
                // H3 round 3: cyw43's "defmt" feature is removed (its debug
                // logs could expose the WiFi passphrase); JoinError still
                // implements core::fmt::Debug unconditionally, so log it
                // via Debug2Format.
                warn!("join failed: {:?}", defmt::Debug2Format(&e));
            }
            Err(_) => {
                warn!("join timed out after {}s", WIFI_JOIN_TIMEOUT_S);
            }
        }
        if !joined {
            retry_count += 1;
            if retry_count < MAX_RETRIES {
                Timer::after(Duration::from_secs(2)).await;
            }
        }
    }

    if !joined {
        warn!("Failed to connect after {} attempts", MAX_RETRIES);
        error = true;
    }

    if !error {
        // H2: bounded DHCP wait — with DHCP disabled this loop used to hang
        // forever.
        info!("Waiting for DHCP (timeout {}s)...", DHCP_TIMEOUT_S);
        let dhcp_start = Instant::now();
        let mut dhcp_ok = false;
        loop {
            if stack.is_config_up() {
                let cfg = stack.config_v4().unwrap();
                info!("Got IP: {:?}", cfg.address);
                dhcp_ok = true;
                break;
            }
            if dhcp_start.elapsed() >= Duration::from_secs(DHCP_TIMEOUT_S) {
                warn!("DHCP timed out after {}s", DHCP_TIMEOUT_S);
                break;
            }
            Timer::after(Duration::from_millis(500)).await;
        }

        if dhcp_ok {
            // L2: stage 3 means "IP acquired" in BOTH implementations (the
            // MicroPython version blinks after wlan.isconnected()).
            info!("Stage 3: Wi-Fi connected, IP acquired");
            blink_n_times(control, 3, delay_short, delay_long).await;

            // Stage 4: Send Telegram message
            info!("Stage 4: Sending Telegram message...");
            match send_telegram_message(stack, telegram).await {
                Ok(()) => {
                    info!("Telegram message sent!");
                    blink_n_times(control, 4, delay_short, delay_long).await;
                }
                Err(e) => {
                    warn!("Failed to send Telegram message: {:?}", e);
                    error = true;
                }
            }
        } else {
            error = true;
        }
    }

    if !error {
        // Final state: Success - LED stays on
        success_blink(control).await;
    } else {
        // Error state: rapid blinking (L1)
        error_blink(control).await;
    }
}

async fn blink_n_times(
    control: &mut Control<'_>,
    n: u8,
    delay_short: Duration,
    delay_long: Duration,
) {
    for _ in 0..n {
        // LED on
        control.gpio_set(0, true).await;
        Timer::after(delay_short).await;

        // LED off
        control.gpio_set(0, false).await;
        Timer::after(delay_short).await;
    }

    // Confirm end of sequence with long blink
    control.gpio_set(0, true).await;
    Timer::after(delay_long).await;
    control.gpio_set(0, false).await;
    Timer::after(delay_short).await;
}

async fn success_blink(control: &mut Control<'_>) -> ! {
    // Keep LED on solid to indicate success
    control.gpio_set(0, true).await;

    // Keep the task alive forever
    loop {
        Timer::after(Duration::from_secs(60)).await;
    }
}

async fn error_blink(control: &mut Control<'_>) -> ! {
    // L1: rapid error pattern (125ms per transition, ~4Hz) — clearly
    // distinct from the 1s stage-confirmation blink.
    loop {
        control.gpio_set(0, true).await;
        Timer::after(Duration::from_millis(ERROR_BLINK_MS)).await;
        control.gpio_set(0, false).await;
        Timer::after(Duration::from_millis(ERROR_BLINK_MS)).await;
    }
}
