//! WoofDuino — Raspberry Pi Pico 2 W WiFi + Telegram notifier (Rust/Embassy).
//!
//! Connects to WiFi, synchronizes the clock via SNTP, sends a Telegram
//! message over authenticated HTTPS, and blinks the onboard LED to show
//! progress. TLS connection establishment is owned by `src/tls.rs` (WebPKI
//! verifier, synchronized clock, hardware TRNG randomness); see
//! ADR-TLS-ARCHITECTURE.md. The MicroPython equivalent lives in
//! `micropython/`.

#![no_std]
#![no_main]

// Include the generated configuration
mod config {
    include!(concat!(env!("OUT_DIR"), "/config.rs"));
}

// `#[macro_use]` must stay at the top of the module list: in a
// logging-disabled build it brings src/logging.rs's no-op macros into
// textual scope for this module and every module declared after it (see
// src/logging.rs). In a `defmt` build those definitions are compiled out
// and the macros come from `use defmt::*` below instead.
#[macro_use]
mod logging;
mod clock;
mod ntp;
mod rng;
mod rng_state;
mod send_flow;
mod telegram_util;
mod tls;
mod tls_gate;

use cyw43::{aligned_bytes, Control};
use cyw43_pio::{PioSpi, RM2_CLOCK_DIVIDER};
#[cfg(feature = "defmt")]
use defmt::*;
use embassy_executor::Spawner;
use embassy_net::{Config, Stack, StackResources};
use embassy_rp::bind_interrupts;
use embassy_rp::dma;
use embassy_rp::gpio::{Level, Output};
use embassy_rp::peripherals::{DMA_CH0, PIO0, TRNG};
use embassy_rp::pio::{InterruptHandler, Pio};
use embassy_rp::trng::{Config as TrngConfig, Trng};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use static_cell::StaticCell;
// Single panic handler in BOTH configurations (panic-probe): without the
// `defmt` feature it ignores the panic message and triggers a HardFault;
// with it (print-defmt) the message is printed over defmt/RTT.
use panic_probe as _;
// RTT transport + global defmt logger, only when logging is compiled in.
#[cfg(feature = "defmt")]
use defmt_rtt as _;

// Link the embassy-crypto software drivers. This crate only registers
// unitrait driver implementations (Sha256, HmacSha256, Aes128Gcm, P-256
// ECDH) as exported linker symbols and is referenced by no other crate in
// the graph, so without an explicit `use` Rust would not link it and the
// TLS handshake would fail at link time with undefined driver symbols.
// Required per the pinned embassy-crypto-rustcrypto README and the
// embedded-tls examples (all of which do `use embassy_crypto_rustcrypto as _;`).
use embassy_crypto_rustcrypto as _;

// H2: bounded waits so a missing AP / DHCP server / hung peer always ends in
// the error state instead of hanging forever.
const WIFI_JOIN_TIMEOUT_S: u64 = 20;
const DHCP_TIMEOUT_S: u64 = 30;
// C2 phase 3: overall bound for clock synchronization (DNS + up to 3 timed
// SNTP attempts, each 10s).
const CLOCK_SYNC_TIMEOUT_S: u64 = 40;
// L1: dedicated rapid error pattern, distinct from the 1s stage blink.
const ERROR_BLINK_MS: u64 = 125;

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

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let p = embassy_rp::init(Default::default());

    // R1: the RSA certificate verifier allocates during the handshake.
    // Initialize the heap before anything can allocate.
    tls::init_heap();

    // C1: all security-critical randomness comes from the RP2350 hardware
    // TRNG — identical boots must not reproduce handshake randomness or
    // network source-port selection. The TRNG is registered as the
    // `embassy-crypto` RNG driver (src/rng.rs), so every TLS handshake
    // draws fresh hardware entropy, including handshakes following failed
    // attempts. The network stack gets one draw here.
    let trng = Trng::new(p.TRNG, Irqs, TrngConfig::default());
    // A3: init and the seed draw are fallible; a violation here is a
    // startup programming error and fails closed via panic.
    rng::init(trng).expect("TRNG initialized exactly once at startup");
    let net_seed = rng::next_u64().expect("TRNG available after init");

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
    let mut telegram = tls::TelegramCtx::new();

    woofduino(&mut control, stack_ref, &mut telegram).await;
}

async fn woofduino(
    control: &mut Control<'_>,
    stack: &'static Stack<'static>,
    telegram: &mut tls::TelegramCtx,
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
            Ok(Err(_e)) => {
                // H3 round 3: cyw43's "defmt" feature is removed (its debug
                // logs could expose the WiFi passphrase); JoinError still
                // implements core::fmt::Debug unconditionally, so log it
                // via Debug2Format when the `defmt` feature is enabled.
                // `_e` is underscore-prefixed because it is used only
                // inside this log call (see src/logging.rs).
                warn!("join failed: {:?}", defmt::Debug2Format(&_e));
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
                // `_cfg` is used only inside the log call below (see
                // src/logging.rs); the query itself stays unconditional.
                let _cfg = stack.config_v4().unwrap();
                info!("Got IP: {:?}", _cfg.address);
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

            // C2 phase 3: synchronize the clock before any TLS. TLS is
            // refused without a trustworthy clock — certificate date
            // checks need it. Bounded overall (DNS + timed SNTP attempts).
            info!("Synchronizing clock via SNTP...");
            match with_timeout(
                Duration::from_secs(CLOCK_SYNC_TIMEOUT_S),
                clock::synchronize(stack),
            )
            .await
            {
                Ok(Ok(())) => info!("Clock synchronized via SNTP"),
                Ok(Err(_e)) => {
                    // `_e` is used only inside this log call (src/logging.rs).
                    warn!("Clock sync failed: {:?}", _e);
                    error = true;
                }
                Err(_) => {
                    warn!("Clock sync timed out after {}s", CLOCK_SYNC_TIMEOUT_S);
                    error = true;
                }
            }

            if !error {
                // Stage 4: Send Telegram message over authenticated TLS
                // (src/tls.rs owns the handshake; no plaintext fallback).
                info!("Stage 4: Sending Telegram message...");
                match tls::send_telegram_message(stack, telegram).await {
                    Ok(()) => {
                        info!("Telegram message sent!");
                        blink_n_times(control, 4, delay_short, delay_long).await;
                    }
                    Err(_e) => {
                        // `_e` is used only inside this log call
                        // (src/logging.rs).
                        warn!("Failed to send Telegram message: {:?}", _e);
                        error = true;
                    }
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
