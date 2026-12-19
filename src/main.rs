//! This example tests the RP Pico 2 W onboard LED.
//!
//! It does not work with the RP Pico 2 board. See `blinky.rs`.

#![no_std]
#![no_main]

// Include the generated configuration
mod config {
    include!(concat!(env!("OUT_DIR"), "/config.rs"));
}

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
use embassy_rp::peripherals::{DMA_CH0, PIO0};
use embassy_rp::pio::{InterruptHandler, Pio};
use embassy_time::{Duration, Timer};
use reqwless::client::{HttpClient, TlsConfig, TlsVerify};
use reqwless::request::{Method, RequestBuilder};
use static_cell::StaticCell;
use {defmt_rtt as _, panic_probe as _};

// Program metadata for `picotool info`.
// This isn't needed, but it's recommended to have these minimal entries.
#[unsafe(link_section = ".bi_entries")]
#[used]
pub static PICOTOOL_ENTRIES: [embassy_rp::binary_info::EntryAddr; 4] = [
    embassy_rp::binary_info::rp_program_name!(c"Blinky Example"),
    embassy_rp::binary_info::rp_program_description!(
        c"This example tests the RP Pico 2 W's onboard LED, connected to GPIO 0 of the cyw43 \
        (WiFi chip) via PIO 0 over the SPI bus."
    ),
    embassy_rp::binary_info::rp_cargo_version!(),
    embassy_rp::binary_info::rp_program_build_attribute!(),
];

bind_interrupts!(struct Irqs {
    PIO0_IRQ_0 => InterruptHandler<PIO0>;
    DMA_IRQ_0 => dma::InterruptHandler<DMA_CH0>;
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
    let fw = aligned_bytes!("../cyw43-firmware/43439A0.bin");
    let clm = aligned_bytes!("../cyw43-firmware/43439A0_clm.bin");

    // cyw43 0.7 requires an nvram blob (support was added for LWB+/CYW4373
    // modules). The 43439 worked without nvram in cyw43 <= 0.6, so pass an
    // empty aligned slice here. If WiFi init fails on hardware, replace this
    // with aligned_bytes! of the real nvram blob from the embassy repo's
    // cyw43-firmware/ directory.
    static NVRAM_ARR: [u8; 0] = [];
    static NVRAM: &cyw43::Aligned<cyw43::A4, [u8]> = &cyw43::Aligned(NVRAM_ARR);

    // To make flashing faster for development, you may want to flash the firmwares independently
    // at hardcoded addresses, instead of baking them into the program with `include_bytes!`:
    //     probe-rs download ../../cyw43-firmware/43439A0.bin --binary-format bin --chip RP235x --base-address 0x10100000
    //     probe-rs download ../../cyw43-firmware/43439A0_clm.bin --binary-format bin --chip RP235x --base-address 0x10140000
    //let fw = unsafe { core::slice::from_raw_parts(0x10100000 as *const u8, 230321) };
    //let clm = unsafe { core::slice::from_raw_parts(0x10140000 as *const u8, 4752) };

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
    let (net_device, mut control, runner) = cyw43::new(state, pwr, spi, fw, NVRAM).await;
    spawner.spawn(unwrap!(cyw43_task(runner)));

    control.init(clm).await;
    control
        .set_power_management(cyw43::PowerManagementMode::PowerSave)
        .await;

    // Init network stack
    let config = Config::dhcpv4(Default::default());

    let seed = 0x0123_4567_89ab_cdef; // Use a better seed in production

    static RESOURCES: StaticCell<StackResources<3>> = StaticCell::new();
    let (stack, runner) = embassy_net::new(
        net_device,
        config,
        RESOURCES.init(StackResources::new()),
        seed,
    );

    static STACK_REF: StaticCell<Stack> = StaticCell::new();
    let stack_ref = STACK_REF.init(stack);

    spawner.spawn(unwrap!(net_task(runner)));

    woofduino(&mut control, stack_ref).await;
}

async fn send_telegram_message(stack: &Stack<'_>) -> Result<(), &'static str> {
    use core::fmt::Write as FmtWrite;

    let bot_key = config::TELEGRAM_BOT_TOKEN;
    let chat_id = config::TELEGRAM_CHAT_ID;
    let message = config::TELEGRAM_MESSAGE;

    // Create TLS buffers (these need to be large enough for TLS handshake)
    static TLS_READ_BUF: StaticCell<[u8; 16384]> = StaticCell::new();
    static TLS_WRITE_BUF: StaticCell<[u8; 16384]> = StaticCell::new();
    let tls_read_buf = TLS_READ_BUF.init([0; 16384]);
    let tls_write_buf = TLS_WRITE_BUF.init([0; 16384]);

    // Create HTTP client buffers
    let mut rx_buffer = [0; 4096];

    // Create TCP and DNS clients
    static CLIENT_STATE: StaticCell<TcpClientState<1, 1024, 1024>> = StaticCell::new();
    let client_state = CLIENT_STATE.init(TcpClientState::<1, 1024, 1024>::new());
    let tcp_client = TcpClient::new(*stack, client_state);
    let dns_socket = DnsSocket::new(*stack);

    // Configure TLS with no certificate verification (for simplicity)
    // In production, you should verify certificates properly
    let tls_config = TlsConfig::new(
        0x0123_4567_89ab_cdef, // seed for RNG
        tls_read_buf,
        tls_write_buf,
        TlsVerify::None,
    );

    // Create HTTP client with TLS
    let mut client = HttpClient::new_with_tls(&tcp_client, &dns_socket, tls_config);

    // Build the request URL
    let mut url = heapless::String::<256>::new();
    FmtWrite::write_fmt(
        &mut url,
        format_args!("https://api.telegram.org/bot{}/sendMessage", bot_key),
    )
    .map_err(|_| "URL format error")?;

    // Build the request body
    let mut body = heapless::String::<256>::new();
    FmtWrite::write_fmt(
        &mut body,
        format_args!("chat_id={}&text={}", chat_id, message),
    )
    .map_err(|_| "Body format error")?;

    info!("Sending HTTPS POST request to Telegram...");

    // Create and send the request
    const HEADERS: &[(&str, &str)] = &[("Content-Type", "application/x-www-form-urlencoded")];
    let request = client
        .request(Method::POST, &url)
        .await
        .map_err(|_| "Failed to create request")?;
    let mut request = request.body(body.as_bytes()).headers(HEADERS);

    let response = request
        .send(&mut rx_buffer)
        .await
        .map_err(|_| "Failed to send request")?;

    info!("Response status: {}", response.status.0);

    // Read response body (separate buffer: the response borrows rx_buffer)
    let mut body_buffer = [0; 4096];
    let body_len = response
        .body()
        .reader()
        .read_to_end(&mut body_buffer)
        .await
        .map_err(|_| "Failed to read response")?;

    // Check if response contains "ok":true
    if let Ok(response_str) = core::str::from_utf8(&body_buffer[..body_len]) {
        info!("Response: {}", response_str);
        if response_str.contains("\"ok\":true") {
            return Ok(());
        }
    }

    Err("Invalid response from Telegram")
}

async fn woofduino(control: &mut Control<'_>, stack: &'static Stack<'static>) {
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

    loop {
        match control
            .join(ssid, cyw43::JoinOptions::new(wifi_password.as_bytes()))
            .await
        {
            Ok(()) => {
                info!("Joined Wi-Fi!");
                break;
            }
            Err(e) => {
                warn!("join failed: {:?}", e);
                retry_count += 1;
                if retry_count >= MAX_RETRIES {
                    warn!("Failed to connect after {} attempts", MAX_RETRIES);
                    error = true;
                    break;
                }
                Timer::after(Duration::from_secs(2)).await;
            }
        }
    }

    if !error {
        // Stage 3: WiFi connected successfully
        info!("Stage 3: Wi-Fi connected successfully!");
        blink_n_times(control, 3, delay_short, delay_long).await;

        // Wait for DHCP
        info!("Waiting for DHCP...");
        loop {
            if stack.is_config_up() {
                let cfg = stack.config_v4().unwrap();
                info!("Got IP: {:?}", cfg.address);
                break;
            }
            Timer::after(Duration::from_millis(500)).await;
        }

        // Stage 4: Send Telegram message
        info!("Stage 4: Sending Telegram message...");
        match send_telegram_message(stack).await {
            Ok(()) => {
                info!("Telegram message sent!");
                blink_n_times(control, 4, delay_short, delay_long).await;
            }
            Err(e) => {
                warn!("Failed to send Telegram message: {:?}", e);
                error = true;
            }
        }

        if !error {
            // Final state: Success - LED stays on
            success_blink(control).await;
        } else {
            // Error state: Fast blinking indicates failure
            error_blink(control, delay_long).await;
        }
    } else {
        // Error state: Fast blinking indicates failure
        error_blink(control, delay_long).await;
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

async fn error_blink(control: &mut Control<'_>, delay_long: Duration) -> ! {
    // Rapid blinking to indicate error
    loop {
        control.gpio_set(0, true).await;
        Timer::after(delay_long).await;
        control.gpio_set(0, false).await;
        Timer::after(delay_long).await;
    }
}
