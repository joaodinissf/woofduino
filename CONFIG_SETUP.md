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

3. **Build the project:**

   ```bash
   cargo build --release
   ```

The build script (`build.rs`) will automatically read `config.toml` at compile time and generate Rust constants that are embedded into the binary.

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

2. **Edit `micropython/config.py` with your credentials:**

   ```python
   WIFI_SSID = "YOUR_WIFI_SSID"
   WIFI_PASSWORD = "YOUR_WIFI_PASSWORD"
   TELEGRAM_BOT_TOKEN = "YOUR_BOT_TOKEN"
   TELEGRAM_CHAT_ID = "YOUR_CHAT_ID"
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

## Security Notes

⚠️ **IMPORTANT:**

- Never commit `config.toml` or `config.py` files with real credentials
- Both files are in `.gitignore` to prevent accidental commits
- If you accidentally commit credentials, you should:
  1. Revoke/regenerate the exposed credentials immediately
  2. Remove them from git history using tools like `git filter-branch` or `BFG Repo-Cleaner`

## Files in This Repository

✅ **Committed (safe):**

- `config.template.toml` - Template with placeholders
- `micropython/config.template.py` - Template with placeholders
- `.gitignore` - Includes config files

❌ **Not Committed (contains secrets):**

- `config.toml` - Your actual Rust credentials
- `micropython/config.py` - Your actual MicroPython credentials
