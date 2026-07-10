# FTS SecBot

Telegram security bot that scans messages for malicious file extensions and checks links against Google Safe Browsing.

## Features

- Scans every message for document, video, audio, and animation attachments
- Detects blocked file extensions (executables, scripts, archives, macros, etc.)
- Checks URLs in messages for direct links to blocked file types
- Checks all URLs against Google Safe Browsing for malware, phishing, and other threats
- Deletes violating messages if the bot has admin permissions, otherwise replies with a warning
- Safe Browsing hits are reply-warned only (not deleted), with attribution to Google
- Per-chat extension overrides via commands
- Owner-level group allowlist — bot only operates in approved groups
- User-facing messages in Khmer
- Structured logging to console and rotating file

## Setup

```bash
cp .env.example .env
# Edit .env with your bot token and optional Safe Browsing API key
uv run python main.py
```

### Environment variables

| Variable | Required | Description |
|----------|----------|-------------|
| `BOT_TOKEN` | Yes | Telegram bot token from @BotFather |
| `MALICIOUS_EXTENSIONS` | No | Comma-separated extensions to override defaults (e.g. `.exe,.bat,.scr`) |
| `OWNER_ID` | No | Telegram user ID of the bot owner (default: `786290251`) |
| `GOOGLE_SAFE_BROWSING_API_KEY` | No | API key for Google Safe Browsing link checks (free, see [Safe Browsing API](https://developers.google.com/safe-browsing/v4)) |

### Getting a Safe Browsing API key

1. Go to [Google Cloud Console](https://console.cloud.google.com/apis/credentials) — create a project or use an existing one
2. Click **Create Credentials** → **API Key**
3. Enable the API: go to **API Library**, search for "Safe Browsing APIs" and enable it
4. Copy the key into your `.env` as `GOOGLE_SAFE_BROWSING_API_KEY`

The API is free for non-commercial use. Without the key, the bot skips Safe Browsing checks and behaves as before.

## Commands

| Command | Who | Description |
|---------|-----|-------------|
| `/ping` | Anyone | Check if the bot is alive |
| `/id` | Anyone | Show chat ID, chat type, and your user ID |
| `/block <ext>` | Admin | Add an extension to this chat's blocklist |
| `/unblock <ext>` | Admin | Remove an extension from this chat's blocklist |
| `/list` | Anyone | Show active blocked and exempted extensions |
| `/list compact` | Anyone | Same as `/list` but counts only |
| `/allowgroup [id]` | Owner | Add a group to the allowed groups list |
| `/removegroup [id]` | Owner | Remove a group from the allowed groups list |
| `/listgroups` | Owner | List all allowed group IDs |
| `/checklink <url>` | Owner | Test a URL against Google Safe Browsing |

## Requirements

- Python 3.12+
- python-telegram-bot 22.x
- httpx
