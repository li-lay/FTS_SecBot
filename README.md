# FTS SecBot

Telegram security bot that scans messages for malicious file extensions.

## Features

- Scans every message for document, video, audio, and animation attachments
- Detects blocked file extensions (executables, scripts, archives, macros, etc.)
- Checks URLs in messages for direct links to blocked file types
- Deletes violating messages if the bot has admin permissions, otherwise replies with a warning
- Per-chat extension overrides via commands
- Owner-level group allowlist — bot only operates in approved groups
- User-facing messages in Khmer
- Structured logging to console and rotating file

## Setup

```bash
cp .env.example .env
# Edit .env with your bot token
uv run python main.py
```

### Environment variables

| Variable | Required | Description |
|----------|----------|-------------|
| `BOT_TOKEN` | Yes | Telegram bot token from @BotFather |
| `MALICIOUS_EXTENSIONS` | No | Comma-separated extensions to override defaults (e.g. `.exe,.bat,.scr`) |
| `OWNER_ID` | No | Telegram user ID of the bot owner (default: `786290251`) |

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

## Requirements

- Python 3.12+
- python-telegram-bot 22.x
