import os

from dotenv import load_dotenv

load_dotenv()

OWNER_ID = int(os.getenv("OWNER_ID", "786290251"))


def get_bot_token() -> str:
    token = os.getenv("BOT_TOKEN")
    if not token:
        raise ValueError("BOT_TOKEN is not set in the environment or .env file")
    return token


_raw = os.getenv("MALICIOUS_EXTENSIONS", "")
CUSTOM_EXTENSIONS: set[str] = {
    ext.strip().lower() for ext in _raw.split(",") if ext.strip()
} if _raw else set()

GOOGLE_SAFE_BROWSING_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
