import logging
import time

import httpx

logger = logging.getLogger(__name__)

SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

THREAT_TYPES = [
    "MALWARE",
    "SOCIAL_ENGINEERING",
    "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION",
]

PLATFORM_TYPES = ["ANY_PLATFORM"]

DEFAULT_CACHE_SECONDS = 300.0
MAX_CACHE_SIZE = 20000

_cache: dict[str, tuple[float, list[str] | None]] = {}


def _cleanup_cache() -> None:
    now = time.time()
    expired = [url for url, (expires_at, _) in _cache.items() if expires_at < now]
    for url in expired:
        del _cache[url]


async def check_urls(
    api_key: str,
    urls: list[str],
) -> dict[str, list[str]]:
    """Returns {unsafe_url: [threat_type, ...]}."""
    if not urls or not api_key:
        return {}

    result: dict[str, list[str]] = {}
    urls_to_check: list[str] = []

    now = time.time()
    for url in urls:
        if url in _cache:
            expires_at, threats = _cache[url]
            if expires_at > now:
                if threats:
                    result[url] = threats
                continue
            del _cache[url]
        urls_to_check.append(url)

    if not urls_to_check:
        return result

    logger.info("Checking %d URL(s) via Safe Browsing API", len(urls_to_check))

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                f"{SAFE_BROWSING_URL}?key={api_key}",
                json={
                    "client": {
                        "clientId": "fts-secbot",
                        "clientVersion": "0.1.0",
                    },
                    "threatInfo": {
                        "threatTypes": THREAT_TYPES,
                        "platformTypes": PLATFORM_TYPES,
                        "threatEntryTypes": ["URL"],
                        "threatEntries": [{"url": u} for u in urls_to_check],
                    },
                },
            )
            response.raise_for_status()
            data = response.json()
    except httpx.HTTPStatusError as exc:
        logger.warning("Safe Browsing API HTTP %d: %s", exc.response.status_code, exc)
        _cache_urls(urls_to_check, [], DEFAULT_CACHE_SECONDS)
        return result
    except (httpx.RequestError, ValueError) as exc:
        logger.error("Safe Browsing API request failed: %s", exc)
        return result

    matched: dict[str, list[str]] = {}
    for match in data.get("matches", []):
        url = match.get("threat", {}).get("url", "")
        threat_type = match.get("threatType", "")
        cache_duration_str = match.get("cacheDuration", f"{DEFAULT_CACHE_SECONDS}s")
        if not url:
            continue
        matched.setdefault(url, []).append(threat_type)

        try:
            cache_seconds = float(cache_duration_str.replace("s", ""))
        except (ValueError, AttributeError):
            cache_seconds = DEFAULT_CACHE_SECONDS
        _cache_urls([url], matched[url], cache_seconds)

    safe_urls = [u for u in urls_to_check if u not in matched]
    _cache_urls(safe_urls, [], DEFAULT_CACHE_SECONDS)

    logger.info(
        "Safe Browsing result: %d flagged, %d clean",
        len(matched), len(safe_urls),
    )

    if len(_cache) > MAX_CACHE_SIZE:
        _cleanup_cache()

    result.update(matched)
    return result


def _cache_urls(urls: list[str], threats: list[str] | None, ttl_seconds: float) -> None:
    expires_at = time.time() + ttl_seconds
    for url in urls:
        _cache[url] = (expires_at, threats)
