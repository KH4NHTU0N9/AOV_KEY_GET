import os
from urllib.parse import quote_plus, urlparse
import httpx


class ShortenerUpstreamError(RuntimeError):
    """Raised when an upstream ad-shortener fails, times out, or returns invalid data."""


BLOCKED_CHAIN_HOSTS = (
    "link4m.com",
    "link4m.co",
    "link4m.net",
    "yeumoney.com",
    "layma.net",
    "traffic1s.com",
    "bit.ly",
    "tinyurl.com",
    "ouo.io",
    "exe.io",
    "shrinkme.io",
    "123link.pw",
)


def _extract_host(url: str) -> str:
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid target URL scheme or host: {url!r}")
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        raise ValueError(f"Invalid target URL scheme or host: {url!r}")
    return host[4:] if host.startswith("www.") else host


def assert_no_shortener_chaining(target_url: str, outer_provider: str = "") -> None:
    """Reject wrapping one link-shortener URL inside another shortener provider."""
    host = _extract_host(target_url)
    for blocked in BLOCKED_CHAIN_HOSTS:
        if host == blocked or host.endswith("." + blocked):
            raise ValueError(
                f"Refusing to wrap shortener domain '{host}' inside '{outer_provider or 'ad'}'; "
                "must target server intermediate route (/step or /unlock)."
            )


def shorten_ad_link(callback_url: str, provider: str = "", api_token: str = "", custom_template: str = "") -> tuple[str, str]:
    """
    Create a monetized short-link wrapping `callback_url`.

    Supported providers:
      - demo         : local testing mode (returns callback_url directly)
      - link4m       : https://link4m.co/api-shorten/v2?api=...&url=... (with browser UA)
      - link4m_api   : alias for link4m
      - yeumoney     : https://yeumoney.com/QL_api.php?token=...&format=json&url=...
      - layma        : https://api.layma.net/api/admin/shortlink/quicklink?tokenConnect=...&link=...
      - traffic1s    : https://traffic1s.com/api?api=...&url=...
      - custom       : custom HTTP GET template containing {api} and {url}
    Returns: (used_provider, shortened_url)
    """
    prov = (provider or os.getenv("AD_PROVIDER", "demo")).strip().lower()
    token = (api_token or os.getenv("AD_API_TOKEN", "")).strip()
    template = (custom_template or os.getenv("AD_CUSTOM_API_TEMPLATE", "")).strip()

    assert_no_shortener_chaining(callback_url, prov)

    if prov == "demo" or not token:
        return "demo", callback_url

    encoded_url = quote_plus(callback_url)
    api_url = ""
    if prov == "yeumoney":
        api_url = f"https://yeumoney.com/QL_api.php?token={quote_plus(token)}&format=json&url={encoded_url}"
    elif prov in ("link4m", "link4m_api"):
        api_url = f"https://link4m.co/api-shorten/v2?api={quote_plus(token)}&url={encoded_url}"
    elif prov == "layma":
        api_url = f"https://api.layma.net/api/admin/shortlink/quicklink?tokenConnect={quote_plus(token)}&link={encoded_url}"
    elif prov == "traffic1s":
        api_url = f"https://traffic1s.com/api?api={quote_plus(token)}&url={encoded_url}"
    elif prov == "custom" and template:
        api_url = template.replace("{api}", quote_plus(token)).replace("{url}", encoded_url)
    else:
        raise ValueError(f"Unsupported or misconfigured ad provider: {prov}")

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Accept": "application/json, text/plain, */*",
    }
    try:
        with httpx.Client(timeout=12.0, follow_redirects=True, headers=headers) as client:
            resp = client.get(api_url)
            resp.raise_for_status()
            data = resp.json()
    except httpx.TimeoutException as exc:
        raise ShortenerUpstreamError(f"Ad provider {prov} request timed out") from exc
    except httpx.HTTPStatusError as exc:
        raise ShortenerUpstreamError(
            f"Ad provider {prov} returned HTTP {exc.response.status_code}"
        ) from exc
    except httpx.RequestError as exc:
        raise ShortenerUpstreamError(
            f"Ad provider {prov} network error ({type(exc).__name__})"
        ) from exc
    except ValueError as exc:
        raise ShortenerUpstreamError(f"Ad provider {prov} returned invalid JSON") from exc

    if not isinstance(data, dict):
        raise ShortenerUpstreamError(
            f"Ad provider {prov} returned non-object JSON payload"
        )

    short_url = ""
    for key in ("shortenedUrl", "shortened_url", "short_url", "url", "html"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            short_url = val.strip()
            break

    if not short_url or not short_url.startswith(("http://", "https://")):
        raise ShortenerUpstreamError(
            f"Ad provider {prov} returned unexpected payload (keys={list(data.keys())})"
        )
    return prov, short_url
