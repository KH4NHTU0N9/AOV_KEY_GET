import os
from urllib.parse import quote_plus
import httpx


def shorten_ad_link(callback_url: str, provider: str = "", api_token: str = "", custom_template: str = "") -> tuple[str, str]:
    """
    Create a monetized short-link wrapping `callback_url`.

    Supported providers:
      - demo         : local testing mode (returns callback_url directly)
      - link4m       : Link4M Quick Link (https://link4m.com/st?api=...&url=...) — bypasses server-side CF 403
      - link4m_api   : https://link4m.co/api-shorten/v2?api=...&url=...
      - yeumoney     : https://yeumoney.com/QL_api.php?token=...&format=json&url=...
      - layma        : https://api.layma.net/api/admin/shortlink/quicklink?tokenConnect=...&link=...
      - traffic1s    : https://traffic1s.com/api?api=...&url=...
      - custom       : custom HTTP GET template containing {api} and {url}
    Returns: (used_provider, shortened_url)
    """
    prov = (provider or os.getenv("AD_PROVIDER", "demo")).strip().lower()
    token = (api_token or os.getenv("AD_API_TOKEN", "")).strip()
    template = (custom_template or os.getenv("AD_CUSTOM_API_TEMPLATE", "")).strip()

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
    with httpx.Client(timeout=12.0, follow_redirects=True, headers=headers) as client:
        resp = client.get(api_url)
        resp.raise_for_status()
        data = resp.json()

    short_url = (
        data.get("shortenedUrl")
        or data.get("shortened_url")
        or data.get("short_url")
        or data.get("url")
        or data.get("html")
        or ""
    ).strip()

    if not short_url or not short_url.startswith("http"):
        raise RuntimeError(f"Ad provider {prov} returned unexpected payload: {data}")
    return prov, short_url
