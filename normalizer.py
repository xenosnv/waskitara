import ipaddress
import re
from urllib.parse import urlparse

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_DOMAIN_RE = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,}|xn--[a-z0-9]{2,})"
)


def normalize_url(raw_url: str) -> str | None:
    """Canonicalize a URL to `<host><path>` or return None if invalid."""
    if not isinstance(raw_url, str):
        return None
    url = raw_url.strip()
    if not url or url.lower().startswith(("mailto:", "javascript:", "tel:", "data:")):
        return None

    if not _SCHEME_RE.match(url):
        url = f"https://{url}"

    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return None

    if parsed.scheme.lower() not in ("http", "https"):
        return None
    if parsed.username is not None or parsed.password is not None or port is not None:
        return None

    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]

    if not host or host == "localhost":
        return None

    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass

    if not _DOMAIN_RE.fullmatch(host):
        return None

    path = parsed.path.rstrip("/")
    result = f"{host}{path}"
    return None if len(result) > 300 else result


if __name__ == "__main__":
    cases = [
        ("https://www.SlotGacor.com/Daftar/?ref=123#top", "slotgacor.com/Daftar"),
        ("example.com/Path/", "example.com/Path"),
        ("http://WWW.Example.COM/", "example.com"),
        ("https://user:pass@slot.com", None),
        ("https://slot.com:8080/login", None),
        ("http://localhost/admin", None),
        ("http://192.168.1.1/slot", None),
        ("invalid_domain", None),
        (f"example.com/{'a' * 290}", None),
    ]
    for raw, expected in cases:
        got = normalize_url(raw)
        assert got == expected, f"Failed for {raw!r}: got {got!r}, expected {expected!r}"
    print(f"All {len(cases)} normalizer checks passed.")
