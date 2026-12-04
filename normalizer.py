import ipaddress
import re
from urllib.parse import urlparse

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_DOMAIN_RE = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,}|xn--[a-z0-9]{2,})"
)
_MULTI_LEVEL_TLDS = {
    "co.id", "or.id", "ac.id", "sch.id", "go.id", "mil.id", "net.id",
    "web.id", "my.id", "biz.id", "ponpes.id", "co.uk", "org.uk",
    "com.au", "net.au", "com.sg", "com.my",
}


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


def extract_apex_domain(host_or_url: str) -> str | None:
    """Extract the eTLD+1 apex/root domain from a host or URL."""
    norm = normalize_url(host_or_url)
    if not norm:
        return None
    host = norm.split("/", 1)[0]
    if host in _MULTI_LEVEL_TLDS:
        return None
    parts = host.split(".")
    if len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in _MULTI_LEVEL_TLDS:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return None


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

    apex_cases = [
        ("dqvar45097.slotid88bagus.com", "slotid88bagus.com"),
        ("sub.domain.co.id", "domain.co.id"),
        ("https://www.a.b.web.id/path?x=1", "b.web.id"),
        ("http://localhost/admin", None),
        ("co.id", None),
    ]
    for raw, expected in apex_cases:
        got = extract_apex_domain(raw)
        assert got == expected, f"Apex failed for {raw!r}: got {got!r}, expected {expected!r}"
    print(f"All {len(cases)} normalizer + {len(apex_cases)} apex checks passed.")
