import asyncio
import csv
import html as html_lib
import os
import re
from urllib.parse import urljoin, urlparse

import aiohttp
from bs4 import BeautifulSoup

from normalizer import normalize_url

SEED_FILE = "seed_links.txt"
OUTPUT_FILE = "raw_extracted_domains.csv"
CONCURRENCY = 30
TIMEOUT_SEC = 15
STATIC_EXTS = (
    ".jpg", ".jpeg", ".png", ".gif", ".webp",
    ".css", ".js", ".svg", ".woff", ".woff2", ".ico",
)
EXCLUDED_DOMAINS = {
    "linktr.ee",
    "heylink.me",
    "lynk.id",
    "s.id",
    "taplink.cc",
    "bio.link",
    "beacons.ai",
    "campsite.bio",
    "solo.to",
    "instabio.cc",
    "allmylinks.com",
    "tap.bio",
    "linkfly.to",
    "linkr.bio",
    "bio.site",
    "lnk.bio",
    "msha.ke",
    "carrd.co",
    "pages.dev",
    "netlify.app",
    "vercel.app",
    "github.io",
    "blogspot.com",
    "wordpress.com",
    "gravatar.com",
    "bit.ly",
    "cutt.ly",
    "tinyurl.com",
    "rebrand.ly",
    "shorturl.at",
    "rb.gy",
    "t.me",
    "wa.me",
    "whatsapp.com",
    "instagram.com",
    "facebook.com",
    "twitter.com",
    "x.com",
    "tiktok.com",
    "youtube.com",
    "google.com",
    "cloudflare.com",
    "jsdelivr.net",
    "googleapis.com",
    "gstatic.com",
    "unpkg.com",
    "w3.org",
}
RAW_URL_RE = re.compile(r"https?://[^\s\"'<>\\)]+")


def is_excluded(canonical: str) -> bool:
    host = canonical.split("/", 1)[0]
    return host in EXCLUDED_DOMAINS or any(host.endswith(f".{d}") for d in EXCLUDED_DOMAINS)


def is_static_asset(raw_url: str) -> bool:
    return urlparse(raw_url).path.lower().endswith(STATIC_EXTS)


def load_seeds(path: str) -> list[str]:
    if not os.path.exists(path):
        return []
    seeds: list[str] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if not line.startswith(("http://", "https://")):
                line = f"https://{line}"
            seeds.append(line)
    return seeds


async def fetch_and_extract(
    session: aiohttp.ClientSession, sem: asyncio.Semaphore, url: str, found: set[str]
) -> None:
    async with sem:
        try:
            async with session.get(url, allow_redirects=True) as resp:
                dest_norm = normalize_url(str(resp.url))
                if dest_norm and not is_excluded(dest_norm):
                    found.add(dest_norm)

                content_type = resp.headers.get("Content-Type", "").lower()
                if "html" not in content_type and content_type:
                    return
                raw_html = await resp.text(errors="ignore")
        except Exception as exc:
            print(f"[!] Failed {url}: {exc}")
            return

    base_url = str(resp.url)
    unescaped = html_lib.unescape(raw_html).replace(r"\/", "/")
    candidates = RAW_URL_RE.findall(unescaped)

    soup = BeautifulSoup(raw_html, "html.parser")
    for tag in soup.find_all("a", href=True):
        candidates.append(urljoin(base_url, tag["href"]))

    for raw in candidates:
        cleaned = raw.strip().rstrip(".,;:!?")
        if is_static_asset(cleaned):
            continue
        norm = normalize_url(cleaned)
        if norm and not is_excluded(norm):
            found.add(norm)


async def run() -> None:
    seeds = load_seeds(SEED_FILE)
    if not seeds:
        print(f"[hunter_links] No seed URLs found in {SEED_FILE}.")
        return

    found: set[str] = set()
    sem = asyncio.Semaphore(CONCURRENCY)
    connector = aiohttp.TCPConnector(ssl=False)
    timeout = aiohttp.ClientTimeout(total=TIMEOUT_SEC)
    headers = {"User-Agent": "Mozilla/5.0 (compatible; Waskitara/1.0)"}

    async with aiohttp.ClientSession(connector=connector, timeout=timeout, headers=headers) as session:
        await asyncio.gather(*(fetch_and_extract(session, sem, u, found) for u in seeds))

    sorted_urls = sorted(found)
    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        for u in sorted_urls:
            writer.writerow([u, "biolink_extractor"])

    print(f"[hunter_links] Extracted {len(sorted_urls)} unique URLs -> {OUTPUT_FILE}")


if __name__ == "__main__":
    asyncio.run(run())
