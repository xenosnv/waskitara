import asyncio
import csv
import html as html_lib
import os
import re
from urllib.parse import urljoin, urlparse

import aiohttp
from bs4 import BeautifulSoup

from normalizer import normalize_url

MASTER_CSV = "master_urls.csv"
SSL_CSV = "raw_ssl_domains.csv"
CRAWLED_FILE = "crawled_seeds.txt"

STATIC_EXTS = (
    ".jpg", ".jpeg", ".png", ".gif", ".webp",
    ".css", ".js", ".svg", ".woff", ".woff2", ".ico",
)
SOCIAL_DOMAINS = {
    "google.com", "facebook.com", "instagram.com", "twitter.com", "x.com",
    "youtube.com", "t.me", "wa.me", "whatsapp.com", "tiktok.com",
    "cloudflare.com", "jsdelivr.net", "googleapis.com", "gstatic.com",
    "unpkg.com", "w3.org",
}
BIOLINK_DOMAINS = {
    "heylink.me", "linktr.ee", "lynk.id", "s.id",
    "taplink.cc", "bio.link", "beacons.ai",
}

RAW_URL_RE = re.compile(r"https?://[^\s\"'<>\\)]+")


def load_set_from_csv(path: str) -> set[str]:
    seen: set[str] = set()
    if not os.path.exists(path):
        return seen
    with open(path, "r", newline="", encoding="utf-8") as f:
        for row in csv.reader(f):
            if row:
                seen.add(row[0])
    return seen


def load_lines_set(path: str) -> set[str]:
    seen: set[str] = set()
    if not os.path.exists(path):
        return seen
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                seen.add(line)
    return seen


def load_master_urls(path: str) -> list[str]:
    urls: list[str] = []
    if not os.path.exists(path):
        return urls
    with open(path, "r", newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader, None)  # skip header
        for row in reader:
            if row and row[0].strip():
                urls.append(row[0].strip())
    return urls


def sync_crawled_seeds(path: str, current_master: set[str], crawled: set[str]) -> set[str]:
    synced = crawled & current_master
    if synced != crawled and os.path.exists(path):
        with open(path, "w", encoding="utf-8") as f:
            f.writelines(f"{u}\n" for u in sorted(synced))
    return synced


def host_in_set(host: str, domains: set[str]) -> bool:
    return host in domains or any(host.endswith(f".{d}") for d in domains)


def is_static_asset(raw_url: str) -> bool:
    return urlparse(raw_url).path.lower().endswith(STATIC_EXTS)


def extract_links_from_html(raw_html: str, base_url: str) -> list[str]:
    unescaped = html_lib.unescape(raw_html).replace(r"\/", "/")
    links: list[str] = RAW_URL_RE.findall(unescaped)
    soup = BeautifulSoup(raw_html, "html.parser")
    for tag in soup.find_all(True):
        for attr in ("href", "data-href"):
            val = tag.get(attr)
            if isinstance(val, str) and val.strip():
                links.append(urljoin(base_url, val.strip()))
        onclick = tag.get("onclick")
        if isinstance(onclick, str) and onclick:
            links.extend(RAW_URL_RE.findall(html_lib.unescape(onclick).replace(r"\/", "/")))
    return links


async def fetch_html(
    session: aiohttp.ClientSession, sem: asyncio.Semaphore, url: str
) -> tuple[str, str] | None:
    async with sem:
        try:
            async with session.get(url, allow_redirects=True) as resp:
                if resp.status >= 400:
                    return None
                return str(resp.url), await resp.text(errors="ignore")
        except Exception:
            return None


def classify_links(
    raw_links: list[str], seen_domains: set[str]
) -> tuple[list[str], list[str]]:
    new_domains: list[str] = []
    biolinks: list[str] = []
    for raw in raw_links:
        cleaned = raw.strip().rstrip(".,;:!?)'\"")
        if is_static_asset(cleaned):
            continue
        norm = normalize_url(cleaned)
        if not norm:
            continue
        host = norm.split("/", 1)[0]
        if host_in_set(host, SOCIAL_DOMAINS):
            continue
        if host_in_set(host, BIOLINK_DOMAINS):
            biolinks.append(f"https://{norm}")
        elif host not in seen_domains:
            seen_domains.add(host)
            new_domains.append(host)
    return new_domains, biolinks


async def run_spider() -> None:
    seen_domains = load_set_from_csv(SSL_CSV)
    master_urls = load_master_urls(MASTER_CSV)
    crawled = sync_crawled_seeds(CRAWLED_FILE, set(master_urls), load_lines_set(CRAWLED_FILE))
    new_seeds = [u for u in master_urls if u not in crawled]

    if not new_seeds:
        print(f"[Spider] Tidak ada URL baru di {MASTER_CSV} (sudah dirayapi: {len(crawled)}).")
        return

    print(f"[Spider] Merayapi {len(new_seeds)} URL baru dari {MASTER_CSV}...")
    sem = asyncio.Semaphore(20)
    resolver = aiohttp.AsyncResolver(nameservers=["1.1.1.1", "1.0.0.1"])
    connector = aiohttp.TCPConnector(resolver=resolver, ssl=False)
    timeout = aiohttp.ClientTimeout(total=20)
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        )
    }

    added_spider = 0
    added_biolink = 0
    discovered_biolinks: set[str] = set()

    async with aiohttp.ClientSession(
        connector=connector, timeout=timeout, headers=headers
    ) as session:
        pages = await asyncio.gather(
            *(fetch_html(session, sem, f"https://{u}") for u in new_seeds)
        )

        with (
            open(SSL_CSV, "a", newline="", encoding="utf-8") as csv_f,
            open(CRAWLED_FILE, "a", encoding="utf-8") as crawl_f,
        ):
            writer = csv.writer(csv_f)
            for seed, page in zip(new_seeds, pages):
                crawl_f.write(f"{seed}\n")
                if not page:
                    continue
                final_url, html = page
                raw_links = extract_links_from_html(html, final_url)
                domains, biolinks = classify_links(raw_links, seen_domains)
                for d in domains:
                    writer.writerow([d, "spider"])
                    added_spider += 1
                discovered_biolinks.update(biolinks)
            crawl_f.flush()
            csv_f.flush()

            if discovered_biolinks:
                print(f"[Spider] Merayapi {len(discovered_biolinks)} bio-link (kedalaman 1)...")
                bio_pages = await asyncio.gather(
                    *(fetch_html(session, sem, bu) for bu in discovered_biolinks)
                )
                for page in bio_pages:
                    if not page:
                        continue
                    final_url, html = page
                    raw_links = extract_links_from_html(html, final_url)
                    domains, _ = classify_links(raw_links, seen_domains)
                    for d in domains:
                        writer.writerow([d, "spider_biolink"])
                        added_biolink += 1
                csv_f.flush()

    print("\n=== Ringkasan Snowball Spider ===")
    print(f"Seed baru dirayapi  : {len(new_seeds)}")
    print(f"Domain dari spider  : +{added_spider}")
    print(f"Domain dari biolink : +{added_biolink}")
    print(f"Total domain baru -> {SSL_CSV}: {added_spider + added_biolink}")


if __name__ == "__main__":
    asyncio.run(run_spider())
