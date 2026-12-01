import asyncio
import csv
import os
import re
from urllib.parse import quote_plus

import aiohttp

from normalizer import normalize_url

SEED_FILE = "seed_links.txt"
EXTRACTED_CSV = "raw_extracted_domains.csv"

QUERIES = [
    "slot gacor",
    "link alternatif slot",
    "heylink slot",
    "linktr.ee slot",
    "s.id slot",
    "lynk.id slot",
    "rtp live gacor",
    "togel online terpercaya",
    "maxwin hari ini",
    "situs gacor",
]

BIOLINK_DOMAINS = {
    "heylink.me", "linktr.ee", "lynk.id", "s.id",
    "bio.link", "taplink.cc", "bit.ly", "cutt.ly",
}

IGNORED_DOMAINS = {
    "reddit.com", "redd.it", "imgur.com", "youtube.com",
    "youtu.be", "twitter.com", "x.com",
}

URL_RE = re.compile(r"https?://[^\s)\]>\"'`]+")


def host_matches(canonical: str, domains: set[str]) -> bool:
    host = canonical.split("/", 1)[0]
    return host in domains or any(host.endswith(f".{d}") for d in domains)


def load_existing_seeds(path: str) -> set[str]:
    seen: set[str] = set()
    if not os.path.exists(path):
        return seen
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            norm = normalize_url(line)
            if norm:
                seen.add(norm)
    return seen


def load_existing_extracted(path: str) -> set[str]:
    seen: set[str] = set()
    if not os.path.exists(path):
        return seen
    with open(path, "r", newline="", encoding="utf-8") as f:
        for row in csv.reader(f):
            if row:
                seen.add(row[0])
    return seen


async def harvest_reddit() -> None:
    seen_seeds = load_existing_seeds(SEED_FILE)
    seen_domains = load_existing_extracted(EXTRACTED_CSV)
    total_seeds = 0
    total_domains = 0

    timeout = aiohttp.ClientTimeout(total=30)
    headers = {"User-Agent": "WaskitaraResearchBot/1.0"}
    connector = aiohttp.TCPConnector(ssl=False)

    print(f"[reddit] Memulai pencarian ({len(QUERIES)} query)...")

    async with aiohttp.ClientSession(
        connector=connector, timeout=timeout, headers=headers
    ) as session:
        with (
            open(SEED_FILE, "a", encoding="utf-8") as sf,
            open(EXTRACTED_CSV, "a", newline="", encoding="utf-8") as df,
        ):
            writer = csv.writer(df)
            for idx, query in enumerate(QUERIES, start=1):
                url = f"https://www.reddit.com/search.json?q={quote_plus(query)}&sort=new&limit=100"
                added_seeds = 0
                added_domains = 0

                try:
                    async with session.get(url) as resp:
                        if resp.status != 200:
                            print(f"  [{idx}/{len(QUERIES)}] '{query}' -> HTTP {resp.status}")
                        else:
                            payload = await resp.json(content_type=None)
                            children = payload.get("data", {}).get("children", [])
                            raw_urls: list[str] = []
                            for child in children:
                                post = child.get("data", {})
                                if post.get("url"):
                                    raw_urls.append(post["url"])
                                selftext = post.get("selftext", "")
                                if selftext:
                                    raw_urls.extend(URL_RE.findall(selftext))

                            for raw in raw_urls:
                                norm = normalize_url(raw.rstrip(".,;:!?"))
                                if not norm:
                                    continue
                                if host_matches(norm, BIOLINK_DOMAINS):
                                    if norm not in seen_seeds:
                                        seen_seeds.add(norm)
                                        sf.write(f"https://{norm}\n")
                                        added_seeds += 1
                                elif not host_matches(norm, IGNORED_DOMAINS):
                                    if norm not in seen_domains:
                                        seen_domains.add(norm)
                                        writer.writerow([norm, "reddit"])
                                        added_domains += 1

                            sf.flush()
                            df.flush()
                            total_seeds += added_seeds
                            total_domains += added_domains
                            print(
                                f"  [{idx}/{len(QUERIES)}] '{query}' -> "
                                f"+{added_seeds} bio-link, +{added_domains} domain"
                            )
                except Exception as exc:
                    print(f"  [{idx}/{len(QUERIES)}] '{query}' -> Gagal: {exc}")

                if idx < len(QUERIES):
                    await asyncio.sleep(2.0)

    print("\n=== Ringkasan hunter_reddit ===")
    print(f"Bio-link baru -> {SEED_FILE}: {total_seeds}")
    print(f"Domain baru   -> {EXTRACTED_CSV}: {total_domains}")


if __name__ == "__main__":
    asyncio.run(harvest_reddit())
