import asyncio
import csv
import os
import re

import aiohttp

from normalizer import normalize_url

MASTER_CSV = "master_urls.csv"
CHECKED_FILE = "checked_candidates.txt"
SSL_CSV = "raw_ssl_domains.csv"
MAX_PATTERNS = 28

BASE_PATTERNS = [
    "slotgacor",
    "togel4d",
    "rtpslot",
    "maxwin",
    "linkalternatif",
    "slot88",
    "togelonline",
    "gacor88",
]

BLOCKED_KEYWORDS = (
    "cloudflare",
    "amazonaws",
    "googleusercontent",
    "azure",
    "github",
    "vercel",
    "netlify",
    "herokuapp",
)

BLOCKED_DOMAINS = {
    "heylink.me",
    "linktr.ee",
    "lynk.id",
    "s.id",
    "beacons.ai",
    "campsite.bio",
    "solo.to",
    "instabio.cc",
    "allmylinks.com",
    "tap.bio",
}

_SECOND_LEVEL = {"co", "com", "net", "org", "web", "ac", "go"}


def extract_stem(url_or_domain: str) -> str | None:
    norm = normalize_url(url_or_domain)
    if not norm:
        return None
    parts = norm.split("/", 1)[0].split(".")
    if len(parts) < 2:
        return None
    label = parts[-3] if len(parts) >= 3 and parts[-2] in _SECOND_LEVEL else parts[-2]
    stripped = re.sub(r"(?:\d+|vip|pro|id|indo|official)+$", "", label)
    stem = stripped if len(stripped) >= 5 else label
    return stem if len(stem) >= 5 else None


def build_patterns(master_path: str) -> list[str]:
    patterns: list[str] = list(BASE_PATTERNS)
    seen = set(patterns)
    if os.path.exists(master_path):
        with open(master_path, "r", newline="", encoding="utf-8") as f:
            reader = csv.reader(f)
            next(reader, None)
            for row in reader:
                if not row:
                    continue
                stem = extract_stem(row[0])
                if stem and stem not in seen:
                    seen.add(stem)
                    patterns.append(stem)
                    if len(patterns) >= MAX_PATTERNS:
                        break
    return patterns[:MAX_PATTERNS]


def load_known_domains() -> set[str]:
    known: set[str] = set()
    for csv_path, has_header in ((MASTER_CSV, True), (SSL_CSV, False)):
        if not os.path.exists(csv_path):
            continue
        with open(csv_path, "r", newline="", encoding="utf-8") as f:
            reader = csv.reader(f)
            if has_header:
                next(reader, None)
            for row in reader:
                if row:
                    norm = normalize_url(row[0])
                    if norm:
                        known.add(norm.split("/", 1)[0])

    if os.path.exists(CHECKED_FILE):
        with open(CHECKED_FILE, "r", encoding="utf-8") as f:
            for line in f:
                norm = normalize_url(line.strip())
                if norm:
                    known.add(norm.split("/", 1)[0])
    return known


def is_blocked_platform(domain: str) -> bool:
    if any(kw in domain for kw in BLOCKED_KEYWORDS):
        return True
    return domain in BLOCKED_DOMAINS or any(domain.endswith(f".{d}") for d in BLOCKED_DOMAINS)


async def run() -> None:
    patterns = build_patterns(MASTER_CSV)
    known = load_known_domains()
    print(f"[hunter_ct] Memulai {len(patterns)} query crt.sh (known={len(known)})...")

    timeout = aiohttp.ClientTimeout(total=25)
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        )
    }
    connector = aiohttp.TCPConnector(ssl=False)

    ok_queries = 0
    total_added = 0

    async with aiohttp.ClientSession(
        connector=connector, timeout=timeout, headers=headers
    ) as session:
        with open(SSL_CSV, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            for idx, pat in enumerate(patterns, start=1):
                url = f"https://crt.sh/?q=%25{pat}%25&output=json"
                added = 0
                try:
                    async with session.get(url) as resp:
                        if resp.status != 200:
                            print(f"  [{idx}/{len(patterns)}] '{pat}' -> HTTP {resp.status}")
                        else:
                            data = await resp.json(content_type=None)
                            ok_queries += 1
                            for entry in data:
                                raw_vals = [entry.get("common_name", "")]
                                raw_vals.extend(entry.get("name_value", "").splitlines())
                                for item in raw_vals:
                                    clean = item.strip().lower()
                                    if clean.startswith("*."):
                                        clean = clean[2:]
                                    norm = normalize_url(clean)
                                    if not norm:
                                        continue
                                    domain = norm.split("/", 1)[0]
                                    if domain not in known and not is_blocked_platform(domain):
                                        known.add(domain)
                                        writer.writerow([f"https://{domain}", "crt_sh"])
                                        added += 1
                            f.flush()
                            total_added += added
                            print(f"  [{idx}/{len(patterns)}] '{pat}' -> +{added} domain baru")
                except Exception as exc:
                    print(f"  [{idx}/{len(patterns)}] '{pat}' -> Gagal: {exc}")

                if idx < len(patterns):
                    await asyncio.sleep(1.8)

    print("\n=== Ringkasan hunter_ct ===")
    print(f"Query berhasil : {ok_queries}/{len(patterns)}")
    print(f"Domain baru -> {SSL_CSV}: {total_added}")


if __name__ == "__main__":
    asyncio.run(run())
