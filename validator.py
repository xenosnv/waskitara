import argparse
import asyncio
import csv
import os
import re
import warnings

import aiohttp
from bs4 import BeautifulSoup, XMLParsedAsHTMLWarning

from normalizer import normalize_url

warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)

INPUT_FILES = ("raw_ssl_domains.csv", "raw_extracted_domains.csv")
OUTPUT_FILE = "master_urls.csv"
CHECKED_FILE = "checked_candidates.txt"
CONCURRENCY = 50
TIMEOUT_SEC = 10
HTML_SNIPPET_LEN = 15000

BLACKLIST_INDICATORS = (
    "internet positif",
    "positifkan diri kamu",
    "trustpositif",
    "aduankonten",
    "situs diblokir",
    "website blocked",
    "domain for sale",
    "parked domain",
    "index of /",
    "outlook",
    "zimbra",
    "cpanel",
    "webmail",
    "roundcube",
    "apache2",
    "nginx",
    "default web site",
)

BLACKLIST_DOMAINS = {
    "pragmaticconsulting.com",
    "pragmaticsemiconductor.cn",
    "pragmaticgov.com",
    "pragmaticinstitute.com",
    "pragmatich.com",
    "pragmatic.net",
    "pragmaticstudio.com",
    "ezdomaindeals.com",
    "thescatterworks.com",
    "scattercreeklandscape.com",
    "mc-scatter.com",
    "pragmatictracker.com",
    "thinkpragmatic.com",
    "pragprog.com",
    "devtalk.com",
    "queenofbounty.com",
    "bountyqueen.com",
    "joker--jewels.com",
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
    "cutt.ly",
    "bit.ly",
    "tinyurl.com",
    "rebrand.ly",
    "shorturl.at",
    "rb.gy",
}

INFRA_PREFIXES = (
    "mail.",
    "webmail.",
    "autodiscover.",
    "cpanel.",
    "webdisk.",
    "whm.",
    "ns1.",
    "ns2.",
    "ftp.",
    "ssh.",
    "vpn.",
    "remote.",
    "rd.",
    "nextcloud.",
    "chatwoot.",
    "test.",
    "ts.",
    "api.",
)

JUDOL_KEYWORDS = (
    "slot online",
    "slot gacor",
    "situs slot",
    "togel",
    "gacor",
    "maxwin",
    "rtp live",
    "rtp slot",
    "pragmatic play",
    "pragmatic88",
    "pgsoft",
    "pg soft",
    "mahjong ways",
    "gates of olympus",
    "starlight princess",
    "deposit pulsa",
    "deposit qris",
    "depo 5k",
    "depo 10k",
    "scatter hitam",
    "pecah scatter",
    "link alternatif",
    "daftar slot",
    "slot88",
    "gacor88",
    "judol",
    "judi online",
    "sbobet",
    "kasino",
    "bandar togel",
    "agen slot",
    "bonus new member",
)

INDONESIAN_JUDOL_MARKERS = (
    "slot", "togel", "gacor", "maxwin", "rtp", "deposit", "depo",
    "withdraw", "wd", "daftar", "link alternatif", "bandar", "agen",
    "jp", "jackpot", "pulsa", "qris", "dana", "ovo", "gopay",
    "cuan", "hok", "judol", "judi",
)

INDONESIAN_COMMON_WORDS = (
    "dan", "yang", "untuk", "dengan", "hari ini", "resmi",
    "terpercaya", "terbaik", "situs", "daftar", "masuk", "akun",
    "member", "bonus", "modal", "menang",
)

_ID_JUDOL_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(w) for w in INDONESIAN_JUDOL_MARKERS) + r")\b"
)
_ID_COMMON_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(w) for w in INDONESIAN_COMMON_WORDS) + r")\b"
)


def is_blocked_host(canonical: str) -> bool:
    host = canonical.split("/", 1)[0]
    if host.startswith(INFRA_PREFIXES):
        return True
    return host in BLACKLIST_DOMAINS or any(host.endswith(f".{d}") for d in BLACKLIST_DOMAINS)


def passes_content_filter(title: str, body: str = "") -> bool:
    if not title:
        return False
    haystack = f"{title}\n{body}".lower()
    if any(bad in haystack for bad in BLACKLIST_INDICATORS):
        return False
    return (
        any(kw in haystack for kw in JUDOL_KEYWORDS)
        and bool(_ID_JUDOL_RE.search(haystack))
        and bool(_ID_COMMON_RE.search(haystack))
    )


def load_checked_candidates(path: str) -> set[str]:
    seen: set[str] = set()
    if not os.path.exists(path):
        return seen
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                seen.add(line)
    return seen


def load_master_for_recheck(path: str) -> tuple[dict[str, str], list[str]]:
    recheck: dict[str, str] = {}
    immediately_dead: list[str] = []
    if not os.path.exists(path):
        return recheck, immediately_dead

    with open(path, "r", newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader, None)  # skip header
        for row in reader:
            if not row:
                continue
            canonical = normalize_url(row[0])
            source = row[1] if len(row) > 1 else "master"
            if not canonical:
                continue
            if is_blocked_host(canonical):
                immediately_dead.append(canonical)
            else:
                recheck.setdefault(canonical, source)

    return recheck, immediately_dead


def load_candidates(
    recheck: dict[str, str], checked_dead: set[str]
) -> list[tuple[str, str]]:
    candidates: dict[str, str] = dict(recheck)
    for path in INPUT_FILES:
        if not os.path.exists(path):
            continue
        with open(path, "r", newline="", encoding="utf-8") as f:
            for row in csv.reader(f):
                if not row:
                    continue
                canonical = normalize_url(row[0])
                if (
                    canonical
                    and not is_blocked_host(canonical)
                    and canonical not in checked_dead
                    and canonical not in candidates
                ):
                    source = row[1] if len(row) > 1 else path
                    candidates[canonical] = source
    return list(candidates.items())


async def check_candidate(
    session: aiohttp.ClientSession,
    sem: asyncio.Semaphore,
    canonical: str,
    source: str,
) -> tuple[str, str, str] | None:
    if is_blocked_host(canonical):
        return None
    targets = (
        f"https://{canonical}",
        f"https://www.{canonical}",
        f"http://{canonical}",
    )
    async with sem:
        for url in targets:
            try:
                async with session.get(url, allow_redirects=True) as resp:
                    if resp.status >= 400:
                        continue
                    final_canonical = normalize_url(str(resp.url))
                    if not final_canonical or is_blocked_host(final_canonical):
                        continue
                    html = (await resp.text(errors="ignore"))[:HTML_SNIPPET_LEN]
                    soup = BeautifulSoup(html, "html.parser")
                    title = soup.title.get_text(strip=True) if soup.title else ""
                    if passes_content_filter(title, html):
                        return (final_canonical, source, title)
                    return None
            except Exception:
                continue
    return None


def split_batches(master_path: str, num_batches: int) -> None:
    with open(master_path, "r", newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    if len(rows) <= 1:
        print("[validator] No verified rows to split.")
        return

    header, data = rows[0], rows[1:]
    for idx in range(num_batches):
        batch_rows = data[idx::num_batches]
        batch_path = f"batch_tim_{idx + 1}.csv"
        with open(batch_path, "w", newline="", encoding="utf-8") as bf:
            writer = csv.writer(bf)
            writer.writerow(header)
            writer.writerows(batch_rows)
        print(f"[validator] Wrote {len(batch_rows)} rows -> {batch_path}")


async def run(split_count: int) -> None:
    checked_dead = load_checked_candidates(CHECKED_FILE)
    recheck, immediately_dead = load_master_for_recheck(OUTPUT_FILE)
    candidates = load_candidates(recheck, checked_dead)
    print(
        f"[validator] Re-evaluating master={len(recheck)}, "
        f"skipped_dead={len(checked_dead)}. Total to check={len(candidates)}."
    )

    kept: dict[str, tuple[str, str, str]] = {}
    newly_dead: list[str] = [c for c in immediately_dead if c not in checked_dead]
    checked_dead.update(newly_dead)

    if candidates:
        sem = asyncio.Semaphore(CONCURRENCY)
        resolver = aiohttp.AsyncResolver(nameservers=["1.1.1.1", "1.0.0.1"])
        connector = aiohttp.TCPConnector(resolver=resolver, ssl=False)
        timeout = aiohttp.ClientTimeout(total=TIMEOUT_SEC)
        headers = {"User-Agent": "Mozilla/5.0 (compatible; Waskitara/1.0)"}

        async with aiohttp.ClientSession(
            connector=connector, timeout=timeout, headers=headers
        ) as session:
            results = await asyncio.gather(
                *(check_candidate(session, sem, c, s) for c, s in candidates)
            )
        for (cand, _), item in zip(candidates, results):
            if item and item[0] not in kept:
                kept[item[0]] = item
            elif item is None and cand not in checked_dead:
                checked_dead.add(cand)
                newly_dead.append(cand)

    if newly_dead:
        with open(CHECKED_FILE, "a", encoding="utf-8") as cf:
            cf.writelines(f"{c}\n" for c in newly_dead)

    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["canonical_url", "source", "page_title"])
        writer.writerows(kept.values())

    print(
        f"[validator] Saved {len(kept)} clean active URLs -> {OUTPUT_FILE} "
        f"(+{len(newly_dead)} added to {CHECKED_FILE})."
    )

    if split_count > 0:
        split_batches(OUTPUT_FILE, split_count)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Validate collected judol domain candidates.")
    parser.add_argument(
        "--split",
        type=int,
        default=0,
        help="Split master_urls.csv into N team batch files (e.g. --split 4)",
    )
    args = parser.parse_args()
    asyncio.run(run(args.split))
