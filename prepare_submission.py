import argparse
import csv
import ipaddress
import os
import shutil
from collections import Counter
from urllib.parse import urlparse

from normalizer import normalize_url

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SUBMISSION_DIR = os.path.join(BASE_DIR, "submission_ready")
DEFAULT_DOMAINS_TXT = os.path.join(SUBMISSION_DIR, "domains_only.txt")
DEFAULT_MASTER_CSV = os.path.join(SUBMISSION_DIR, "master_urls_final.csv")
CLEAN_ALL_TXT = os.path.join(SUBMISSION_DIR, "imphnen_clean_all.txt")
BATCHES_DIR = os.path.join(SUBMISSION_DIR, "batches")
BATCH_SIZE = 20


def load_raw_entries(input_path: str | None = None) -> list[str]:
    if input_path:
        target = input_path
    elif os.path.exists(DEFAULT_DOMAINS_TXT):
        target = DEFAULT_DOMAINS_TXT
    elif os.path.exists(DEFAULT_MASTER_CSV):
        target = DEFAULT_MASTER_CSV
    else:
        return []

    entries: list[str] = []
    if target.lower().endswith(".csv"):
        with open(target, "r", newline="", encoding="utf-8") as f:
            reader = csv.reader(f)
            next(reader, None)
            for row in reader:
                if row and row[0].strip():
                    entries.append(row[0].strip())
    else:
        with open(target, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#"):
                    entries.append(s)
    return entries


def drop_reason(raw: str) -> str:
    url = raw.strip()
    if "://" not in url:
        url = f"https://{url}"
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return "port_atau_format_tidak_valid"

    if parsed.username is not None or parsed.password is not None or port is not None:
        return "port_atau_auth"

    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    if host == "localhost":
        return "ip_atau_localhost"
    try:
        ipaddress.ip_address(host)
        return "ip_atau_localhost"
    except ValueError:
        pass

    if len(f"{host}{parsed.path.rstrip('/')}") > 300:
        return "panjang_lebih_300"
    return "format_tidak_valid"


def prepare(input_path: str | None = None, batch_size: int = BATCH_SIZE) -> None:
    raw_entries = load_raw_entries(input_path)
    if not raw_entries:
        print("[!] Tidak ada data input di submission_ready/domains_only.txt atau master_urls_final.csv.")
        return

    seen: set[str] = set()
    clean_list: list[str] = []
    drops: Counter[str] = Counter()

    for raw in raw_entries:
        norm = normalize_url(raw)
        if not norm:
            drops[drop_reason(raw)] += 1
            continue
        if norm in seen:
            drops["duplikat"] += 1
            continue
        seen.add(norm)
        clean_list.append(norm)

    clean_list.sort()
    os.makedirs(SUBMISSION_DIR, exist_ok=True)
    with open(CLEAN_ALL_TXT, "w", encoding="utf-8") as f:
        f.write("\n".join(clean_list))

    if os.path.exists(BATCHES_DIR):
        shutil.rmtree(BATCHES_DIR)
    os.makedirs(BATCHES_DIR, exist_ok=True)

    batch_count = 0
    for idx in range(0, len(clean_list), batch_size):
        chunk = clean_list[idx : idx + batch_size]
        batch_count += 1
        batch_path = os.path.join(BATCHES_DIR, f"batch_{batch_count:02d}.txt")
        with open(batch_path, "w", encoding="utf-8") as bf:
            bf.write("\n".join(chunk))

    total_dropped = sum(drops.values())
    print("=== Ringkasan Prepare Submission (IMPHNEN) ===")
    print(f"Domain awal          : {len(raw_entries)}")
    print(f"Total dibuang        : {total_dropped}")
    if drops:
        for reason, cnt in drops.most_common():
            print(f"  - {reason:<26}: {cnt}")
    print(f"Domain bersih siap   : {len(clean_list)} -> {CLEAN_ALL_TXT}")
    print(f"Total file batch     : {batch_count} (maks {batch_size}/file) -> {BATCHES_DIR}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Sanitasi & pecah batch domain siap submit ke portal IMPHNEN."
    )
    parser.add_argument("--input", default=None, help="Path file input opsional (.txt atau .csv)")
    parser.add_argument("--batch-size", type=int, default=BATCH_SIZE, help="Maksimal baris per batch")
    args = parser.parse_args()
    prepare(args.input, args.batch_size)
