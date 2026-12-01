import csv
import os
import re
import time

import certstream

from normalizer import normalize_url

OUTPUT_FILE = "raw_ssl_domains.csv"
CERTSTREAM_URL = "wss://certstream.calidog.io/"
JUDOL_RE = re.compile(
    r"(slot|gacor|maxwin|togel|zeus|rtp|wd|depo|jp|mahjong|scatter|judol|"
    r"bandar|casino|pragmatic|pgsoft|sbobet|situs|hokage|cuan|bet|poker)",
    re.IGNORECASE,
)


def load_seen(path: str) -> set[str]:
    seen: set[str] = set()
    if not os.path.exists(path):
        return seen
    with open(path, "r", newline="", encoding="utf-8") as f:
        for row in csv.reader(f):
            if row:
                seen.add(row[0])
    return seen


def main() -> None:
    seen = load_seen(OUTPUT_FILE)
    print(f"[hunter_ssl] Loaded {len(seen)} existing domains. Listening on {CERTSTREAM_URL}...")

    with open(OUTPUT_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)

        def on_message(message: dict, context: dict) -> None:
            if message.get("message_type") != "certificate_update":
                return
            domains = message.get("data", {}).get("leaf_cert", {}).get("all_domains", [])
            for domain in domains:
                clean_domain = domain[2:] if domain.startswith("*.") else domain
                if not JUDOL_RE.search(clean_domain):
                    continue
                canonical = normalize_url(clean_domain)
                if canonical and canonical not in seen:
                    seen.add(canonical)
                    writer.writerow([canonical, "certstream"])
                    f.flush()
                    print(f"[+] {canonical}")

        while True:
            try:
                certstream.listen_for_events(on_message, url=CERTSTREAM_URL)
            except KeyboardInterrupt:
                print("\n[hunter_ssl] Stopped by user.")
                break
            except Exception as exc:
                print(f"[!] Connection error: {exc}. Reconnecting in 5s...")
                time.sleep(5)


if __name__ == "__main__":
    main()
