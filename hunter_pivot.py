import argparse
import csv
import ipaddress
import json
import os
import socket
import ssl
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from normalizer import extract_apex_domain, normalize_url

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MASTER_CSV = os.path.join(BASE_DIR, "master_urls.csv")
CHECKED_FILE = os.path.join(BASE_DIR, "checked_candidates.txt")
SUMMARY_JSON = os.path.join(BASE_DIR, "cluster_summary.json")
EXTRACTED_CSV = os.path.join(BASE_DIR, "raw_extracted_domains.csv")

DEFAULT_CT_KEYWORDS = [
    "totomacau", "togelhk", "togelsdy", "slotgacor", "situsgacor",
    "bandartogel", "agenslot", "rtplive", "infogacor", "mpo88",
    "hoki88", "raja88", "sultan88", "dewa303", "zeus88",
    "mahjongways", "pgsoft", "pragmatic88", "joker123", "sbobet88",
    "toto4d", "bo-togel", "slot-resmi", "login-slot", "link-toto",
]

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    )
}


def load_known_apex() -> set[str]:
    known: set[str] = set()
    if os.path.exists(MASTER_CSV):
        with open(MASTER_CSV, "r", newline="", encoding="utf-8") as f:
            reader = csv.reader(f)
            next(reader, None)
            for row in reader:
                if row:
                    apex = extract_apex_domain(row[0])
                    if apex:
                        known.add(apex)
    return known


def load_checked_set() -> set[str]:
    checked: set[str] = set()
    if os.path.exists(CHECKED_FILE):
        with open(CHECKED_FILE, "r", encoding="utf-8") as f:
            for line in f:
                norm = normalize_url(line.strip())
                if norm:
                    checked.add(norm.split("/", 1)[0])
    return checked


def load_existing_extracted() -> set[str]:
    seen: set[str] = set()
    if os.path.exists(EXTRACTED_CSV):
        with open(EXTRACTED_CSV, "r", newline="", encoding="utf-8") as f:
            for row in csv.reader(f):
                if row:
                    apex = extract_apex_domain(row[0])
                    if apex:
                        seen.add(apex)
    return seen


def load_non_cf_ips() -> list[str]:
    if not os.path.exists(SUMMARY_JSON):
        return []
    with open(SUMMARY_JSON, "r", encoding="utf-8") as f:
        summary = json.load(f)
    clusters = summary.get("infrastructure", {}).get("shared_ip_clusters", [])
    return [c["ip"] for c in clusters if not c.get("is_cloudflare", True) and c.get("ip")]


def http_get_text(url: str, timeout: int = 10) -> str | None:
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def reverse_ip_lookup(ip: str) -> list[str]:
    url = f"https://api.hackertarget.com/reverseiplookup/?q={ip}"
    try:
        body = http_get_text(url, timeout=10)
        if not body:
            return []
        lowered = body.lower()
        if "error" in lowered or "api count exceeded" in lowered or "no dns a records" in lowered:
            return []
        return [line.strip() for line in body.splitlines() if line.strip()]
    except Exception:
        return []


def decode_der_names(der_bytes: bytes) -> list[str]:
    names: list[str] = []
    pem = ssl.DER_cert_to_PEM_cert(der_bytes)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="utf-8") as tf:
            tf.write(pem)
            tmp_path = tf.name
        cert = ssl._ssl._test_decode_cert(tmp_path)  # noqa: SLF001
        for rdn in cert.get("subject", ()):
            for key, val in rdn:
                if key == "commonName" and val:
                    names.append(val)
        for kind, val in cert.get("subjectAltName", ()):
            if kind == "DNS" and val:
                names.append(val)
    except Exception:
        pass
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)
    return names


def probe_tls_names(ip_str: str) -> list[str]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip_str, 443), timeout=2.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip_str) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if der:
                    return decode_der_names(der)
    except Exception:
        pass
    return []


def accept_apex(
    raw_domain: str,
    known_apex: set[str],
    checked_set: set[str],
    existing_extracted: set[str],
) -> str | None:
    clean = raw_domain.strip().lower()
    if clean.startswith("*."):
        clean = clean[2:]
    apex = extract_apex_domain(clean)
    if not apex:
        return None
    if apex in known_apex or apex in checked_set or apex in existing_extracted:
        return None
    known_apex.add(apex)
    existing_extracted.add(apex)
    return apex


def pivot_infrastructure(
    known_apex: set[str], checked_set: set[str], existing_extracted: set[str]
) -> list[str]:
    non_cf_ips = load_non_cf_ips()
    if not non_cf_ips:
        print("[Pivot-IP] Tidak ada IP non-Cloudflare di cluster_summary.json, dilewati.")
        return []

    found: list[str] = []
    print(f"[Pivot-IP] Memeriksa {len(non_cf_ips)} IP non-Cloudflare via Reverse IP...")
    for ip in non_cf_ips:
        for raw in reverse_ip_lookup(ip):
            apex = accept_apex(raw, known_apex, checked_set, existing_extracted)
            if apex:
                found.append(apex)
        time.sleep(1.0)

    subnet_counts = Counter(
        str(ipaddress.ip_network(f"{ip}/24", strict=False)) for ip in non_cf_ips
    )
    hot_subnets = [net for net, cnt in subnet_counts.items() if cnt >= 2]
    for net_str in hot_subnets:
        hosts = [str(ip) for ip in ipaddress.ip_network(net_str).hosts()]
        print(f"[Pivot-TLS] Memindai subnet {net_str} ({len(hosts)} host port 443)...")
        with ThreadPoolExecutor(max_workers=25) as pool:
            for names in pool.map(probe_tls_names, hosts):
                for raw in names:
                    apex = accept_apex(raw, known_apex, checked_set, existing_extracted)
                    if apex:
                        found.append(apex)

    return found


def pivot_crt_sh(
    keywords: list[str],
    known_apex: set[str],
    checked_set: set[str],
    existing_extracted: set[str],
) -> list[str]:
    found: list[str] = []
    print(f"\n[Pivot-CT] Memulai Global CT hunting ({len(keywords)} keyword)...")

    for idx, kw in enumerate(keywords, start=1):
        url = f"https://crt.sh/?q=%25{kw}%25&output=json"
        data = None
        for attempt in range(2):
            try:
                body = http_get_text(url, timeout=25)
                if body:
                    data = json.loads(body)
                break
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
                if attempt == 0:
                    time.sleep(3)

        added = 0
        if isinstance(data, list):
            for entry in data:
                raw_vals = [entry.get("common_name", "")]
                raw_vals.extend(entry.get("name_value", "").splitlines())
                for raw in raw_vals:
                    apex = accept_apex(raw, known_apex, checked_set, existing_extracted)
                    if apex:
                        found.append(apex)
                        added += 1
            print(f"  [{idx}/{len(keywords)}] '{kw}' -> +{added} apex baru")
        else:
            print(f"  [{idx}/{len(keywords)}] '{kw}' -> dilewati")

        if idx < len(keywords):
            time.sleep(2.0)

    return found


def main(keywords: list[str], skip_ip: bool) -> None:
    known_apex = load_known_apex()
    checked_set = load_checked_set()
    existing_extracted = load_existing_extracted()
    print(
        f"[hunter_pivot] Loaded known_apex={len(known_apex)}, "
        f"checked={len(checked_set)}, extracted={len(existing_extracted)}"
    )

    ip_found = [] if skip_ip else pivot_infrastructure(known_apex, checked_set, existing_extracted)
    ct_found = pivot_crt_sh(keywords, known_apex, checked_set, existing_extracted)

    with open(EXTRACTED_CSV, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        for apex in ip_found:
            writer.writerow([apex, "pivot_ip"])
        for apex in ct_found:
            writer.writerow([apex, "pivot_ct"])

    print("\n=== Ringkasan hunter_pivot ===")
    print(f"Apex baru (pivot_ip) : +{len(ip_found)}")
    print(f"Apex baru (pivot_ct) : +{len(ct_found)}")
    print(f"Total unique root baru -> {EXTRACTED_CSV}: {len(ip_found) + len(ct_found)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Infrastructure Pivot & Global CT Root Domain Hunter."
    )
    parser.add_argument(
        "--keywords",
        default=None,
        help="Daftar kata kunci CT dipisah koma (menimpa DEFAULT_CT_KEYWORDS).",
    )
    parser.add_argument(
        "--skip-ip",
        action="store_true",
        help="Lewati Reverse IP & Subnet TLS scan, langsung jalankan CT keyword hunting.",
    )
    args = parser.parse_args()
    kw_list = (
        [k.strip() for k in args.keywords.split(",") if k.strip()]
        if args.keywords
        else DEFAULT_CT_KEYWORDS
    )
    main(kw_list, args.skip_ip)
