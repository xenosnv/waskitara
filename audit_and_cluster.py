import argparse
import csv
import ipaddress
import json
import os
import re
import socket
import ssl
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor

from normalizer import extract_apex_domain, normalize_url

MASTER_CSV = "master_urls.csv"
CHECKED_FILE = "checked_candidates.txt"
SUMMARY_JSON = "cluster_summary.json"

FREE_PLATFORMS = {
    "netlify.app",
    "vercel.app",
    "github.io",
    "blogspot.com",
    "wordpress.com",
    "wixsite.com",
    "weebly.com",
    "google.com",
    "docs.google.com",
    "pages.dev",
    "taplink.cc",
    "mez.ink",
    "lit.link",
    "lite.link",
    "tawk.to",
    "soundcloud.com",
}

NON_JUDOL_DOMAINS = {
    "11januari.xyz",
    "caridikita.com",
}

ERROR_TITLE_RE = re.compile(
    r"(l\s*o\s*a\s*d\s*i\s*n\s*g|\b403\b|\b404\b|just a moment)",
    re.IGNORECASE,
)

CLOAKING_BRAND_RE = re.compile(
    r"(66|77|88|188|303|338|777|4d|jitu|togel|toto|lotto|paito|hoki|win|bet|"
    r"gacor|slot|mimpi|raja|sultan|dewa|indo|bola|qq|mpo|rtp|maxwin|"
    r"zeus|mahjong|scatter|judol|judi|sbobet|kasino|casino|bandar|depo|"
    r"deposit|withdraw|pragmatic|pg\s*soft|jackpot|jp\b|cuan|bonus new member|link alternatif)",
    re.IGNORECASE,
)

SYNDICATE_TOKENS = (
    "slot", "togel", "gacor", "maxwin", "4d", "303", "88", "138",
    "777", "77", "168", "99", "zeus", "mahjong", "rtp", "toto",
    "vip", "hoki", "dewa", "raja",
)

CF_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "104.16.0.0/12", "108.162.192.0/18", "131.0.72.0/22",
        "141.101.64.0/18", "162.158.0.0/15", "172.64.0.0/13",
        "173.245.48.0/20", "188.114.96.0/20", "190.93.240.0/20",
        "197.234.240.0/22", "198.41.128.0/17",
    )
)


def is_free_platform(host: str) -> bool:
    return host in FREE_PLATFORMS or any(host.endswith(f".{p}") for p in FREE_PLATFORMS)


def is_cloudflare_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return any(ip_obj in net for net in CF_NETWORKS)
    except ValueError:
        return False


def audit_master(clean: bool) -> list[tuple[str, str, str]]:
    if not os.path.exists(MASTER_CSV):
        print(f"[!] {MASTER_CSV} tidak ditemukan.")
        return []

    clean_rows: dict[str, tuple[str, str, str]] = {}
    anomalies: list[tuple[str, str, str]] = []
    duplicate_count = 0

    with open(MASTER_CSV, "r", newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader, None)  # skip header
        for row in reader:
            if not row:
                continue
            raw_url = row[0].strip()
            source = row[1].strip() if len(row) > 1 else "unknown"
            title = row[2].strip() if len(row) > 2 else ""

            norm = normalize_url(raw_url)
            if not norm:
                anomalies.append((raw_url, "invalid_url", title))
                continue

            host = norm.split("/", 1)[0]
            if is_free_platform(host):
                anomalies.append((host, "platform_agregator", title))
                continue

            if host in NON_JUDOL_DOMAINS:
                anomalies.append((host, "non_judol_domain", title))
                continue

            if not title or ERROR_TITLE_RE.search(title):
                anomalies.append((host, "empty_or_error_page", title))
                continue

            if not CLOAKING_BRAND_RE.search(f"{host} {title}"):
                anomalies.append((host, "no_judol_or_brand_indicator", title))
                continue

            if host in clean_rows:
                duplicate_count += 1
                continue

            # Keep canonical host without scheme so hunter_auto/validator remain compatible.
            clean_rows[host] = (host, source, title)

    print(f"=== Audit {MASTER_CSV} ===")
    print(f"Domain bersih unik : {len(clean_rows)}")
    print(f"Duplikat akar      : {duplicate_count}")
    print(f"Anomali terdeteksi : {len(anomalies)}")
    for dom, reason, title in anomalies:
        print(f"  - [{reason}] {dom} | title={title!r}")

    if clean and (anomalies or duplicate_count):
        existing_checked: set[str] = set()
        if os.path.exists(CHECKED_FILE):
            with open(CHECKED_FILE, "r", encoding="utf-8") as cf:
                existing_checked = {line.strip() for line in cf if line.strip()}

        new_checked = [d for d, _, _ in anomalies if d not in existing_checked]
        if new_checked:
            with open(CHECKED_FILE, "a", encoding="utf-8") as cf:
                cf.writelines(f"{d}\n" for d in new_checked)

        with open(MASTER_CSV, "w", newline="", encoding="utf-8") as mf:
            writer = csv.writer(mf)
            writer.writerow(["canonical_url", "source", "page_title"])
            writer.writerows(clean_rows.values())

        print(
            f"[--clean] {MASTER_CSV} diperbarui ({len(clean_rows)} baris), "
            f"+{len(new_checked)} anomali dipindah ke {CHECKED_FILE}."
        )

    return list(clean_rows.values())


def probe_host(host: str) -> dict:
    ip_addr = None
    try:
        ip_addr = socket.gethostbyname(host)
    except OSError:
        pass

    server_hdr = ""
    is_cf = bool(ip_addr and is_cloudflare_ip(ip_addr))

    ctx = ssl._create_unverified_context()
    req = urllib.request.Request(
        f"https://{host}",
        method="HEAD",
        headers={"User-Agent": "Mozilla/5.0 (compatible; WaskitaraAudit/1.0)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
            server_hdr = resp.headers.get("Server", "")
            if resp.headers.get("CF-Ray") or "cloudflare" in server_hdr.lower():
                is_cf = True
    except Exception:
        pass

    return {
        "host": host,
        "ip": ip_addr,
        "is_cloudflare": is_cf,
        "server": server_hdr,
    }


def analyze_clusters(rows: list[tuple[str, str, str]]) -> dict:
    hosts = [r[0] for r in rows]
    total = len(hosts)
    if total == 0:
        return {}

    print(f"\n[Cluster] Memeriksa DNS & header untuk {total} domain aktif...")
    with ThreadPoolExecutor(max_workers=20) as pool:
        probes = list(pool.map(probe_host, hosts))

    tld_counter: Counter[str] = Counter()
    ip_clusters: defaultdict[str, list[str]] = defaultdict(list)
    cf_count = 0
    non_cf_count = 0
    unresolved_count = 0
    syndicate_clusters: defaultdict[str, list[str]] = defaultdict(list)
    apex_clusters: defaultdict[str, list[str]] = defaultdict(list)

    for p in probes:
        host = p["host"]
        tld = f".{host.rsplit('.', 1)[-1]}" if "." in host else "unknown"
        tld_counter[tld] += 1

        apex = extract_apex_domain(host)
        if apex:
            apex_clusters[apex].append(host)

        if p["ip"] is None:
            unresolved_count += 1
        elif p["is_cloudflare"]:
            cf_count += 1
            ip_clusters[p["ip"]].append(host)
        else:
            non_cf_count += 1
            ip_clusters[p["ip"]].append(host)

        for token in SYNDICATE_TOKENS:
            if token in host:
                syndicate_clusters[token].append(host)

    shared_ips = sorted(
        ((ip, doms) for ip, doms in ip_clusters.items() if len(doms) > 1),
        key=lambda x: len(x[1]),
        reverse=True,
    )
    top_syndicates = sorted(
        syndicate_clusters.items(),
        key=lambda x: len(x[1]),
        reverse=True,
    )
    sorted_apex = sorted(
        apex_clusters.items(),
        key=lambda x: len(x[1]),
        reverse=True,
    )
    flood_roots = [
        {"apex": apex, "subdomain_count": len(doms), "sample_subdomains": doms[:10]}
        for apex, doms in sorted_apex
        if len(doms) >= 10
    ]

    summary = {
        "total_active_domains": total,
        "tld_distribution": dict(tld_counter.most_common()),
        "infrastructure": {
            "cloudflare": {"count": cf_count, "percent": round(cf_count * 100 / total, 2)},
            "non_cloudflare": {"count": non_cf_count, "percent": round(non_cf_count * 100 / total, 2)},
            "unresolved_dns": {"count": unresolved_count, "percent": round(unresolved_count * 100 / total, 2)},
            "shared_ip_clusters": [
                {"ip": ip, "count": len(doms), "is_cloudflare": is_cloudflare_ip(ip), "domains": doms}
                for ip, doms in shared_ips[:15]
            ],
        },
        "syndicate_patterns": {
            token: {"count": len(doms), "domains": doms}
            for token, doms in top_syndicates
        },
        "apex_intelligence": {
            "unique_apex_domains": len(apex_clusters),
            "wildcard_flooding_roots": flood_roots,
            "top_apex_clusters": [
                {"apex": apex, "count": len(doms)} for apex, doms in sorted_apex[:20]
            ],
        },
    }

    with open(SUMMARY_JSON, "w", encoding="utf-8") as jf:
        json.dump(summary, jf, indent=2, ensure_ascii=False)

    print("\n=== Ringkasan Intelijen Klaster (Hackathon 303) ===")
    print(f"Total Domain Aktif : {total}")
    print("\n1. Distribusi TLD:")
    for tld, cnt in tld_counter.most_common(10):
        print(f"   - {tld:<8}: {cnt} ({cnt * 100 / total:.1f}%)")

    print("\n2. Infrastruktur & CDN:")
    print(f"   - Cloudflare     : {cf_count} ({cf_count * 100 / total:.1f}%)")
    print(f"   - Non-Cloudflare : {non_cf_count} ({non_cf_count * 100 / total:.1f}%)")
    print(f"   - Unresolved DNS : {unresolved_count} ({unresolved_count * 100 / total:.1f}%)")
    if shared_ips:
        print("   - Top Shared IP Clusters:")
        for ip, doms in shared_ips[:10]:
            tag = "CF" if is_cloudflare_ip(ip) else "Hosting"
            print(f"     * {ip} [{tag}] -> {len(doms)} domain ({', '.join(doms[:3])}...)")

    print("\n3. Pola Brand / Sindikat:")
    for token, doms in top_syndicates[:12]:
        print(f"   - *{token}* : {len(doms)} domain")

    print("\n4. Apex Intelligence:")
    print(f"   - Unique Apex Domains  : {len(apex_clusters)}")
    print(f"   - Wildcard Flood Roots : {len(flood_roots)} (>= 10 subdomain)")
    for item in flood_roots[:10]:
        print(f"     * {item['apex']} -> {item['subdomain_count']} subdomain")

    print(f"\n[OK] Statistik lengkap disimpan ke {SUMMARY_JSON}")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Audit anomalies in master_urls.csv and cluster infrastructure."
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="Move anomalies to checked_candidates.txt and deduplicate root domains.",
    )
    args = parser.parse_args()
    socket.setdefaulttimeout(5)
    active_rows = audit_master(args.clean)
    analyze_clusters(active_rows)
