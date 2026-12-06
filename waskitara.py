import argparse
import csv
import json
import os
import subprocess
import sys

from normalizer import extract_apex_domain

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    HAS_RICH = True
    CONSOLE = Console()
except ImportError:
    HAS_RICH = False
    CONSOLE = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MASTER_CSV = os.path.join(BASE_DIR, "master_urls.csv")
CHECKED_FILE = os.path.join(BASE_DIR, "checked_candidates.txt")
SUMMARY_JSON = os.path.join(BASE_DIR, "cluster_summary.json")
SUBMISSION_DIR = os.path.join(BASE_DIR, "submission_ready")

BANNER = r"""
 __        __        _    _ _
 \ \      / /_ _ ___| | _(_) |_ __ _ _ __ __ _
  \ \ /\ / / _` / __| |/ / | __/ _` | '__/ _` |
   \ V  V / (_| \__ \   <| | || (_| | | | (_| |
    \_/\_/ \__,_|___/_|\_\_|\__\__,_|_|  \__,_|
 WASKITARA — Automated Illicit Gambling Domain Hunter & Cluster Intelligence
"""


def load_master_rows() -> list[tuple[str, str, str]]:
    if not os.path.exists(MASTER_CSV):
        return []
    rows: list[tuple[str, str, str]] = []
    with open(MASTER_CSV, "r", newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader, None)
        for row in reader:
            if row and row[0].strip():
                url = row[0].strip()
                src = row[1].strip() if len(row) > 1 else ""
                title = row[2].strip() if len(row) > 2 else ""
                rows.append((url, src, title))
    return rows


def count_checked_noise() -> int:
    if not os.path.exists(CHECKED_FILE):
        return 0
    with open(CHECKED_FILE, "r", encoding="utf-8") as f:
        return sum(1 for line in f if line.strip())


def load_summary() -> dict:
    if not os.path.exists(SUMMARY_JSON):
        return {}
    with open(SUMMARY_JSON, "r", encoding="utf-8") as f:
        return json.load(f)


def print_header() -> None:
    rows = load_master_rows()
    noise_count = count_checked_noise()
    summary = load_summary()
    infra = summary.get("infrastructure", {})
    cf_pct = infra.get("cloudflare", {}).get("percent", "N/A")
    direct_pct = infra.get("non_cloudflare", {}).get("percent", "N/A")

    metrics_line = (
        f"Domain Unik Aktif: {len(rows)}  |  "
        f"Noise/Dead Tersaring: {noise_count}  |  "
        f"Cloudflare vs Direct Hosting: {cf_pct}% vs {direct_pct}%"
    )

    if HAS_RICH:
        CONSOLE.print(BANNER, style="bold cyan")
        CONSOLE.print(Panel(metrics_line, title="Status Pipeline Live", border_style="green"))
    else:
        print(f"\033[96m{BANNER}\033[0m")
        print(f"\033[92m[Status Pipeline] {metrics_line}\033[0m\n")


def run_script(args_list: list[str]) -> None:
    cmd = [sys.executable, *args_list]
    print(f"\n[*] Menjalankan: {' '.join(args_list)}\n")
    subprocess.run(cmd, cwd=BASE_DIR, check=False)


def show_forensic_report() -> None:
    summary = load_summary()
    if not summary:
        print(f"[!] {SUMMARY_JSON} belum tersedia. Jalankan menu [4] terlebih dahulu.")
        return

    total = summary.get("total_active_domains", 0)
    tlds = summary.get("tld_distribution", {})
    infra = summary.get("infrastructure", {})
    shared = infra.get("shared_ip_clusters", [])
    syndicates = summary.get("syndicate_patterns", {})

    if HAS_RICH:
        tld_tbl = Table(title=f"Distribusi TLD ({total} Domain Aktif)")
        tld_tbl.add_column("TLD", style="cyan")
        tld_tbl.add_column("Jumlah", justify="right")
        for tld, cnt in list(tlds.items())[:10]:
            tld_tbl.add_row(tld, str(cnt))
        CONSOLE.print(tld_tbl)

        ip_tbl = Table(title="Top Shared IP / Infrastruktur Klaster")
        ip_tbl.add_column("IP Address", style="yellow")
        ip_tbl.add_column("Tipe")
        ip_tbl.add_column("Domain", justify="right")
        ip_tbl.add_column("Sampel")
        for item in shared[:10]:
            tag = "Cloudflare" if item.get("is_cloudflare") else "Direct Hosting"
            samples = ", ".join(item.get("domains", [])[:3])
            ip_tbl.add_row(item["ip"], tag, str(item["count"]), samples)
        CONSOLE.print(ip_tbl)

        syn_tbl = Table(title="Top Pola Brand / Sindikat")
        syn_tbl.add_column("Pola", style="magenta")
        syn_tbl.add_column("Jumlah Domain", justify="right")
        for pat, info in list(syndicates.items())[:10]:
            syn_tbl.add_row(f"*{pat}*", str(info["count"]))
        CONSOLE.print(syn_tbl)
    else:
        print(f"\n=== Laporan Forensik Waskitara ({total} Domain Aktif) ===")
        print("Top TLD:", ", ".join(f"{k}={v}" for k, v in list(tlds.items())[:10]))
        print("\nTop Shared IP Clusters:")
        for item in shared[:10]:
            tag = "Cloudflare" if item.get("is_cloudflare") else "Direct Hosting"
            print(f"  - {item['ip']} [{tag}] ({item['count']} domain): {', '.join(item.get('domains', [])[:3])}")
        print("\nTop Pola Sindikat:")
        for pat, info in list(syndicates.items())[:10]:
            print(f"  - *{pat}*: {info['count']} domain")


def export_submission() -> None:
    rows = load_master_rows()
    summary = load_summary()
    noise_count = count_checked_noise()
    os.makedirs(SUBMISSION_DIR, exist_ok=True)

    final_csv = os.path.join(SUBMISSION_DIR, "master_urls_final.csv")
    domains_txt = os.path.join(SUBMISSION_DIR, "domains_only.txt")
    report_md = os.path.join(SUBMISSION_DIR, "executive_report.md")

    with open(final_csv, "w", newline="", encoding="utf-8") as cf:
        writer = csv.writer(cf)
        writer.writerow(["canonical_url", "source", "page_title"])
        writer.writerows(rows)

    with open(domains_txt, "w", encoding="utf-8") as df:
        df.writelines(f"{r[0]}\n" for r in rows)

    infra = summary.get("infrastructure", {})
    cf_pct = infra.get("cloudflare", {}).get("percent", "N/A")
    direct_pct = infra.get("non_cloudflare", {}).get("percent", "N/A")
    tlds = summary.get("tld_distribution", {})
    shared = infra.get("shared_ip_clusters", [])
    syndicates = summary.get("syndicate_patterns", {})

    tld_lines = "\n".join(f"- `{tld}`: {cnt} domain" for tld, cnt in list(tlds.items())[:10]) or "- Belum ada data klaster."
    ip_lines = "\n".join(
        f"- `{item['ip']}` ({'Cloudflare' if item.get('is_cloudflare') else 'Direct Hosting'}): "
        f"{item['count']} domain ({', '.join(item.get('domains', [])[:3])})"
        for item in shared[:10]
    ) or "- Belum ada klaster IP bersama."
    syn_lines = "\n".join(
        f"- `*{pat}*`: {info['count']} domain" for pat, info in list(syndicates.items())[:10]
    ) or "- Belum ada data pola sindikat."

    cloaking_samples = "\n".join(
        f"- `{u}` — *{t}*" for u, _, t in rows[:5]
    ) or "- Tidak ada sampel."

    report_content = f"""# Laporan Eksekutif Waskitara — Submission Paket Juri

## 1. Ringkasan Eksekutif & Metodologi
Waskitara menggabungkan panen OSINT multi-sumber (*bio-link extractor*, *snowball spider*, dan *Certificate Transparency*), kanonikalisasi URL deterministik (`normalizer.py`), validasi HTTP paralel dengan *DNS bypass* (`1.1.1.1`) serta *negative cache* (`checked_candidates.txt`), dan audit klaster infrastruktur (`audit_and_cluster.py`).

- **Total Domain Aktif Terverifikasi:** {len(rows)}
- **Total Noise / Dead Domain Tersaring:** {noise_count}
- **Rasio Infrastruktur:** Cloudflare `{cf_pct}%` vs Direct Hosting `{direct_pct}%`

## 2. Statistik Distribusi TLD
{tld_lines}

## 3. Pemetaan IP / Subnet & Klaster Sindikat
Klaster infrastruktur memetakan konsentrasi IP bersama (termasuk blok hosting/ASN seperti pola subnet `207.89.22.0/24` maupun node CDN bersama):
{ip_lines}

### Pola Penamaan Brand / Sindikat
{syn_lines}

## 4. Indikasi *Title Cloaking* & *Hacked Domain Injection*
Sampel domain aktif terverifikasi beserta judul halaman yang tertangkap:
{cloaking_samples}
"""

    with open(report_md, "w", encoding="utf-8") as rf:
        rf.write(report_content)

    print("\n[OK] Paket submission berhasil diekspor ke folder submission_ready/:")
    print(f"  - {final_csv} ({len(rows)} baris)")
    print(f"  - {domains_txt} ({len(rows)} domain)")
    print(f"  - {report_md}")


def export_threat_intel() -> None:
    rows = load_master_rows()
    if not rows:
        print(f"[!] {MASTER_CSV} kosong atau tidak ditemukan.")
        return

    apex_domains = sorted({a for u, _, _ in rows if (a := extract_apex_domain(u))})
    summary = load_summary()
    flood_entries = summary.get("apex_intelligence", {}).get("wildcard_flooding_roots", [])
    flood_roots = sorted({item["apex"] for item in flood_entries if "apex" in item})

    os.makedirs(SUBMISSION_DIR, exist_ok=True)
    apex_txt = os.path.join(SUBMISSION_DIR, "apex_domains_only.txt")
    adguard_txt = os.path.join(SUBMISSION_DIR, "blocklist_adguard.txt")
    rpz_file = os.path.join(SUBMISSION_DIR, "waskitara.rpz")

    with open(apex_txt, "w", encoding="utf-8") as af:
        af.write("\n".join(apex_domains))

    with open(adguard_txt, "w", encoding="utf-8") as agf:
        agf.write(
            f"! Title: Waskitara Threat Intel Blocklist\n"
            f"! Total Apex Domains: {len(apex_domains)}\n"
            f"! Format: AdGuard Home / Pi-hole\n"
        )
        agf.writelines(f"||{dom}^\n" for dom in apex_domains)

    rpz_lines = [
        "$TTL 60",
        "@ IN SOA localhost. root.localhost. (1 3600 600 86400 60)",
        "@ IN NS localhost.",
        "",
    ]
    for dom in apex_domains:
        rpz_lines.append(f"{dom} CNAME .")
        if dom in flood_roots:
            rpz_lines.append(f"*.{dom} CNAME .")

    with open(rpz_file, "w", encoding="utf-8") as rf:
        rf.write("\n".join(rpz_lines) + "\n")

    print("\n[OK] Threat Intel Blocklist berhasil diekspor ke submission_ready/:")
    print(f"  - {apex_txt} ({len(apex_domains)} apex domain)")
    print(f"  - {adguard_txt}")
    print(f"  - {rpz_file} ({len(flood_roots)} wildcard flood rules)")


def interactive_menu() -> None:
    actions = {
        "1": lambda: run_script(["hunter_links.py"]),
        "2": lambda: run_script(["hunter_auto.py"]),
        "3": lambda: run_script(["validator.py"]),
        "4": lambda: run_script(["audit_and_cluster.py", "--clean"]),
        "5": show_forensic_report,
        "6": export_submission,
        "7": lambda: run_script(["prepare_submission.py"]),
        "8": export_threat_intel,
        "9": lambda: run_script(["hunter_pivot.py"]),
        "10": lambda: run_script(["takedown_tracker.py"]),
    }
    while True:
        print_header()
        print("[1] Jalankan Ekstraksi Bio-Link & Shortlink (hunter_links.py)")
        print("[2] Jalankan Snowball Spider & OSINT (hunter_auto.py)")
        print("[3] Jalankan Validasi Presisi & Negative Cache (validator.py)")
        print("[4] Jalankan Audit & Analisis Klaster Infrastruktur (audit_and_cluster.py --clean)")
        print("[5] Tampilkan Laporan Forensik & Top Klaster Sindikat (dari cluster_summary.json)")
        print("[6] Export Paket Submission Juri (ekspor master_urls_clean.txt dan laporan_waskitara.md siap kumpul)")
        print("[7] Siapkan Batch Submit IMPHNEN (prepare_submission.py)")
        print("[8] Export Threat Intel Blocklist (Apex Only, BIND RPZ & AdGuard/Pi-hole)")
        print("[9] Jalankan Infrastructure Pivot & Global CT Root Hunter (hunter_pivot.py)")
        print("[10] Kelola Laporan Abuse & Monitor Takedown (takedown_tracker.py)")
        print("[0] Keluar")

        choice = input("\nPilih menu [0-10]: ").strip()
        if choice == "0":
            print("Keluar dari Waskitara.")
            break
        action = actions.get(choice)
        if action:
            action()
        else:
            print("[!] Pilihan tidak valid.")
        input("\nTekan Enter untuk kembali ke menu...")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Waskitara CLI Orchestrator")
    parser.add_argument("--report", action="store_true", help="Tampilkan laporan forensik dari cluster_summary.json")
    parser.add_argument("--export", action="store_true", help="Ekspor paket submission juri ke submission_ready/")
    parser.add_argument("--prepare", action="store_true", help="Sanitasi & pecah batch siap submit IMPHNEN")
    parser.add_argument("--threat-intel", action="store_true", help="Ekspor Threat Intel Blocklist (Apex, AdGuard, BIND RPZ)")
    parser.add_argument("--pivot", action="store_true", help="Jalankan Infrastructure Pivot & Global CT Root Hunter")
    parser.add_argument("--takedown", action="store_true", help="Buat draf laporan abuse & pantau status takedown")
    args = parser.parse_args()

    if args.report:
        print_header()
        show_forensic_report()
    elif args.export:
        print_header()
        export_submission()
    elif args.prepare:
        print_header()
        run_script(["prepare_submission.py"])
    elif args.threat_intel:
        print_header()
        export_threat_intel()
    elif args.pivot:
        print_header()
        run_script(["hunter_pivot.py"])
    elif args.takedown:
        print_header()
        run_script(["takedown_tracker.py"])
    else:
        interactive_menu()
