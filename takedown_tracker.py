import argparse
import glob
import json
import os
import socket
import warnings
from datetime import datetime, timedelta, timezone

import requests
from urllib3.exceptions import InsecureRequestWarning

from normalizer import extract_apex_domain

warnings.filterwarnings("ignore", category=InsecureRequestWarning)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "forensic_reports")
ABUSE_DIR = os.path.join(BASE_DIR, "abuse_reports")
TICKETS_JSON = os.path.join(BASE_DIR, "abuse_tickets.json")
WIB_TZ = timezone(timedelta(hours=7))


def load_tickets() -> dict:
    if not os.path.exists(TICKETS_JSON):
        return {}
    with open(TICKETS_JSON, "r", encoding="utf-8") as f:
        return json.load(f)


def save_tickets(data: dict) -> None:
    with open(TICKETS_JSON, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def lookup_rdap_abuse_email(domain: str) -> str:
    apex = extract_apex_domain(domain) or domain
    try:
        r = requests.get(f"https://rdap.org/domain/{apex}", timeout=8)
        if r.status_code == 200:
            for ent in r.json().get("entities", []):
                for sub in [ent] + ent.get("entities", []):
                    if "abuse" in sub.get("roles", []):
                        for item in sub.get("vcardArray", [None, []])[1]:
                            if isinstance(item, list) and len(item) >= 4 and item[0] == "email":
                                return str(item[3])
    except Exception:
        pass
    return ""


def doh_status(domain: str) -> tuple[int, list[str]]:
    try:
        r = requests.get(
            "https://1.1.1.1/dns-query",
            params={"name": domain, "type": "A"},
            headers={"Accept": "application/dns-json"},
            timeout=6,
        )
        if r.status_code == 200:
            data = r.json()
            ips = [a["data"] for a in data.get("Answer", []) if a.get("type") == 1]
            return data.get("Status", -1), ips
    except Exception:
        pass
    return -1, []


def check_local_dns_block(domain: str, doh_ips: list[str]) -> str:
    try:
        local_ip = socket.gethostbyname(domain)
        if doh_ips and local_ip not in doh_ips:
            return f"Diblokir/Redirect DNS lokal ({local_ip})"
        return f"Aktif ({local_ip})"
    except OSError:
        return "NXDOMAIN / Diblokir DNS lokal" if doh_ips else "Unresolved"


def check_http_alive(domain: str) -> str:
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{domain}", timeout=8, verify=False, allow_redirects=True)
            return f"HTTP {r.status_code}"
        except requests.RequestException:
            continue
    return "Unreachable / Timeout"


def generate_drafts() -> None:
    os.makedirs(ABUSE_DIR, exist_ok=True)
    tickets = load_tickets()
    reports = sorted(glob.glob(os.path.join(REPORTS_DIR, "*_forensic.json")))
    if not reports:
        print(f"[!] Tidak ada file forensik di {REPORTS_DIR}.")
        return

    for path in reports:
        with open(path, "r", encoding="utf-8") as f:
            rep = json.load(f)
        seed = rep["seed_domain"]
        scan = rep.get("seed_scan", {})
        rdap = scan.get("rdap", {})
        ind = scan.get("indicators", {})
        members = [m["domain"] for m in rep.get("member_scans", []) if m.get("domain")]
        abuse_email = lookup_rdap_abuse_email(seed) or "(cek WHOIS registrar)"

        channels = [
            {"channel": "Registrar", "item_code": "ACT_TICKET", "contact": f"{rdap.get('registrar') or 'Registrar'} | {abuse_email}"},
            {"channel": "Hosting/ASN", "item_code": "ACT_TICKET", "contact": f"{rdap.get('asn') or '-'} ({rdap.get('org') or '-'})"},
            {"channel": "Komdigi/TrustPositif", "item_code": "ACT_ADUAN", "contact": "https://aduankonten.komdigi.go.id/"},
        ]
        if scan.get("server_cdn") == "Cloudflare":
            channels.append({"channel": "Cloudflare Abuse", "item_code": "ACT_TICKET", "contact": "https://abuse.cloudflare.com/"})

        existing = tickets.get(seed, {})
        existing_by_ch = {t["channel"]: t for t in existing.get("tickets", [])}
        merged_tickets = []
        for ch in channels:
            prev = existing_by_ch.get(ch["channel"], {})
            merged_tickets.append({
                "channel": ch["channel"],
                "item_code": ch["item_code"],
                "contact": ch["contact"],
                "ref_id": prev.get("ref_id", ""),
                "submitted_at": prev.get("submitted_at", ""),
                "status": prev.get("status", "DRAFT"),
            })

        tickets[seed] = {
            "seed_domain": seed,
            "tickets": merged_tickets,
            "monitoring": existing.get("monitoring", {}),
        }

        draft_path = os.path.join(ABUSE_DIR, f"{seed.replace('.', '_')}_abuse_draft.txt")
        draft_text = (
            f"=== DRAF LAPORAN ABUSE RESMI (HACKATHON 303) ===\n"
            f"Target Seed   : {seed}\n"
            f"Kategori      : Illegal Online Gambling (Judi Daring Indonesia)\n"
            f"Registrar     : {rdap.get('registrar') or '-'} | Abuse: {abuse_email}\n"
            f"IP / ASN      : {', '.join(scan.get('ips', [])) or '-'} | {rdap.get('asn') or '-'} ({rdap.get('org') or '-'})\n"
            f"Bank / PG     : {', '.join(ind.get('banks', [])) or '-'} | E-Wallet: {', '.join(ind.get('ewallets', [])) or '-'}\n"
            f"Klaster Aktif : {', '.join([seed] + members[:10])}\n\n"
            f"Ringkasan Bukti:\n{rep.get('ai_analysis', {}).get('cluster_summary', '-')}\n\n"
            f"Saluran Pelaporan:\n"
            + "\n".join(f"- {c['channel']}: {c['contact']}" for c in channels)
            + "\n\nSetelah mengirim laporan, catat nomor tiket dengan:\n"
            + f"python takedown_tracker.py --record {seed} \"Registrar\" <NOMOR_TIKET>\n"
        )
        with open(draft_path, "w", encoding="utf-8") as df:
            df.write(draft_text)
        print(f"[+] Draf abuse dibuat -> {draft_path}")

    save_tickets(tickets)
    print(f"[OK] Ledger tiket disimpan -> {TICKETS_JSON}")


def record_ticket(seed: str, channel: str, ref_id: str) -> None:
    tickets = load_tickets()
    if seed not in tickets:
        print(f"[!] Seed {seed} belum ada di {TICKETS_JSON}. Jalankan --generate dulu.")
        return
    now_wib = datetime.now(WIB_TZ).isoformat(timespec="seconds")
    updated = False
    for t in tickets[seed].get("tickets", []):
        if t["channel"].lower() == channel.lower():
            t["ref_id"] = ref_id.strip()
            t["submitted_at"] = now_wib
            t["status"] = "SUBMITTED"
            updated = True
            break
    if not updated:
        code = "ACT_ADUAN" if "komdigi" in channel.lower() or "trust" in channel.lower() else "ACT_TICKET"
        tickets[seed]["tickets"].append({
            "channel": channel,
            "item_code": code,
            "contact": "",
            "ref_id": ref_id.strip(),
            "submitted_at": now_wib,
            "status": "SUBMITTED",
        })
    save_tickets(tickets)
    print(f"[OK] Tiket {channel} ({ref_id}) tercatat untuk {seed}.")


def monitor_status() -> None:
    tickets = load_tickets()
    if not tickets:
        generate_drafts()
        tickets = load_tickets()
    if not tickets:
        return

    now_wib = datetime.now(WIB_TZ).isoformat(timespec="seconds")
    print("\n=== Monitor Status Takedown Pasif ===")
    for seed, info in tickets.items():
        dns_code, doh_ips = doh_status(seed)
        doh_label = "NXDOMAIN" if dns_code == 3 else (f"Active ({', '.join(doh_ips[:2])})" if doh_ips else f"DNS_Status_{dns_code}")
        local_label = check_local_dns_block(seed, doh_ips)
        http_label = check_http_alive(seed)
        info["monitoring"] = {
            "checked_at": now_wib,
            "doh_1111": doh_label,
            "local_dns": local_label,
            "http_status": http_label,
        }
        print(f"- {seed:<24} | DoH: {doh_label:<22} | Lokal: {local_label:<30} | {http_label}")
    save_tickets(tickets)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generator laporan abuse resmi & monitor takedown pasif (Hackathon 303).")
    parser.add_argument("--generate", action="store_true", help="Buat draf laporan abuse dari forensic_reports/")
    parser.add_argument("--check", action="store_true", help="Pantau status DNS/HTTP/blokir lokal secara pasif")
    parser.add_argument("--record", nargs=3, metavar=("SEED", "CHANNEL", "REF_ID"), help="Catat nomor tiket/aduan resmi")
    args = parser.parse_args()

    if args.generate:
        generate_drafts()
    elif args.record:
        record_ticket(args.record[0], args.record[1], args.record[2])
    elif args.check:
        monitor_status()
    else:
        generate_drafts()
        monitor_status()
