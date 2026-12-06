import json
import os
import subprocess
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SUMMARY_JSON = os.path.join(BASE_DIR, "cluster_summary.json")
REPORTS_DIR = os.path.join(BASE_DIR, "forensic_reports")


def load_summary() -> dict:
    if not os.path.exists(SUMMARY_JSON):
        return {}
    with open(SUMMARY_JSON, "r", encoding="utf-8") as f:
        return json.load(f)


def ip_members(summary: dict, ips: set[str]) -> list[str]:
    members: list[str] = []
    for cl in summary.get("infrastructure", {}).get("shared_ip_clusters", []):
        if cl.get("ip") in ips:
            members.extend(cl.get("domains", []))
    return list(dict.fromkeys(members))


def flood_members(summary: dict, apex_keys: set[str]) -> list[str]:
    members: list[str] = []
    for fl in summary.get("apex_intelligence", {}).get("wildcard_flooding_roots", []):
        if fl.get("apex") in apex_keys:
            members.extend(fl.get("sample_subdomains", []))
    return list(dict.fromkeys(members))


def main() -> None:
    summary = load_summary()

    clusters = [
        (
            "SUB-303MAXWIN-01",
            "303maxwinhoki.lat",
            ip_members(summary, {"207.89.22.10", "207.89.22.11"}),
        ),
        (
            "SUB-ZONAWIN-02",
            "zonawin777alt.com",
            ip_members(summary, {"103.82.93.1"}),
        ),
        (
            "SUB-SLOTID88-03",
            "slotid88terbaik.com",
            flood_members(summary, {"slotid88bagus.com", "slotid88terbaik.com"}),
        ),
        (
            "SUB-DGSPRO-04",
            "dgspro.pro",
            list(dict.fromkeys(["dgspro.pro", "dewataslots33.biz"] + flood_members(summary, {"dgspro.pro", "dewataslots33.biz"}))),
        ),
    ]

    for sub_id, seed, members in clusters:
        print(f"\n=== Menjalankan {sub_id}: {seed} ({len(members)} anggota) ===")
        members_csv = ",".join(members)
        subprocess.run(
            [sys.executable, "deep_forensic.py", seed, members_csv],
            cwd=BASE_DIR,
            check=True,
        )
        forensic_json = os.path.join(REPORTS_DIR, f"{seed.replace('.', '_')}_forensic.json")
        subprocess.run(
            [sys.executable, "dossier_builder.py", forensic_json, sub_id],
            cwd=BASE_DIR,
            check=True,
        )

    print("\n[OK] Seluruh 4 klaster utama selesai diproses.")


if __name__ == "__main__":
    main()
