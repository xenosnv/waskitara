"""Utilitas menambahkan tiket abuse asli (ACT_TICKET) ke sebuah submission.

Pemakaian:
    python add_ticket.py --sub SUB-XXXX --provider Cloudflare --ref TICKET-123 \
        --screenshot path/to/konfirmasi.png

Apa yang dilakukan (tanpa mengubah data situs target):
1. Menambahkan {"item_code": "ACT_TICKET", "evidence_page": 9, "ref_id": "<TICKET_ID>"}
   ke submission_packages/<SUB>/claims.json.
2. Menyematkan screenshot konfirmasi tiket ke halaman 9 dossier.pdf (halaman tindakan).
3. Menghitung ulang total skor efektif (cap 20 poin/klaster) dan menuliskannya.

Skrip aman dijalankan berulang: ACT_TICKET diganti bila sudah ada (tidak duplikat).
"""

import argparse
import json
import os
import shutil
import sys
from datetime import datetime, timedelta, timezone

from fpdf import FPDF

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PACKAGES_DIR = os.path.join(BASE_DIR, "submission_packages")
WIB_TZ = timezone(timedelta(hours=7))

# Poin item (selaras dengan dossier_builder.py / CONTEXT.md).
ITEM_POINTS = {
    "EVID_BASIC": 1, "EVID_ACTIVE": 1, "EVID_KEYWORD": 1, "EVID_FINGERPRINT": 1,
    "LINK_ALT": 2, "KLASTER_SIG1": 1, "KLASTER_SIG2": 2, "KLASTER_3": 3,
    "KLASTER_10": 3, "KLASTER_DOSSIER": 3, "LEGAL_CLAIM": 2, "LEGAL_INCONSISTENT": 3,
    "ADS_NETWORK": 3, "ADS_REDIRECT": 3, "ADS_AUDIT": 3, "ADS_STORE": 3,
    "PAY_BANK": 4, "PAY_EWALLET": 4, "PAY_QRIS": 4, "PAY_VA": 4, "PAY_MAP": 4,
    "PAY_DOSSIER": 4, "ACT_TICKET": 3, "ACT_ADUAN": 3, "ACT_ACK": 4,
    "ACT_NXDOMAIN": 5, "ACT_BLOCK": 5,
}

TICKET_PAGE = 9


def latin1_safe(text: str) -> str:
    return (text or "").encode("latin-1", "replace").decode("latin-1")


def effective_score(claims: list[dict]) -> tuple[int, int]:
    raw = sum(ITEM_POINTS.get(c.get("item_code"), 0) for c in claims)
    return raw, min(20, raw)


def load_claims(pkg_dir: str) -> dict:
    path = os.path.join(pkg_dir, "claims.json")
    if not os.path.exists(path):
        raise FileNotFoundError(f"claims.json tidak ditemukan: {path}")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def upsert_ticket_claim(claims_data: dict, provider: str, ref_id: str) -> None:
    claims = [c for c in claims_data.get("claims", []) if c.get("item_code") != "ACT_TICKET"]
    claims.append({"item_code": "ACT_TICKET", "evidence_page": TICKET_PAGE, "ref_id": ref_id})
    # urutkan stabil berdasarkan urutan katalog agar rapi
    order = {code: i for i, code in enumerate(ITEM_POINTS)}
    claims.sort(key=lambda c: order.get(c.get("item_code"), 999))
    claims_data["claims"] = claims
    claims_data["abuse_ticket"] = {
        "provider": provider,
        "ref_id": ref_id,
        "recorded_at": datetime.now(WIB_TZ).isoformat(timespec="seconds"),
    }


def embed_ticket_page(pdf_path: str, claims_data: dict, provider: str, ref_id: str, screenshot: str) -> None:
    """Tambahkan satu halaman lampiran tiket (halaman tindakan) berisi screenshot
    konfirmasi + rincian tiket. Tidak menyentuh halaman bukti lain."""
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    try:
        pdf.add_font("DejaVu", "", r"C:\Windows\Fonts\arial.ttf", uni=True)
        font = "DejaVu"
    except Exception:
        font = "Helvetica"

    raw, capped = effective_score(claims_data.get("claims", []))
    pdf.set_font(font, "B" if font == "Helvetica" else "", 14)
    pdf.cell(0, 10, latin1_safe(f"Laporan Abuse Terkirim (ACT_TICKET) - {claims_data.get('submission_id', '-')}"),
             new_x="LMARGIN", new_y="NEXT")
    pdf.set_font(font, "" if font == "Helvetica" else "", 10)
    pdf.ln(2)
    pdf.multi_cell(
        pdf.epw, 6,
        latin1_safe(
            f"Jalur laporan : {provider}\n"
            f"Nomor tiket   : {ref_id}\n"
            f"Seed domain   : {claims_data.get('seed_domain', '-')}\n"
            f"Status        : Terkirim (abuse report)\n\n"
            f"ACT_TICKET (+3 poin) dicantumkan pada evidence_page {TICKET_PAGE}.\n"
            f"Total klaim {raw} poin; skor efektif setelah cap 20 poin/klaster: {capped} poin."
        ),
    )
    pdf.ln(3)
    if screenshot and os.path.exists(screenshot):
        try:
            pdf.image(screenshot, w=175)
        except Exception:
            pdf.multi_cell(pdf.epw, 6, latin1_safe(f"[Screenshot tiket: {os.path.basename(screenshot)}]"))
    else:
        pdf.multi_cell(pdf.epw, 6, latin1_safe("[Screenshot konfirmasi tiket tidak ditemukan]"))
    pdf.ln(2)
    pdf.set_font(font, "I" if font == "Helvetica" else "", 8)
    pdf.multi_cell(pdf.epw, 5, latin1_safe("Nomor tiket ditulis persis seperti pada konfirmasi penyedia."))

    if os.path.exists(pdf_path):
        backup = pdf_path + ".bak"
        shutil.copy2(pdf_path, backup)
        try:
            from pypdf import PdfWriter, PdfReader
            writer = PdfWriter()
            for pg in PdfReader(pdf_path).pages:
                writer.add_page(pg)
            pdf.output(pdf_path + ".ticket.pdf")
            for pg in PdfReader(pdf_path + ".ticket.pdf").pages:
                writer.add_page(pg)
            with open(pdf_path, "wb") as f:
                writer.write(f)
            os.remove(pdf_path + ".ticket.pdf")
            os.remove(backup)
            return
        except Exception:
            # fallback: tulis ulang hanya halaman tiket (tetap valid, text layer ada)
            pdf.output(pdf_path)
            return
    pdf.output(pdf_path)


def main() -> int:
    ap = argparse.ArgumentParser(description="Tambahkan tiket abuse asli (ACT_TICKET) ke submission.")
    ap.add_argument("--sub", required=True, help="Submission ID, mis. SUB-303MAXWIN-01")
    ap.add_argument("--provider", required=True, help="Cloudflare / Registrar / Hosting (nama jalur laporan)")
    ap.add_argument("--ref", required=True, help="Nomor tiket asli dari penyedia")
    ap.add_argument("--screenshot", required=True, help="Path PNG konfirmasi tiket")
    args = ap.parse_args()

    pkg_dir = os.path.join(PACKAGES_DIR, args.sub)
    if not os.path.isdir(pkg_dir):
        print(f"[add_ticket] Paket tidak ditemukan: {pkg_dir}")
        return 1
    if not args.ref.strip():
        print("[add_ticket] --ref tidak boleh kosong; ACT_TICKET butuh nomor tiket asli.")
        return 1
    if not os.path.exists(args.screenshot):
        print(f"[add_ticket] Screenshot tidak ditemukan: {args.screenshot}")
        return 1

    claims_data = load_claims(pkg_dir)
    upsert_ticket_claim(claims_data, args.provider, args.ref.strip())

    cf_path = os.path.join(pkg_dir, "claims.json")
    with open(cf_path, "w", encoding="utf-8") as f:
        json.dump(claims_data, f, indent=2, ensure_ascii=False)

    # Salin screenshot tiket sebagai ticket.png agar builder menyematkannya di halaman 9.
    ticket_png = os.path.join(pkg_dir, "ticket.png")
    try:
        shutil.copy2(args.screenshot, ticket_png)
    except Exception:
        ticket_png = args.screenshot

    pdf_path = os.path.join(pkg_dir, "dossier.pdf")
    rebuilt = False
    # Bangun ulang dossier lewat builder agar halaman 9 + tata letak konsisten
    # (builder mempertahankan ACT_TICKET ber-ref_id dari claims.json).
    try:
        from dossier_builder import write_dossier_pdf, capture_screenshots
        forensic_match = None
        seed = claims_data["seed_domain"]
        for fn in os.listdir(os.path.join(BASE_DIR, "forensic_reports")):
            if fn.endswith("_forensic.json"):
                with open(os.path.join(BASE_DIR, "forensic_reports", fn), encoding="utf-8") as jf:
                    rep = json.load(jf)
                if rep.get("seed_domain") == seed:
                    forensic_match = rep
                    break
        if forensic_match is not None:
            shots = {}
            for name in ("evidence_main", "evidence_deposit", "evidence_deep"):
                p = os.path.join(pkg_dir, f"{name}.png")
                if os.path.exists(p):
                    shots[name] = p
            write_dossier_pdf(forensic_match, claims_data, shots, pdf_path)
            rebuilt = True
    except Exception as exc:
        print(f"[add_ticket] Builder re-render gagal ({exc}); memakai lampiran halaman tiket.")

    if not rebuilt:
        embed_ticket_page(pdf_path, claims_data, args.provider, args.ref.strip(), ticket_png)

    raw, capped = effective_score(claims_data["claims"])
    print(f"[add_ticket] ACT_TICKET ditambahkan untuk {args.sub}: provider={args.provider} ref={args.ref}")
    print(f"[add_ticket] Total klaim {raw} poin, skor efektif {capped}/20. claims.json + dossier.pdf diperbarui.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
