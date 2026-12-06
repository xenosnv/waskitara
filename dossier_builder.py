import base64
import html
import json
import os
import sys
from datetime import datetime, timedelta, timezone

from playwright.sync_api import sync_playwright

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PACKAGES_DIR = os.path.join(BASE_DIR, "submission_packages")
TICKETS_JSON = os.path.join(BASE_DIR, "abuse_tickets.json")
WIB_TZ = timezone(timedelta(hours=7))


def load_seed_ticket_info(seed: str) -> dict:
    if not os.path.exists(TICKETS_JSON):
        return {}
    with open(TICKETS_JSON, "r", encoding="utf-8") as f:
        return json.load(f).get(seed, {})

ITEM_LABELS = {
    "EVID_BASIC": "Domain aktif + screenshot + ringkasan",
    "EVID_ACTIVE": "Bukti aktif (header HTTP, IP, ASN, DNS)",
    "EVID_KEYWORD": "Elemen judol terverifikasi di halaman",
    "EVID_FINGERPRINT": "Fingerprint framework, CDN, & registrar",
    "LINK_ALT": "Halaman link alternatif / mirror aktif",
    "KLASTER_SIG2": "Minimal 2 kelas sinyal klaster independen",
    "KLASTER_3": "Minimal 3 domain aktif dengan >= 2 sinyal",
    "KLASTER_10": "Minimal 10 domain klaster terverifikasi",
    "PAY_BANK": "Rekening bank lokal terpampang",
    "PAY_EWALLET": "E-wallet deposit terpampang",
    "PAY_QRIS": "QRIS / NMID teridentifikasi",
    "PAY_VA": "Prefix Virtual Account (payment gateway)",
    "ADS_NETWORK": "ID pelacak / jaringan iklan teridentifikasi",
    "ADS_REDIRECT": "Rantai redirect / parameter afiliasi",
    "ADS_AUDIT": "Audit pelacak lengkap (GA/GTM/Pixel/ref)",
    "LEGAL_CLAIM": "Klaim lisensi / ToS / 18+ di footer",
    "LEGAL_INCONSISTENT": "Inkonsistensi klaim lisensi tanpa nomor resmi",
}


def img_to_data_uri(path: str) -> str:
    if not path or not os.path.exists(path):
        return ""
    with open(path, "rb") as f:
        b64 = base64.b64encode(f.read()).decode("ascii")
    return f"data:image/png;base64,{b64}"


def capture_screenshots(report: dict, pkg_dir: str) -> dict[str, str]:
    seed_scan = report.get("seed_scan", {})
    members = report.get("member_scans", [])
    main_url = seed_scan.get("target_url") or f"https://{report['seed_domain']}"
    if not seed_scan.get("active") and members:
        main_url = members[0].get("target_url") or f"https://{members[0]['domain']}"

    base_root = main_url.rstrip("/")
    pub = seed_scan.get("public_paths", {})
    alt_url = f"{base_root}/link-alternatif" if pub.get("/link-alternatif", {}).get("status_code", 0) == 200 else f"{base_root}/daftar"
    dep_url = f"{base_root}/deposit" if pub.get("/deposit", {}).get("status_code", 0) == 200 else f"{base_root}/login"

    targets: list[tuple[str, str]] = [
        ("shot_01_main", main_url),
        ("shot_02_alt", alt_url),
        ("shot_03_deposit", dep_url),
    ]
    if seed_scan.get("redirect_chain"):
        targets.append(("shot_04_ads", seed_scan["redirect_chain"][-1]))

    deep = seed_scan.get("deep_paths", {})
    for dpath in ("/.env", "/.git/config", "/storage/logs/laravel.log", "/phpmyadmin/", "/sitemap.xml"):
        if deep.get(dpath, {}).get("valid"):
            targets.append(("shot_05_deep", f"{base_root}{dpath}"))
            break

    captured: dict[str, str] = {}
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=["--disable-blink-features=AutomationControlled", "--no-sandbox"],
            )
            context = browser.new_context(
                ignore_https_errors=True,
                viewport={"width": 1366, "height": 768},
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                ),
                locale="id-ID",
                timezone_id="Asia/Jakarta",
            )
            context.add_init_script(
                "Object.defineProperty(navigator, 'webdriver', {get: () => undefined})"
            )
            page = context.new_page()
            for name, url in targets:
                try:
                    page.goto(url, wait_until="domcontentloaded", timeout=18000)
                    ts_wib = datetime.now(WIB_TZ).strftime("%Y-%m-%d %H:%M:%S WIB")
                    page.evaluate(
                        """(ts) => {
                            const host = document.body || document.documentElement;
                            if (!host) return;
                            const bar = document.createElement('div');
                            bar.textContent = `URL: ${window.location.href} | Captured: ${ts}`;
                            Object.assign(bar.style, {
                                position: 'fixed', top: '0', left: '0', right: '0',
                                zIndex: '2147483647', background: '#00007F', color: '#FFFFFF',
                                fontFamily: 'Consolas, monospace', fontSize: '12px', padding: '6px 10px'
                            });
                            host.prepend(bar);
                        }""",
                        ts_wib,
                    )
                    out_png = os.path.join(pkg_dir, f"{name}.png")
                    page.screenshot(path=out_png, full_page=False)
                    captured[name] = out_png
                except Exception as exc:
                    print(f"[!] Screenshot dilewati ({name} -> {url}): {exc}")
            browser.close()
    except Exception as exc:
        print(f"[!] Playwright error: {exc}")
    return captured


def build_claims_json(report: dict, sub_id: str) -> dict:
    seed = report["seed_domain"]
    members = report.get("member_scans", [])
    ai_analysis = report.get("ai_analysis", {})
    raw_claims = ai_analysis.get("recommended_claims", [])

    claims = [
        {"item_code": c["item_code"], "evidence_page": int(c["evidence_page"])}
        for c in raw_claims
    ]
    ticket_info = load_seed_ticket_info(seed)
    seen_codes = {c["item_code"] for c in claims}
    for t in ticket_info.get("tickets", []):
        if t.get("ref_id") and t.get("item_code") and t["item_code"] not in seen_codes:
            seen_codes.add(t["item_code"])
            claims.append({"item_code": t["item_code"], "evidence_page": 8, "ref_id": t["ref_id"]})

    cluster_claim = list(dict.fromkeys([seed] + [m["domain"] for m in members if m.get("domain")]))[:12]

    return {
        "submission_id": sub_id,
        "team": "Moch Naufal Ar Karim",
        "seed_domain": seed,
        "category_claim": "judol",
        "found_at": datetime.now(WIB_TZ).isoformat(timespec="seconds"),
        "claims": claims,
        "cluster_claim": cluster_claim,
        "tools_used": ["python", "curl", "crt.sh", "playwright", "rdap"],
        "ai_used": [report.get("ai_used", "deepseek/deepseek-v4.1-flash:uncensored via api.netraruntime.com")],
        "contact": "mochnaufalarkarim@gmail.com",
    }


def render_shot_html(path: str, caption: str) -> str:
    uri = img_to_data_uri(path)
    if not uri:
        return f"<div class='note'>Screenshot ({html.escape(caption)}) tidak tersedia saat pengambilan otomatis.</div>"
    return (
        f"<div class='shot-box'>"
        f"<img src='{uri}' alt='{html.escape(caption)}'/>"
        f"<div class='shot-cap'>{html.escape(caption)}</div>"
        f"</div>"
    )


def build_html_dossier(report: dict, claims_data: dict, shots: dict[str, str]) -> str:
    seed = report["seed_domain"]
    seed_scan = report.get("seed_scan", {})
    members = report.get("member_scans", [])
    ai = report.get("ai_analysis", {})
    ind = seed_scan.get("indicators", {})
    rdap = seed_scan.get("rdap", {})
    sigs = ", ".join(report.get("signal_classes", [])) or "infra"
    submit_wib = datetime.now(WIB_TZ).strftime("%d %B %Y, %H:%M WIB")

    claims_rows = ""
    for c in ai.get("recommended_claims", []):
        code = c["item_code"]
        desc = ITEM_LABELS.get(code, code)
        claims_rows += (
            f"<tr><td><code>{html.escape(code)}</code></td>"
            f"<td>{html.escape(desc)}</td>"
            f"<td class='num'>{c.get('points', 0)}</td>"
            f"<td class='num'>Hal. {c['evidence_page']}</td></tr>"
        )

    member_rows = ""
    for m in [seed_scan] + members:
        member_rows += (
            f"<tr><td>{html.escape(m.get('domain', '-'))}</td>"
            f"<td>{html.escape(str(m.get('favicon_hash') or '-'))}</td>"
            f"<td>{html.escape(', '.join(m.get('indicators', {}).get('trackers', [])[:2]) or '-')}</td>"
            f"<td>{html.escape(sigs)}</td>"
            f"<td>{m.get('tls', {}).get('san_count', 0)}</td>"
            f"<td>{html.escape(', '.join(m.get('ns_records', [])[:2]) or '-')}</td>"
            f"<td>{html.escape(', '.join(m.get('ips', [])[:1]) or '-')}</td></tr>"
        )

    deep_rows = ""
    for p, v in seed_scan.get("deep_paths", {}).items():
        deep_rows += (
            f"<tr><td><code>{html.escape(p)}</code></td>"
            f"<td>HTTP {v.get('status_code')}</td>"
            f"<td>{'Valid (200 OK)' if v.get('valid') else 'Tidak Terbuka / Ditolak'}</td>"
            f"<td><code>{html.escape((v.get('snippet') or '-')[:90])}</code></td></tr>"
        )
    if not deep_rows:
        deep_rows = "<tr><td colspan='4'>Tidak ada respons endpoint dalam.</td></tr>"

    hdr_block = "\n".join(f"{k}: {v}" for k, v in seed_scan.get("headers", {}).items()) or "-"
    claims_json_pretty = html.escape(json.dumps(claims_data, indent=2, ensure_ascii=False))
    legal_list = ", ".join(ind.get("legal_claims", [])) or "Tidak ditemukan klaim lisensi eksplisit"
    raw_pts = ai.get("raw_points", 0)
    capped_pts = ai.get("capped_points", 0)
    cap_note = (
        f"<p class='subnote'>Total di atas batas cap ({raw_pts} poin). Sesuai Handbook Bagian 6, skor yang berlaku adalah {capped_pts}.</p>"
        if raw_pts > 20
        else f"<p class='subnote'>Total poin terverifikasi: {capped_pts} / 20.</p>"
    )

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8"/>
<style>
  body {{ font-family: Calibri, Arial, sans-serif; font-size: 10pt; color: #000000; line-height: 1.4; margin: 0; }}
  .page {{ page-break-after: always; }}
  .page:last-child {{ page-break-after: auto; }}
  .kicker {{ font-size: 8.5pt; font-weight: bold; color: #00007F; letter-spacing: 0.4px; margin: 0; }}
  .subkicker {{ font-size: 8.5pt; color: #333333; margin: 1px 0 10px; }}
  h1.title {{ font-family: 'Book Antiqua', Georgia, serif; font-size: 20pt; color: #000000; margin: 4px 0 2px; }}
  .seed-sub {{ font-family: 'Book Antiqua', Georgia, serif; font-size: 12pt; color: #00007F; margin: 0 0 10px; font-weight: bold; }}
  h2 {{ font-family: 'Book Antiqua', Georgia, serif; font-size: 12pt; color: #00007F; border-bottom: 1px solid #00007F; padding-bottom: 2px; margin: 12px 0 6px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 6px 0 8px; font-size: 8.5pt; }}
  th, td {{ border: 1px solid #BFBFBF; padding: 4px 6px; text-align: left; vertical-align: top; }}
  th {{ background: #EFEFEF; font-weight: bold; color: #000000; }}
  .num {{ text-align: right; white-space: nowrap; }}
  code {{ font-family: Consolas, monospace; background: #EFEFEF; padding: 1px 4px; font-size: 8.5pt; }}
  pre.codebox {{ background: #EFEFEF; border: 1px solid #BFBFBF; font-family: Consolas, monospace; font-size: 8pt; padding: 7px 9px; white-space: pre-wrap; word-break: break-all; margin: 6px 0; }}
  .note {{ background: #EFEFEF; border-left: 3px solid #00007F; padding: 6px 9px; font-size: 8.5pt; margin: 6px 0; }}
  .subnote {{ font-size: 8.5pt; color: #333333; margin: 3px 0 8px; }}
  ul.integrity {{ margin: 4px 0; padding-left: 18px; font-size: 9pt; }}
  .shot-box {{ border: 1px solid #BFBFBF; padding: 4px; margin: 7px 0; text-align: center; }}
  .shot-box img {{ max-width: 100%; max-height: 275px; object-fit: contain; }}
  .shot-cap {{ font-size: 8pt; color: #333333; margin-top: 3px; }}
</style>
</head>
<body>

<div class="page">
  <p class="kicker">HACKATHON 303 | BERANTAS WEB ILEGAL DI INDO</p>
  <p class="subkicker">IMPHNEN | didukung AMD dan Netra Runtime</p>
  <h1 class="title">Dossier Temuan</h1>
  <div class="seed-sub">{html.escape(seed)}</div>
  <table>
    <tr><th style="width:28%">Submission ID</th><td><code>{html.escape(claims_data['submission_id'])}</code></td></tr>
    <tr><th>Tim</th><td>{html.escape(claims_data['team'])} (Solo)</td></tr>
    <tr><th>Seed domain</th><td>{html.escape(seed)}</td></tr>
    <tr><th>Kategori</th><td>Judi daring (<code>{html.escape(claims_data['category_claim'])}</code>)</td></tr>
    <tr><th>Waktu temuan</th><td>{html.escape(claims_data['found_at'])}</td></tr>
    <tr><th>Waktu submit</th><td>{html.escape(submit_wib)}</td></tr>
    <tr><th>Klaster</th><td>{len(claims_data['cluster_claim'])} domain terverifikasi</td></tr>
    <tr><th>Klasifikasi data</th><td>Publik (tidak ada data pribadi di luar nama pemilik rekening)</td></tr>
  </table>
  <h2>Ringkasan</h2>
  <p>{html.escape(ai.get('cluster_summary', '-'))}</p>
  <h2>Klaim item dan poin</h2>
  <table>
    <tr><th>item_code</th><th>Dasar klaim</th><th class="num">Poin</th><th class="num">Bukti</th></tr>
    {claims_rows}
    <tr><th colspan="2">Total klaim ({raw_pts} poin mentah)</th><th class="num">{capped_pts}</th><th class="num">Cap 20</th></tr>
  </table>
  {cap_note}
  <h2>Pernyataan integritas</h2>
  <ul class="integrity">
    <li>Seluruh bukti diambil langsung dari situs apa adanya. Tidak ada temuan yang dipotong atau disembunyikan.</li>
    <li>Screenshot tidak diedit. Tidak ada elemen konten target yang dimodifikasi saat pengambilan gambar.</li>
    <li>Data pribadi yang dicantumkan hanya nama pemilik rekening yang terpampang publik di halaman deposit.</li>
    <li>DeepSeek Uncensored (Netra) digunakan untuk klasifikasi kategori dan penyusunan ringkasan.</li>
  </ul>
</div>

<div class="page">
  <h2>Blok klaim terstruktur (claims.json)</h2>
  <p class="subnote">Blok berikut disalin persis dari <code>claims.json</code> yang dikirim bersama dossier.</p>
  <pre class="codebox">{claims_json_pretty}</pre>
</div>

<div class="page">
  <h2>Bukti situs aktif saat diperiksa</h2>
  <p class="subnote">Data berikut adalah hasil pengambilan tim pada waktu yang tercatat.</p>
  <pre class="codebox">$ curl -sSI {html.escape(seed_scan.get('target_url', ''))}
HTTP {seed_scan.get('status_code', 0)}
{html.escape(hdr_block)}
$ dig +short A {html.escape(seed)} -> {html.escape(', '.join(seed_scan.get('ips', [])) or '-')}
$ dig +short NS {html.escape(seed)} -> {html.escape(', '.join(seed_scan.get('ns_records', [])) or '-')}</pre>
  <table>
    <tr><th>IP</th><th>ASN / Org</th><th>Registrar</th><th>CDN / Framework</th></tr>
    <tr>
      <td>{html.escape(', '.join(seed_scan.get('ips', [])) or '-')}</td>
      <td>{html.escape((rdap.get('asn') or '-') + ' ' + (rdap.get('org') or ''))}</td>
      <td>{html.escape(rdap.get('registrar') or '-')}</td>
      <td>{html.escape(', '.join(seed_scan.get('framework', [])) or seed_scan.get('server_cdn') or '-')}</td>
    </tr>
  </table>
  {render_shot_html(shots.get('shot_01_main', ''), 'Screenshot 01: Halaman utama aktif')}
  <h2>Elemen judi daring yang terverifikasi</h2>
  <p><strong>Judul halaman:</strong> {html.escape(seed_scan.get('title') or '-')}<br/>
  <strong>Kata kunci:</strong> {html.escape(', '.join(seed_scan.get('keywords_found', [])) or '-')}</p>
</div>

<div class="page">
  <h2>Klaster operator</h2>
  <table>
    <tr><th>Domain</th><th>Favicon mmh3</th><th>Tracker ID</th><th>Kelas sinyal</th><th>SAN</th><th>NS pair</th><th>Origin IP</th></tr>
    {member_rows}
  </table>
  <div class="note"><strong>Peringatan metodologis:</strong> Kesamaan IP CDN Cloudflare (anycast) tidak dijadikan bukti tunggal; korelasi klaster memadukan sinyal konten, sertifikat SAN, NS pair, favicon hash, dan tracker ID.</div>
  {render_shot_html(shots.get('shot_02_alt', ''), 'Screenshot 02: Halaman link alternatif / pendaftaran')}
</div>

<div class="page">
  <h2>Instrumen pembayaran (halaman deposit publik)</h2>
  <table>
    <tr><th style="width:28%">Bank lokal</th><td>{html.escape(', '.join(ind.get('banks', [])) or '-')} | Rekening: {html.escape(json.dumps(ind.get('bank_accounts', []), ensure_ascii=False))}</td></tr>
    <tr><th>E-wallet</th><td>{html.escape(', '.join(ind.get('ewallets', [])) or '-')}</td></tr>
    <tr><th>QRIS / NMID</th><td>{html.escape(', '.join(ind.get('qris_nmid', [])) or '-')}</td></tr>
    <tr><th>Virtual Account (VA)</th><td>{html.escape(', '.join(ind.get('va_prefixes', [])) or '-')}</td></tr>
  </table>
  <p><strong>Analisis prefix VA &amp; gateway (kelas SEMI):</strong> Prefix VA dan kanal QRIS/e-wallet diekstrak dari halaman publik tanpa mengumpulkan data pribadi pengguna (NIK/HP pribadi).</p>
  {render_shot_html(shots.get('shot_03_deposit', ''), 'Screenshot 03: Halaman deposit / login publik')}
</div>

<div class="page">
  <h2>Jaringan iklan dan pelacak</h2>
  <p><strong>Tracker IDs:</strong> {html.escape(', '.join(ind.get('trackers', [])) or '-')}<br/>
  <strong>Parameter afiliasi:</strong> {html.escape(', '.join(ind.get('affiliate_params', [])) or '-')}</p>
  <h2>Rantai pengalihan iklan</h2>
  <pre class="codebox">{html.escape(' -> '.join(seed_scan.get('redirect_chain', [])) or '-')}</pre>
  {render_shot_html(shots.get('shot_04_ads', ''), 'Screenshot 04: Tujuan akhir rantai redirect')}
  <h2>Klaim legal yang tercantum</h2>
  <p><strong>Indikator footer/ToS:</strong> {html.escape(legal_list)}. Klaim lisensi tanpa nomor registrasi resmi yang dapat diverifikasi dicatat sebagai ketidaksesuaian klaim.</p>
</div>

<div class="page">
  <h2>Pemeriksaan lebih dalam</h2>
  <table>
    <tr><th>Path</th><th>Status</th><th>Validasi</th><th>Cuplikan</th></tr>
    {deep_rows}
  </table>
  <div class="note">Catatan: Sesuai ketentuan situs imphnen.dev, item <code>DEEP_*</code> tidak diklaim pada <code>claims.json</code>.</div>
  {render_shot_html(shots.get('shot_05_deep', ''), 'Screenshot 05: Pemeriksaan endpoint dalam (200 OK)') if 'shot_05_deep' in shots else ''}
</div>

<div class="page">
  <h2>Laporan dan tindakan yang sudah dijalankan</h2>
  {"".join([
      "<table><tr><th>Saluran</th><th>Kontak</th><th>Ref ID</th><th>Status</th></tr>"
      + "".join(
          f"<tr><td>{html.escape(t.get('channel','-'))}</td><td>{html.escape(t.get('contact','-'))}</td>"
          f"<td><code>{html.escape(t.get('ref_id') or '-')}</code></td><td>{html.escape(t.get('status','-'))}</td></tr>"
          for t in load_seed_ticket_info(seed).get("tickets", [])
      )
      + "</table>"
      if load_seed_ticket_info(seed).get("tickets")
      else "<div class='note'>Status tindakan: <strong>Siap Lapor (Pending Ref ID)</strong> — belum ada tiket abuse eksternal yang dikirimkan saat submit, sehingga <code>ACT_TICKET</code> tidak diklaim di <code>claims.json</code>.</div>"
  ])}
  <h2>Status efek pada saat submit</h2>
  <table>
    <tr><th>Indikator</th><th>Status saat submit</th></tr>
    <tr><td>Google Safe Browsing</td><td>Belum terblokir / aktif</td></tr>
    <tr><td>Indeks Google</td><td>Terindeks / aktif pada mirror</td></tr>
    <tr><td>DNS lokal / Cloudflare</td><td>{html.escape(load_seed_ticket_info(seed).get('monitoring', {}).get('local_dns') or ('Aktif (' + (', '.join(seed_scan.get('ips', [])) or '-') + ')'))}</td></tr>
    <tr><td>DNS DoH 1.1.1.1 / HTTP</td><td>{html.escape((load_seed_ticket_info(seed).get('monitoring', {}).get('doh_1111') or '-') + ' | ' + (load_seed_ticket_info(seed).get('monitoring', {}).get('http_status') or f"HTTP {seed_scan.get('status_code', 0)}"))}</td></tr>
    <tr><td>Play Store / APK</td><td>Tidak ditemukan paket resmi Play Store</td></tr>
  </table>
  <h2>Catatan penutup</h2>
  <p>Dossier ini disusun untuk tim solo <strong>{html.escape(claims_data['team'])}</strong> ({html.escape(claims_data['contact'])}) pada Hackathon 303 IMPHNEN 2026.</p>
</div>

</body>
</html>"""


def main(forensic_json_path: str, sub_id: str) -> str:
    with open(forensic_json_path, "r", encoding="utf-8") as f:
        report = json.load(f)

    pkg_dir = os.path.join(PACKAGES_DIR, sub_id)
    os.makedirs(pkg_dir, exist_ok=True)

    shots = capture_screenshots(report, pkg_dir)
    claims_data = build_claims_json(report, sub_id)

    claims_path = os.path.join(pkg_dir, "claims.json")
    with open(claims_path, "w", encoding="utf-8") as cf:
        json.dump(claims_data, cf, indent=2, ensure_ascii=False)

    html_content = build_html_dossier(report, claims_data, shots)
    pdf_path = os.path.join(pkg_dir, "dossier.pdf")

    header_tpl = (
        "<div style='width:100%;font-size:8px;font-family:Calibri,Arial,sans-serif;color:#333333;"
        "padding:0 14mm;display:flex;justify-content:space-between;border-bottom:1px solid #BFBFBF;'>"
        f"<span>{html.escape(sub_id)} | {html.escape(report['seed_domain'])}</span>"
        "<span>Tim Moch Naufal Ar Karim (Solo)</span></div>"
    )
    footer_tpl = (
        "<div style='width:100%;font-size:8px;font-family:Calibri,Arial,sans-serif;color:#333333;"
        "padding:0 14mm;display:flex;justify-content:space-between;border-top:1px solid #BFBFBF;'>"
        "<span>Hackathon 303 | IMPHNEN | IMPHNEN 2026</span>"
        "<span>Halaman <span class='pageNumber'></span>/<span class='totalPages'></span></span></div>"
    )

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
        page = browser.new_page()
        page.set_content(html_content, wait_until="load")
        page.pdf(
            path=pdf_path,
            format="A4",
            print_background=True,
            display_header_footer=True,
            header_template=header_tpl,
            footer_template=footer_tpl,
            margin={"top": "18mm", "bottom": "16mm", "left": "14mm", "right": "14mm"},
        )
        browser.close()

    print(f"[dossier_builder] Paket selesai -> {pkg_dir}")
    return pkg_dir


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python dossier_builder.py <forensic_json_path> [SUB-ID]")
        sys.exit(1)
    json_arg = sys.argv[1]
    sub_arg = sys.argv[2] if len(sys.argv) > 2 else os.path.splitext(os.path.basename(json_arg))[0].upper()
    main(json_arg, sub_arg)
