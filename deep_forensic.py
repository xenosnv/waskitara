import base64
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import time
import urllib.parse
import warnings
import zlib

import requests
from bs4 import BeautifulSoup
from urllib3.exceptions import InsecureRequestWarning

from normalizer import extract_apex_domain, normalize_url

try:
    import mmh3
except ImportError:
    mmh3 = None

warnings.filterwarnings("ignore", category=InsecureRequestWarning)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "forensic_reports")
NETRA_URL = "https://api.netraruntime.com/v1/chat/completions"
NETRA_MODEL = "deepseek/deepseek-v4.1-flash:uncensored"
NETRA_MIN_INTERVAL = 2.2
_last_netra_call = 0.0

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    )
}

# Official CONTEXT.md item_code catalog: code -> (points, evidence_page)
ITEM_CATALOG = {
    "EVID_BASIC": (1, 3),
    "EVID_ACTIVE": (1, 3),
    "EVID_KEYWORD": (1, 3),
    "EVID_FINGERPRINT": (1, 3),
    "LINK_ALT": (2, 4),
    "KLASTER_SIG2": (2, 4),
    "KLASTER_3": (3, 4),
    "KLASTER_10": (3, 4),
    "PAY_BANK": (4, 5),
    "PAY_EWALLET": (4, 5),
    "PAY_QRIS": (4, 5),
    "PAY_VA": (4, 5),
    "ADS_NETWORK": (3, 6),
    "ADS_REDIRECT": (3, 6),
    "ADS_AUDIT": (3, 6),
    "LEGAL_CLAIM": (2, 6),
    "LEGAL_INCONSISTENT": (3, 6),
}

JUDOL_KEYWORDS = (
    "slot", "gacor", "rtp", "deposit", "withdraw", "wd", "bonus",
    "togel", "pragmatic", "pg soft", "maxwin", "link alternatif",
    "pasaran", "live casino", "jackpot", "scatter", "mahjong",
)

PUBLIC_PATHS = ("/deposit", "/rtp", "/link-alternatif", "/daftar", "/login")
DEEP_PATHS = ("/.env", "/.git/config", "/storage/logs/laravel.log", "/phpmyadmin/", "/sitemap.xml")

BANK_RE = re.compile(r"\b(bca|bri|bni|mandiri|cimb)\b", re.IGNORECASE)
BANK_ACCT_RE = re.compile(
    r"\b(bca|bri|bni|mandiri|cimb)\b[^0-9]{0,25}(\d{8,16})(?:[^a-zA-Z0-9]{1,15}(?:a\.?n\.?|atas nama)\s*([A-Za-z ]{3,35}))?",
    re.IGNORECASE,
)
EWALLET_RE = re.compile(r"\b(dana|ovo|gopay|linkaja|shopeepay)\b", re.IGNORECASE)
QRIS_RE = re.compile(r"\b(?:qris|ID\d{13,18}|NMID[:\s-]*[A-Z0-9]{8,20})\b", re.IGNORECASE)
VA_RE = re.compile(
    r"\b(?:virtual\s*account|va\s*(?:bca|bri|bni|mandiri)|8801\d{4,14}|88808\d{4,14}|3901\d{4,14}|70001\d{4,14})\b",
    re.IGNORECASE,
)
TRACKER_RE = re.compile(r"\b(?:G-[A-Z0-9]{6,12}|GTM-[A-Z0-9]{4,10}|ca-pub-\d{10,20}|UA-\d{4,10}-\d+)\b")
FBQ_RE = re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d+)['\"]")
AFFILIATE_RE = re.compile(r"[?&](?:ref|clickid|aff|aff_id|utm_source)=[a-zA-Z0-9_.-]+", re.IGNORECASE)
LEGAL_RE = re.compile(
    r"\b(pagcor|curacao|bmm\s*testlabs|gaming\s*labs|18\+|responsible\s*gaming|"
    r"terms\s*of\s*service|syarat\s*(?:&|dan)\s*ketentuan|rng\s*certified)\b",
    re.IGNORECASE,
)


def clean_domain(raw: str) -> str:
    norm = normalize_url(raw)
    return norm.split("/", 1)[0] if norm else raw.strip().lower()


def doh_query(domain: str, rtype: str) -> list[str]:
    try:
        r = requests.get(
            "https://1.1.1.1/dns-query",
            params={"name": domain, "type": rtype},
            headers={"Accept": "application/dns-json"},
            timeout=6,
        )
        if r.status_code == 200:
            return [ans["data"].rstrip(".").lower() for ans in r.json().get("Answer", []) if ans.get("data")]
    except Exception:
        pass
    return []


def resolve_dns(domain: str) -> dict:
    ips: list[str] = []
    try:
        for info in socket.getaddrinfo(domain, None, socket.AF_INET):
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    if not ips:
        ips = [x for x in doh_query(domain, "A") if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", x)]

    apex = extract_apex_domain(domain) or domain
    ns_records = doh_query(apex, "NS")
    return {"a_records": ips, "ns_records": sorted(set(ns_records))[:6]}


def lookup_rdap_and_asn(domain: str, ip: str | None) -> dict:
    registrar = ""
    nameservers: list[str] = []
    apex = extract_apex_domain(domain) or domain
    try:
        r = requests.get(f"https://rdap.org/domain/{apex}", headers=HEADERS, timeout=8)
        if r.status_code == 200:
            data = r.json()
            for ns in data.get("nameservers", []):
                if ns.get("ldhName"):
                    nameservers.append(ns["ldhName"].lower())
            for ent in data.get("entities", []):
                if "registrar" in ent.get("roles", []):
                    vcard = ent.get("vcardArray", [None, []])[1]
                    for item in vcard:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            registrar = str(item[3])
                            break
                    if registrar:
                        break
    except Exception:
        pass

    asn = ""
    org = ""
    if ip:
        try:
            r = requests.get(f"https://ipwho.is/{ip}", headers=HEADERS, timeout=8)
            if r.status_code == 200:
                conn = r.json().get("connection", {})
                if conn.get("asn"):
                    asn = f"AS{conn['asn']}"
                org = conn.get("org") or conn.get("isp") or ""
        except Exception:
            pass

    return {"registrar": registrar, "nameservers": nameservers[:6], "asn": asn, "org": org}


def get_tls_san(domain: str) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    cn = ""
    sans: list[str] = []
    tmp_path = None
    try:
        with socket.create_connection((domain, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if der:
                    pem = ssl.DER_cert_to_PEM_cert(der)
                    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="utf-8") as tf:
                        tf.write(pem)
                        tmp_path = tf.name
                    cert = ssl._ssl._test_decode_cert(tmp_path)  # noqa: SLF001
                    for rdn in cert.get("subject", ()):
                        for k, v in rdn:
                            if k == "commonName":
                                cn = v
                    sans = [v for kind, v in cert.get("subjectAltName", ()) if kind == "DNS"]
    except Exception:
        pass
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)
    return {"common_name": cn, "san_list": sans[:20], "san_count": len(sans)}


def fetch_with_retry(url: str, allow_redirects: bool = True, timeout: int = 12) -> requests.Response | None:
    for attempt in range(2):
        try:
            return requests.get(
                url, headers=HEADERS, timeout=timeout, verify=False, allow_redirects=allow_redirects
            )
        except requests.RequestException:
            if attempt == 0:
                time.sleep(1.0)
    return None


def fetch_favicon_hash(base_url: str) -> int | None:
    resp = fetch_with_retry(f"{base_url}/favicon.ico", timeout=8)
    if resp and resp.status_code == 200 and resp.content:
        ctype = resp.headers.get("Content-Type", "").lower()
        if "html" not in ctype:
            b64 = base64.encodebytes(resp.content)
            return mmh3.hash(b64) if mmh3 else zlib.crc32(b64)
    return None


def detect_framework(html: str, hdrs: dict) -> list[str]:
    low = html.lower()
    fp: list[str] = []
    if "__next_data__" in low or "/_next/" in low:
        fp.append("Next.js")
    if "__nuxt__" in low or "/_nuxt/" in low:
        fp.append("Nuxt.js")
    if "wp-content" in low:
        fp.append("WordPress")
    if "laravel" in low or "csrf-token" in low:
        fp.append("Laravel/PHP")
    if "bootstrap" in low:
        fp.append("Bootstrap")
    if hdrs.get("Server"):
        fp.append(hdrs["Server"])
    if "CF-Ray" in hdrs:
        fp.append("Cloudflare")
    return list(dict.fromkeys(fp))


def is_valid_deep(path: str, text: str) -> bool:
    head = text[:300].lower()
    if path == "/.env":
        return "=" in text and "<html" not in head
    if path == "/.git/config":
        return "[core]" in head or "[remote" in head
    if path == "/storage/logs/laravel.log":
        return ("[20" in head or "laravel" in head or "stacktrace" in head) and "<html" not in head
    if path == "/phpmyadmin/":
        return "phpmyadmin" in text.lower()
    if path == "/sitemap.xml":
        return "<urlset" in head or "<sitemapindex" in head
    return False


def scan_target(domain: str, include_paths: bool = False) -> dict:
    dns = resolve_dns(domain)
    rdap = lookup_rdap_and_asn(domain, dns["a_records"][0] if dns["a_records"] else None)
    if not dns["ns_records"] and rdap["nameservers"]:
        dns["ns_records"] = rdap["nameservers"]
    tls = get_tls_san(domain)

    resp = None
    base_url = f"https://{domain}"
    for candidate_base in (f"https://{domain}", f"https://www.{domain}", f"http://{domain}"):
        resp = fetch_with_retry(candidate_base, timeout=12)
        if resp and resp.status_code < 500:
            base_url = candidate_base
            break

    if not resp:
        return {
            "domain": domain,
            "active": False,
            "target_url": base_url,
            "status_code": 0,
            "redirect_chain": [],
            "ips": dns["a_records"],
            "ns_records": dns["ns_records"],
            "rdap": rdap,
            "tls": tls,
            "favicon_hash": None,
            "headers": {},
            "server_cdn": "",
            "framework": [],
            "title": "",
            "keywords_found": [],
            "alt_mirrors": [],
            "indicators": {
                "trackers": [],
                "affiliate_params": [],
                "banks": [],
                "bank_accounts": [],
                "ewallets": [],
                "qris_nmid": [],
                "va_prefixes": [],
                "legal_claims": [],
            },
            "public_paths": {},
            "deep_paths": {},
        }

    html = resp.text or ""
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.get_text(strip=True) if soup.title else ""
    text = soup.get_text(" ", strip=True)
    redirects = [r.url for r in resp.history] + [resp.url]

    public_ev: dict[str, dict] = {}
    deep_ev: dict[str, dict] = {}
    combined_html = html
    combined_text = f"{title}\n{text}"
    alt_mirrors: set[str] = set()

    for tag in soup.find_all("a", href=True):
        norm = normalize_url(urllib.parse.urljoin(resp.url, tag["href"]))
        if norm:
            h = norm.split("/", 1)[0]
            if h != domain and not h.endswith(f".{domain}"):
                alt_mirrors.add(h)

    if include_paths:
        for path in PUBLIC_PATHS:
            r = fetch_with_retry(f"{base_url}{path}", timeout=8)
            if not r:
                continue
            psoup = BeautifulSoup(r.text or "", "html.parser")
            ptxt = psoup.get_text(" ", strip=True)
            public_ev[path] = {
                "status_code": r.status_code,
                "final_url": r.url,
                "text_snippet": ptxt[:1200],
            }
            if r.status_code < 400:
                combined_html += "\n" + (r.text or "")
                combined_text += "\n" + ptxt
                for tag in psoup.find_all("a", href=True):
                    norm = normalize_url(urllib.parse.urljoin(r.url, tag["href"]))
                    if norm:
                        h = norm.split("/", 1)[0]
                        if h != domain and not h.endswith(f".{domain}"):
                            alt_mirrors.add(h)

        for path in DEEP_PATHS:
            r = fetch_with_retry(f"{base_url}{path}", allow_redirects=False, timeout=8)
            if not r:
                continue
            valid = r.status_code == 200 and is_valid_deep(path, r.text or "")
            deep_ev[path] = {
                "status_code": r.status_code,
                "valid": valid,
                "snippet": (r.text or "")[:500] if valid else "",
            }

    low_text = combined_text.lower()
    keywords_found = [kw for kw in JUDOL_KEYWORDS if kw in low_text]
    trackers = sorted(set(TRACKER_RE.findall(combined_html)) | {f"fbq:{p}" for p in FBQ_RE.findall(combined_html)})
    affiliates = sorted(set(AFFILIATE_RE.findall(combined_html + "\n" + "\n".join(redirects))))[:15]
    banks = sorted({m.upper() for m in BANK_RE.findall(combined_text)})
    bank_accounts = [
        {"bank": m[0].upper(), "account": m[1], "owner": (m[2] or "").strip()}
        for m in BANK_ACCT_RE.findall(combined_text)[:10]
    ]
    ewallets = sorted({m.upper() for m in EWALLET_RE.findall(combined_text)})
    qris_nmid = sorted(set(QRIS_RE.findall(combined_text)))[:10]
    va_prefixes = sorted(set(VA_RE.findall(combined_text)))[:10]
    legal_claims = sorted({m.lower() for m in LEGAL_RE.findall(combined_text)})

    hdrs = {
        k: resp.headers.get(k, "")
        for k in ("Server", "CF-Ray", "Via", "X-Powered-By", "Content-Type")
        if resp.headers.get(k)
    }
    server_cdn = "Cloudflare" if ("CF-Ray" in hdrs or "cloudflare" in hdrs.get("Server", "").lower()) else hdrs.get("Server", "")
    favicon_hash = fetch_favicon_hash(base_url)

    return {
        "domain": domain,
        "active": resp.status_code < 400,
        "target_url": resp.url,
        "status_code": resp.status_code,
        "redirect_chain": redirects,
        "ips": dns["a_records"],
        "ns_records": dns["ns_records"],
        "rdap": rdap,
        "tls": tls,
        "favicon_hash": favicon_hash,
        "headers": hdrs,
        "server_cdn": server_cdn,
        "framework": detect_framework(html, hdrs),
        "title": title,
        "keywords_found": keywords_found,
        "alt_mirrors": sorted(alt_mirrors)[:20],
        "indicators": {
            "trackers": trackers,
            "affiliate_params": affiliates,
            "banks": banks,
            "bank_accounts": bank_accounts,
            "ewallets": ewallets,
            "qris_nmid": qris_nmid,
            "va_prefixes": va_prefixes,
            "legal_claims": legal_claims,
        },
        "public_paths": public_ev,
        "deep_paths": deep_ev,
    }


def compute_signal_classes(seed_data: dict, active_members: list[dict]) -> list[str]:
    classes: set[str] = set()
    if seed_data.get("keywords_found") and any(m.get("keywords_found") for m in active_members):
        classes.add("konten")
    if seed_data.get("tls", {}).get("san_count", 0) > 0:
        classes.add("sertifikat")
    seed_ips = set(seed_data.get("ips", []))
    seed_ns = set(seed_data.get("ns_records", []))
    if any((seed_ips & set(m.get("ips", []))) or (seed_ns & set(m.get("ns_records", []))) for m in active_members):
        classes.add("infra")
    if seed_data.get("favicon_hash") and any(m.get("favicon_hash") == seed_data["favicon_hash"] for m in active_members):
        classes.add("favicon")
    seed_trk = set(seed_data.get("indicators", {}).get("trackers", []))
    if seed_trk and any(seed_trk & set(m.get("indicators", {}).get("trackers", [])) for m in active_members):
        classes.add("tracker")
    return sorted(classes)


def build_deterministic_claims(seed_data: dict, members_data: list[dict], signal_classes: list[str]) -> list[dict]:
    ind = seed_data.get("indicators", {})
    active_members = [m for m in members_data if m.get("active")]
    cluster_size = 1 + len(active_members)
    claims: list[dict] = []

    def add(code: str) -> None:
        pts, pg = ITEM_CATALOG[code]
        claims.append({"item_code": code, "evidence_page": pg, "points": pts})

    if seed_data.get("active") or active_members:
        add("EVID_BASIC")
        add("EVID_ACTIVE")
    if seed_data.get("keywords_found"):
        add("EVID_KEYWORD")
    if seed_data.get("framework") or seed_data.get("server_cdn") or seed_data.get("rdap", {}).get("registrar"):
        add("EVID_FINGERPRINT")
    if len(seed_data.get("alt_mirrors", [])) >= 2:
        add("LINK_ALT")
    if len(signal_classes) >= 2:
        add("KLASTER_SIG2")
    if cluster_size >= 3 and len(signal_classes) >= 2:
        add("KLASTER_3")
    if cluster_size >= 10 and len(signal_classes) >= 2:
        add("KLASTER_10")
    if ind.get("banks") or ind.get("bank_accounts"):
        add("PAY_BANK")
    if ind.get("ewallets"):
        add("PAY_EWALLET")
    if ind.get("qris_nmid"):
        add("PAY_QRIS")
    if ind.get("va_prefixes"):
        add("PAY_VA")
    if ind.get("trackers"):
        add("ADS_NETWORK")
    if len(seed_data.get("redirect_chain", [])) >= 2 or ind.get("affiliate_params"):
        add("ADS_REDIRECT")
    if ind.get("trackers") and (ind.get("affiliate_params") or len(seed_data.get("redirect_chain", [])) >= 2):
        add("ADS_AUDIT")
    if ind.get("legal_claims"):
        add("LEGAL_CLAIM")
        if any(x in ind["legal_claims"] for x in ("pagcor", "curacao", "bmm testlabs", "rng certified")):
            add("LEGAL_INCONSISTENT")

    return claims


def analyze_with_netra(seed_data: dict, members_data: list[dict], signal_classes: list[str]) -> tuple[dict, dict]:
    global _last_netra_call
    claims = build_deterministic_claims(seed_data, members_data, signal_classes)
    raw_points = sum(c["points"] for c in claims)
    fallback = {
        "cluster_summary": (
            f"Klaster {seed_data['domain']} teridentifikasi sebagai jaringan perjudian daring aktif "
            f"dengan {len(members_data)} anggota klaster aktif dan kelas sinyal {', '.join(signal_classes) or 'infra'}."
        ),
        "confidence_score": 0.9 if len(signal_classes) >= 2 else 0.75,
        "recommended_claims": claims,
        "raw_points": raw_points,
        "capped_points": min(20, raw_points),
    }

    api_key = os.environ.get("NETRA_API_KEY", "").strip()
    if not api_key:
        return fallback, {}

    elapsed = time.monotonic() - _last_netra_call
    if elapsed < NETRA_MIN_INTERVAL:
        time.sleep(NETRA_MIN_INTERVAL - elapsed)

    prompt = (
        "Ringkas temuan forensik klaster judol berikut dalam 2-3 kalimat Bahasa Indonesia objektif. "
        "Kembalikan HANYA JSON valid: {\"cluster_summary\": \"...\", \"confidence_score\": 0.9}.\n"
        f"Seed: {seed_data['domain']}, Status: {seed_data['status_code']}, "
        f"Keywords: {seed_data['keywords_found']}, Signals: {signal_classes}, Members: {len(members_data)}."
    )
    try:
        _last_netra_call = time.monotonic()
        resp = requests.post(
            NETRA_URL,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={"model": NETRA_MODEL, "temperature": 0.1, "messages": [{"role": "user", "content": prompt}]},
            timeout=30,
        )
        if resp.status_code == 200:
            body = resp.json()
            content = body["choices"][0]["message"]["content"].strip()
            if content.startswith("```"):
                content = re.sub(r"^```(?:json)?\s*|\s*```$", "", content, flags=re.DOTALL)
            parsed = json.loads(content)
            fallback["cluster_summary"] = parsed.get("cluster_summary", fallback["cluster_summary"])
            fallback["confidence_score"] = parsed.get("confidence_score", fallback["confidence_score"])
            return fallback, body.get("usage", {})
    except Exception:
        pass
    return fallback, {}


def main(seed_raw: str, members_raw: list[str]) -> str:
    os.makedirs(REPORTS_DIR, exist_ok=True)
    seed = clean_domain(seed_raw)
    print(f"[deep_forensic] Memindai seed + endpoint: {seed}")
    seed_data = scan_target(seed, include_paths=True)

    member_domains = [clean_domain(m) for m in members_raw if clean_domain(m) != seed]
    members_data: list[dict] = []
    for m in member_domains[:10]:
        print(f"  -> Memindai anggota: {m}")
        res = scan_target(m, include_paths=False)
        if res["active"]:
            members_data.append(res)

    signal_classes = compute_signal_classes(seed_data, members_data)
    ai_analysis, token_usage = analyze_with_netra(seed_data, members_data, signal_classes)

    report = {
        "seed_domain": seed,
        "seed_scan": seed_data,
        "member_scans": members_data,
        "signal_classes": signal_classes,
        "ai_used": f"{NETRA_MODEL} via api.netraruntime.com",
        "token_usage": token_usage,
        "ai_analysis": ai_analysis,
    }

    out_path = os.path.join(REPORTS_DIR, f"{seed.replace('.', '_')}_forensic.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(
        f"[deep_forensic] Selesai: active_members={len(members_data)}, "
        f"raw_pts={ai_analysis['raw_points']}, capped={ai_analysis['capped_points']} -> {out_path}"
    )
    return out_path


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python deep_forensic.py <seed_domain> [member1,member2,...]")
        sys.exit(1)
    seed_arg = sys.argv[1]
    members_arg = [m.strip() for m in sys.argv[2].split(",") if m.strip()] if len(sys.argv) > 2 else []
    main(seed_arg, members_arg)
