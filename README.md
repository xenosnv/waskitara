# Waskitara v2.0

**Automated Illicit Gambling Domain Hunter, Forensic Dossier Builder & Passive Takedown Tracker**

Waskitara is a Python-based OSINT and infrastructure intelligence pipeline built to detect, validate, cluster, and document illicit online gambling (*judol*) networks in Indonesia—while generating structured forensic dossiers and lawful abuse-reporting workflows.

---

## End-to-End Pipeline Architecture

```text
  [OSINT Harvesters]          [Validation & Clustering]         [Forensic & Reporting]
  hunter_ssl.py   ─┐
  hunter_ct.py    ─┼─► raw_*.csv ─► validator.py ─► master_urls.csv
  hunter_links.py ─┤                      │                │
  hunter_auto.py  ─┤                      ▼                ▼
  hunter_pivot.py ─┘            checked_candidates.txt  audit_and_cluster.py
                                                           │
                                                           ▼
  waskitara.py (CLI) ──► deep_forensic.py ──► dossier_builder.py ──► takedown_tracker.py
```

1. **`waskitara.py`** — Unified interactive CLI & orchestrator (`--report`, `--export`, `--prepare`, `--threat-intel`, `--pivot`, `--takedown`).
2. **`deep_forensic.py`** — Non-intrusive passive OSINT scanner (`GET`/`HEAD` only) collecting DNS A/NS records (with Cloudflare DoH `1.1.1.1` fallback), RDAP/ASN metadata, TLS SAN certificates, `/favicon.ico` `mmh3` hashes, ad/tracker IDs, public payment indicators, and optional Netra Runtime AI (`deepseek/deepseek-v4.1-flash:uncensored`) summarization.
3. **`dossier_builder.py`** — Automated Playwright Chromium evidence capturer (timestamped WIB top-bar screenshots) + HTML-to-PDF forensic dossier generator (`dossier.pdf` with native text layer) and structured `claims.json`.
4. **`takedown_tracker.py`** — Lawful abuse-report draft generator (Registrar, Hosting/ASN, Cloudflare Abuse, Komdigi/TrustPositif), official ticket `ref_id` ledger, and passive DNS/HTTP/local-block status monitor.

---

## Key Features

- **Passive OSINT & CT Log Hunting**: Real-time CertStream monitoring (`hunter_ssl.py`), historical `crt.sh` Certificate Transparency queries (`hunter_ct.py`), multi-hop bio-link/shortlink unescaping (`hunter_links.py`), snowball spidering (`hunter_auto.py`), and non-CDN IP/subnet TLS pivoting (`hunter_pivot.py`).
- **Deterministic Normalization & Negative Caching**: Canonicalizes URLs and extracts `eTLD+1` apex domains including multi-level TLDs like `.co.id` (`normalizer.py`), while caching dead/non-target domains (`checked_candidates.txt`) and bypassing local ISP DNS blocks via `1.1.1.1` (`validator.py`).
- **Cluster Correlation & Wildcard Flood Detection**: Separates Cloudflare reverse-proxy domains from direct-hosting origin IPs and flags wildcard subdomain flooding roots (`audit_and_cluster.py`).
- **Automated Evidence Capture & PDF Dossier**: Captures live screenshots with URL + WIB timestamps and compiles multi-page text-layered forensic PDFs alongside `claims.json` (`dossier_builder.py`).
- **Multi-Format Threat Intel & Passive Abuse Tracking**: Exports AdGuard/Pi-hole blocklists, BIND RPZ zones with wildcard rules, and 20-line submission batches (`prepare_submission.py`), plus tracks abuse report tickets and DNS/HTTP takedown status (`takedown_tracker.py`).

---

## Repository Structure

```text
waskitara/
├── waskitara.py            # Main interactive CLI orchestrator
├── normalizer.py           # URL canonicalizer & eTLD+1 apex extractor
├── hunter_ssl.py           # Real-time CertStream CT log listener
├── hunter_ct.py            # Historical crt.sh CT log harvester
├── hunter_links.py         # Bio-link / shortlink extractor
├── hunter_auto.py          # Snowball spider
├── hunter_reddit.py        # Public Reddit OSINT harvester
├── hunter_pivot.py         # Non-CF IP / subnet TLS & CT keyword pivot
├── validator.py            # Async HTTP/DNS validator with negative cache
├── audit_and_cluster.py    # Anomaly audit & infrastructure clustering
├── prepare_submission.py   # Strict sanitizer & 20-line batch splitter
├── deep_forensic.py        # Passive forensic scanner & Netra AI analyzer
├── dossier_builder.py      # Playwright screenshot & PDF dossier builder
├── takedown_tracker.py     # Abuse report draft generator & passive monitor
├── run_top_clusters.py     # Batch runner for top operator clusters
├── add_ticket.py           # Helper to attach verified abuse ticket IDs
└── requirements.txt        # Python dependencies
```

---

## Installation & CLI Usage

Requires **Python 3.10+**:

```bash
pip install -r requirements.txt
playwright install chromium
```

Optional environment variable for AI-assisted forensic summarization (Netra Runtime):

```bash
# PowerShell
$env:NETRA_API_KEY="your_api_key_here"
```

Run the interactive orchestrator or direct subcommands:

```bash
# Interactive menu
python waskitara.py

# Direct CLI workflows
python waskitara.py --report
python waskitara.py --export
python waskitara.py --prepare
python waskitara.py --threat-intel
python waskitara.py --pivot
python waskitara.py --takedown

# Forensic scan + dossier build for a single cluster
python deep_forensic.py example-domain.com member1.com,member2.com
python dossier_builder.py forensic_reports/example-domain_com_forensic.json SUB-01
```

---

## Ethics & Legal Disclaimer

This project is strictly intended for **passive OSINT, defensive threat intelligence research, and lawful abuse reporting**. All HTTP checks are read-only (`GET`/`HEAD`) without exploitation, brute-forcing, credential stuffing, or unauthorized system modification. Users are solely responsible for complying with applicable laws and responsible disclosure guidelines.
