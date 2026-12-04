# Waskitara

**End-to-End Cyber Intelligence & Automated Domain Hunting Pipeline** berbasis Python untuk mendeteksi, memvalidasi, dan memetakan infrastruktur jaringan situs judi online di Indonesia.

Dikembangkan secara mandiri untuk mengatasi tiga teknik penghindaran (*evasion*) utama sindikat:
1. **Multi-Hop Obfuscation** — pengaburan tautan melalui agregator bio-link (`heylink.me`, `linktr.ee`, `mez.ink`) dan *shortlink* berlapis.
2. **Title & Content Cloaking** — penyamaran halaman depan agar lolos dari *crawler* dan pemblokiran otomatis berbasis kata kunci sederhana.
3. **Wildcard Subdomain Flooding & CDN Masking** — pembangkitan ribuan subdomain acak berpola DGA di balik *reverse proxy* Cloudflare untuk mengelabui pemblokiran berbasis *hostname*.

---

## Arsitektur Pipeline (3 Tahap)

### Tahap 1 — Multi-Source Harvesting & Snowball Crawling
* **`hunter_ssl.py`** — Pemantauan *Certificate Transparency* (CT) secara *real-time* melalui CertStream (`wss://certstream.calidog.io/`) untuk menangkap domain baru sesaat setelah sertifikat SSL diterbitkan.
* **`hunter_ct.py`** — Ekstraksi historis CT logs melalui API `crt.sh` untuk memetakan seluruh subdomain yang pernah terdaftar pada domain induk sindikat.
* **`hunter_links.py`** — Pembongkaran *JSON state unescaping* dan penelusuran *HTTP redirect* berantai dari daftar tautan bio-link/shortlink di `seed_links.txt`.
* **`hunter_auto.py` & `hunter_reddit.py`** — Perayapan otomatis berbasis *snowball crawling* menggunakan pola kata kunci *"Link Alternatif"* serta sumber komunitas publik.

### Tahap 2 — Precision Validation & Negative Cache
* **`normalizer.py`** — Normalisasi URL, ekstraksi *Effective Top-Level Domain + 1* (eTLD+1), dan pembersihan parameter pelacakan.
* **`validator.py`** — Verifikasi resolusi DNS langsung, pengecekan status HTTP aktif, deteksi heuristik indikator transaksi lokal, serta aturan *anti-cloaking*. Dilengkapi mekanisme *negative cache* (`checked_candidates.txt`) agar domain mati (*NXDOMAIN*) atau *non-judol* tidak diperiksa berulang kali.

### Tahap 3 — Forensic Clustering & Unified CLI
* **`audit_and_cluster.py`** — Deduplikasi akar domain, penyaringan anomali/agregator, resolusi alamat IP untuk memisahkan lapisan CDN Cloudflare dengan *Direct Hosting* non-Cloudflare, serta identifikasi pola brand sindikat.
* **`prepare_submission.py`** — Pengemasan akhir daftar domain bersih siap blokir (DNS Sinkhole/RPZ) dan pemecahan otomatis ke dalam file *batch* (maksimal 20 domain/file).
* **`waskitara.py`** — Antarmuka CLI terpadu berbasis menu interaktif untuk menjalankan seluruh modul dan mengekspor paket laporan.

---

## Hasil Intelijen Klaster dan Temuan Dataset

Hasil pemrosesan, validasi aktif *real-time*, dan pemetaan infrastruktur DNS dari pipeline Waskitara:

| Metrik Utama | Hasil Terverifikasi | Keterangan |
|---|---|---|
| **Total FQDN Aktif Bersih** | **12.681 domain** | Lolos verifikasi DNS dan HTTP aktif (*zero false positive*) |
| **Unique Apex Domains (eTLD+1)** | **347 domain induk** | Diprioritaskan pada 18 batch pertama (`batch_001` - `batch_018`) |
| **Cloudflare Reverse Proxy** | **12.250 domain (96,6%)** | Mayoritas berlindung di balik lapisan penyamaran CDN |
| **Direct Hosting Non-Cloudflare** | **235 domain (1,9%)** | Target *takedown* infrastruktur inti (klaster utama: `207.89.22.10` [74] dan `207.89.22.11` [73]) |
| **Wildcard Flood Roots** | **7 domain induk utama** | `slotid88bagus.com` (6.655), `slotid88-jackpot.com` (5.421), `dgspro.pro` (60), `dgsking.vip` (47), `ligadwt.pro` (37), `dewataslots33.biz` (19), `dewataking.site` (16) |
| **Paket Batch Siap Kirim** | **635 file batch** | Maksimal 20 domain per file (`submission_ready/batches/`) |

---

## Instalasi

Pastikan Python **3.10+** sudah terpasang, lalu instal seluruh dependensi:

```bash
pip install -r requirements.txt