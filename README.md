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

## Instalasi

Pastikan Python **3.10+** sudah terpasang, lalu instal seluruh dependensi:

```bash
pip install -r requirements.txt