# Laporan Eksekutif Waskitara — Submission Paket Juri

## 1. Ringkasan Eksekutif & Metodologi
Waskitara menggabungkan panen OSINT multi-sumber (*bio-link extractor*, *snowball spider*, dan *Certificate Transparency*), kanonikalisasi URL deterministik (`normalizer.py`), validasi HTTP paralel dengan *DNS bypass* (`1.1.1.1`) serta *negative cache* (`checked_candidates.txt`), dan audit klaster infrastruktur (`audit_and_cluster.py`).

- **Total Domain Aktif Terverifikasi:** 260
- **Total Noise / Dead Domain Tersaring:** 4522
- **Rasio Infrastruktur:** Cloudflare `73.08%` vs Direct Hosting `26.92%`

## 2. Statistik Distribusi TLD
- `.com`: 117 domain
- `.xyz`: 23 domain
- `.org`: 15 domain
- `.space`: 15 domain
- `.site`: 11 domain
- `.net`: 10 domain
- `.online`: 7 domain
- `.store`: 5 domain
- `.pro`: 5 domain
- `.uk`: 4 domain

## 3. Pemetaan IP / Subnet & Klaster Sindikat
Klaster infrastruktur memetakan konsentrasi IP bersama (termasuk blok hosting/ASN seperti pola subnet `207.89.22.0/24` maupun node CDN bersama):
- `207.89.22.11` (Direct Hosting): 21 domain (bonengjitu-meriah.com, botakhoki.co, morototoeqoi9721.xyz)
- `207.89.22.10` (Direct Hosting): 13 domain (barayatogel4b0.xyz, alterwib.com, narayatogelhoki.com)
- `103.183.75.166` (Direct Hosting): 5 domain (dizonawin777.com, harpcottage.co.uk, steveattewell.com)
- `103.82.93.1` (Direct Hosting): 4 domain (balletreview.com, chicagocomicvault.com, rekrutmen.sciencesuccess.org)
- `172.67.181.32` (Cloudflare): 4 domain (jqsau12651.ligadwt.pro, obieb40036.ligadwt.pro, gypax11999.ligadwt.pro)
- `104.21.79.25` (Cloudflare): 2 domain (ikaedigital.com, home.ikaedigital.com)
- `104.21.19.235` (Cloudflare): 2 domain (ayuhoki-pasti.com, galakbos-x.space)
- `162.0.235.111` (Direct Hosting): 2 domain (rtpmoropecahkali7925.xyz, rtppirototocvrq1205.xyz)
- `198.54.125.95` (Direct Hosting): 2 domain (linihoki.com, link.linitotohoki.site)
- `172.67.146.202` (Cloudflare): 2 domain (alamomedicalresearch.com, case.alamomedicalresearch.com)

### Pola Penamaan Brand / Sindikat
- `*toto*`: 27 domain
- `*togel*`: 21 domain
- `*77*`: 20 domain
- `*88*`: 15 domain
- `*gacor*`: 13 domain
- `*rtp*`: 13 domain
- `*hoki*`: 12 domain
- `*777*`: 11 domain
- `*slot*`: 8 domain
- `*4d*`: 7 domain

## 4. Indikasi *Title Cloaking* & *Hacked Domain Injection*
Sampel domain aktif terverifikasi beserta judul halaman yang tertangkap:
- `gacor--77.netlify.lol` — *PMAC 2024 GACOR77 | Prince Mahidol Award Conference*
- `cuan--panen138-maximal.terranostrachocolate.com` — *PANEN138 # Official Produk Coklat Belgium Trusted Hasilkan Panen Maxwin X138*
- `ikaedigital.com` — *TOTOGP by Ikae Digital | Situs Slot & Togel Resmi Terpercaya*
- `sumbutogel4d.com` — *SUMBUTOGEL - Nyalakan Cahaya Sumbu, Slot Gacor Hari Ini*
- `home.ikaedigital.com` — *TOTOGP by Ikae Digital | Situs Slot & Togel Resmi Terpercaya*
