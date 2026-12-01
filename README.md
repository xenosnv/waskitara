# Waskitara

CLI Python untuk OSINT & domain hunting kompetisi pemberantasan situs judi online (judol) di Indonesia.

## Instalasi

```bash
pip install -r requirements.txt
```

## Urutan Menjalankan Skrip

1. **Uji Normalizer (opsional):**
   ```bash
   python normalizer.py
   ```
2. **Pantau Sertifikat SSL Real-Time (biarkan berjalan di terminal terpisah):**
   ```bash
   python hunter_ssl.py
   ```
   Hasil disimpan bertahap ke `raw_ssl_domains.csv`.
3. **Ekstrak Tautan dari Bio-Link / Shortlink:**
   Tambahkan URL target ke `seed_links.txt`, lalu jalankan:
   ```bash
   python hunter_links.py
   ```
   Hasil disimpan ke `raw_extracted_domains.csv`.
4. **Validasi Aktif & Pembagian Batch Tim:**
   ```bash
   python validator.py --split 4
   ```
   Menghasilkan `master_urls.csv` serta `batch_tim_1.csv` s/d `batch_tim_4.csv`.
