<p align="center">
  <img src="assets/logo-circle.png" alt="Anatenass Port Scanner" width="180">
</p>

<h1 align="center">Anatenass Port Scanner</h1>

Pemindai port TCP di `127.0.0.1` (localhost): versi CLI Python, versi GUI
Tkinter, dan versi PowerShell. Tanpa dependensi eksternal.

| File | Kebutuhan | Kelebihan |
|------|-----------|-----------|
| `portscan.py` | Python 3.8+ | Banner grabbing, output JSON, scan sangat cepat |
| `portscan_gui.py` | Python 3.8+ dengan tkinter | GUI: tabel hasil, progress bar, stop, export CSV/JSON |
| `Scan-Localhost.ps1` | Windows PowerShell 5.1+ | Tanpa Python, paralel lewat runspace pool, output objek (bisa di-pipe) |

Aset merek ada di `assets/`: `logo-circle.png` (512 px, latar transparan — dipakai
README, ikon jendela, dan logo header) dan `logo.ico` (16–256 px untuk ikon
taskbar/shortcut). `logo.jpg` adalah sumber 1024 px.

## Mulai cepat

```powershell
# GUI — jendela Tkinter
python portscan_gui.py
pythonw portscan_gui.py     # tanpa jendela konsol

# Python CLI — 61 port umum di localhost
python portscan.py

# Python — range port tertentu
python portscan.py -p 1-1024
python portscan.py -p 22,80,443,8000-8100

# PowerShell — 1024 port pertama
powershell -ExecutionPolicy Bypass -File .\Scan-Localhost.ps1

# PowerShell — port tertentu
powershell -ExecutionPolicy Bypass -File .\Scan-Localhost.ps1 -Ports '22,80,443,3306'
```

Contoh keluaran (`python portscan.py`):

```
Memindai 127.0.0.1 (localhost) — 61 port TCP, timeout 1.0s, 200 thread ...

PORT      STATE    SERVICE       LATENCY  BANNER
------------------------------------------------
135/tcp   open     epmap          21.5ms
445/tcp   open     microsoft-ds   21.0ms

Host      : 127.0.0.1 (127.0.0.1)
Dipindai  : 61 port TCP dalam 2.54s
Terbuka   : 2
Tertutup  : 0
Tersaring : 59
```

## GUI (`portscan_gui.py`)

```powershell
python portscan_gui.py        # atau: pythonw portscan_gui.py
```

Paling praktis di Windows: **klik dua kali `run-gui.cmd`** — file itu otomatis
pindah ke folder proyek dan membuka GUI tanpa jendela konsol, dari folder mana pun.

Ikon jendela/taskbar dan logo di header diambil dari `assets/`. Kalau folder itu
tidak ada, aplikasi tetap berjalan normal (hanya tanpa logo).

### Perintah singkat `pscan`

`pscan.cmd` bisa dijalankan dari folder mana pun tanpa `cd`:

```powershell
pscan                 # buka GUI
pscan -p 1-1024       # CLI: pindai 1-1024
pscan -p 80,443 -q    # CLI: hanya port terbuka
```

Supaya cukup ketik `pscan` di terminal mana saja, daftarkan folder proyek ke
`PATH` user (sekali saja, lalu buka terminal baru):

```powershell
$dir = 'C:\Users\Anatenass\OneDrive\Documents\deepseek-harness\default-workspace'
$old = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($old -notlike "*$dir*") { [Environment]::SetEnvironmentVariable('Path', "$old;$dir", 'User') }
```

Alternatif tanpa mengubah `PATH`: tambahkan fungsi ke profil PowerShell.

```powershell
Add-Content $PROFILE "`nfunction pscan { & 'C:\Users\Anatenass\OneDrive\Documents\deepseek-harness\default-workspace\pscan.cmd' @args }"
```

Fitur:

- Kolom host (default `127.0.0.1`), mode port: **Port umum / Rentang / Kustom / Semua (1-65535)**
- Timeout dan jumlah thread bisa diatur langsung dari jendela
- Tombol **Mulai scan**, **Stop**, dan **Bersihkan**
- Tabel hasil real-time: port, status, service, latency, banner (warna per status)
- Checkbox *Tampilkan port tertutup/tersaring*
- Progress bar + ringkasan (`n terbuka · n tertutup · n tersaring`)
- **Export CSV / JSON**; klik dua kali (atau `Ctrl+C`) pada baris menyalin `ip:port`
- Scan berjalan di thread terpisah, UI tetap responsif

GUI memakai ulang mesin pemindai dari `portscan.py`, jadi status
(`open` / `closed` / `filtered`) dan perilakunya identik dengan versi CLI.
Target non-loopback akan meminta konfirmasi sebelum dipindai.

## Opsi `portscan.py`

| Opsi | Arti |
|------|------|
| `-p, --ports SPEC` | Daftar port: `22,80,8000-8100` |
| `--top N` | Pindai N port umum pertama (maks 61) |
| `--all` | Pindai 1–65535 (lambat) |
| `-t, --threads N` | Jumlah thread (default 200) |
| `--timeout DETIK` | Timeout per port (default 1.0) |
| `--no-banner` | Lewati pengambilan banner (lebih cepat) |
| `--show-closed` | Tampilkan port tertutup/tersaring juga |
| `--json` | Output JSON (cocok untuk di-parse) |
| `-q, --quiet` | Hanya cetak port terbuka |
| `--allow-remote` | Izinkan target non-loopback |

```powershell
python portscan.py -p 1-10000 -q                 # cari port terbuka saja
python portscan.py --json > hasil.json           # simpan hasil
python portscan.py -p 5173,3000,8000,8080        # cek dev server tertentu
```

## Opsi `Scan-Localhost.ps1`

| Parameter | Arti |
|-----------|------|
| `-Target` | Host/IP (default `127.0.0.1`) |
| `-Ports` | Daftar port (default `1-1024`) |
| `-TimeoutMs` | Timeout per port (default 1000) |
| `-Throttle` | Koneksi paralel (default 64) |
| `-ShowClosed` | Tampilkan port tertutup/tersaring |
| `-AllowRemote` | Izinkan target non-loopback |

Hasil dikembalikan sebagai objek, jadi bisa diolah:

```powershell
.\Scan-Localhost.ps1 -ShowClosed |
    Where-Object State -eq 'open' |
    Export-Csv open-ports.csv -NoTypeInformation

.\Scan-Localhost.ps1 -Ports '1-2000' | ConvertTo-Json
```

## Membaca status

| Status | Arti |
|--------|------|
| `open` | Koneksi TCP berhasil — ada layanan yang mendengarkan |
| `closed` | Host menjawab dengan RST — port tertutup, tidak ada layanan |
| `filtered` | Tidak ada jawaban sampai timeout — firewall men-drop paket, atau jawabannya lambat |

Catatan penting untuk Windows: di sebagian mesin, port tertutup **tidak** langsung
menjawab RST, melainkan baru setelah ~2 detik (karena filter jaringan). Dengan
timeout default 1 detik, port seperti itu akan tampil sebagai `filtered`, bukan
`closed`. Untuk membedakannya, pakai timeout lebih panjang:

```powershell
python portscan.py -p 8000-8100 --timeout 2.5 --show-closed
.\Scan-Localhost.ps1 -Ports '8000-8100' -TimeoutMs 2500 -ShowClosed
```

Butuh ~2 detik per port, jadi paralelisme yang tinggi lebih penting daripada
timeout panjang kalau rentang port-nya besar.

## Menyesuaikan daftar port umum

- `portscan.py`: ubah list `TOP_PORTS` (sudah urut prioritas; `--top N` mengambil
  N pertama) dan `WEB_PORTS` (port yang dikirimi probe HTTP untuk banner).
- `Scan-Localhost.ps1`: ubah hashtable `$WellKnown` untuk nama layanan.

## Batasan

- Hanya **TCP**. Tidak ada scan UDP.
- Tidak ada deteksi OS, versi layanan, atau eksploitasi — ini pemindai koneksi.
- Resolusi host memakai IPv4 (`gethostbyname`). Untuk IPv6, targetkan literal
  seperti `::1` di versi Python (bukan lewat `localhost`).
- Banner hanya indikasi awal (baris pertama sapaan/probe HTTP), bukan bukti versi.

## Etika & legal

Kedua script menolak target non-loopback kecuali diberi `--allow-remote` /
`-AllowRemote`. Port scanning bisa dianggap aktivitas mencurigakan atau ilegal
jika diarahkan ke sistem milik orang lain. Gunakan hanya pada mesin/ jaringan
yang kamu miliki atau punya izin tertulis untuk diuji.

## Lisensi

Dirilis di bawah [MIT License](LICENSE).

