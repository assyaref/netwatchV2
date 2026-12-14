# NETWATCH — Terminal Pemantau Jaringan Kantor

Dashboard bergaya "secure terminal" untuk memantau perangkat di jaringan kantor:
cukup masukkan **IP address** perangkat untuk melihat pemakaian bandwidth, situs yang
dibuka, koneksi aktif, dan protokol yang dipakai, secara live.

![Dashboard](docs/dashboard.png)

## Apa yang bisa dilihat

| Data | Sumber | Keterangan |
|---|---|---|
| Upload / download per perangkat, grafik 120 detik | Semua paket IP | Akurat |
| **Situs yang dibuka (domain)** | TLS SNI, DNS query, HTTP Host | Contoh: `www.youtube.com`, `mail.google.com` |
| URL lengkap | HTTP biasa (`http://`) saja | Situs HTTPS hanya terlihat domainnya; isi halaman & path terenkripsi |
| Koneksi (IP:port tujuan, layanan, volume) | Header TCP/UDP | Dipetakan ke domain lewat jawaban DNS |
| Protokol (HTTPS, QUIC, DNS, SSH, RDP, VPN…) | Port | |
| MAC address, hostname | Ethernet, DHCP, reverse DNS | |
| Log intercept real-time | Semua di atas | |

Fitur lain: daftar semua aset di jaringan, **beri nama custom pada IP address** (tombol ✎ nama di daftar aset / tombol nama di detail — nama tampil menggantikan hostname, ikut pencarian, dan tersimpan permanen di `~/.netwatch/labels.json`), **riwayat persisten SQLite** (`~/.netwatch/history.db`: agregat per jam per device + top domain, bertahan setelah restart, dengan grafik 24H/7D/30D dan Top Talkers 7 hari di dashboard), **alert Telegram/email** (device baru tak dikenal, bandwidth melewati threshold, device offline lama, domain judi/proxy-VPN; diatur di Settings → ALERTS & NOTIFICATIONS, kredensial di `~/.netwatch/alerts.json`), **block/unblock MikroTik yang tuntas** (unblock menghapus entry address-list, firewall rule drop `netwatch_blocked` dibuat otomatis, block sementara berdurasi via timeout native router, semua aksi tercatat di audit log), export CSV riwayat situs per perangkat,
login operator (sesi tidak disimpan, kunci 5 menit setelah 5x gagal).

## Syarat penting: posisi komputer pemantau

Aplikasi ini **hanya bisa melihat lalu lintas yang benar-benar melewati kartu jaringan
komputer tempat ia berjalan**. Di jaringan switch/AP biasa, sebuah PC hanya menerima
trafiknya sendiri (switch meneruskan unicast hanya ke port tujuan, Wi-Fi mengisolasi
klien) — jadi mode **LIVE CAPTURE di PC biasa hanya akan menampilkan IP PC itu sendiri**.
Mengaktifkan *promiscuous mode* tidak mengubahnya. Gejala ini sekarang terdeteksi
otomatis: dashboard menampilkan hint “Only this device is visible” di mode LIVE bila
setelah ≥200 paket hanya 1 IP lokal yang terlihat. Pilih salah satu:

1. **Mode ROUTER TZSP + MikroTik (disarankan bila gateway-nya MikroTik)** — router yang
   sniffing di gateway lalu streaming frame semua perangkat ke UDP 37008 di PC NETWATCH.
   NETWATCH tidak perlu Npcap/Admin untuk mode ini. Di MikroTik (IP-PC = IP LAN komputer
   yang menjalankan NETWATCH):

   ```
   /tool sniffer set streaming-enabled=yes streaming-server=<IP-PC>:37008 filter-stream=yes filter-interface=bridge
   /tool sniffer start
   ```

   Lalu di NETWATCH: Settings → mode **ROUTER TZSP** → APPLY. Izinkan inbound
   **UDP 37008** di Windows Firewall. Bila trafik tetap tidak masuk, dashboard
   menampilkan hint “Waiting for TZSP stream…”. (`filter-stream=yes` mencegah loop
   streaming meng-capture stream-nya sendiri; berhenti dengan `/tool sniffer stop`.)
2. **Port mirroring / SPAN** — di managed switch, mirror port uplink ke router
   (atau VLAN kantor) ke port tempat komputer NETWATCH dicolok, lalu pakai mode
   **LIVE CAPTURE** dan pilih interface port mirror tersebut.
3. **Jalankan di gateway** — mini PC Linux yang menjadi router/gateway kantor,
   pakai mode **LIVE CAPTURE** di interface LAN-nya.

> Mode **LIVE CAPTURE** tetap berguna untuk memantau satu PC tertentu (mis. laptop
> yang mencurigakan) tanpa mengubah jaringan sama sekali.

> Bila browser memakai **DNS-over-HTTPS** atau **VPN**, domain via DNS tidak terlihat
> (SNI biasanya masih terlihat, kecuali VPN). Matikan DoH via kebijakan browser/GPO
> dan blokir VPN pribadi bila ingin data lengkap.

## Aplikasi Windows (NETWATCH.exe) — paling bersih

Satu file `NETWATCH.exe` dengan ikon sendiri, **tanpa jendela console dan tanpa logo Python**,
tidak perlu install Python. Otomatis meminta izin Administrator saat dibuka.

1. Install [Npcap](https://npcap.com) (centang *WinPcap API-compatible mode*).
2. Install NETWATCH — buka PowerShell, jalankan sekali:
   ```powershell
   irm https://raw.githubusercontent.com/assyaref/netwatchV2/main/install.ps1 | iex
   ```
   NETWATCH.exe dipasang di `C:\Program Files\NETWATCH`, plus shortcut Desktop & Start Menu.
3. Buka terminal baru, lalu:
   - **`netwatch`** → membuka aplikasi
   - **`netwatch-update`** → memperbarui ke versi terbaru (otomatis menutup NETWATCH yang
     sedang berjalan, mengunduh, mengganti). Versi aktif terlihat di baris atas dashboard.

Setiap push ke `main` otomatis membangun dan merilis versi baru (`v1.0.N`) di **Releases**.

Build sendiri dari source: double-click `build_windows.bat` → hasil di `dist\NETWATCH.exe`.

## Instalasi dari source (Windows)

1. Install **Python 3.13** (`winget install -e --id Python.Python.3.13`) dan [Npcap](https://npcap.com)
   (centang *WinPcap API-compatible mode*).
2. Sekali saja, di folder ini (memasang perintah `netwatch`):
   ```powershell
   py -3.13 -m pip install -e ".[window]"
   ```
3. Ketik **`netwatch`** di CMD/PowerShell mana pun → izinkan Administrator (UAC) → jendela
   NETWATCH terbuka. Alternatif: double-click `NETWATCH.bat`.

Jika muncul `'netwatch' is not recognized`, folder Scripts Python belum ada di PATH. Jalankan
sekali di PowerShell, lalu buka terminal baru:
```powershell
[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path","User") + ";" + (py -3.13 -c "import sysconfig; print(sysconfig.get_path('scripts'))"), "User")
```
Karena dipasang dengan `-e`, cukup `git pull` untuk update (tanpa install ulang).

Linux/macOS: `pip install -e .` lalu `sudo netwatch`.

## Semua diatur dari aplikasi

![Settings](docs/settings.png)

- **Login default: `admin` / `admin123`.** Selama password default masih dipakai, dashboard
  menampilkan peringatan dengan tombol **CHANGE PASSPHRASE**. Gantilah setelah login pertama.
- Ikon **⚙ (Settings)** di kanan atas:
  - **Mode**: LIVE CAPTURE atau DEMO / SIMULATION
  - **Network interface**: pilih dari daftar adapter (Wi-Fi, Ethernet, …) beserta IP-nya
  - **Office subnets**: tambah/hapus, atau **AUTO-DETECT** dari interface terpilih
  - **APPLY & RESTART CAPTURE**: langsung berlaku, tanpa restart aplikasi
  - Ganti Agent ID / passphrase, dan hapus semua data yang terkumpul
- Jika capture gagal (bukan Administrator, Npcap belum terpasang, interface salah), muncul
  peringatan merah dengan tombol **OPEN SETTINGS**.

Pengaturan disimpan di `%USERPROFILE%\.netwatch\config.json` (passphrase disimpan sebagai
hash PBKDF2). Lupa passphrase? Hapus file itu; login kembali ke `admin` / `admin123`.

**Jendela aplikasi**: NETWATCH membuka jendela native (pywebview/WebView2). Bila pywebview
tidak tersedia, otomatis memakai jendela Edge app mode (tanpa tab & address bar).
Menutup jendela = menghentikan NETWATCH.

### Opsi command line (opsional)

| Opsi | Fungsi |
|---|---|
| `--demo` | Mulai dalam mode demo (sementara, tidak disimpan) |
| `--iface NAME` / `--subnet CIDR` | Timpa pengaturan untuk sesi ini |
| `--no-window` | Jalankan server saja, buka `http://127.0.0.1:8787` sendiri |
| `--host` / `--port` | Alamat dashboard (default `127.0.0.1:8787`) |
| `--no-elevate` | Windows: jangan minta hak Administrator |

## Catatan hukum & etika

Memantau trafik karyawan menyentuh data pribadi. Di Indonesia, UU No. 27/2022 tentang
Pelindungan Data Pribadi berlaku. Pastikan ada **kebijakan tertulis penggunaan
jaringan kantor** yang diketahui karyawan, pantau hanya perangkat/jaringan milik
perusahaan, batasi akses dashboard ke admin yang berwenang, dan jangan simpan data lebih
lama dari yang diperlukan (agregat histori di `~/.netwatch/history.db` hanya menyimpan statistik per jam per IP/domain — bukan isi paket — dan dapat dihapus kapan saja lewat PURGE di Settings; audit log block/unblock tetap disimpan).

## Struktur

```
netwatch/
  netwatch/server.py    # HTTP server, API JSON, login
  netwatch/config.py    # pengaturan tersimpan + deteksi interface
  netwatch/engine.py    # start/stop capture sesuai pengaturan
  netwatch/capture.py   # sniffing (scapy) + receiver TZSP MikroTik (UDP 37008): DNS, TLS SNI, HTTP, DHCP
  netwatch/store.py     # statistik per perangkat (in-memory) + delta untuk history persisten
  netwatch/history.py   # SQLite (~/.netwatch/history.db): agregat per jam, top domain/talkers, alert & audit log
  netwatch/alerts.py    # aturan alert (device baru, bandwidth, offline, domain terlarang) + notifikasi Telegram/email
  netwatch/router.py    # MikroTik REST: block/unblock address-list (termasuk timeout) + firewall rule otomatis
  netwatch/demo.py      # generator trafik simulasi
  netwatch/window.py    # jendela desktop (pywebview / Edge app mode)
  NETWATCH.bat          # launcher Windows dari source
  build_windows.bat     # build NETWATCH.exe (PyInstaller)
  assets/               # ikon aplikasi
  netwatch/static/      # UI (HTML/CSS/JS tanpa framework)
```
