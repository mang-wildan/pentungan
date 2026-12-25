# Memasang pentungan

Panduan untuk CentOS 9 atau 10 (x86_64) dengan MySQL atau MariaDB. Gambaran cara kerjanya ada di [README.md](README.md).

> Program ini sudah diuji di Linux, tetapi belum pernah di CentOS sebagai layanan systemd. Ikuti urutan di bawah, dan biarkan
> `karantina_otomatis = tidak` sampai Anda yakin putusannya benar (langkah 8).

## Yang disiapkan

| Kebutuhan | Keterangan |
|---|---|
| Akses root di server | Untuk membaca semua file, cron, dan akun |
| `curl` | Dipakai untuk menghubungi OpenRouter dan GOWA |
| Kunci OpenRouter | Buat di <https://openrouter.ai/keys>, isi saldo, dan **pasang batas pengeluaran** pada kuncinya |
| Server GOWA | Untuk WhatsApp. Boleh menyusul |
| Postfix | Untuk email. Boleh menyusul |

Paling sedikit salah satu dari WhatsApp atau email harus aktif. Tanpa itu, kejadian hanya tercatat di log.

## 1. Salin ke server

Di server:

```bash
mkdir -p ~/pentungan
```

Di komputer Windows, dari folder proyek ini (ganti `USER@IP_SERVER`):

```powershell
scp -r rilis pemasangan audit-db.sql USER@IP_SERVER:pentungan/
```

Pastikan salinannya utuh. Kedua perintah ini harus menampilkan sidik yang sama:

```powershell
Get-FileHash rilis/pentungan
```

```bash
sha256sum ~/pentungan/rilis/pentungan
```

## 2. Pasang

Di server, sebagai root:

```bash
bash ~/pentungan/pemasangan/pasang.sh
```

Bila tadi menyalin dengan akun lain, ganti `~` dengan folder rumah akun itu.

| Yang dipasang | Lokasi |
|---|---|
| Program | `/usr/local/bin/pentungan` |
| Konfigurasi (izin 600, tidak ditimpa bila sudah ada) | `/etc/pentungan/pentungan.conf` |
| Karantina, log, dan keadaan | `/var/lib/pentungan/` |
| Layanan pemantau (belum dinyalakan) | `/etc/systemd/system/pentungan.service` |
| Timer yang mengabarkan bila pemantau mati (belum dinyalakan) | `/etc/systemd/system/pentungan-periksa.timer` |

## 3. Isi konfigurasi

```bash
nano /etc/pentungan/pentungan.conf
```

Yang wajib diisi:

```ini
nama_server = server-sisfo
pantau = /www/wwwroot
kunci_openrouter = (kunci Anda)
karantina_otomatis = tidak
```

- Beberapa folder dipisah koma: `pantau = /www/wwwroot, /var/www`.
- Folder yang ditautkan dengan symlink ke luar `pantau` tidak ikut dipantau. Tambahkan sendiri folder aslinya.
- Jangan menaruh komentar di belakang nilai. Seluruh isi setelah `=` dianggap nilai.
- Kunci dan sandi cukup ditulis di file ini. Jangan dikirim lewat chat atau email.

Pastikan server bisa menghubungi OpenRouter. Hasilnya harus `200`:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://openrouter.ai/api/v1/models
```

Lalu coba menilai satu file yang Anda tahu aman. Perintah ini tidak memindahkan file:

```bash
pentungan nilai /www/wwwroot/situs/index.php
```

Tiap hakim harus menampilkan persentase, bukan `gagal`.

## 4. WhatsApp lewat GOWA

Pasang [GOWA](https://github.com/aldinokemal/go-whatsapp-web-multidevice) menurut panduannya, lalu tautkan nomor WhatsApp pengirim lewat halaman webnya. Sebaiknya pakai nomor khusus, bukan nomor pribadi.

GOWA mewajibkan basic auth (`APP_BASIC_AUTH=user:sandi`) bila diakses dari server lain. Isi user dan sandi yang sama di `pentungan.conf`:

```ini
gowa_url = http://10.0.0.5:3000
gowa_user = pentungan
gowa_sandi = (sandi GOWA)
gowa_tujuan = 081234567890
```

- **Alamat:** `http` hanya diterima untuk `localhost` dan IP privat (10.x, 172.16-31.x, 192.168.x). Selain itu harus `https`, karena sandinya ikut terkirim.
- **Tujuan:** beberapa nomor dipisah koma. Untuk grup, tulis ID lengkapnya yang berakhiran `@g.us`.
- **Perangkat:** bila GOWA memakai lebih dari satu nomor pengirim, isi `gowa_device` dengan ID perangkatnya.
- **Firewall:** port GOWA cukup dibuka untuk IP server ini, jangan untuk umum.

## 5. Email

```bash
dnf install postfix
systemctl enable --now postfix
```

```ini
email_dari = pentungan@domain-anda
email_tujuan = admin@domain-anda
```

`email_dari` sebaiknya memakai domain yang memang mengizinkan server ini mengirim email (SPF). Kalau tidak, pesannya mudah masuk spam atau ditolak.

## 6. Uji pemberitahuan

```bash
pentungan uji-kabar
```

Pastikan pesannya **benar-benar sampai**. Untuk email, "terkirim" hanya berarti sudah diterima Postfix. Kalau tidak sampai, lihat `journalctl -u postfix`.

## 7. Periksa isi server yang sudah ada

Pemantau hanya menilai file baru, jadi periksa dulu yang sudah ada.

Supaya database ikut diperiksa, buat akun khusus yang hanya bisa membaca. Di MySQL, sebagai root:

```sql
CREATE USER 'pentungan'@'localhost' IDENTIFIED BY 'GANTI-DENGAN-SANDI-KUAT';
GRANT SELECT, SHOW VIEW, TRIGGER, EVENT, PROCESS ON *.* TO 'pentungan'@'localhost';
```

Simpan loginnya di `/etc/pentungan/mysql.cnf`:

```ini
[client]
user = pentungan
password = "GANTI-DENGAN-SANDI-KUAT"
```

```bash
chmod 600 /etc/pentungan/mysql.cnf
```

Tambahkan di `pentungan.conf`. Untuk memeriksa semua database, tulis `database = semua`.

```ini
database = sisfo
mysql_cnf = /etc/pentungan/mysql.cnf
```

Jalankan pemindaian penuh. Untuk server besar, pakai waktu sepi:

```bash
cd /root
pentungan semua
```

Lalu periksa pengaturan dan akun MySQL:

```bash
mysql -u root -p --table --force < ~/pentungan/audit-db.sql > /root/audit-db.txt
```

Cara membaca hasilnya:

- **TINGGI** belum tentu berbahaya. Buka filenya dan pastikan sebelum bertindak.
- Bagian **TIDAK TERPERIKSA PENUH** harus dibaca juga. Yang tercantum di situ belum bisa dianggap aman.
- File laporan bisa memuat potongan data pribadi dari database. Jangan dibagikan sembarangan.

Bila ada temuan yang benar-benar backdoor, simpan salinan dan catat waktunya, lalu cari jalan masuknya. Menghapus filenya saja biasanya tidak cukup. Ganti juga sandi aplikasi, database, dan SSH.

## 8. Nyalakan pemantau

```bash
systemctl enable --now pentungan pentungan-periksa.timer
journalctl -u pentungan -f
```

Harus muncul `TITIK AWAL` (jumlah file yang sudah ada) lalu `MULAI`.

Uji dengan file yang tampak seperti webshell tetapi tidak aktif, karena berhenti di `exit`:

```bash
echo '<?php exit; system($_GET["x"]);' > /www/wwwroot/uji-pentungan.php
```

Dalam sekitar satu menit Anda harus menerima pesan tentang file itu. Hapus setelah selesai:

```bash
rm /www/wwwroot/uji-pentungan.php
```

Biarkan berjalan satu sampai dua minggu dan perhatikan pesannya. Kalau file yang sah tidak pernah disebut `TERBUKTI`, nyalakan karantina: ubah menjadi `karantina_otomatis = ya`, lalu

```bash
systemctl restart pentungan
```

Setiap perubahan konfigurasi baru berlaku setelah `restart`.

Uji juga kabar saat pemantau mati. Hentikan layanannya, lalu periksa secara manual:

```bash
systemctl stop pentungan
pentungan periksa
systemctl start pentungan
```

Harus datang pesan `PEMANTAU MATI`, lalu `Pemantau aktif kembali`. Timernya melakukan hal yang sama tiap 10 menit.

## Pemakaian sehari-hari

| Keperluan | Perintah |
|---|---|
| Lihat status | `systemctl status pentungan` |
| Lihat semua kejadian (yang lama di `kejadian.log.1` sampai `.5`) | `less /var/lib/pentungan/kejadian.log` |
| Hentikan sementara tanpa kabar `PEMANTAU MATI` | `systemctl stop pentungan pentungan-periksa.timer` |
| Lihat isi karantina | `pentungan karantina daftar` |
| Kembalikan file yang keliru dikarantina | `pentungan karantina pulihkan ID` |
| Karantina file secara manual | `pentungan karantina ambil FILE` |
| Tanya hakim tentang sebuah file | `pentungan nilai FILE` |
| Pindai ulang semuanya | `pentungan semua` |

**Memperbarui aplikasi web.** Semua file kode yang isinya berubah akan dinilai, jadi pembaruan besar bisa memakan biaya dan waktu. Batasnya `maks_nilai_per_jam`; sisanya menunggu giliran, tidak dilewatkan.

**Menambah folder ke `pantau` belakangan.** Semua file lama di folder itu dianggap baru dan ikut dinilai. Kalau tidak ingin begitu, buat titik awal baru:

```bash
systemctl stop pentungan
mv /var/lib/pentungan/keadaan.tsv /var/lib/pentungan/keadaan.lama
systemctl start pentungan
```

File yang muncul sebelum titik awal baru tidak akan dinilai, jadi jalankan `pentungan semua` sesudahnya.

## Bila bermasalah

| Pesan atau gejala | Sebab dan tindakan |
|---|---|
| `berisi kunci rahasia tetapi bisa dibaca pengguna lain` | `chmod 600 /etc/pentungan/pentungan.conf` |
| `HTTP 401: User not found` atau `Missing Authentication header` | Kunci OpenRouter salah atau tidak lengkap |
| Satu hakim terus gagal, yang lain berhasil | Model itu mungkin sudah tidak ada, atau tidak punya penyedia yang memenuhi `tanpa_simpan_data = ya`. Pilih model lain di `hakim` |
| `memakai http ke alamat publik` | Pakai `https` atau IP privat untuk `gowa_url` |
| WhatsApp gagal `HTTP 401` | `gowa_user` atau `gowa_sandi` salah |
| WhatsApp gagal `HTTP 409` | Nomor di GOWA belum tertaut atau terputus. Tautkan lagi di halaman web GOWA |
| `pemantauan seketika gagal` | Batas inotify habis. Lihat di bawah. Sementara itu folder tetap disapu tiap menit |
| Pesan `terus berubah; dinilai paling sering tiap 10 menit` | Ada file kode yang sering ditulis ulang, biasanya cache. Kalau memang wajar, foldernya bisa dimasukkan ke `lewati`, tetapi folder itu lalu tidak dijaga sama sekali |
| `pentungan pantau sudah berjalan` | Layanannya sudah aktif. Hanya boleh satu pemantau |
| `mysqldump: No such file or directory` | `mysqldump` tidak ada di PATH. Buat symlink ke lokasi aslinya di `/usr/bin/mysqldump` |
| `mysqldump` meminta hak `RELOAD` atau `FLUSH_TABLES` | Terjadi di sebagian MySQL 8 yang memakai GTID. Jalankan `GRANT RELOAD ON *.* TO 'pentungan'@'localhost';` |
| Layanan terus mati dan menyala | Biasanya konfigurasi salah. Lihat `journalctl -u pentungan -n 20` |

Menaikkan batas inotify:

```bash
echo 'fs.inotify.max_user_watches = 1048576' > /etc/sysctl.d/90-pentungan.conf
sysctl --system
systemctl restart pentungan
```

## Memperbarui pentungan

Ulangi langkah 1 dan 2. Konfigurasi, karantina, dan log tidak berubah, dan layanan yang sedang berjalan dimulai ulang otomatis.

## Mencopot

```bash
systemctl disable --now pentungan pentungan-periksa.timer
rm /etc/systemd/system/pentungan.service /etc/systemd/system/pentungan-periksa.{service,timer} /usr/local/bin/pentungan
systemctl daemon-reload
```

`/etc/pentungan` berisi kunci rahasia dan `/var/lib/pentungan` berisi file karantina. Periksa `pentungan karantina daftar` **sebelum** mencopot, lalu hapus kedua folder itu bila memang sudah tidak diperlukan.
