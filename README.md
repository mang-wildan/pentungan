# pentungan

Pencari malware, webshell, dan backdoor untuk server Linux dengan MySQL atau MariaDB. Satu program yang hanya butuh `curl` di server, ditambah `mysqldump` untuk memindai database.

- **Memindai semuanya:** cron, SSH, akun, proses, file web, dan isi database. Hanya membaca.
- **Memantau file baru:** dinilai beberapa model decision di OpenRouter, dikarantina bila terbukti, lalu diberitahukan lewat WhatsApp (GOWA) dan email.

Tidak ada temuan yang dihapus. File yang dikarantina hanya dipindah dan bisa dikembalikan.

**Memasang:** ikuti [SETUP.md](SETUP.md).

## Status

Versi 0.3.0. Semua tes lulus di Windows dan di Linux (WSL), dengan OpenRouter dan GOWA tiruan. Belum pernah dijalankan di CentOS sebagai layanan systemd, dengan kunci OpenRouter asli, atau dengan GOWA, email, dan `mysqldump` sungguhan. Mulai dengan `karantina_otomatis = tidak`.

## Diagram

Buka di browser:

- [docs/arsitektur.html](docs/arsitektur.html): bagian-bagian sistem dan hubungannya
- [docs/alur-file-baru.html](docs/alur-file-baru.html): bagaimana satu file baru diputuskan

## Perintah

```
pentungan semua                      sistem + file web + database, menurut konfigurasi
pentungan file FOLDER...             file web saja
pentungan sistem                     cron, SSH, akun, dan proses
pentungan db DUMP.sql|DUMP.sql.gz|-  isi database dari mysqldump

pentungan pantau                     memantau terus (dijalankan oleh systemd)
pentungan nilai FILE...              tanya hakim, tanpa memindahkan file
pentungan uji-kabar                  kirim pesan percobaan
pentungan periksa                    kabarkan bila pemantau mati (dijalankan timer)

pentungan karantina daftar
pentungan karantina pulihkan ID      kembalikan, dan jangan karantina lagi
pentungan karantina ambil FILE       karantina secara manual
```

Opsi lengkap: `pentungan --help`. Kode keluar: 0 = tidak ada temuan TINGGI, 1 = ada, 2 = galat.

## Cara file baru diputuskan

1. File baru atau yang berubah terdeteksi seketika lewat inotify, ditambah sapuan tiap 15 menit untuk yang terlewat.
2. Aturan lokal memeriksanya.
3. Kode server (PHP, `.htaccess`, skrip) dan file lain yang dicurigai dinilai semua hakim. Bawaannya tiga model. File di atas 120 KB dinilai bagian demi bagian.
4. Hasilnya, dari atas ke bawah:

| Keadaan | Tindakan |
|---|---|
| Lebih dari setengah hakim memberi nilai minimal `ambang` (90%) | Karantina dan beritahu |
| Ada hakim yang memberi 50% atau lebih, atau aturan lokal menemukan tanda kuat | Beritahu, file tidak dipindah |
| File terlalu besar untuk dinilai utuh (di atas sekitar 600 KB) | Beritahu, tidak pernah disebut bersih |
| Lebih dari setengah hakim menjawab | Bersih |
| Selain itu, misalnya OpenRouter mati | Diulang sampai 5 kali, lalu admin diminta memeriksa. Tidak pernah dianggap bersih |

Yang tidak dinilai:

- File yang sudah ada saat pemantau pertama kali dijalankan. Periksa dengan `pentungan semua`.
- File yang isinya tidak berubah, misalnya setelah `chmod` atau `chown` massal.
- File `.php` yang hanya berisi teks, misalnya log CodeIgniter 3 (`<?php defined('BASEPATH') OR exit(...); ?>` lalu teks). Begitu ada kode yang tersisip di dalamnya, kode itu dinilai.
- File `.html` dan `.js` yang tidak kena aturan lokal.

File yang terus berubah dinilai paling banyak 6 kali per jam, sesudah itu tiap 10 menit. Yang kena aturan lokal tingkat TINGGI mendapat jatah 20 kali.

Kalau pemantaunya sendiri mati atau macet, timer `pentungan-periksa` mengabarkannya.

## Apa yang dikirim ke luar server

- **Ke OpenRouter:** isi file kode yang dinilai, nama file dengan dua folder di atasnya, dan nama aturan yang kena. Kata sandi, kunci, email, dan nomor 16 digit disensor dulu, tetapi sensor otomatis bisa terlewat.
- **Tidak dikirim:** isi foto, PDF, dan dokumen. Bila ada PHP tersembunyi di dalamnya, yang dikirim hanya mulai dari potongan PHP itu.
- **Penyimpanan:** dengan `tanpa_simpan_data = ya`, hanya penyedia yang tidak menyimpan data yang dipakai.
- **Ke WhatsApp dan email:** lokasi file, putusan, dan nama aturan. Isi file tidak ikut.
- **Isi database** tidak pernah dikirim ke mana pun.

## Batasan

- Hasil bersih bukan jaminan. Backdoor yang ditulis rapi menyerupai kode biasa bisa lolos, baik dari aturan maupun dari hakim.
- Model bisa keliru menuduh file yang sah. Karena itu putusan butuh mayoritas dan file bisa dipulihkan.
- Penyerang yang sudah menjadi root bisa mematikan program ini beserta timernya. Kalau seluruh server mati, tidak ada kabar yang terkirim.
- Karantina memindahkan seluruh file. Kalau file aplikasi yang sah disisipi kode jahat, situsnya bisa terganggu sampai versi bersihnya dipasang lagi.
- File yang dikarantina adalah akibat, bukan sebab. Celah yang dipakai masuk tetap harus dicari dan ditutup.

## Mengembangkan

Butuh Rust 1.91 atau lebih baru.

```
cargo test
cargo build --release
```

Membuat biner Linux statis, bisa dari Windows tanpa gcc:

```
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

Salin hasilnya ke `rilis/pentungan`. Tes di Windows dengan toolchain GNU perlu `dlltool` dan linker LLVM; dengan linker GNU, program tesnya crash saat mulai.

| Bagian | Isi |
|---|---|
| `src/main.rs` | Perintah dan mode `semua` |
| `src/aturan.rs` | Aturan deteksi. Tes menolak aturan baru yang belum punya contoh pemicu |
| `src/berkas.rs`, `src/sistem.rs`, `src/db.rs` | Pemindai file, sistem, dan dump database |
| `src/pantau.rs` | Pemantau file baru |
| `src/hakim.rs` | Sensor, permintaan ke OpenRouter, dan putusan |
| `src/karantina.rs`, `src/kabar.rs`, `src/kirim.rs` | Karantina, pemberitahuan, dan pengiriman lewat `curl` |
| `src/konfig.rs`, `src/laporan.rs` | Konfigurasi dan laporan |
| `tests/` | Menjalankan program pada sampel tidak aktif dengan server tiruan |
| `pemasangan/` | Contoh konfigurasi, layanan dan timer systemd, dan skrip pasang |
| `audit-db.sql` | Audit akun dan pengaturan MySQL, hanya membaca |
| `pindai.pl` | Versi Perl dari pemindainya saja, untuk server yang tidak bisa menjalankan binernya |
