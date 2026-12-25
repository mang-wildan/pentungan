#!/bin/bash
# Pasang atau perbarui pentungan. Jalankan sebagai root:  bash pemasangan/pasang.sh
# Konfigurasi yang sudah ada tidak ditimpa, dan layanan tidak dinyalakan otomatis.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Jalankan sebagai root." >&2; exit 1; }
command -v curl >/dev/null || { echo "curl belum terpasang: dnf install curl" >&2; exit 1; }
[ -f ../rilis/pentungan ] || { echo "../rilis/pentungan tidak ada. Salin folder rilis dan pemasangan bersama-sama." >&2; exit 1; }

unit=(pentungan.service pentungan-periksa.service pentungan-periksa.timer)
install -m 755 ../rilis/pentungan /usr/local/bin/pentungan
install -d -m 700 /etc/pentungan /var/lib/pentungan
[ -e /etc/pentungan/pentungan.conf ] || install -m 600 pentungan.conf /etc/pentungan/pentungan.conf
install -m 644 "${unit[@]}" /etc/systemd/system/
if command -v restorecon >/dev/null; then
  restorecon /usr/local/bin/pentungan "${unit[@]/#//etc/systemd/system/}"
fi
systemctl daemon-reload
systemctl try-restart pentungan   # hanya bila sudah berjalan
/usr/local/bin/pentungan --version
echo "Berikutnya: isi /etc/pentungan/pentungan.conf, lalu lanjutkan langkah 3 di SETUP.md"
