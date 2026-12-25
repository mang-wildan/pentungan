//! Temuan, laporan TSV, dan ringkasan di layar.

use crate::aturan::Aturan;
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tingkat {
    Tinggi,
    Sedang,
    Rendah,
}

impl Tingkat {
    fn teks(self) -> &'static str {
        match self {
            Tingkat::Tinggi => "TINGGI",
            Tingkat::Sedang => "SEDANG",
            Tingkat::Rendah => "RENDAH",
        }
    }
}

#[derive(Debug)]
pub struct Temuan {
    pub tingkat: Tingkat,
    pub aturan: String,
    pub lokasi: String,
    pub baris: Option<usize>,
    pub jumlah: usize,
    pub cuplikan: String,
}

impl Temuan {
    pub fn baru(tingkat: Tingkat, aturan: &str, lokasi: &str, cuplikan: &[u8]) -> Self {
        Temuan {
            tingkat,
            aturan: aturan.to_string(),
            lokasi: lokasi.to_string(),
            baris: None,
            jumlah: 1,
            cuplikan: bersih(cuplikan),
        }
    }

    pub fn di_baris(mut self, baris: usize) -> Self {
        self.baris = Some(baris);
        self
    }

    pub fn sebanyak(mut self, jumlah: usize) -> Self {
        self.jumlah = jumlah;
        self
    }
}

/// Buang karakter kontrol dan non-ASCII supaya isi file jahat tidak bisa mengacaukan terminal
/// atau kolom TSV, lalu potong 180 karakter.
fn bersih(b: &[u8]) -> String {
    let mut s = String::new();
    for &x in b {
        let c = if (0x21..=0x7e).contains(&x) { x as char } else { ' ' };
        if c != ' ' || !s.ends_with(' ') {
            s.push(c);
        }
        if s.len() >= 180 {
            break;
        }
    }
    s
}

/// Path untuk laporan: byte yang tidak bisa dicetak ditulis \xNN agar filenya tetap bisa dicari.
pub fn teks_path(p: &Path) -> String {
    #[cfg(unix)]
    let byte = std::os::unix::ffi::OsStrExt::as_bytes(p.as_os_str()).to_vec();
    #[cfg(not(unix))]
    let byte = p.to_string_lossy().replace('\\', "/").into_bytes();
    let mut s = String::with_capacity(byte.len());
    for x in byte {
        if (0x20..=0x7e).contains(&x) {
            s.push(x as char);
        } else {
            s.push_str(&format!("\\x{x:02x}"));
        }
    }
    s
}

pub fn cuplik(teks: &[u8], awal: usize, akhir: usize) -> &[u8] {
    let m = awal.saturating_sub(20);
    &teks[m..(akhir + 60).min(m + 180).min(teks.len())]
}

pub fn nomor_baris(teks: &[u8], posisi: usize) -> usize {
    1 + teks[..posisi].iter().filter(|&&x| x == b'\n').count()
}

/// Jalankan satu tabel aturan. Bila teks asli tidak kena, coba versi yang samarannya sudah dibuang.
pub fn periksa(
    asli: &[u8],
    normal: Option<&[u8]>,
    tabel: &[Aturan],
    lokasi: &str,
    catat_baris: bool,
    hasil: &mut Vec<Temuan>,
) {
    let normal = normal.filter(|n| *n != asli);
    for r in tabel {
        for teks in [Some(asli), normal].into_iter().flatten() {
            let Some(c) = r.cari(teks) else { continue };
            let t = Temuan::baru(r.tingkat, r.nama, lokasi, cuplik(teks, c.awal, c.akhir)).sebanyak(c.jumlah);
            hasil.push(if catat_baris { t.di_baris(nomor_baris(teks, c.awal)) } else { t });
            break;
        }
    }
}

/// "2026-12-25 07:08 UTC"
pub fn waktu(t: SystemTime) -> String {
    let (y, bl, h, j, m, _) = pecah_waktu(t);
    format!("{y:04}-{bl:02}-{h:02} {j:02}:{m:02} UTC")
}

pub fn cap_waktu(t: SystemTime) -> String {
    let (y, bl, h, j, m, d) = pecah_waktu(t);
    format!("{y:04}{bl:02}{h:02}-{j:02}{m:02}{d:02}Z")
}

/// Hari sejak 1970 menjadi tanggal (algoritma civil_from_days, Howard Hinnant).
fn pecah_waktu(t: SystemTime) -> (i64, i64, i64, i64, i64, i64) {
    let dtk = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    };
    let (hari, sisa) = (dtk.div_euclid(86400), dtk.rem_euclid(86400));
    let z = hari + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let bulan = if mp < 10 { mp + 3 } else { mp - 9 };
    let tahun = yoe + era * 400 + i64::from(bulan <= 2);
    (tahun, bulan, doy - (153 * mp + 2) / 5 + 1, sisa / 3600, sisa % 3600 / 60, sisa % 60)
}

// ------------------------------------------------------------------ laporan
pub struct Laporan {
    pub path: PathBuf,
    keluar: BufWriter<File>,
    hitung: [usize; 3],
    tinggi: Vec<String>,
    lihat: HashSet<String>,
    pub gagal: Vec<String>,
}

impl Laporan {
    pub fn buat(path: PathBuf) -> io::Result<Self> {
        let mut o = OpenOptions::new();
        // create_new: tidak pernah menimpa file atau mengikuti symlink yang sudah ada.
        o.write(true).create_new(true);
        // Laporan bisa memuat potongan data pribadi, jadi hanya pemilik yang boleh membaca.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut keluar = BufWriter::new(o.open(&path)?);
        writeln!(keluar, "tingkat\taturan\tlokasi\tbaris\tjumlah\tcuplikan")?;
        Ok(Laporan { path, keluar, hitung: [0; 3], tinggi: vec![], lihat: HashSet::new(), gagal: vec![] })
    }

    pub fn tambah(&mut self, semua: Vec<Temuan>) -> io::Result<()> {
        for t in semua {
            let baris = t.baris.map_or("-".to_string(), |b| b.to_string());
            writeln!(
                self.keluar,
                "{}\t{}\t{}\t{baris}\t{}\t{}",
                t.tingkat.teks(), t.aturan, t.lokasi, t.jumlah, t.cuplikan
            )?;
            self.hitung[t.tingkat as usize] += 1;
            if t.tingkat == Tingkat::Tinggi {
                let akhiran = t.baris.map_or(String::new(), |b| format!(":{b}"));
                let s = format!("[{}] {}{akhiran}", t.aturan, t.lokasi);
                if self.lihat.insert(s.clone()) {
                    self.tinggi.push(s);
                }
            }
        }
        Ok(())
    }

    /// Tutup file laporan dan cetak ringkasan. Mengembalikan true bila ada temuan TINGGI.
    pub fn tutup(mut self, cakupan: &str, detik: f64) -> io::Result<bool> {
        self.keluar.flush()?;
        let mut s = format!("\nSelesai: {cakupan} diperiksa dalam {detik:.1} detik.\n");
        s += &format!("Temuan : TINGGI {} | SEDANG {} | RENDAH {}\n", self.hitung[0], self.hitung[1], self.hitung[2]);
        daftar(&mut s, "TINGGI (periksa dulu, bisa saja salah deteksi)", &self.tinggi, 40);
        daftar(&mut s, &format!("TIDAK TERPERIKSA PENUH ({})", self.gagal.len()), &self.gagal, 20);
        s += &format!("\nLaporan lengkap: {}\n", self.path.display());
        // Galat diabaikan supaya `| head` tidak membuat program panik.
        let _ = io::stdout().write_all(s.as_bytes());
        Ok(self.hitung[0] > 0)
    }
}

fn daftar(s: &mut String, judul: &str, isi: &[String], maks: usize) {
    if isi.is_empty() {
        return;
    }
    *s += &format!("\n{judul}:\n");
    for x in isi.iter().take(maks) {
        *s += &format!("  {x}\n");
    }
    if isi.len() > maks {
        *s += &format!("  ... dan {} lagi\n", isi.len() - maks);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn tanggal_benar() {
        assert_eq!(waktu(UNIX_EPOCH), "1970-01-01 00:00 UTC");
        assert_eq!(waktu(UNIX_EPOCH + Duration::from_secs(951_782_400)), "2000-02-29 00:00 UTC");
        assert_eq!(cap_waktu(UNIX_EPOCH + Duration::from_secs(1_798_157_045)), "20261225-000405Z");
    }

    #[test]
    fn cuplikan_aman_untuk_terminal() {
        assert_eq!(bersih(b"a\t\x1b[31m\n\nb\xff"), "a [31m b ");
        assert_eq!(bersih(&[b'x'; 500]).len(), 180);
        assert_eq!(cuplik(b"abc", 1, 2), b"abc");
    }
}
