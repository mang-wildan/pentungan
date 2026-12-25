//! Mode `file`: memeriksa folder web.

use crate::aturan::{normalkan, re, KODE, KONFIG, NAMA_FUNGSI};
use crate::laporan::{nomor_baris, periksa, teks_path, waktu, Laporan, Temuan, Tingkat::*};
use rayon::prelude::*;
use regex::bytes::Regex;
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

pub struct Opsi {
    pub hari: u64,
    pub maks_mb: f64,
    pub lewati: Option<Regex>,
}

macro_rules! pola {
    ($nama:ident, $re:expr) => {
        static $nama: LazyLock<Regex> = LazyLock::new(|| re($re));
    };
}
pola!(EXT_PHP, r"(?i)\.(?:php\d?|phtml|phar|pht|phps|inc|module)$");
pola!(EXT_LAIN, r"(?i)\.(?:js|mjs|html?|jsp|jspx|asp|aspx|ashx|cgi|pl|py|sh)$");
pola!(EXT_SERVER, r"(?i)\.(?:jsp|jspx|asp|aspx|ashx|cgi|pl|py|sh)$");
pola!(NAMA_KONFIG, r"(?i)^(?:\.htaccess|\.user\.ini|php\.ini|web\.config)$");
pola!(EXT_WAJAR, r"(?i)\.(?:md|rst|stub|tpl|twig|dist|example|sample|po|pot|map|sql|log|xml|json|neon|lock|ya?ml)$");
pola!(EXT_GAMBAR, r"(?i)\.(?:jpe?g|png|gif|ico|webp|svg|bmp|css|pdf|woff2?)$");
pola!(GANDA, r"(?i)\.(?:php\d?|phtml|phar)\.(?:jpe?g|png|gif|ico|pdf|txt|bak|old|suspected)$");
pola!(TITIK_WAJAR, r"^\.(?:php[-_]cs(?:[-_]fixer)?(?:\.dist)?|phpstorm\.meta)\.php$");
pola!(UNGGAHAN, r"(?i)/(?:uploads?|images?|img|foto|gambar|files?|media|berkas|dokumen|lampiran|avatars?|tmp)/");
pola!(PUSTAKA, r"/(?:vendor|node_modules)/");
pola!(BUKA_PHP, r"(?i)<\?(?:php|=)");
pola!(BUKA_PHP_JELAS, r"(?i)<\?php\s");

// Baris pertama yang langsung menghentikan PHP, misalnya log CodeIgniter 3 dan cache Joomla.
// Isi exit harus teks mati; "{$x}" bisa menjalankan kode.
pola!(PENJAGA, r#"(?i)^(?:\xEF\xBB\xBF)?\s*<\?php\s+(?:(?:if\s*\(\s*!\s*defined\s*\(\s*['"]\w+['"]\s*\)\s*\)|defined\s*\(\s*['"]\w+['"]\s*\)\s*(?:or|\|\|))\s*)?(?:exit|die)\s*(?:\(\s*(?:'[^'\\]*'|"[^"\\$]*")?\s*\)\s*)?;?\s*\?>"#);
pola!(TANDA_KODE, r"(?i)<\?|<%|<script");
// Sebagai PHP ini selalu galat sintaks, jadi tidak pernah berjalan.
pola!(DEKLARASI_XML, r"(?i)^<\?xml\s+version\s*=");

fn tanda_kode(isi: &[u8]) -> Option<usize> {
    TANDA_KODE.find_iter(isi).map(|m| m.start()).find(|&i| !DEKLARASI_XML.is_match(&isi[i..]))
}

/// Untuk file PHP yang diawali penjaga: (akhir penjaga, awal kode pertama sesudahnya).
/// Hanya PHP: shell, JSP, atau .htaccess dengan baris pertama yang sama tetap menjalankan sisanya.
pub fn penjaga(nama: &str, isi: &[u8]) -> Option<(usize, Option<usize>)> {
    if !EXT_PHP.is_match(nama.as_bytes()) {
        return None;
    }
    let a = PENJAGA.find(isi)?.end();
    Some((a, tanda_kode(&isi[a..]).map(|i| a + i)))
}

/// File .php yang sebenarnya hanya berisi teks. Bila `lebih`, sisa file di luar `isi` ikut dibaca.
pub fn hanya_teks(p: &Path, nama: &str, isi: &[u8], lebih: bool) -> io::Result<bool> {
    const TUMPANG: usize = 64;
    match penjaga(nama, isi) {
        Some((_, None)) if lebih => {}
        Some((_, None)) => return Ok(true),
        _ => return Ok(false),
    }
    let mut f = File::open(p)?;
    f.seek(SeekFrom::Start(isi.len().saturating_sub(TUMPANG) as u64))?;
    let mut b = Vec::with_capacity((1 << 20) + TUMPANG);
    loop {
        let baru = f.by_ref().take(1 << 20).read_to_end(&mut b)?;
        if tanda_kode(&b).is_some() {
            return Ok(false);
        }
        if baru == 0 {
            return Ok(true);
        }
        b.drain(..b.len().saturating_sub(TUMPANG));
    }
}

/// Baca paling banyak `maks` byte. Nilai kedua true bila file lebih besar dari itu.
pub fn baca(p: &Path, maks: u64) -> io::Result<(Vec<u8>, bool)> {
    let mut isi = Vec::new();
    File::open(p)?.take(maks + 1).read_to_end(&mut isi)?;
    let lebih = isi.len() as u64 > maks;
    isi.truncate(maks as usize);
    Ok((isi, lebih))
}

pub fn lebih_baru_dari(t: SystemTime, hari: u64) -> bool {
    SystemTime::now()
        .checked_sub(Duration::from_secs(hari.saturating_mul(86400)))
        .is_none_or(|batas| t > batas)
}

pub fn pindai(akar: &Path, o: &Opsi, lap: &mut Laporan) -> io::Result<String> {
    // Jangan melaporkan program ini dan laporannya sendiri.
    let abaikan: HashSet<PathBuf> = [std::env::current_exe().ok(), Some(lap.path.clone())]
        .into_iter()
        .flatten()
        .filter_map(|p| p.canonicalize().ok())
        .collect();

    let mut daftar = Vec::new();
    let jalan = WalkDir::new(akar).sort_by_file_name().into_iter().filter_entry(|e| {
        o.lewati.as_ref().is_none_or(|r| !r.is_match(teks_path(e.path()).as_bytes()))
    });
    for e in jalan {
        match e {
            Ok(e) if e.file_type().is_file() => daftar.push(e.into_path()),
            Ok(_) => {}
            Err(e) => lap.gagal.push(match e.path() {
                Some(p) => format!("{} ({})", teks_path(p), e.io_error().map_or("galat".into(), |x| x.to_string())),
                None => e.to_string(),
            }),
        }
    }

    let panjang_akar = teks_path(akar).len();
    let layar = io::stderr().is_terminal();
    let mut n = 0;
    // Per kelompok, supaya hasil ditulis bertahap dan urutannya tetap.
    for kelompok in daftar.chunks(512) {
        let hasil: Vec<(Vec<Temuan>, Vec<String>)> = kelompok
            .par_iter()
            .map(|p| {
                let (mut t, mut g) = (vec![], vec![]);
                // canonicalize hanya untuk nama yang mungkin sama, karena mahal
                let mirip = abaikan.iter().any(|x| x.file_name() == p.file_name());
                if !(mirip && p.canonicalize().is_ok_and(|x| abaikan.contains(&x))) {
                    if let Err(e) = periksa_file(p, panjang_akar, o, &mut t, &mut g) {
                        g.push(format!("{} ({e})", teks_path(p)));
                    }
                }
                (t, g)
            })
            .collect();
        for (t, g) in hasil {
            lap.tambah(t)?;
            lap.gagal.extend(g);
        }
        n += kelompok.len();
        if layar {
            eprint!("\r  {n}/{} file...", daftar.len());
        }
    }
    if layar {
        eprint!("\r{:40}\r", "");
    }
    Ok(format!("{n} file"))
}

fn periksa_file(
    p: &Path,
    panjang_akar: usize,
    o: &Opsi,
    hasil: &mut Vec<Temuan>,
    gagal: &mut Vec<String>,
) -> io::Result<()> {
    let lokasi = teks_path(p);
    let nama = lokasi.rsplit('/').next().unwrap_or("");
    let meta = p.symlink_metadata()?;
    // Bisa berubah sejak didaftar; FIFO atau device tidak boleh dibuka.
    if !meta.is_file() {
        return Ok(());
    }
    if let Ok(mt) = meta.modified() {
        if EXT_PHP.is_match(nama.as_bytes()) && lebih_baru_dari(mt, o.hari) {
            hasil.push(Temuan::baru(Rendah, &format!("php-berubah-{}-hari", o.hari), &lokasi, waktu(mt).as_bytes()));
        }
    }
    periksa_nama(nama, &lokasi, hasil);
    if !perlu_dibaca(nama) {
        return Ok(());
    }
    let (isi, lebih) = baca(p, (o.maks_mb * 1024.0 * 1024.0) as u64)?;
    if lebih {
        gagal.push(format!("{lokasi} (hanya {} MB pertama diperiksa)", o.maks_mb));
    }
    periksa_isi(nama, &lokasi, &lokasi[panjang_akar.min(lokasi.len())..], &isi, hasil);
    Ok(())
}

/// Kode yang dijalankan server: selalu dinilai hakim bila baru.
pub fn kode_server(nama: &str) -> bool {
    let nb = nama.as_bytes();
    EXT_PHP.is_match(nb) || EXT_SERVER.is_match(nb) || NAMA_KONFIG.is_match(nb)
}

/// File teks berisi kode, termasuk yang jalan di browser.
pub fn kode_teks(nama: &str) -> bool {
    kode_server(nama) || EXT_LAIN.is_match(nama.as_bytes())
}

pub fn perlu_dibaca(nama: &str) -> bool {
    kode_teks(nama) || !EXT_WAJAR.is_match(nama.as_bytes())
}

pub fn periksa_nama(nama: &str, lokasi: &str, hasil: &mut Vec<Temuan>) {
    let nb = nama.as_bytes();
    if GANDA.is_match(nb) {
        hasil.push(Temuan::baru(Sedang, "ekstensi-ganda", lokasi, nb));
    }
    if EXT_PHP.is_match(nb) && nama.starts_with('.') && !TITIK_WAJAR.is_match(nb) {
        hasil.push(Temuan::baru(Sedang, "php-tersembunyi", lokasi, nb));
    }
}

/// `rel`: lokasi di dalam folder yang dipindai, untuk mengenali folder unggahan.
pub fn periksa_isi(nama: &str, lokasi: &str, rel: &str, isi: &[u8], hasil: &mut Vec<Temuan>) {
    let nb = nama.as_bytes();
    let php = EXT_PHP.is_match(nb);
    if php || EXT_LAIN.is_match(nb) {
        let rel = rel.as_bytes();
        if php && UNGGAHAN.is_match(rel) && !PUSTAKA.is_match(rel) && BUKA_PHP.is_match(isi) {
            hasil.push(Temuan::baru(Sedang, "php-di-folder-unggahan", lokasi, &isi[..isi.len().min(120)]));
        }
        let normal = normalkan(isi);
        periksa(isi, Some(&normal), &KODE, lokasi, true, hasil);
        if php && !NAMA_FUNGSI.is_match(isi) {
            if let Some(m) = NAMA_FUNGSI.find(&normal) {
                hasil.push(
                    Temuan::baru(Tinggi, "nama-fungsi-disamarkan", lokasi, m.as_bytes())
                        .di_baris(nomor_baris(&normal, m.start())),
                );
            }
        }
    } else if NAMA_KONFIG.is_match(nb) {
        periksa(isi, None, &KONFIG, lokasi, true, hasil);
    } else if isi.starts_with(b"\x7fELF") {
        hasil.push(Temuan::baru(Sedang, "program-biner-di-web", lokasi, b"ELF"));
    } else if let Some(m) = BUKA_PHP_JELAS.find(isi) {
        // Gambar, txt, atau tanpa ekstensi yang ternyata berisi PHP.
        let tk = if EXT_GAMBAR.is_match(nb) { Tinggi } else { Sedang };
        let akhir = (m.start() + 150).min(isi.len());
        hasil.push(Temuan::baru(tk, "php-dalam-file-bukan-php", lokasi, &isi[m.start()..akhir]));
        periksa(isi, Some(&normalkan(isi)), &KODE, lokasi, true, hasil);
    }
}
