//! pentungan - pencari malware, webshell, dan backdoor.
//! Mode pindai hanya membaca. Hanya `pantau` dan `karantina` yang memindahkan file, dan tidak ada yang menghapus.

mod aturan;
mod berkas;
mod db;
mod hakim;
mod kabar;
mod karantina;
mod kirim;
mod konfig;
mod laporan;
mod pantau;
mod sistem;

use konfig::{Konfig, LOKASI_BAWAAN};
use laporan::{cap_waktu, Laporan};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Instant, SystemTime};

const BANTUAN: &str = "\
pentungan - pencari malware, webshell, dan backdoor

Memindai (hanya membaca):
  pentungan semua  [FOLDER...]             sistem + file web + database, menurut konfigurasi
  pentungan file   FOLDER...               file web saja
  pentungan sistem [--akar /]              cron, SSH, akun, dan proses (sebagai root)
  pentungan db     DUMP.sql|DUMP.sql.gz|-  isi database dari mysqldump (- = pipa)

Memantau file baru:
  pentungan pantau                         terus berjalan: nilai, karantina, beritahu
  pentungan pantau --sekali                satu kali sapuan lalu selesai (untuk cron)
  pentungan nilai  FILE...                 minta penilaian hakim tanpa memindahkan file
  pentungan uji-kabar                      kirim pesan percobaan ke WhatsApp dan email
  pentungan periksa                        kabarkan bila pemantau mati (dijalankan timer)

Karantina:
  pentungan karantina daftar
  pentungan karantina pulihkan ID          kembalikan file dan jangan karantina lagi
  pentungan karantina ambil FILE           karantina file secara manual

Opsi:
  --konfig FILE      bawaan: /etc/pentungan/pentungan.conf
  --laporan FILE     nama laporan TSV (tidak menimpa file yang sudah ada)
  --hari 30          tandai file yang berubah dalam N hari terakhir
  --maks-mb 5        bagian file yang diperiksa
  --lewati REGEX     folder atau file yang dilewati
  --thread N         bawaan: setengah jumlah inti CPU
  --tunggu DETIK     untuk periksa: beri waktu layanan yang sedang dimulai ulang
  --help, --version

Kode keluar: 0 = tidak ada temuan TINGGI, 1 = ada, 2 = galat.
";

struct Argumen {
    mode: String,
    sasaran: Vec<String>,
    hari: u64,
    maks_mb: Option<f64>,
    lewati: Option<regex::bytes::Regex>,
    akar: PathBuf,
    laporan: Option<PathBuf>,
    thread: usize,
    konfig: Option<PathBuf>,
    sekali: bool,
    tunggu: u64,
}

fn urai(args: impl Iterator<Item = String>) -> Result<Argumen, String> {
    // Setengah inti CPU, supaya situs di server yang sama tetap lancar.
    let inti = std::thread::available_parallelism().map_or(1, |x| x.get());
    let mut a = Argumen {
        mode: String::new(),
        sasaran: vec![],
        hari: 30,
        maks_mb: None,
        lewati: None,
        akar: "/".into(),
        laporan: None,
        thread: (inti / 2).max(1),
        konfig: None,
        sekali: false,
        tunggu: 0,
    };
    let mut posisi = Vec::new();
    let mut args = args;
    while let Some(x) = args.next() {
        if !x.starts_with("--") {
            posisi.push(x);
            continue;
        }
        if x == "--sekali" {
            a.sekali = true;
            continue;
        }
        let (nama, nilai) = match x.split_once('=') {
            Some((n, v)) => (n.to_string(), v.to_string()),
            None => {
                let v = args.next().ok_or(format!("opsi {x} butuh nilai"))?;
                (x, v)
            }
        };
        let salah = || format!("nilai {nama} tidak valid: {nilai}");
        match nama.as_str() {
            "--hari" => a.hari = nilai.parse().map_err(|_| salah())?,
            "--maks-mb" => {
                a.maks_mb = Some(nilai.parse().ok().filter(|x: &f64| *x > 0.0 && *x <= 1024.0).ok_or_else(salah)?)
            }
            "--tunggu" => a.tunggu = nilai.parse().ok().filter(|x| *x <= 600).ok_or_else(salah)?,
            "--thread" => a.thread = nilai.parse().ok().filter(|x| *x > 0).ok_or_else(salah)?,
            "--lewati" => a.lewati = Some(regex::bytes::Regex::new(&nilai).map_err(|e| format!("--lewati: {e}"))?),
            "--akar" => a.akar = nilai.into(),
            "--laporan" => a.laporan = Some(nilai.into()),
            "--konfig" => a.konfig = Some(nilai.into()),
            _ => return Err(format!("opsi tidak dikenal: {nama}")),
        }
    }
    let mut posisi = posisi.into_iter();
    a.mode = posisi.next().ok_or("perintah belum disebut")?;
    a.sasaran = posisi.collect();
    let n = a.sasaran.len();
    match a.mode.as_str() {
        "file" if n == 0 => Err("folder belum disebut".into()),
        "db" if n != 1 => Err("sebutkan satu file dump (pakai - untuk pipa)".into()),
        "nilai" if n == 0 => Err("file belum disebut".into()),
        "sistem" | "pantau" | "uji-kabar" | "periksa" if n > 0 => Err(format!("argumen berlebih: {}", a.sasaran[0])),
        "karantina" => match (a.sasaran.first().map(String::as_str), n) {
            (Some("daftar"), 1) | (Some("pulihkan" | "ambil"), 2) => Ok(a),
            _ => Err("pakai: karantina daftar | pulihkan ID | ambil FILE".into()),
        },
        "file" | "db" | "sistem" | "semua" | "pantau" | "nilai" | "uji-kabar" | "periksa" => Ok(a),
        m => Err(format!("perintah tidak dikenal: {m}")),
    }
}

/// UID efektif dari /proc, tanpa perlu pustaka C.
fn bukan_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("Uid:"))?.split_whitespace().nth(2).map(|u| u != "0"))
        .unwrap_or(true)
}

fn muat_konfig(a: &Argumen) -> Result<Konfig, String> {
    Konfig::baca(a.konfig.as_deref().unwrap_or(Path::new(LOKASI_BAWAAN)))
}

/// Pindai satu database langsung dari mysqldump, tanpa menyimpan dump ke disk.
fn pindai_database(k: &Konfig, nama: &str, lap: &mut Laporan) -> Result<String, String> {
    if nama.starts_with('-') {
        return Err("nama database tidak valid".into());
    }
    let mut c = Command::new("mysqldump");
    // --defaults-file harus menjadi argumen pertama.
    c.arg(format!("--defaults-file={}", k.mysql_cnf.display())).args([
        "--single-transaction", "--routines", "--triggers", "--events", "--skip-extended-insert",
    ]);
    if nama == "semua" { c.arg("--all-databases") } else { c.args(["--databases", nama]) };
    let mut anak = c.stdin(Stdio::null()).stdout(Stdio::piped()).spawn().map_err(|e| format!("mysqldump: {e}"))?;
    let keluar = anak.stdout.take().unwrap();
    let hasil = db::pindai(Box::new(BufReader::with_capacity(1 << 20, keluar)), lap).map_err(|e| e.to_string());
    let status = anak.wait().map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("mysqldump berhenti dengan {status}"));
    }
    hasil
}

fn pindai(a: Argumen) -> Result<bool, String> {
    let semua = a.mode == "semua";
    let k = match (&a.konfig, semua) {
        (Some(_), _) => muat_konfig(&a)?,
        (None, true) if a.sasaran.is_empty() || Path::new(LOKASI_BAWAAN).exists() => muat_konfig(&a)?,
        _ => Konfig::default(),
    };
    let folder: Vec<PathBuf> = match a.mode.as_str() {
        "file" | "semua" if !a.sasaran.is_empty() => a.sasaran.iter().map(PathBuf::from).collect(),
        "semua" => k.pantau.clone(),
        _ => vec![],
    };
    // Periksa sasaran sebelum membuat file laporan.
    if let Some(p) = folder.iter().find(|p| !p.is_dir()) {
        return Err(format!("folder tidak ditemukan: {}", p.display()));
    }
    if (semua || a.mode == "sistem") && !a.akar.is_dir() {
        return Err(format!("folder tidak ditemukan: {}", a.akar.display()));
    }
    let dump = match a.mode.as_str() {
        "db" => Some(db::buka(&a.sasaran[0]).map_err(|e| format!("tidak bisa membuka {}: {e}", a.sasaran[0]))?),
        _ => None,
    };
    let path = a.laporan.unwrap_or_else(|| format!("laporan-{}-{}.tsv", a.mode, cap_waktu(SystemTime::now())).into());
    let mut lap = Laporan::buat(path.clone()).map_err(|e| format!("tidak bisa membuat laporan {}: {e}", path.display()))?;
    let galat = |e: std::io::Error| format!("gagal menulis laporan: {e}");
    let mulai = Instant::now();
    let mut cakupan = vec![];

    if semua || a.mode == "sistem" {
        if bukan_root() {
            eprintln!("PERINGATAN: bukan root, banyak bagian tidak akan terbaca.");
        }
        cakupan.push(sistem::pindai(&a.akar, a.hari, &mut lap).map_err(galat)?);
    }
    if !folder.is_empty() {
        rayon::ThreadPoolBuilder::new().num_threads(a.thread).build_global().map_err(|e| e.to_string())?;
        let o = berkas::Opsi { hari: a.hari, maks_mb: a.maks_mb.unwrap_or(k.maks_mb), lewati: a.lewati.or(k.lewati.clone()) };
        for f in &folder {
            // "/www/" dan "/www" harus memberi lokasi yang sama.
            let f: PathBuf = f.components().collect();
            cakupan.push(berkas::pindai(&f, &o, &mut lap).map_err(galat)?);
        }
    }
    if let Some(d) = dump {
        cakupan.push(db::pindai(d, &mut lap).map_err(galat)?);
    }
    if semua {
        if folder.is_empty() {
            lap.gagal.push("file web TIDAK diperiksa: pantau belum diisi di konfigurasi".into());
        }
        if k.database.is_empty() {
            lap.gagal.push("database TIDAK diperiksa: database belum diisi di konfigurasi".into());
        }
        for nama in &k.database {
            match pindai_database(&k, nama, &mut lap) {
                Ok(s) => cakupan.push(format!("{s} ({nama})")),
                Err(e) => lap.gagal.push(format!("database {nama} TIDAK diperiksa penuh: {e}")),
            }
        }
    }
    lap.tutup(&cakupan.join(", "), mulai.elapsed().as_secs_f64()).map_err(galat)
}

fn jalankan(a: Argumen) -> Result<bool, String> {
    match a.mode.as_str() {
        "pantau" => {
            let k = muat_konfig(&a)?;
            let mut p = pantau::Pantau::baru(&k)?;
            if a.sekali { p.sekali() } else { p.terus() }.map(|_| false)
        }
        "periksa" => pantau::periksa(&muat_konfig(&a)?, a.tunggu),
        "nilai" => pantau::nilai(&muat_konfig(&a)?, &a.sasaran),
        "uji-kabar" => {
            let k = muat_konfig(&a)?;
            karantina::folder_rahasia(&k.folder_data).map_err(|e| e.to_string())?;
            let hasil = kabar::sekarang(&k, "uji pemberitahuan", "Pemberitahuan berfungsi.");
            if hasil.is_empty() {
                return Err("belum ada tujuan: isi gowa_url dan gowa_tujuan, atau email_tujuan".into());
            }
            let gagal = hasil.iter().filter(|(_, h)| h.is_err()).count();
            for (nama, h) in hasil {
                println!("{nama}: {}", h.map_or_else(|e| format!("GAGAL: {e}"), |_| "terkirim".into()));
            }
            if gagal > 0 { Err(format!("{gagal} pemberitahuan gagal")) } else { Ok(false) }
        }
        "karantina" => {
            let data = muat_konfig(&a)?.folder_data;
            match a.sasaran[0].as_str() {
                "daftar" => {
                    let d = karantina::daftar(&data);
                    if d.is_empty() {
                        println!("Karantina kosong.");
                    }
                    for [id, waktu, asal, alasan] in d {
                        println!("{id}\n  waktu : {waktu}\n  asal  : {asal}\n  alasan: {alasan}");
                    }
                }
                "pulihkan" => println!("Dikembalikan: {}", karantina::pulihkan(&data, &a.sasaran[1])?),
                _ => {
                    let p = Path::new(&a.sasaran[1]).canonicalize().map_err(|e| format!("{}: {e}", a.sasaran[1]))?;
                    let sidik = karantina::sidik_file(&p).map_err(|e| e.to_string())?;
                    println!("Dikarantina: {}", karantina::ambil(&data, &p, &sidik, "manual")?);
                }
            }
            Ok(false)
        }
        _ => pindai(a),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os().skip(1).map(|x| x.to_string_lossy().into_owned()).collect();
    if args.is_empty() || args.iter().any(|x| x == "--help" || x == "-h") {
        print!("{BANTUAN}");
        return if args.is_empty() { ExitCode::from(2) } else { ExitCode::SUCCESS };
    }
    if args.iter().any(|x| x == "--version") {
        println!("pentungan {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    match urai(args.into_iter()).and_then(jalankan) {
        Ok(false) => ExitCode::SUCCESS,
        Ok(true) => ExitCode::from(1),
        Err(e) => {
            eprintln!("GALAT: {e}\nLihat: pentungan --help");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Result<Argumen, String> {
        urai(s.split(' ').map(String::from))
    }

    #[test]
    fn argumen() {
        let a = u("file /www /b --hari=7 --maks-mb 2.5 --lewati cache").unwrap();
        assert_eq!((a.mode.as_str(), a.hari, a.maks_mb, a.sasaran.len()), ("file", 7, Some(2.5), 2));
        assert_eq!(u("db -").unwrap().sasaran, ["-"]);
        assert!(u("pantau --sekali --konfig x").unwrap().sekali);
        for benar in ["sistem", "semua", "semua /a", "pantau", "nilai a", "uji-kabar", "periksa", "karantina daftar", "karantina pulihkan x"] {
            assert!(u(benar).is_ok(), "{benar}");
        }
        for salah in ["file", "db", "db a b", "hapus /x", "sistem /x", "pantau /x", "nilai", "karantina", "karantina pulihkan",
                      "karantina hapus x", "file /a --hari x", "file /a --hari", "file /a --maks-mb 0", "file /a --lewati (", "file /a --aneh 1"] {
            assert!(u(salah).is_err(), "harusnya galat: {salah}");
        }
    }
}
