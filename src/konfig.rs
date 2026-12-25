//! File konfigurasi `kunci = nilai`. Baris kosong dan baris berawalan # diabaikan.

use regex::bytes::Regex;
use std::path::{Path, PathBuf};

pub const LOKASI_BAWAAN: &str = "/etc/pentungan/pentungan.conf";

#[derive(Debug)]
pub struct Konfig {
    pub nama_server: String,
    pub pantau: Vec<PathBuf>,
    pub lewati: Option<Regex>,
    pub maks_mb: f64,
    pub folder_data: PathBuf,
    pub sapuan_menit: u64,
    // hakim
    pub kunci_openrouter: String,
    pub url_openrouter: String,
    pub hakim: Vec<String>,
    pub ambang: f64,
    pub tanpa_simpan_data: bool,
    pub karantina_otomatis: bool,
    pub maks_nilai_per_jam: usize,
    // kabar
    pub gowa_url: String,
    pub gowa_user: String,
    pub gowa_sandi: String,
    pub gowa_device: String,
    pub gowa_tujuan: Vec<String>,
    pub email_dari: String,
    pub email_tujuan: Vec<String>,
    pub sendmail: String,
    // database untuk mode `semua`
    pub database: Vec<String>,
    pub mysql_cnf: PathBuf,
}

impl Default for Konfig {
    fn default() -> Self {
        Konfig {
            nama_server: "server".into(),
            pantau: vec![],
            lewati: None,
            maks_mb: 5.0,
            folder_data: "/var/lib/pentungan".into(),
            sapuan_menit: 15,
            kunci_openrouter: String::new(),
            url_openrouter: "https://openrouter.ai/api/v1/decisions".into(),
            hakim: ["typesafe/jev-1.16", "google/gemini-decision-2", "openai/gpt-6-luna-decisions"]
                .map(String::from)
                .to_vec(),
            ambang: 0.9,
            tanpa_simpan_data: true,
            karantina_otomatis: true,
            maks_nilai_per_jam: 1000,
            gowa_url: String::new(),
            gowa_user: String::new(),
            gowa_sandi: String::new(),
            gowa_device: String::new(),
            gowa_tujuan: vec![],
            email_dari: String::new(),
            email_tujuan: vec![],
            sendmail: "/usr/sbin/sendmail".into(),
            database: vec![],
            mysql_cnf: "/root/.my.cnf".into(),
        }
    }
}

fn daftar(s: &str) -> Vec<String> {
    s.split(',').map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect()
}

fn ya_tidak(s: &str) -> Result<bool, String> {
    match s.to_lowercase().as_str() {
        "ya" => Ok(true),
        "tidak" => Ok(false),
        _ => Err("isi dengan ya atau tidak".into()),
    }
}

/// http polos hanya boleh ke mesin sendiri atau jaringan privat.
pub fn http_ke_publik(url: &str) -> bool {
    let Some(sisa) = url.strip_prefix("http://") else { return false };
    let host = sisa.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or("");
    let host = if host.starts_with('[') { host } else { host.split(':').next().unwrap_or("") };
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => !(ip.is_loopback() || ip.is_private()),
        Err(_) => host != "localhost" && !host.starts_with("[::1]"),
    }
}

impl Konfig {
    pub fn urai(teks: &str) -> Result<Self, String> {
        let mut k = Konfig::default();
        for (i, baris) in teks.lines().enumerate() {
            let baris = baris.trim();
            if baris.is_empty() || baris.starts_with('#') {
                continue;
            }
            let galat = |e: String| format!("konfigurasi baris {}: {e}", i + 1);
            let (nama, v) = baris.split_once('=').ok_or_else(|| galat("harus berbentuk kunci = nilai".into()))?;
            let (nama, v) = (nama.trim(), v.trim());
            let angka = || v.parse::<f64>().map_err(|_| galat(format!("{nama} harus angka")));
            match nama {
                "nama_server" => k.nama_server = v.into(),
                "pantau" => k.pantau.extend(daftar(v).into_iter().map(PathBuf::from)),
                "lewati" if v.is_empty() => {}
                "lewati" => k.lewati = Some(Regex::new(v).map_err(|e| galat(format!("lewati: {e}")))?),
                "maks_mb" => k.maks_mb = angka()?.clamp(0.1, 100.0),
                "folder_data" => k.folder_data = v.into(),
                "sapuan_menit" => k.sapuan_menit = angka()?.clamp(1.0, 1440.0) as u64,
                "kunci_openrouter" => k.kunci_openrouter = v.into(),
                "url_openrouter" => k.url_openrouter = v.into(),
                "hakim" => k.hakim = daftar(v),
                "ambang" => {
                    k.ambang = angka()?;
                    if !(0.5..=1.0).contains(&k.ambang) {
                        return Err(galat("ambang harus 0.5 sampai 1".into()));
                    }
                }
                "tanpa_simpan_data" => k.tanpa_simpan_data = ya_tidak(v).map_err(galat)?,
                "karantina_otomatis" => k.karantina_otomatis = ya_tidak(v).map_err(galat)?,
                "maks_nilai_per_jam" => k.maks_nilai_per_jam = angka()?.max(1.0) as usize,
                "gowa_url" => k.gowa_url = v.trim_end_matches('/').into(),
                "gowa_user" => k.gowa_user = v.into(),
                "gowa_sandi" => k.gowa_sandi = v.into(),
                "gowa_device" => k.gowa_device = v.into(),
                "gowa_tujuan" => k.gowa_tujuan = daftar(v),
                "email_dari" => k.email_dari = v.into(),
                "email_tujuan" => k.email_tujuan = daftar(v),
                "sendmail" => k.sendmail = v.into(),
                "database" => k.database = daftar(v),
                "mysql_cnf" => k.mysql_cnf = v.into(),
                _ => return Err(galat(format!("kunci tidak dikenal: {nama}"))),
            }
        }
        for (nama, url) in [("url_openrouter", &k.url_openrouter), ("gowa_url", &k.gowa_url)] {
            if !url.is_empty() && !url.starts_with("https://") && !url.starts_with("http://") {
                return Err(format!("{nama} harus diawali https:// atau http://"));
            }
            // Kunci dan sandi tidak boleh lewat internet tanpa enkripsi.
            if http_ke_publik(url) {
                return Err(format!("{nama} memakai http ke alamat publik; pakai https, atau alamat IP jaringan privat"));
            }
        }
        Ok(k)
    }

    pub fn baca(p: &Path) -> Result<Self, String> {
        let teks = std::fs::read_to_string(p).map_err(|e| format!("tidak bisa membaca {}: {e}", p.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(p).map_err(|e| e.to_string())?.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(format!("{0} berisi kunci rahasia tetapi bisa dibaca pengguna lain; jalankan: chmod 600 {0}", p.display()));
            }
        }
        Self::urai(&teks)
    }

    /// Syarat untuk memakai hakim.
    pub fn siap_menilai(&self) -> Result<(), String> {
        if self.kunci_openrouter.is_empty() {
            return Err("kunci_openrouter belum diisi di file konfigurasi".into());
        }
        if self.hakim.is_empty() {
            return Err("hakim belum diisi di file konfigurasi".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urai() {
        let k = Konfig::urai("# c\npantau = /a, /b\npantau=/c\nhakim = x/y , z/w\nkarantina_otomatis = tidak\ngowa_url=http://10.0.0.5:3000/\ngowa_sandi = a=b#c\n").unwrap();
        assert_eq!(k.pantau.len(), 3);
        assert_eq!(k.hakim, ["x/y", "z/w"]);
        assert!(!k.karantina_otomatis);
        assert_eq!((k.gowa_url.as_str(), k.gowa_sandi.as_str()), ("http://10.0.0.5:3000", "a=b#c"));
        assert!(k.siap_menilai().is_err());
        for salah in ["x = 1", "ambang = 0.2", "ambang = a", "karantina_otomatis = mungkin", "pantau", "lewati = (",
                      "gowa_url = http://wa.contoh.test:3000", "gowa_url = http://8.8.8.8", "url_openrouter = ftp://x"] {
            assert!(Konfig::urai(salah).is_err(), "{salah}");
        }
    }

    #[test]
    fn contoh_konfigurasi_sah() {
        let k = Konfig::urai(include_str!("../pemasangan/pentungan.conf")).unwrap();
        assert_eq!(k.hakim, Konfig::default().hakim);
        assert!(k.karantina_otomatis && k.tanpa_simpan_data);
    }

    #[test]
    fn http() {
        for aman in ["https://x.test", "http://127.0.0.1:3000/a", "http://localhost:3000", "http://192.168.1.2", "http://[::1]:3000"] {
            assert!(!http_ke_publik(aman), "{aman}");
        }
        for buruk in ["http://x.test", "http://8.8.8.8:3000", "http://127.0.0.1@x.test/"] {
            assert!(http_ke_publik(buruk), "{buruk}");
        }
    }
}
