//! POST JSON memakai program `curl` milik sistem, sehingga TLS dan sertifikatnya ikut diperbarui
//! bersama sistem operasi. Rahasia dikirim lewat stdin, jadi tidak terlihat di daftar proses.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct Permintaan<'a> {
    pub url: &'a str,
    pub kepala: Vec<(&'a str, String)>,
    pub pengguna: Option<(&'a str, &'a str)>,
    pub isi: String,
    pub detik: u32,
}

/// Nilai berkutip untuk file konfigurasi curl. Karakter kontrol ditolak agar tidak bisa menyisipkan opsi.
fn kutip(s: &str) -> Result<String, String> {
    if s.chars().any(char::is_control) {
        return Err("nilai mengandung karakter kontrol".into());
    }
    Ok(format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
}

fn susun(p: &Permintaan, file_isi: &Path) -> Result<String, String> {
    let mut k = format!(
        "silent\nshow-error\nrequest = \"POST\"\nproto = \"=http,https\"\nconnect-timeout = 10\nmax-time = {}\n",
        p.detik
    );
    k += &format!("url = {}\n", kutip(p.url)?);
    k += "header = \"Content-Type: application/json\"\n";
    for (n, v) in &p.kepala {
        k += &format!("header = {}\n", kutip(&format!("{n}: {v}"))?);
    }
    if let Some((u, s)) = p.pengguna {
        k += &format!("user = {}\n", kutip(&format!("{u}:{s}"))?);
    }
    k += &format!("data-binary = {}\n", kutip(&format!("@{}", file_isi.display()))?);
    k += "write-out = \"\\n%{http_code}\"\n";
    Ok(k)
}

struct Sementara(PathBuf);
impl Drop for Sementara {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Mengembalikan (kode HTTP, isi jawaban). Err hanya untuk kegagalan jaringan atau curl.
pub fn post(p: &Permintaan, folder: &Path) -> Result<(u16, String), String> {
    static URUT: AtomicU64 = AtomicU64::new(0);
    let nama = format!("kirim-{}-{}.json", std::process::id(), URUT.fetch_add(1, Ordering::Relaxed));
    let file = Sementara(folder.join(nama));
    let konf = susun(p, &file.0)?;
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(&file.0)
        .and_then(|mut f| f.write_all(p.isi.as_bytes()))
        .map_err(|e| format!("tidak bisa menulis {}: {e}", file.0.display()))?;

    // -q: abaikan .curlrc
    let mut anak = Command::new("curl")
        .args(["-q", "--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("curl tidak bisa dijalankan: {e}"))?;
    anak.stdin.take().unwrap().write_all(konf.as_bytes()).map_err(|e| format!("curl: {e}"))?;
    let o = anak.wait_with_output().map_err(|e| format!("curl: {e}"))?;
    if !o.status.success() {
        return Err(String::from_utf8_lossy(&o.stderr).trim().chars().take(200).collect());
    }
    let teks = String::from_utf8_lossy(&o.stdout);
    let (isi, kode) = teks.rsplit_once('\n').ok_or("jawaban curl kosong")?;
    Ok((kode.trim().parse().map_err(|_| "kode HTTP tidak terbaca")?, isi.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opsi_tidak_bisa_disisipkan() {
        assert_eq!(kutip(r#"a"b\c"#).unwrap(), r#""a\"b\\c""#);
        assert!(kutip("a\noutput = /etc/x").is_err());
    }
}
