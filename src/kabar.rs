//! Pemberitahuan lewat WhatsApp (GOWA) dan email (sendmail).
//! Kejadian dikumpulkan paling lama satu menit menjadi satu pesan, supaya serangan yang menanam
//! ratusan file tidak menghasilkan ratusan pesan.

use crate::karantina::sidik_isi;
use crate::kirim::{post, Permintaan};
use crate::konfig::Konfig;
use crate::laporan::waktu;
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

const JEDA: Duration = Duration::from_secs(60);
const MAKS_PER_PESAN: usize = 10;
const MAKS_COBA: u32 = 10;

#[derive(Clone, Debug, PartialEq)]
enum Kanal {
    WhatsApp(String),
    Email,
}

struct Kiriman {
    kanal: Kanal,
    judul: String,
    isi: String,
    coba: u32,
    nanti: Instant,
}

#[derive(Default)]
pub struct Kabar {
    baru: Vec<String>,
    terakhir: Option<Instant>,
    antre: Vec<Kiriman>,
}

/// 0812... menjadi 62812...@s.whatsapp.net. Yang sudah memuat @ (misalnya grup @g.us) dipakai apa adanya.
fn nomor_wa(s: &str) -> String {
    if s.contains('@') {
        return s.to_string();
    }
    let d: String = s.chars().filter(char::is_ascii_digit).collect();
    let d = d.strip_prefix('0').map_or(d.clone(), |x| format!("62{x}"));
    format!("{d}@s.whatsapp.net")
}

fn kirim_wa(k: &Konfig, tujuan: &str, x: &Kiriman) -> Result<(), String> {
    let phone = nomor_wa(tujuan);
    // Kunci yang sama untuk pesan yang sama: percobaan ulang tidak mengirim dua kali.
    let kunci = sidik_isi(format!("{phone}\n{}", x.isi).as_bytes());
    let mut kepala = vec![("Idempotency-Key", kunci)];
    if !k.gowa_device.is_empty() {
        kepala.push(("X-Device-Id", k.gowa_device.clone()));
    }
    let p = Permintaan {
        url: &format!("{}/send/message", k.gowa_url),
        kepala,
        pengguna: (!k.gowa_user.is_empty()).then_some((k.gowa_user.as_str(), k.gowa_sandi.as_str())),
        isi: json!({ "phone": phone, "message": format!("*{}*\n\n{}", x.judul, x.isi) }).to_string(),
        detik: 20,
    };
    let (kode, teks) = post(&p, &k.folder_data)?;
    let v: Value = serde_json::from_str(&teks).unwrap_or(Value::Null);
    if kode == 200 && v["code"] == "SUCCESS" {
        return Ok(());
    }
    let pesan = v["message"].as_str().unwrap_or("jawaban tidak dikenal");
    Err(format!("HTTP {kode}: {}", pesan.chars().filter(|c| !c.is_control()).take(160).collect::<String>()))
}

fn surat(k: &Konfig, judul: &str, isi: &str) -> String {
    let satu = |s: &str| s.chars().filter(|c| c.is_ascii() && !c.is_ascii_control()).collect::<String>();
    let mut h = String::new();
    if !k.email_dari.is_empty() {
        h += &format!("From: {}\n", satu(&k.email_dari));
    }
    h += &format!("To: {}\nSubject: {}\n", satu(&k.email_tujuan.join(", ")), satu(judul));
    h + "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nAuto-Submitted: auto-generated\n\n" + isi + "\n"
}

fn kirim_email(k: &Konfig, x: &Kiriman) -> Result<(), String> {
    let mut anak = Command::new(&k.sendmail)
        .args(["-t", "-i"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {e}", k.sendmail))?;
    let tulis = anak.stdin.take().unwrap().write_all(surat(k, &x.judul, &x.isi).as_bytes());
    let o = anak.wait_with_output().map_err(|e| e.to_string())?;
    if !o.status.success() {
        return Err(format!("sendmail gagal: {}", String::from_utf8_lossy(&o.stderr).trim().chars().take(160).collect::<String>()));
    }
    tulis.map_err(|e| e.to_string())
}

fn kanal(k: &Konfig) -> Vec<Kanal> {
    let mut v = vec![];
    if !k.gowa_url.is_empty() {
        v.extend(k.gowa_tujuan.iter().cloned().map(Kanal::WhatsApp));
    }
    if !k.email_tujuan.is_empty() {
        v.push(Kanal::Email);
    }
    v
}

impl Kabar {
    pub fn tambah(&mut self, teks: String) {
        self.baru.push(teks);
    }

    /// Dipanggil berkala. Mengembalikan catatan kegagalan untuk ditulis ke log.
    pub fn proses(&mut self, k: &Konfig, paksa: bool) -> Vec<String> {
        let sekarang = Instant::now();
        if !self.baru.is_empty() && (paksa || self.terakhir.is_none_or(|t| sekarang - t >= JEDA)) {
            let n = self.baru.len();
            let judul = format!("Pentungan: {n} kejadian di {}", k.nama_server);
            let mut isi = self.baru.iter().take(MAKS_PER_PESAN).cloned().collect::<Vec<_>>().join("\n\n");
            if n > MAKS_PER_PESAN {
                isi += &format!("\n\n... dan {} kejadian lagi. Lihat kejadian.log di server.", n - MAKS_PER_PESAN);
            }
            isi += &format!("\n\n{}", waktu(SystemTime::now()));
            for kanal in kanal(k) {
                self.antre.push(Kiriman { kanal, judul: judul.clone(), isi: isi.clone(), coba: 0, nanti: sekarang });
            }
            self.baru.clear();
            self.terakhir = Some(sekarang);
        }
        let mut gagal = vec![];
        self.antre.retain_mut(|x| {
            if x.nanti > sekarang {
                return true;
            }
            let (nama, hasil) = match &x.kanal {
                Kanal::WhatsApp(t) => ("WhatsApp", kirim_wa(k, t, x)),
                Kanal::Email => ("email", kirim_email(k, x)),
            };
            let Err(e) = hasil else { return false };
            x.coba += 1;
            x.nanti = Instant::now() + JEDA * x.coba;
            let habis = x.coba >= MAKS_COBA;
            gagal.push(format!("{nama} gagal ({}/{MAKS_COBA}{}): {e}", x.coba, if habis { ", berhenti mencoba" } else { "" }));
            !habis
        });
        gagal
    }
}

/// Kirim satu pesan ke tiap kanal sekarang juga dan laporkan hasilnya.
pub fn sekarang(k: &Konfig, judul: &str, isi: &str) -> Vec<(String, Result<(), String>)> {
    kanal(k)
        .into_iter()
        .map(|kanal| {
            let x = Kiriman {
                kanal: kanal.clone(),
                judul: format!("Pentungan: {judul} di {}", k.nama_server),
                isi: format!("{isi}\n\n{}", waktu(SystemTime::now())),
                coba: 0,
                nanti: Instant::now(),
            };
            match &kanal {
                Kanal::WhatsApp(t) => (format!("WhatsApp {}", nomor_wa(t)), kirim_wa(k, t, &x)),
                Kanal::Email => (format!("email {}", k.email_tujuan.join(", ")), kirim_email(k, &x)),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nomor() {
        assert_eq!(nomor_wa("0812-3456-789"), "628123456789@s.whatsapp.net");
        assert_eq!(nomor_wa("+62 8123456789"), "628123456789@s.whatsapp.net");
        assert_eq!(nomor_wa("1203@g.us"), "1203@g.us");
    }

    #[test]
    fn kepala_surat_tidak_bisa_disisipi() {
        let k = Konfig { email_tujuan: vec!["a@x.test".into()], ..Default::default() };
        let s = surat(&k, "Judul\nBcc: jahat@x.test", "isi");
        let (kepala, isi) = s.split_once("\n\n").unwrap();
        assert!(kepala.lines().all(|l| !l.starts_with("Bcc")), "{kepala}");
        assert_eq!(isi, "isi\n");
    }
}
