//! Mode `db`: memeriksa keluaran mysqldump, baris demi baris, tanpa memuat seluruh dump ke memori.

use crate::aturan::{re, DB, RUTIN, SARING_DB};
use crate::laporan::{cuplik, periksa, Laporan, Temuan, Tingkat::*};
use flate2::read::MultiGzDecoder;
use regex::bytes::Regex;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, IsTerminal};
use std::sync::LazyLock;

/// Batas baris laporan per tabel dan aturan, supaya tabel penuh spam tidak meledakkan laporan.
const MAKS_PER_ATURAN: usize = 200;
const MAKS_RUTIN: usize = 2_000_000;

macro_rules! pola {
    ($nama:ident, $re:expr) => {
        static $nama: LazyLock<Regex> = LazyLock::new(|| re($re));
    };
}
pola!(USE, r"^USE `([^`]+)`");
pola!(CREATE, r"(?i)^(?:/\*!\d+\s*)?CREATE\b");
pola!(CREATE_TABEL, r"(?i)^(?:/\*!\d+\s*)?CREATE\s+(?:TABLE|DATABASE)");
pola!(NAMA_RUTIN, r"(?i)\b(TRIGGER|EVENT|PROCEDURE|FUNCTION)\s+(?:IF NOT EXISTS\s+)?`([^`]+)`");
pola!(INSERT, r"^(?:INSERT|REPLACE)\s[^`]*INTO `([^`]+)`");
pola!(BUKAN_DATA, r"^(?:--|/\*|DROP |LOCK |UNLOCK |CREATE |\) ENGINE|\s*$)");
pola!(ID, r"(?i)VALUES\s*\(([^,]{1,40}),");

struct Rutin {
    nama: String,
    baris: usize,
    isi: Vec<u8>,
    terpotong: bool,
}

impl Rutin {
    fn tutup(self, lap: &mut Laporan) -> io::Result<()> {
        let mut t = vec![Temuan::baru(Rendah, "rutin-tersimpan", &self.nama, &self.isi).di_baris(self.baris)];
        periksa(&self.isi, None, &RUTIN, &self.nama, false, &mut t);
        periksa(&self.isi, None, &DB, &self.nama, false, &mut t);
        if self.terpotong {
            lap.gagal.push(format!("{} (hanya 2 MB pertama diperiksa)", self.nama));
        }
        lap.tambah(t)
    }
}

pub fn buka(sumber: &str) -> io::Result<Box<dyn BufRead>> {
    const UK: usize = 1 << 20;
    if sumber == "-" {
        return Ok(Box::new(BufReader::with_capacity(UK, io::stdin())));
    }
    let f = File::open(sumber)?;
    if sumber.to_ascii_lowercase().ends_with(".gz") {
        return Ok(Box::new(BufReader::with_capacity(UK, MultiGzDecoder::new(BufReader::with_capacity(UK, f)))));
    }
    Ok(Box::new(BufReader::with_capacity(UK, f)))
}

pub fn pindai(mut masuk: Box<dyn BufRead>, lap: &mut Laporan) -> io::Result<String> {
    let layar = io::stderr().is_terminal();
    let teks = |b: &[u8]| String::from_utf8_lossy(b).replace(|c: char| c.is_control(), " ");
    let (mut n, mut selesai) = (0usize, false);
    let (mut db, mut tabel) = (String::new(), "?".to_string());
    let mut rutin: Option<Rutin> = None;
    let mut per: BTreeMap<(String, &'static str), usize> = BTreeMap::new();
    let mut l: Vec<u8> = Vec::new();

    loop {
        l.clear();
        match masuk.read_until(b'\n', &mut l) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                lap.gagal.push(format!("dump gagal dibaca setelah baris {n}: {e}"));
                break;
            }
        }
        n += 1;
        if layar && n % 100_000 == 0 {
            eprint!("\r  {n} baris...");
        }
        if let Some(c) = USE.captures(&l) {
            db = format!("{}.", teks(&c[1]));
            continue;
        }
        if l.starts_with(b"-- Dump completed") {
            selesai = true;
            continue;
        }
        if CREATE.is_match(&l) && !CREATE_TABEL.is_match(&l) {
            if let Some(c) = NAMA_RUTIN.captures(&l) {
                if let Some(r) = rutin.take() {
                    r.tutup(lap)?;
                }
                let nama = format!("{db}{} {}", teks(&c[1]).to_lowercase(), teks(&c[2]));
                rutin = Some(Rutin { nama, baris: n, isi: vec![], terpotong: false });
            }
        }
        if let Some(mut r) = rutin.take() {
            let b = l.trim_ascii_end();
            if b == b"DELIMITER ;" || b.trim_ascii_start() == b";;" {
                r.tutup(lap)?;
                continue;
            }
            if r.isi.len() < MAKS_RUTIN {
                r.isi.extend_from_slice(&l);
            } else {
                r.terpotong = true;
            }
            if b.ends_with(b";;") {
                r.tutup(lap)?;
            } else {
                rutin = Some(r);
            }
            continue;
        }
        if let Some(c) = INSERT.captures(&l) {
            tabel = format!("{db}{}", teks(&c[1]));
        } else if BUKAN_DATA.is_match(&l) {
            continue;
        }
        if !SARING_DB.is_match(&l) {
            continue;
        }

        let isi = lepas_escape(&l);
        let id = ID.captures(&isi).map_or("?".to_string(), |c| teks(&c[1]));
        let lokasi = format!("{tabel} (baris pertama: {id})");
        let mut kena_judol = false;
        let mut t = Vec::new();
        for r in DB.iter() {
            if kena_judol && r.nama == "spam-judi-online" {
                continue;
            }
            let Some(c) = r.cari(&isi) else { continue };
            kena_judol |= r.nama == "tautan-judi-online";
            let k = per.entry((tabel.clone(), r.nama)).or_default();
            *k += 1;
            if *k <= MAKS_PER_ATURAN {
                t.push(
                    Temuan::baru(r.tingkat, r.nama, &lokasi, cuplik(&isi, c.awal, c.akhir))
                        .di_baris(n)
                        .sebanyak(c.jumlah),
                );
            }
        }
        lap.tambah(t)?;
    }
    if let Some(r) = rutin.take() {
        r.tutup(lap)?;
    }
    if layar {
        eprint!("\r{:40}\r", "");
    }
    if n == 0 {
        lap.gagal.push("dump kosong, tidak ada yang diperiksa".into());
    } else if !selesai {
        lap.gagal.push("penanda 'Dump completed' tidak ada; dump mungkin terpotong".into());
    }
    for ((tb, aturan), k) in per.into_iter().filter(|x| x.1 > MAKS_PER_ATURAN) {
        lap.gagal.push(format!("{tb}: aturan {aturan} kena {k} baris, hanya {MAKS_PER_ATURAN} pertama ditulis"));
    }
    Ok(format!("{n} baris dump"))
}

/// Kembalikan \' \" \\ dan '' ke bentuk asli; \n \r \t menjadi spasi.
fn lepas_escape(l: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(l.len());
    let mut i = 0;
    while i < l.len() {
        let berikut = l.get(i + 1).copied();
        match (l[i], berikut) {
            (b'\\', Some(b'n' | b'r' | b't')) => v.push(b' '),
            (b'\\', Some(x @ (b'\'' | b'"' | b'\\'))) => v.push(x),
            (b'\'', Some(b'\'')) => v.push(b'\''),
            (x, _) => {
                v.push(x);
                i += 1;
                continue;
            }
        }
        i += 2;
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape() {
        assert_eq!(lepas_escape(br#"a\'b\"c\\d\ne''f\"#), br#"a'b"c\d e'f\"#);
    }
}
