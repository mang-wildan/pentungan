//! Karantina: memindahkan file ke folder yang hanya bisa dibuka root. Tidak ada yang dihapus;
//! setiap file bisa dikembalikan dengan `pentungan karantina pulihkan ID`.

use crate::laporan::{cap_waktu, teks_path, waktu};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn sidik_isi(isi: &[u8]) -> String {
    hex(&Sha256::digest(isi))
}

pub fn sidik_file(p: &Path) -> io::Result<String> {
    let (mut f, mut h, mut b) = (File::open(p)?, Sha256::new(), vec![0u8; 1 << 16]);
    loop {
        match f.read(&mut b)? {
            0 => return Ok(hex(&h.finalize())),
            n => h.update(&b[..n]),
        }
    }
}

/// Buat folder yang hanya bisa dibuka pemiliknya.
pub fn folder_rahasia(p: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(p)
}

fn tulis_rahasia(p: &Path, isi: &[u8]) -> io::Result<()> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(p)?;
    f.write_all(isi)?;
    f.sync_all()
}

/// Pindahkan file; bila beda partisi, salin dulu lalu hapus aslinya.
/// Tidak pernah menimpa tujuan yang sudah ada.
fn pindah(dari: &Path, ke: &Path) -> io::Result<()> {
    if ke.symlink_metadata().is_ok() {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "tujuan sudah ada"));
    }
    match fs::rename(dari, ke) {
        Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {}
        hasil => return hasil,
    }
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut tujuan = o.open(ke)?;
    let salin = File::open(dari).and_then(|mut f| io::copy(&mut f, &mut tujuan)).and_then(|_| tujuan.sync_all());
    drop(tujuan);
    if let Err(e) = salin.and_then(|_| fs::remove_file(dari)) {
        let _ = fs::remove_file(ke);
        return Err(e);
    }
    Ok(())
}

#[cfg(unix)]
fn pemilik(m: &Metadata) -> (u32, u32, u32) {
    use std::os::unix::fs::MetadataExt;
    (m.uid(), m.gid(), m.mode() & 0o7777)
}
#[cfg(not(unix))]
fn pemilik(_: &Metadata) -> (u32, u32, u32) {
    (0, 0, 0)
}

/// Folder induk harus asli, bukan symlink yang ditukar penyerang untuk menggiring kita ke file lain.
fn induk_asli(p: &Path) -> Result<(), String> {
    let induk = p.parent().ok_or("path tanpa folder induk")?;
    match induk.canonicalize() {
        Ok(x) if x == induk => Ok(()),
        Ok(_) => Err(format!("{} melewati symlink", teks_path(induk))),
        Err(e) => Err(format!("{}: {e}", teks_path(induk))),
    }
}

/// Karantina satu file. `sidik` adalah SHA-256 isi yang tadi dinilai; bila isi file sudah berubah,
/// file dikembalikan ke tempatnya dan fungsi ini gagal, supaya versi barunya dinilai lagi.
pub fn ambil(data: &Path, p: &Path, sidik: &str, alasan: &str) -> Result<String, String> {
    let g = |e: io::Error| e.to_string();
    induk_asli(p)?;
    let m = p.symlink_metadata().map_err(g)?;
    if !m.is_file() {
        return Err("bukan file biasa".into());
    }
    let akar = data.join("karantina");
    folder_rahasia(&akar).map_err(g)?;
    let dasar = format!("{}-{}", cap_waktu(SystemTime::now()), &sidik[..8]);
    let (id, d) = (0..1000)
        .map(|i| if i == 0 { dasar.clone() } else { format!("{dasar}-{i}") })
        .map(|id| (id.clone(), akar.join(id)))
        .find(|(_, d)| d.symlink_metadata().is_err())
        .ok_or("folder karantina penuh")?;
    folder_rahasia(&d).map_err(g)?;

    let (uid, gid, mode) = pemilik(&m);
    let mtime = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |x| x.as_secs());
    // Nama yang bukan UTF-8 disimpan juga dalam hex, supaya bisa dikembalikan persis.
    let asal = p.to_str().map_or_else(|| teks_path(p), String::from);
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut info = json!({
        "id": id, "asal": asal, "sha256": sidik, "ukuran": m.len(), "uid": uid, "gid": gid, "mode": mode,
        "mtime": mtime, "waktu": waktu(SystemTime::now()), "alasan": alasan,
    });
    #[cfg(unix)]
    if p.to_str().is_none() {
        info["asal_hex"] = json!(hex(std::os::unix::ffi::OsStrExt::as_bytes(p.as_os_str())));
    }
    #[cfg(not(unix))]
    if p.to_str().is_none() {
        return Err("nama file tidak bisa disimpan".into());
    }
    // Catatan ditulis sebelum file dipindah, supaya asalnya tetap diketahui bila server mati di tengah jalan.
    let isi = d.join("isi");
    let hasil = tulis_rahasia(&d.join("info.json"), info.to_string().as_bytes())
        .and_then(|_| pindah(p, &isi))
        .map_err(g)
        .and_then(|_| match sidik_file(&isi) {
            Ok(s) if s == sidik => Ok(()),
            _ => {
                pindah(&isi, p).map_err(|e| format!("isi berubah dan gagal dikembalikan dari {}: {e}", isi.display()))?;
                Err("isi file berubah setelah dinilai".into())
            }
        });
    if let Err(e) = hasil {
        if !isi.exists() {
            let _ = fs::remove_dir_all(&d);
        }
        return Err(e);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&isi, fs::Permissions::from_mode(0o400));
    }
    Ok(id)
}

fn baca_info(d: &Path) -> Result<Value, String> {
    let t = fs::read_to_string(d.join("info.json")).map_err(|e| format!("{}: {e}", d.display()))?;
    serde_json::from_str(&t).map_err(|e| e.to_string())
}

/// (id, waktu, asal, alasan) dari yang terlama.
pub fn daftar(data: &Path) -> Vec<[String; 4]> {
    let mut v: Vec<[String; 4]> = fs::read_dir(data.join("karantina"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().join("isi").exists())
        .filter_map(|e| baca_info(&e.path()).ok())
        .map(|i| ["id", "waktu", "asal", "alasan"].map(|k| i[k].as_str().unwrap_or("?").to_string()))
        .collect();
    v.sort();
    v
}

fn lokasi_asal(i: &Value) -> Option<PathBuf> {
    #[cfg(unix)]
    if let Some(h) = i["asal_hex"].as_str() {
        let b: Option<Vec<u8>> = (0..h.len()).step_by(2).map(|n| u8::from_str_radix(h.get(n..n + 2)?, 16).ok()).collect();
        return Some(<std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(b?).into());
    }
    i["asal"].as_str().map(PathBuf::from)
}

/// Kembalikan ke tempat asal dan ingat sidiknya, supaya tidak dikarantina lagi.
pub fn pulihkan(data: &Path, id: &str) -> Result<String, String> {
    if id.is_empty() || !id.bytes().all(|x| x.is_ascii_alphanumeric() || x == b'-') {
        return Err("ID tidak valid".into());
    }
    let d = data.join("karantina").join(id);
    let i = baca_info(&d)?;
    let asal = lokasi_asal(&i).ok_or("info.json rusak")?;
    let sidik = i["sha256"].as_str().ok_or("info.json rusak")?;
    induk_asli(&asal)?;
    let isi = d.join("isi");
    // Izinkan dulu, baru kembalikan; kalau terbalik, pemantau bisa mengambilnya lagi.
    izinkan(data, sidik).map_err(|e| e.to_string())?;
    pindah(&isi, &asal).map_err(|e| format!("{}: {e}", asal.display()))?;
    let f = OpenOptions::new().write(true).open(&asal);
    if let (Ok(f), Some(t)) = (&f, i["mtime"].as_u64()) {
        let _ = f.set_modified(UNIX_EPOCH + Duration::from_secs(t));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{chown, PermissionsExt};
        let n = |k: &str| i[k].as_u64().map(|x| x as u32);
        // chown dulu, karena chown menghapus bit setuid.
        chown(&asal, n("uid"), n("gid")).map_err(|e| format!("pemilik tidak bisa dikembalikan: {e}"))?;
        fs::set_permissions(&asal, fs::Permissions::from_mode(n("mode").unwrap_or(0o644)))
            .map_err(|e| format!("izin tidak bisa dikembalikan: {e}"))?;
    }
    let _ = fs::remove_dir_all(&d);
    Ok(teks_path(&asal))
}

fn izinkan(data: &Path, sidik: &str) -> io::Result<()> {
    let mut o = OpenOptions::new();
    o.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    writeln!(o.open(data.join("diizinkan.txt"))?, "{sidik}")
}

pub fn diizinkan(data: &Path, sidik: &str) -> bool {
    fs::read_to_string(data.join("diizinkan.txt")).is_ok_and(|t| t.lines().any(|l| l.trim() == sidik))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn siap(nama: &str) -> (PathBuf, PathBuf) {
        let d = std::env::temp_dir().join(format!("pentungan-uji-{}-{nama}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("web")).unwrap();
        fs::create_dir_all(d.join("data")).unwrap();
        let d = d.canonicalize().unwrap();
        (d.join("web"), d.join("data"))
    }

    #[test]
    fn ambil_lalu_pulihkan() {
        let (web, data) = siap("pulang");
        let f = web.join("a.php");
        fs::write(&f, "isi").unwrap();
        let s = sidik_file(&f).unwrap();
        assert_eq!(s, sidik_isi(b"isi"));
        let id = ambil(&data, &f, &s, "uji").unwrap();
        assert!(!f.exists());
        assert_eq!(daftar(&data)[0][0], id);
        assert!(!diizinkan(&data, &s));

        fs::write(&f, "file baru").unwrap();
        assert!(pulihkan(&data, &id).is_err(), "tidak boleh menimpa file yang sudah ada");
        assert_eq!(fs::read_to_string(&f).unwrap(), "file baru");
        fs::remove_file(&f).unwrap();

        pulihkan(&data, &id).unwrap();
        assert_eq!(fs::read_to_string(&f).unwrap(), "isi");
        assert!(daftar(&data).is_empty() && diizinkan(&data, &s));
        for buruk in ["", "..", "../../x", "a/b"] {
            assert!(pulihkan(&data, buruk).is_err());
        }
    }

    #[test]
    fn isi_yang_berubah_dikembalikan() {
        let (web, data) = siap("berubah");
        let f = web.join("a.php");
        fs::write(&f, "versi baru").unwrap();
        assert!(ambil(&data, &f, &sidik_isi(b"versi lama"), "uji").unwrap_err().contains("berubah"));
        assert_eq!(fs::read_to_string(&f).unwrap(), "versi baru");
        assert!(daftar(&data).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_ditolak() {
        let (web, data) = siap("symlink");
        fs::write(data.join("penting"), "x").unwrap();
        std::os::unix::fs::symlink(&data, web.join("jebakan")).unwrap();
        assert!(ambil(&data, &web.join("jebakan/penting"), &sidik_isi(b"x"), "uji").is_err());
        assert!(data.join("penting").exists());
    }
}
