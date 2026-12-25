//! Mode `sistem`: tempat backdoor biasa menetap di server Linux.

use crate::aturan::{re, JADWAL};
use crate::berkas::{baca, lebih_baru_dari};
use crate::laporan::{periksa, teks_path, waktu, Laporan, Temuan, Tingkat, Tingkat::*};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

fn isi_folder(d: PathBuf) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(d).map(|r| r.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    v.sort();
    v
}

/// Folder rumah: /root dan semua isi /home.
fn rumah(r: &Path) -> Vec<PathBuf> {
    let mut v = vec![r.join("root")];
    v.extend(isi_folder(r.join("home")));
    v
}

fn berkas_autostart(r: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = ["crontab", "anacrontab", "rc.local", "rc.d/rc.local", "profile", "bashrc", "bash.bashrc"]
        .iter()
        .map(|x| r.join("etc").join(x))
        .collect();
    for d in isi_folder(r.join("etc")) {
        if d.file_name().is_some_and(|n| n.to_string_lossy().starts_with("cron.")) {
            v.extend(isi_folder(d));
        }
    }
    for d in ["var/spool/cron", "var/spool/cron/crontabs", "etc/init.d", "etc/profile.d"] {
        v.extend(isi_folder(r.join(d)));
    }
    for h in rumah(r) {
        v.extend([".bashrc", ".profile", ".bash_profile"].iter().map(|x| h.join(x)));
    }
    for d in ["etc/systemd/system", "usr/lib/systemd/system", "lib/systemd/system"] {
        v.extend(isi_folder(r.join(d)).into_iter().filter(|p| {
            p.extension().is_some_and(|e| e == "service" || e == "timer")
        }));
    }
    // Di CentOS /lib adalah symlink ke /usr/lib; file yang sama cukup sekali.
    let mut lihat = HashSet::new();
    v.retain(|p| p.is_file() && p.canonicalize().map_or(true, |c| lihat.insert(c)));
    v
}

pub fn pindai(akar: &Path, hari: u64, lap: &mut Laporan) -> io::Result<String> {
    let mut n = 0;
    let mut t = Vec::new();

    for p in berkas_autostart(akar) {
        n += 1;
        let lokasi = teks_path(&p);
        let isi = match baca(&p, 2_000_000) {
            Ok((isi, _)) => isi,
            Err(e) => {
                lap.gagal.push(format!("{lokasi} ({e})"));
                continue;
            }
        };
        periksa(&isi, None, &JADWAL, &lokasi, true, &mut t);
        if let Ok(mt) = p.metadata().and_then(|m| m.modified()) {
            if lebih_baru_dari(mt, hari) {
                t.push(Temuan::baru(Rendah, &format!("autostart-berubah-{hari}-hari"), &lokasi, waktu(mt).as_bytes()));
            }
        }
        if lokasi.contains("/var/spool/cron/") {
            for b in baris_aktif(&isi) {
                t.push(Temuan::baru(Rendah, "isi-crontab-pengguna", &lokasi, b));
            }
        }
    }

    let mut baca_bila_ada = |p: &Path, lap: &mut Laporan| -> Option<Vec<u8>> {
        if !p.is_file() {
            return None;
        }
        n += 1;
        baca(p, 5_000_000).map_err(|e| lap.gagal.push(format!("{} ({e})", teks_path(p)))).ok().map(|x| x.0)
    };

    let p = akar.join("etc/ld.so.preload");
    if let Some(isi) = baca_bila_ada(&p, lap) {
        if isi.iter().any(|x| !x.is_ascii_whitespace()) {
            t.push(Temuan::baru(Tinggi, "ld-so-preload-terisi", &teks_path(&p), &isi));
        }
    }

    let p = akar.join("etc/passwd");
    if let Some(isi) = baca_bila_ada(&p, lap) {
        for b in baris_aktif(&isi) {
            if let Some((tk, aturan)) = nilai_akun(&String::from_utf8_lossy(b)) {
                t.push(Temuan::baru(tk, aturan, &teks_path(&p), b));
            }
        }
    }

    let mut folder_ssh = rumah(akar);
    folder_ssh.push(akar.join("var/www"));
    for h in folder_ssh {
        for p in isi_folder(h.join(".ssh")) {
            if !p.file_name().is_some_and(|x| x.to_string_lossy().starts_with("authorized_keys")) {
                continue;
            }
            let Some(isi) = baca_bila_ada(&p, lap) else { continue };
            let lokasi = teks_path(&p);
            // Akun web server hampir tidak pernah butuh login SSH.
            let tk = if lokasi.contains("/www/") { Tinggi } else { Rendah };
            for b in baris_aktif(&isi) {
                t.push(Temuan::baru(tk, "kunci-ssh-terpasang", &lokasi, ringkas_kunci(&String::from_utf8_lossy(b)).as_bytes()));
            }
        }
    }

    let buka_php = re(r"(?i)<\?php\s");
    for d in ["tmp", "var/tmp", "dev/shm"] {
        let d = akar.join(d);
        if !d.is_dir() {
            continue;
        }
        for e in WalkDir::new(&d).sort_by_file_name() {
            let e = match e {
                Ok(e) => e,
                Err(e) => {
                    lap.gagal.push(e.to_string());
                    continue;
                }
            };
            if !e.file_type().is_file() {
                continue;
            }
            n += 1;
            let lokasi = teks_path(e.path());
            let isi = match baca(e.path(), 4096) {
                Ok((isi, _)) => isi,
                Err(e) => {
                    lap.gagal.push(format!("{lokasi} ({e})"));
                    continue;
                }
            };
            if isi.starts_with(b"\x7fELF") {
                t.push(Temuan::baru(Tinggi, "program-biner-di-temp", &lokasi, b"ELF"));
            } else if isi.starts_with(b"#!") {
                t.push(Temuan::baru(Sedang, "skrip-di-temp", &lokasi, &isi));
            } else if buka_php.is_match(&isi) {
                t.push(Temuan::baru(Sedang, "php-di-temp", &lokasi, &isi));
            }
        }
    }

    for d in isi_folder(akar.join("proc")) {
        let pid = d.file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
        if !pid.bytes().all(|x| x.is_ascii_digit()) {
            continue;
        }
        // Gagal dibaca itu wajar untuk thread kernel dan proses yang sudah berakhir.
        let Ok(exe) = fs::read_link(d.join("exe")) else { continue };
        n += 1;
        let exe = teks_path(&exe);
        if let Some((tk, aturan)) = nilai_proses(&exe) {
            let cmd = fs::read(d.join("cmdline")).unwrap_or_default();
            let cuplikan = [exe.as_bytes(), b" | ", &cmd].concat();
            t.push(Temuan::baru(tk, aturan, &format!("pid {pid}"), &cuplikan));
        }
    }

    lap.tambah(t)?;
    Ok(format!("{n} berkas/proses"))
}

fn baris_aktif(isi: &[u8]) -> impl Iterator<Item = &[u8]> {
    isi.split(|&x| x == b'\n').map(|b| b.trim_ascii()).filter(|b| !b.is_empty() && b[0] != b'#')
}

fn nilai_akun(baris: &str) -> Option<(Tingkat, &'static str)> {
    let p: Vec<&str> = baris.split(':').collect();
    if p.len() < 6 {
        return None;
    }
    if p[2].parse::<u64>() == Ok(0) && p[0] != "root" {
        return Some((Tinggi, "akun-setara-root"));
    }
    const LAYANAN: [&str; 9] = ["www", "www-data", "nginx", "apache", "mysql", "nobody", "daemon", "bin", "mail"];
    let shell = p.get(6).and_then(|s| s.rsplit('/').next()).unwrap_or("");
    (LAYANAN.contains(&p[0]) && ["sh", "bash", "dash", "zsh"].contains(&shell))
        .then_some((Sedang, "akun-layanan-bisa-login"))
}

fn nilai_proses(exe: &str) -> Option<(Tingkat, &'static str)> {
    if ["/tmp/", "/var/tmp/", "/dev/shm/", "/memfd:"].iter().any(|x| exe.starts_with(x)) {
        Some((Tinggi, "proses-dari-temp"))
    } else if exe.ends_with(" (deleted)") {
        Some((Sedang, "proses-file-sudah-dihapus"))
    } else {
        None
    }
}

/// Cukup 16 karakter terakhir kunci publik dan keterangannya, untuk dicocokkan dengan pemiliknya.
fn ringkas_kunci(baris: &str) -> String {
    let kata: Vec<&str> = baris.split_whitespace().collect();
    let jenis = kata.iter().position(|k| ["ssh-", "ecdsa-", "sk-"].iter().any(|a| k.starts_with(a)));
    let Some(kunci) = jenis.and_then(|i| kata.get(i + 1)) else { return baris.chars().take(60).collect() };
    let akhir: String = kunci.chars().skip(kunci.chars().count().saturating_sub(16)).collect();
    format!("...{akhir} {}", kata[jenis.unwrap() + 2..].join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn akun() {
        assert_eq!(nilai_akun("root:x:0:0::/root:/bin/bash"), None);
        assert_eq!(nilai_akun("toor:x:0:0::/root:/bin/bash").unwrap().1, "akun-setara-root");
        assert_eq!(nilai_akun("toor:x:00:0::/root:/sbin/nologin").unwrap().1, "akun-setara-root");
        assert_eq!(nilai_akun("www:x:33:33::/w:/bin/bash").unwrap().1, "akun-layanan-bisa-login");
        assert_eq!(nilai_akun("mysql:x:27:27::/w:/sbin/nologin"), None);
    }

    #[test]
    fn proses() {
        assert_eq!(nilai_proses("/dev/shm/.x/run").unwrap().1, "proses-dari-temp");
        assert_eq!(nilai_proses("/memfd:a (deleted)").unwrap().1, "proses-dari-temp");
        assert_eq!(nilai_proses("/usr/bin/php (deleted)").unwrap().1, "proses-file-sudah-dihapus");
        assert_eq!(nilai_proses("/usr/sbin/nginx"), None);
    }

    #[test]
    fn kunci() {
        assert_eq!(ringkas_kunci("no-pty ssh-ed25519 AAAAC3NzabcdefghijkLMNOP admin x"), "...abcdefghijkLMNOP admin x");
        assert_eq!(ringkas_kunci("rusak"), "rusak");
    }
}
