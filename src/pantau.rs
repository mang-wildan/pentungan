//! Mode `pantau`: memeriksa file baru atau berubah, meminta penilaian hakim, lalu mengarantina.
//!
//! Dua cara deteksi dipakai bersamaan: kabar seketika dari kernel (inotify) dan sapuan berkala.
//! Sapuan menangkap file yang muncul saat layanan mati atau saat antrean inotify penuh.

use crate::berkas::{baca, hanya_teks, kode_server, kode_teks, periksa_isi, periksa_nama, perlu_dibaca};
use crate::hakim::{self, Penilaian, Putusan};
use crate::kabar::{self, Kabar};
use crate::karantina;
use crate::konfig::Konfig;
use crate::laporan::{teks_path, waktu, Temuan, Tingkat};
use notify::event::{AccessKind, AccessMode, EventKind, ModifyKind};
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

/// File dianggap selesai ditulis bila tenang selama ini...
const TENANG: Duration = Duration::from_millis(1500);
/// ...tetapi tidak ditunggu lebih lama dari ini, supaya tidak bisa diulur dengan terus menulis.
const TUNGGU_MAKS: Duration = Duration::from_secs(10);
const JEDA_ULANG_MENIT: [u64; 5] = [1, 5, 15, 60, 60];
const SEJAM: Duration = Duration::from_secs(3600);
/// File yang terus berubah dinilai paling banyak sekian kali per jam, sesudah itu tiap JEDA_SERING.
const MAKS_PER_FILE: usize = 6;
const MAKS_PER_FILE_MENDESAK: usize = 20;
const JEDA_SERING: Duration = Duration::from_secs(600);
/// Kecurigaan yang sama atas file yang sama tidak dikabarkan lagi selama ini.
const JEDA_KABAR: Duration = Duration::from_secs(6 * 3600);
const MAKS_LOG: u64 = 10_000_000;
const JUMLAH_LOG: usize = 5;
/// Tanda hidup lebih tua dari ini berarti pemantau macet.
const MACET: Duration = Duration::from_secs(15 * 60);

/// (ukuran, mtime, ctime). ctime tidak bisa dipalsukan dengan `touch`.
type Sidik = (u64, i64, i64);

fn sidik(m: &Metadata) -> Sidik {
    let mtime = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos() as i64);
    #[cfg(unix)]
    let ctime = {
        use std::os::unix::fs::MetadataExt;
        m.ctime() * 1_000_000_000 + m.ctime_nsec()
    };
    #[cfg(not(unix))]
    let ctime = 0;
    (m.len(), mtime, ctime)
}

/// Kapan file boleh dinilai lagi: None = sekarang. `lalu` berisi waktu penilaian sejam terakhir.
fn tunda_sampai(lalu: &VecDeque<Instant>, mendesak: bool, kini: Instant) -> Option<Instant> {
    let batas = if mendesak { MAKS_PER_FILE_MENDESAK } else { MAKS_PER_FILE };
    let boleh = *lalu.back()? + JEDA_SERING;
    (lalu.len() >= batas && boleh > kini).then_some(boleh)
}

fn buka_log(folder: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(folder.join("kejadian.log"))
}

/// kejadian.log -> .1 -> .2 ...; yang tertua dibuang.
fn gilir_log(folder: &Path) -> io::Result<()> {
    let nama = |i: usize| folder.join(if i == 0 { "kejadian.log".into() } else { format!("kejadian.log.{i}") });
    for i in (0..JUMLAH_LOG).rev() {
        match fs::rename(nama(i), nama(i + 1)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

struct Isi {
    /// Kosong bila tidak dihitung: hanya kode dan file yang dicurigai yang memerlukannya.
    sha: String,
    /// Berekstensi .php tetapi isinya bukan kode.
    teks: bool,
    /// Lebih besar dari maks_mb, jadi `isi` hanya awalnya.
    terpotong: bool,
    sidik: Sidik,
    isi: Vec<u8>,
    temuan: Vec<Temuan>,
}

struct Perkara {
    coba: usize,
    nanti: Instant,
    mendesak: bool,
}

pub struct Pantau<'a> {
    k: &'a Konfig,
    akar: Vec<PathBuf>,
    /// lokasi -> (sidik, SHA-256 isi bila kode)
    keadaan: HashMap<String, (Sidik, String)>,
    /// keadaan berubah sejak terakhir disimpan
    kotor: bool,
    /// path -> (pertama terlihat, terakhir berubah)
    tunggu: HashMap<PathBuf, (Instant, Instant)>,
    perkara: HashMap<PathBuf, Perkara>,
    bersih: HashSet<String>,
    /// Kapan saja tiap file dinilai dalam sejam terakhir.
    riwayat: HashMap<PathBuf, VecDeque<Instant>>,
    /// lokasi -> kecurigaan terakhir yang sudah dikabarkan
    dikabarkan: HashMap<String, (String, Instant)>,
    kabar: Kabar,
    penilaian: VecDeque<Instant>,
    jeda_hakim: Option<Instant>,
    peringatan: HashMap<&'static str, Instant>,
    log: File,
    detak: Option<Instant>,
    _kunci: File,
}

impl<'a> Pantau<'a> {
    pub fn baru(k: &'a Konfig) -> Result<Self, String> {
        k.siap_menilai()?;
        if k.pantau.is_empty() {
            return Err("pantau belum diisi di file konfigurasi".into());
        }
        karantina::folder_rahasia(&k.folder_data).map_err(|e| format!("{}: {e}", k.folder_data.display()))?;
        let data = k.folder_data.canonicalize().map_err(|e| e.to_string())?;
        let mut akar = vec![];
        for p in &k.pantau {
            let c = p.canonicalize().map_err(|e| format!("folder pantau {}: {e}", p.display()))?;
            if data.starts_with(&c) {
                return Err(format!("folder_data {} berada di dalam folder yang dipantau", k.folder_data.display()));
            }
            akar.push(c);
        }
        let kunci = kunci(&k.folder_data)?.ok_or("pentungan pantau sudah berjalan")?;
        Ok(Pantau {
            k,
            akar,
            keadaan: HashMap::new(),
            kotor: false,
            tunggu: HashMap::new(),
            perkara: HashMap::new(),
            bersih: HashSet::new(),
            riwayat: HashMap::new(),
            dikabarkan: HashMap::new(),
            kabar: Kabar::default(),
            penilaian: VecDeque::new(),
            jeda_hakim: None,
            peringatan: HashMap::new(),
            log: buka_log(&k.folder_data).map_err(|e| format!("kejadian.log: {e}"))?,
            detak: None,
            _kunci: kunci,
        })
    }

    fn catat(&mut self, jenis: &str, lokasi: &str, ket: &str) {
        let baris = format!("{}\t{jenis}\t{lokasi}\t{ket}", waktu(SystemTime::now()));
        let _ = writeln!(self.log, "{baris}");
        let _ = writeln!(io::stdout(), "{baris}");
        if self.log.metadata().is_ok_and(|m| m.len() > MAKS_LOG) && gilir_log(&self.k.folder_data).is_ok() {
            if let Ok(f) = buka_log(&self.k.folder_data) {
                self.log = f;
            }
        }
    }

    /// Tanda hidup untuk `pentungan periksa`.
    fn berdetak(&mut self) {
        if self.detak.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
            self.detak = Some(Instant::now());
            let _ = fs::write(self.k.folder_data.join("detak"), waktu(SystemTime::now()));
        }
    }

    /// Kabarkan kecurigaan, kecuali hal yang sama tentang file ini baru saja dikabarkan.
    fn kabarkan_curiga(&mut self, lokasi: &str, inti: String, teks: String) {
        let sama = self.dikabarkan.get(lokasi).is_some_and(|(i, t)| *i == inti && t.elapsed() < JEDA_KABAR);
        if !sama {
            self.dikabarkan.retain(|_, (_, t)| t.elapsed() < JEDA_KABAR);
            self.dikabarkan.insert(lokasi.to_string(), (inti, Instant::now()));
            self.kabar.tambah(teks);
        }
    }

    /// Peringatan tentang pemantaunya sendiri, paling sering sekali per jam untuk tiap jenis.
    fn peringatkan(&mut self, jenis: &'static str, teks: String) {
        self.catat("PERINGATAN", "-", &teks);
        if self.peringatan.get(jenis).is_none_or(|t| t.elapsed() >= SEJAM) {
            self.peringatan.insert(jenis, Instant::now());
            self.kabar.tambah(format!("PERINGATAN: {teks}"));
        }
    }

    // -------------------------------------------------------------- keadaan
    fn muat(&mut self) -> io::Result<bool> {
        let f = match File::open(self.k.folder_data.join("keadaan.tsv")) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        for l in BufReader::new(f).lines() {
            let l = l?;
            let mut s = l.splitn(4, '\t');
            let mut angka = || s.next().and_then(|x| x.parse::<i64>().ok());
            if let (Some(u), Some(m), Some(c)) = (angka(), angka(), angka()) {
                if let Some(sisa) = s.next() {
                    // Versi 0.2.0 belum mencatat SHA-256.
                    let (sha, p) = sisa.split_once('\t').unwrap_or(("", sisa));
                    self.keadaan.insert(p.to_string(), ((u as u64, m, c), sha.to_string()));
                }
            }
        }
        Ok(true)
    }

    fn selesai(&mut self, lokasi: String, s: Sidik, sha: String) {
        self.keadaan.insert(lokasi, (s, sha));
        self.kotor = true;
    }

    fn simpan(&mut self) -> io::Result<()> {
        let (tujuan, baru) = (self.k.folder_data.join("keadaan.tsv"), self.k.folder_data.join("keadaan.baru"));
        let mut f = BufWriter::new(File::create(&baru)?);
        for (p, ((u, m, c), sha)) in &self.keadaan {
            writeln!(f, "{u}\t{m}\t{c}\t{sha}\t{p}")?;
        }
        f.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        fs::rename(baru, tujuan)?;
        self.kotor = false;
        Ok(())
    }

    // -------------------------------------------------------------- menemukan file
    /// Cocokkan pola `lewati` pada file dan semua folder di atasnya.
    fn dilewati(&self, p: &Path) -> bool {
        let Some(r) = &self.k.lewati else { return false };
        p.ancestors().take_while(|a| self.akar.iter().any(|x| a.starts_with(x))).any(|a| r.is_match(teks_path(a).as_bytes()))
    }

    fn berubah(&self, p: &Path, m: &Metadata) -> bool {
        self.keadaan.get(&teks_path(p)).is_none_or(|(s, _)| *s != sidik(m))
    }

    fn tandai(&mut self, p: PathBuf) {
        let kini = Instant::now();
        self.tunggu.entry(p).and_modify(|t| t.1 = kini).or_insert((kini, kini));
    }

    fn telusuri(&mut self, dari: &Path, mut tiap: impl FnMut(&mut Self, PathBuf, Metadata)) -> bool {
        let mut utuh = true;
        let mut jalan = WalkDir::new(dari).into_iter();
        while let Some(e) = jalan.next() {
            let e = match e {
                Ok(e) => e,
                Err(e) => {
                    // File yang hilang di tengah jalan itu wajar.
                    let hilang = e.io_error().is_some_and(|x| x.kind() == io::ErrorKind::NotFound);
                    if !hilang || e.depth() == 0 {
                        utuh = false;
                        self.catat("TIDAK TERBACA", &e.path().map(teks_path).unwrap_or_default(), &e.to_string());
                    }
                    continue;
                }
            };
            let t = e.file_type();
            if t.is_dir() && self.k.lewati.as_ref().is_some_and(|r| r.is_match(teks_path(e.path()).as_bytes())) {
                jalan.skip_current_dir();
                continue;
            }
            if !t.is_file() {
                continue;
            }
            self.berdetak();
            if let Ok(m) = e.metadata() {
                tiap(self, e.into_path(), m);
            }
        }
        utuh
    }

    /// Bandingkan seluruh folder dengan keadaan terakhir.
    fn sapu(&mut self) {
        let mut ada = HashSet::new();
        let mut utuh = true;
        for a in self.akar.clone() {
            utuh &= self.telusuri(&a, |s, p, m| {
                if !s.dilewati(&p) {
                    ada.insert(teks_path(&p));
                    if s.berubah(&p, &m) && !s.perkara.contains_key(&p) {
                        s.tandai(p);
                    }
                }
            });
        }
        // Folder yang sedang tidak terbaca tidak boleh membuat seluruh isinya dianggap baru lagi.
        if utuh {
            let n = self.keadaan.len();
            self.keadaan.retain(|p, _| ada.contains(p));
            self.kotor |= self.keadaan.len() != n;
        }
    }

    /// Pertama kali dijalankan: catat semua file yang ada sebagai titik awal.
    fn titik_awal(&mut self) -> io::Result<()> {
        for a in self.akar.clone() {
            self.telusuri(&a, |s, p, m| {
                let lokasi = teks_path(&p);
                // Isi kode ikut dicatat, supaya chmod atau touch nanti tidak dikira file baru.
                let mut sha = String::new();
                if kode_server(lokasi.rsplit('/').next().unwrap_or("")) {
                    sha = karantina::sidik_file(&p).unwrap_or_default();
                    if p.symlink_metadata().map_or(true, |baru| sidik(&baru) != sidik(&m)) {
                        sha.clear(); // berubah selagi dibaca
                    }
                }
                s.keadaan.insert(lokasi, (sidik(&m), sha));
            });
        }
        let ket = format!("{} file yang sudah ada dicatat tanpa dinilai; periksa dengan: pentungan semua", self.keadaan.len());
        self.catat("TITIK AWAL", "-", &ket);
        self.simpan()
    }

    fn terima(&mut self, e: notify::Result<notify::Event>) -> bool {
        let e = match e {
            Ok(e) => e,
            Err(e) => {
                self.catat("PERINGATAN", "-", &format!("pemantau: {e}"));
                return true;
            }
        };
        if e.need_rescan() {
            return true;
        }
        let perlu = match e.kind {
            EventKind::Access(AccessKind::Close(AccessMode::Write)) => true,
            EventKind::Access(_) | EventKind::Remove(_) => false,
            _ => true,
        };
        if !perlu {
            return false;
        }
        for p in e.paths {
            if self.dilewati(&p) {
                continue;
            }
            let Ok(m) = p.symlink_metadata() else { continue };
            // Lewat symlink: file yang sama dipantau di lokasi aslinya.
            if !p.parent().is_some_and(|i| i.canonicalize().is_ok_and(|c| c == i)) {
                continue;
            }
            if m.is_file() {
                if self.berubah(&p, &m) {
                    self.tandai(p);
                }
            } else if m.is_dir() && matches!(e.kind, EventKind::Create(_) | EventKind::Modify(ModifyKind::Name(_))) {
                // Folder baru bisa sudah berisi file sebelum sempat dipantau.
                self.telusuri(&p, |s, p, m| {
                    if s.berubah(&p, &m) {
                        s.tandai(p);
                    }
                });
            }
        }
        false
    }

    // -------------------------------------------------------------- memeriksa
    fn baca_file(&self, p: &Path) -> io::Result<Option<Isi>> {
        let m = p.symlink_metadata()?;
        if !m.is_file() {
            return Ok(None);
        }
        let lokasi = teks_path(p);
        let nama = lokasi.rsplit('/').next().unwrap_or("");
        let mut temuan = vec![];
        periksa_nama(nama, &lokasi, &mut temuan);
        if !perlu_dibaca(nama) && temuan.is_empty() {
            return Ok(Some(Isi { sha: String::new(), teks: false, terpotong: false, sidik: sidik(&m), isi: vec![], temuan }));
        }
        let (isi, lebih) = baca(p, (self.k.maks_mb * 1048576.0) as u64)?;
        if hanya_teks(p, nama, &isi, lebih)? {
            return Ok(Some(Isi { sha: String::new(), teks: true, terpotong: false, sidik: sidik(&m), isi: vec![], temuan: vec![] }));
        }
        let akar = self.akar.iter().find(|a| p.starts_with(a)).map_or(0, |a| teks_path(a).len());
        periksa_isi(nama, &lokasi, &lokasi[akar.min(lokasi.len())..], &isi, &mut temuan);
        // Video atau arsip besar yang tidak dicurigai tidak perlu dibaca sampai habis.
        let sha = match kode_server(nama) || !temuan.is_empty() {
            false => String::new(),
            true if lebih => karantina::sidik_file(p)?,
            true => karantina::sidik_isi(&isi),
        };
        Ok(Some(Isi { sha, teks: false, terpotong: lebih, sidik: sidik(&m), isi, temuan }))
    }

    /// Pemeriksaan lokal. File yang perlu penilaian masuk daftar perkara, sisanya selesai di sini.
    fn saring(&mut self, p: PathBuf) {
        let lokasi = teks_path(&p);
        match self.baca_file(&p) {
            Ok(Some(f)) => {
                let nama = lokasi.rsplit('/').next().unwrap_or("");
                let curiga = f.temuan.iter().any(|t| t.tingkat != Tingkat::Rendah);
                let sama = !f.sha.is_empty() && self.keadaan.get(&lokasi).is_some_and(|(_, s)| *s == f.sha);
                if !sama && !f.teks && ((kode_server(nama) && !f.isi.is_empty()) || curiga) {
                    let mendesak = f.temuan.iter().any(|t| t.tingkat == Tingkat::Tinggi);
                    self.perkara.insert(p, Perkara { coba: 0, nanti: Instant::now(), mendesak });
                } else {
                    self.selesai(lokasi, f.sidik, f.sha);
                }
            }
            Ok(None) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => self.peringatkan("baca", format!("tidak bisa membaca {lokasi}: {e}")),
        }
    }

    fn adili(&mut self, p: &Path, coba: usize) {
        let lokasi = teks_path(p);
        let f = match self.baca_file(p) {
            Ok(Some(f)) => f,
            _ => return,
        };
        if f.teks || self.bersih.contains(&f.sha) || karantina::diizinkan(&self.k.folder_data, &f.sha) {
            self.selesai(lokasi, f.sidik, f.sha);
            return;
        }
        let tinggi = f.temuan.iter().any(|t| t.tingkat == Tingkat::Tinggi);
        let mut aturan: Vec<&str> =
            f.temuan.iter().filter(|t| t.tingkat != Tingkat::Rendah).map(|t| t.aturan.as_str()).collect();
        aturan.dedup();
        let aturan = if aturan.is_empty() { "tidak ada".to_string() } else { aturan.join(", ") };
        let nama = lokasi.rsplit('/').next().unwrap_or("");
        let ada_dulu = if self.keadaan.contains_key(&lokasi) {
            "\nFile ini sudah ada sebelumnya lalu berubah. Bila bagian dari aplikasi, pasang lagi versi bersihnya dari cadangan."
        } else {
            ""
        };

        let Some(naskah) = hakim::siapkan(&lokasi, kode_teks(nama), &f.isi, &f.temuan) else {
            // Misalnya program biner: tidak bisa dinilai model teks, jadi langsung diberitahukan.
            self.catat("MENCURIGAKAN", &lokasi, &format!("aturan lokal: {aturan}"));
            let teks = format!("MENCURIGAKAN (tidak dikarantina)\n{lokasi}\nAturan lokal: {aturan}\nIsinya tidak bisa dinilai hakim, periksa manual.");
            self.kabarkan_curiga(&lokasi, aturan, teks);
            self.selesai(lokasi, f.sidik, f.sha);
            return;
        };

        self.penilaian.extend(std::iter::repeat_n(Instant::now(), naskah.bagian.len()));
        self.riwayat.entry(p.to_path_buf()).or_default().push_back(Instant::now());
        let nilai = hakim::sidang(self.k, &naskah);
        if nilai.suara.iter().all(|(_, s)| s.is_err()) {
            self.jeda_hakim = Some(Instant::now() + Duration::from_secs(60));
        }
        if let Some(e) = nilai.galat_pertama() {
            self.peringatkan("hakim", format!("hakim gagal menjawab: {e}"));
        }
        // Yang tidak terlihat hakim tidak boleh disebut bersih.
        let sebagian = naskah.sebagian || (f.terpotong && kode_teks(nama));
        let putusan = match nilai.putuskan(self.k.ambang, tinggi) {
            Putusan::Bersih if sebagian => Putusan::Mencurigakan,
            x => x,
        };
        let ket_sebagian = if sebagian { "\nFile sangat besar, hanya sebagian yang dinilai." } else { "" };
        let ket = format!(
            "{} | aturan lokal: {aturan} | sha256 {}{}",
            nilai.ringkas(),
            f.sha,
            if sebagian { " | hanya sebagian dinilai" } else { "" }
        );
        let rincian = |n: &Penilaian| {
            let jenis = n.jenis().map(|j| format!("\nJenis: {}", j.replace('_', " "))).unwrap_or_default();
            format!("{lokasi}{jenis}\nHakim: {}\nAturan lokal: {aturan}{ket_sebagian}{ada_dulu}", n.ringkas())
        };

        if putusan == Putusan::Terbukti {
            if !self.k.karantina_otomatis {
                self.catat("TERBUKTI", &lokasi, &format!("{ket} | tidak dipindah (karantina_otomatis = tidak)"));
                self.kabar.tambah(format!("TERBUKTI BERBAHAYA, BELUM DIKARANTINA\n{}\nPindahkan: pentungan karantina ambil '{lokasi}'", rincian(&nilai)));
                self.selesai(lokasi, f.sidik, f.sha);
                return;
            }
            match karantina::ambil(&self.k.folder_data, p, &f.sha, &ket) {
                Ok(id) => {
                    self.catat("DIKARANTINA", &lokasi, &format!("{id} | {ket}"));
                    self.kabar.tambah(format!("DIKARANTINA\n{}\nKembalikan bila keliru: pentungan karantina pulihkan {id}", rincian(&nilai)));
                    self.kotor |= self.keadaan.remove(&lokasi).is_some();
                }
                Err(e) => {
                    self.catat("GAGAL KARANTINA", &lokasi, &format!("{e} | {ket}"));
                    if coba == 0 {
                        self.kabar.tambah(format!("TERBUKTI BERBAHAYA, GAGAL DIKARANTINA\n{}\nSebab: {e}\nFile MASIH AKTIF, tangani sekarang.", rincian(&nilai)));
                    }
                    self.ulangi(p, coba, true);
                }
            }
            return;
        }

        if nilai.perlu_ulang(self.k.ambang) && coba < JEDA_ULANG_MENIT.len() {
            self.catat("DITUNDA", &lokasi, &ket);
            if putusan == Putusan::Mencurigakan {
                let teks = format!("MENCURIGAKAN (sebagian hakim belum menjawab, akan dinilai ulang)\n{}", rincian(&nilai));
                self.kabarkan_curiga(&lokasi, aturan.clone(), teks);
            }
            self.ulangi(p, coba, tinggi);
            return;
        }

        self.catat(putusan.teks(), &lokasi, &ket);
        match putusan {
            Putusan::Bersih => {
                self.bersih.insert(f.sha.clone());
            }
            Putusan::Mencurigakan => {
                let teks = format!("MENCURIGAKAN (tidak dikarantina, periksa manual)\n{}", rincian(&nilai));
                self.kabarkan_curiga(&lokasi, aturan.clone(), teks);
            }
            _ => self.kabar.tambah(format!("TIDAK BISA DINILAI setelah {coba} kali mencoba, periksa manual\n{}", rincian(&nilai))),
        }
        self.selesai(lokasi, f.sidik, f.sha);
    }

    fn ulangi(&mut self, p: &Path, coba: usize, mendesak: bool) {
        let menit = JEDA_ULANG_MENIT[coba.min(JEDA_ULANG_MENIT.len() - 1)];
        let nanti = Instant::now() + Duration::from_secs(menit * 60);
        self.perkara.insert(p.to_path_buf(), Perkara { coba: coba + 1, nanti, mendesak });
    }

    /// Satu langkah kerja. Mengembalikan true bila ada yang dikerjakan.
    fn langkah(&mut self, tanpa_tunggu: bool) -> bool {
        let kini = Instant::now();
        let siap: Vec<PathBuf> = self
            .tunggu
            .iter()
            .filter(|(_, (a, b))| tanpa_tunggu || kini - *b >= TENANG || kini - *a >= TUNGGU_MAKS)
            .map(|(p, _)| p.clone())
            .take(200)
            .collect();
        let mut kerja = !siap.is_empty();
        for p in siap {
            self.tunggu.remove(&p);
            self.saring(p);
        }

        while self.penilaian.front().is_some_and(|t| t.elapsed() >= SEJAM) {
            self.penilaian.pop_front();
        }
        if self.riwayat.len() > 1000 {
            self.riwayat.retain(|_, t| t.back().is_some_and(|x| x.elapsed() < SEJAM));
        }
        if self.jeda_hakim.is_some_and(|t| t > kini) {
            return kerja;
        }
        let berikut = self
            .perkara
            .iter()
            .filter(|(_, x)| x.nanti <= kini)
            .min_by_key(|(_, x)| (!x.mendesak, x.nanti))
            .map(|(p, x)| (p.clone(), x.coba, x.mendesak));
        if let Some((p, coba, mendesak)) = berikut {
            if self.penilaian.len() >= self.k.maks_nilai_per_jam {
                let teks = format!("batas {} penilaian per jam tercapai; {} file menunggu", self.k.maks_nilai_per_jam, self.perkara.len());
                if self.peringatan.get("batas").is_none_or(|t| t.elapsed() >= SEJAM) {
                    self.peringatkan("batas", teks);
                }
                return kerja;
            }
            if let Some(t) = self.riwayat.get_mut(&p) {
                t.retain(|x| x.elapsed() < SEJAM);
                if let Some(nanti) = tunda_sampai(t, mendesak, kini) {
                    if let Some(x) = self.perkara.get_mut(&p) {
                        x.nanti = nanti;
                    }
                    self.peringatkan("sering", format!("{} terus berubah; dinilai paling sering tiap 10 menit", teks_path(&p)));
                    return true;
                }
            }
            self.perkara.remove(&p);
            self.adili(&p, coba);
            kerja = true;
        }
        kerja
    }

    fn kabarkan(&mut self, paksa: bool) {
        for g in self.kabar.proses(self.k, paksa) {
            self.catat("PEMBERITAHUAN", "-", &g);
        }
    }

    /// Satu kali sapuan lalu selesai, misalnya untuk cron.
    pub fn sekali(&mut self) -> Result<(), String> {
        let e = |e: io::Error| format!("keadaan.tsv: {e}");
        if !self.muat().map_err(e)? {
            return self.titik_awal().map_err(e);
        }
        self.sapu();
        while self.langkah(true) {}
        if !self.perkara.is_empty() {
            let teks = format!("{} file belum selesai dinilai; dilanjutkan pada pemindaian berikutnya", self.perkara.len());
            self.catat("PERINGATAN", "-", &teks);
        }
        self.simpan().map_err(e)?;
        self.kabarkan(true);
        Ok(())
    }

    pub fn terus(&mut self) -> Result<(), String> {
        let e = |e: io::Error| format!("keadaan.tsv: {e}");
        self.berdetak();
        if fs::remove_file(self.k.folder_data.join(TANDA_MATI)).is_ok() {
            self.kabar.tambah("Pemantau aktif kembali. File yang muncul selama berhenti sedang diperiksa.".into());
        }
        // Pasang pemantau sebelum menyapu, supaya tidak ada celah di antaranya.
        let (tx, rx) = mpsc::channel();
        let mut jeda_sapu = Duration::from_secs(self.k.sapuan_menit * 60);
        // Symlink tidak diikuti: file aslinya sudah dipantau, dan symlink ke / akan menyeret seluruh server.
        let atur = notify::Config::default().with_follow_symlinks(false);
        let mut pemantau = RecommendedWatcher::new(tx, atur).map_err(|e| e.to_string())?;
        for a in self.akar.clone() {
            if let Err(x) = pemantau.watch(&a, RecursiveMode::Recursive) {
                jeda_sapu = Duration::from_secs(60);
                self.peringatkan("inotify", format!("pemantauan seketika gagal untuk {}: {x}. Folder disapu tiap 1 menit. Bila batas inotify habis, naikkan fs.inotify.max_user_watches.", teks_path(&a)));
            }
        }
        if self.muat().map_err(e)? {
            self.sapu();
        } else {
            self.titik_awal().map_err(e)?;
        }
        self.catat("MULAI", "-", &format!("memantau {} folder dengan {} hakim", self.akar.len(), self.k.hakim.len()));

        let (mut sapuan, mut simpanan) = (Instant::now(), Instant::now());
        let mut kerja = false;
        loop {
            self.berdetak();
            let mut sapu = false;
            let tunggu = Duration::from_millis(if kerja { 0 } else { 300 });
            match rx.recv_timeout(tunggu) {
                Ok(x) => {
                    sapu |= self.terima(x);
                    while let Ok(x) = rx.try_recv() {
                        sapu |= self.terima(x);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err("pemantau berhenti".into()),
            }
            if sapu || sapuan.elapsed() >= jeda_sapu {
                self.sapu();
                sapuan = Instant::now();
            }
            kerja = self.langkah(false);
            self.kabarkan(false);
            if self.kotor && simpanan.elapsed() >= Duration::from_secs(60) {
                if let Err(x) = self.simpan() {
                    self.peringatkan("simpan", format!("keadaan.tsv tidak bisa disimpan: {x}"));
                }
                simpanan = Instant::now();
            }
        }
    }
}

/// Ada selama kematian pemantau sudah dikabarkan.
const TANDA_MATI: &str = "mati-dikabarkan";

/// Kunci supaya hanya ada satu pemantau. None bila sedang dipegang pemantau lain.
fn kunci(folder: &Path) -> Result<Option<File>, String> {
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(folder.join("pantau.lock"))
        .map_err(|e| format!("pantau.lock: {e}"))?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(e)) => Err(format!("pantau.lock: {e}")),
    }
}

/// `pentungan periksa`, dijalankan timer: kabarkan bila pemantau mati atau macet. True bila bermasalah.
/// `tunggu`: periksa sekali lagi sesudah sekian detik, supaya layanan yang sedang dimulai ulang tidak disebut mati.
pub fn periksa(k: &Konfig, tunggu: u64) -> Result<bool, String> {
    karantina::folder_rahasia(&k.folder_data).map_err(|e| format!("{}: {e}", k.folder_data.display()))?;
    let umur = |nama: &str| {
        let m = fs::metadata(k.folder_data.join(nama)).and_then(|m| m.modified()).ok()?;
        Some(SystemTime::now().duration_since(m).unwrap_or_default())
    };
    let mut mati = kunci(&k.folder_data)?.is_some();
    if mati && tunggu > 0 {
        std::thread::sleep(Duration::from_secs(tunggu));
        mati = kunci(&k.folder_data)?.is_some();
    }
    let sebab = if mati {
        "Layanan pentungan tidak berjalan."
    } else if umur("detak").is_some_and(|u| u > MACET) {
        "Layanan pentungan berjalan tetapi macet."
    } else {
        println!("Pemantau berjalan normal.");
        return Ok(false);
    };
    println!("{sebab}");
    if umur(TANDA_MATI).is_some_and(|u| u < JEDA_KABAR) {
        return Ok(true);
    }
    let isi = format!("{sebab} File baru TIDAK diperiksa sampai layanan hidup lagi.\nPeriksa: systemctl status pentungan");
    let hasil = kabar::sekarang(k, "PEMANTAU MATI", &isi);
    for (nama, h) in &hasil {
        if let Err(e) = h {
            println!("{nama}: GAGAL: {e}");
        }
    }
    // Bila tidak ada yang sampai, coba lagi pada pemeriksaan berikutnya.
    if hasil.iter().any(|(_, h)| h.is_ok()) {
        fs::write(k.folder_data.join(TANDA_MATI), sebab).map_err(|e| format!("{TANDA_MATI}: {e}"))?;
    }
    Ok(true)
}

/// `pentungan nilai FILE...`: tanya hakim tanpa memindahkan apa pun. True bila ada yang terbukti.
pub fn nilai(k: &Konfig, file: &[String]) -> Result<bool, String> {
    k.siap_menilai()?;
    karantina::folder_rahasia(&k.folder_data).map_err(|e| format!("{}: {e}", k.folder_data.display()))?;
    let mut terbukti = false;
    for x in file {
        let p = Path::new(x);
        let lokasi = teks_path(p);
        let nama = lokasi.rsplit('/').next().unwrap_or("");
        let (isi, lebih) = baca(p, (k.maks_mb * 1048576.0) as u64).map_err(|e| format!("{x}: {e}"))?;
        let mut t = vec![];
        periksa_nama(nama, &lokasi, &mut t);
        periksa_isi(nama, &lokasi, &lokasi, &isi, &mut t);
        println!("\n{lokasi}");
        for y in t.iter().filter(|y| y.tingkat != Tingkat::Rendah) {
            println!("  aturan lokal : {}", y.aturan);
        }
        let Some(naskah) = hakim::siapkan(&lokasi, kode_teks(nama), &isi, &t) else {
            println!("  putusan      : tidak dinilai, tidak ada kode di dalamnya");
            continue;
        };
        let n = hakim::sidang(k, &naskah);
        for (m, s) in &n.suara {
            match s {
                Ok(s) => println!("  {m:<32} {:>4.0}%  {}", s.berbahaya * 100.0, s.jenis),
                Err(e) => println!("  {m:<32} gagal: {e}"),
            }
        }
        let biaya = n.suara.iter().filter_map(|(_, s)| s.as_ref().ok()).map(|s| s.biaya).fold(0.0, |a, b| a + b);
        let putusan = n.putuskan(k.ambang, t.iter().any(|y| y.tingkat == Tingkat::Tinggi));
        if naskah.sebagian || lebih {
            println!("  perhatian    : file sangat besar, hanya sebagian yang dinilai");
        }
        println!("  putusan      : {} (biaya ${biaya:.6})", putusan.teks());
        terbukti |= putusan == Putusan::Terbukti;
    }
    Ok(terbukti)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_yang_terus_berubah_dibatasi() {
        let kini = Instant::now() + SEJAM;
        let lalu = |n: u64| -> VecDeque<Instant> { (0..n).rev().map(|i| kini - Duration::from_secs(i * 10)).collect() };
        assert_eq!(tunda_sampai(&lalu(0), false, kini), None);
        assert_eq!(tunda_sampai(&lalu(5), false, kini), None);
        assert_eq!(tunda_sampai(&lalu(6), false, kini), Some(kini + JEDA_SERING));
        assert_eq!(tunda_sampai(&lalu(6), true, kini), None, "yang dicurigai aturan lokal didahulukan");
        assert_eq!(tunda_sampai(&lalu(20), true, kini), Some(kini + JEDA_SERING));
        // Perubahan berikutnya tidak boleh terus mengulur waktunya.
        assert_eq!(tunda_sampai(&lalu(6), false, kini + JEDA_SERING), None);
    }
}
