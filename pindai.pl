#!/usr/bin/env perl
# pindai.pl - pencari malware, webshell, dan backdoor: file web, sistem Linux, dan isi database.
# HANYA MEMBACA. Tidak menghapus, mengubah, atau mengirim apa pun; hanya menulis laporan TSV.
#
#   perl pindai.pl file   /www/wwwroot [--hari 30] [--maks-mb 5] [--lewati REGEX]
#   perl pindai.pl sistem [--akar /] [--hari 30]          (jalankan sebagai root)
#   perl pindai.pl db     dump.sql | dump.sql.gz | -      (- = baca dari pipa mysqldump)
#
# Opsi umum: --laporan FILE.tsv
# Kode keluar: 0 = tidak ada temuan TINGGI, 1 = ada temuan TINGGI, 2 = galat pemakaian.
use strict;
use warnings;
use File::Find;
use File::Basename qw(basename);
use Cwd qw(abs_path);
use Getopt::Long;
use POSIX qw(strftime);

my ($hari, $maks_mb, $lewati, $akar, $laporan) = (30, 5, undef, '/', undef);
GetOptions('hari=i' => \$hari, 'maks-mb=f' => \$maks_mb, 'lewati=s' => \$lewati,
           'akar=s' => \$akar, 'laporan=s' => \$laporan) or pakai();
my $mode = shift(@ARGV) // '';
pakai() unless $mode =~ /^(file|sistem|db)$/;
pakai() if $mode ne 'sistem' && !@ARGV;

$laporan //= "laporan-$mode-" . strftime('%Y%m%d-%H%M%S', localtime) . '.tsv';
umask 077;    # laporan bisa memuat potongan data, jadi hanya pemilik yang boleh membaca
open my $OUT, '>', $laporan or die "Tidak bisa menulis $laporan: $!\n";
print $OUT join("\t", qw(tingkat aturan lokasi baris jumlah cuplikan)), "\n";
my %diabaikan = map { $_ => 1 } grep { defined } (abs_path($0), abs_path($laporan));
my (%hitung, @tinggi, @gagal);

# ---------------------------------------------------------------- aturan
my $IN    = qr/\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b/;
my $EXEC  = qr/(?<![\w>:\$])(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function)\s*\(/i;
my $DEC   = qr/(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode|hex2bin|strrev)\s*\(/i;
my $JUDOL = qr/slot[\s_-]?gacor|slot[\s_-]?online|slot[\s_-]?(?:777|88|dana|pulsa|thailand|qris)|situs[\s_-]?slot|judi[\s_-]?(?:online|bola|slot)|togel|maxwin|sbobet|rtp[\s_-]?(?:live|slot)|pragmatic[\s_-]?play|scatter[\s_-]?hitam|gates[\s_-]of[\s_-]olympus/i;
my $SHELL = qr/FilesMan|WSOsetcookie|\bc99sh|r57shell|\bb374k|IndoXploit|AnonymousFox|Gecko[ _-]?Shell|ALFA_DATA|alfa[ _-]?team|\bphpspy\b|\bweevely|marijuana shell|\bp0wny|mini[ _-]?shell|Tiny File Manager|0byt3m1n1/i;

my @A_KODE = (
    ['TINGGI', 'eksekusi-dari-input',       qr/$EXEC[^;]{0,120}?$IN/s],
    ['TINGGI', 'input-dipakai-jadi-fungsi', qr/\$_(?:GET|POST|REQUEST|COOKIE)\s*(?:\[[^\]\n]{1,60}\]|\{[^\}\n]{1,60}\})\s*\(/],
    ['TINGGI', 'eval-kode-tersandi',        qr/(?<![\w>:\$])(?:eval|assert|create_function)\s*\([^;]{0,80}?$DEC/is],
    ['TINGGI', 'dekode-berlapis',           qr/(?:gzinflate|gzuncompress|gzdecode|str_rot13)\s*\(\s*(?:base64_decode|str_rot13|strrev|gzinflate)\s*\(/i],
    ['TINGGI', 'include-dari-input',        qr/\b(?:include|require)(?:_once)?\s*\(?\s*$IN/i],
    ['TINGGI', 'jalankan-kode-dari-url',    qr/(?<![\w>:\$])(?:(?:include|require)(?:_once)?\s*\(?|(?:eval|assert)\s*\([^;]{0,60}?file_get_contents\s*\()\s*['"]https?:/i],
    ['TINGGI', 'preg-replace-e',            qr/preg_replace\s*\(\s*(['"])([^\w\s\\'"])[^'"\n]{0,200}\2[a-zA-Z]*e[a-zA-Z]*\1/],
    ['TINGGI', 'reverse-shell',             qr{/dev/tcp/|/bin/(?:ba|da)?sh\s+-i\b|\bnc(?:at)?\s+-\w*e\s*/bin}],
    ['TINGGI', 'nama-webshell-dikenal',     $SHELL],
    ['TINGGI', 'jsp-aspx-shell',            qr/getRuntime\(\)\.exec\(\s*request\.getParameter|\beval\s*\(?\s*Request(?:\.Item)?\s*[\[\(]/i],
    ['SEDANG', 'tulis-file-dari-input',     qr/(?:file_put_contents|fwrite|fputs)\s*\([^;]{0,160}?$IN/is],
    ['SEDANG', 'kode-khusus-googlebot',     qr/HTTP_USER_AGENT.{0,200}?(?:googlebot|bingbot)|(?:googlebot|bingbot).{0,200}?(?:file_get_contents|curl_init|readfile)/is],
    ['SEDANG', 'string-hex-panjang',        qr/(?:\\x[0-9a-fA-F]{2}){12,}/],
    ['SEDANG', 'rangkaian-chr',             qr/(?:chr\s*\(\s*\d+\s*\)\s*\.\s*){5,}/i],
    ['SEDANG', 'base64-sangat-panjang',     qr/['"][A-Za-z0-9+\/]{2000,}={0,2}['"]/],
    ['SEDANG', 'spam-judi-online',          $JUDOL],
    ['RENDAH', 'fungsi-perintah-sistem',    qr/(?<![\w>:\$])(?:shell_exec|passthru|proc_open|popen|pcntl_exec)\s*\(/i],
);
my @A_DB = (
    ['TINGGI', 'kode-php-di-database',      qr/<\?php\b|<\?=\s*[\$`\w]/i],
    ['TINGGI', 'eval-kode-tersandi',        qr/\b(?:eval|assert)\s*\([^;]{0,80}?(?:$DEC|\batob\s*\()/is],
    ['TINGGI', 'eksekusi-dari-input',       qr/$EXEC[^;]{0,120}?$IN/s],
    ['TINGGI', 'nama-webshell-dikenal',     $SHELL],
    ['TINGGI', 'payload-base64',            qr/PD9waHA|ZXZhbCg|PHNjcmlwd/],
    ['TINGGI', 'php-dalam-hex',             qr/3C3F706870/i],
    ['TINGGI', 'js-tersamar',               qr/String\.fromCharCode\s*\((?:\s*\d+\s*,){10,}|document\.write\s*\(\s*unescape|\beval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c/i],
    ['TINGGI', 'iframe-tersembunyi',        qr/<iframe\b[^>]{0,300}?(?:(?:width|height)\s*=\s*["']?[01](?:px)?\b(?!%)|display\s*:\s*none|visibility\s*:\s*hidden)/i],
    ['TINGGI', 'tautan-judi-online',        qr/(?:<a\b|https?:)[^<>]{0,200}?>?[^<]{0,100}?(?:$JUDOL)|(?:$JUDOL)[^<]{0,100}?https?:/i],
    ['SEDANG', 'spam-judi-online',          $JUDOL],
    ['SEDANG', 'tautan-disembunyikan',      qr/style\s*=\s*["'][^"'>]{0,200}?(?:display\s*:\s*none|(?:left|top|text-indent)\s*:\s*-\d{3,}px)[^>]{0,200}>.{0,300}?<a\b/is],
    ['SEDANG', 'script-dari-luar',          qr{<script\b[^>]{0,200}?src\s*=\s*["']?(?:https?:)?//[^\s"'>]+}i],
    ['SEDANG', 'xss-event-handler',         qr/<(?:img|svg|body|video|input|details)\b[^>]{0,200}?\bon(?:error|load|focus|toggle|mouseover)\s*=/i],
    ['RENDAH', 'tag-script',                qr/<script\b/i],
);
my @A_RUTIN = (
    ['TINGGI', 'rutin-menulis-file',        qr/\bINTO\s+(?:OUTFILE|DUMPFILE)\b/i],
    ['TINGGI', 'rutin-perintah-sistem',     qr/\bsys_(?:exec|eval)\b|lib_mysqludf/i],
    ['TINGGI', 'rutin-ubah-hak-akses',      qr/\bGRANT\s+[\w\s,]+\s+ON\b|\b(?:CREATE|ALTER)\s+USER\b/i],
    ['SEDANG', 'rutin-baca-file',           qr/\bLOAD_FILE\s*\(/i],
    ['SEDANG', 'rutin-sql-dinamis',         qr/\bPREPARE\s+\w+\s+FROM\b/i],
    ['SEDANG', 'rutin-ubah-akun',           qr/\b(?:INSERT\s+INTO|UPDATE|REPLACE\s+INTO)\s+`?\w*(?:user|admin|akun|pengguna|login|role)\w*/i],
);
my @A_CRON = (
    ['TINGGI', 'unduh-lalu-jalankan',       qr/\b(?:curl|wget|fetch|lwp-download)\b[^\n]{0,300}\|\s*(?:sudo\s+)?(?:ba|da|z)?sh\b|\b(?:curl|wget)\b[^\n]{0,300}(?:;|&&)\s*(?:chmod\s+\S+|(?:ba)?sh)\s/i],
    ['TINGGI', 'base64-ke-shell',           qr/base64\s+(?:-d|--decode|-D)\b[^\n]{0,200}\|/i],
    ['TINGGI', 'reverse-shell',             qr{/dev/tcp/|/bin/(?:ba|da)?sh\s+-i\b|\bnc(?:at)?\s+-\w*e\b}],
    ['TINGGI', 'penambang-kripto',          qr/xmrig|kinsing|kdevtmpfsi|stratum\+tcp|minerd\b|cryptonight/i],
    ['SEDANG', 'jalan-dari-folder-temp',    qr{(?:^|[\s=;&|])(?:/tmp|/var/tmp|/dev/shm)/\S+}m],
    ['SEDANG', 'php-eval-baris-perintah',   qr/\bphp\s+-r\b/],
);

# Kata kunci murah (huruf kecil) yang pasti ada bila aturannya cocok; regex berat hanya jalan kalau ini kena.
my $K_JUDOL = 'slot|judi|togel|maxwin|sbobet|rtp|pragmatic|scatter|gates';
my %SYARAT = (
    'eksekusi-dari-input'       => qr/\$_/,
    'input-dipakai-jadi-fungsi' => qr/\$_/,
    'include-dari-input'        => qr/\$_/,
    'tulis-file-dari-input'     => qr/\$_/,
    'eval-kode-tersandi'        => qr/eval|assert|create_function/,
    'dekode-berlapis'           => qr/gzinflate|gzuncompress|gzdecode|str_rot13/,
    'jalankan-kode-dari-url'    => qr/https?:/,
    'preg-replace-e'            => qr/preg_replace/,
    'reverse-shell'             => qr{/dev/tcp|/bin/|nc},
    'nama-webshell-dikenal'     => qr/filesman|wsosetcookie|c99sh|r57shell|b374k|indoxploit|anonymousfox|gecko|alfa[ _-]?(?:data|team)|phpspy|weevely|marijuana|p0wny|mini[ _-]?shell|tiny file|0byt3m1n1/,
    'jsp-aspx-shell'            => qr/getruntime|request/,
    'kode-khusus-googlebot'     => qr/googlebot|bingbot/,
    'string-hex-panjang'        => qr/\\x[0-9a-f]/,
    'rangkaian-chr'             => qr/chr/,
    'fungsi-perintah-sistem'    => qr/shell_exec|passthru|popen|proc_open|pcntl_exec/,
    'spam-judi-online'          => qr/$K_JUDOL/,
    'tautan-judi-online'        => qr/$K_JUDOL/,
    'kode-php-di-database'      => qr/<\?/,
    'payload-base64'            => qr/pd9waha|zxzhbcg|phnjcmlwd/,
    'php-dalam-hex'             => qr/3c3f706870/,
    'js-tersamar'               => qr/fromcharcode|unescape|eval/,
    'iframe-tersembunyi'        => qr/<iframe/,
    'tautan-disembunyikan'      => qr/style/,
    'script-dari-luar'          => qr/<script/,
    'xss-event-handler'         => qr/onerror|onload|onfocus|ontoggle|onmouseover/,
    'tag-script'                => qr/<script/,
);
my $SYARAT_DB = do { my $s = join '|', map { $SYARAT{ $_->[1] } // die "aturan $_->[1] tanpa syarat" } @A_DB; qr/$s/ };

# ---------------------------------------------------------------- pelaporan
sub pakai { print STDERR <<"X"; exit 2 }
Pakai: perl $0 file FOLDER [--hari 30] [--maks-mb 5] [--lewati REGEX]
       perl $0 sistem [--akar /] [--hari 30]
       perl $0 db DUMP.sql|DUMP.sql.gz|-
Opsi umum: --laporan FILE.tsv
X

sub bersih { my $t = shift // ''; $t =~ s/[^\x20-\x7e]+/ /g; $t =~ s/\s+/ /g; return $t }

sub lapor {
    my ($tk, $aturan, $lok, $baris, $jml, $cuplik) = @_;
    $lok = bersih($lok);
    print $OUT join("\t", $tk, $aturan, $lok, $baris, $jml, substr(bersih($cuplik), 0, 180)), "\n";
    $hitung{$tk}++;
    push @tinggi, "[$aturan] $lok" . ($baris ne '-' ? ":$baris" : '') if $tk eq 'TINGGI';
}

sub cuplik {
    my ($teks, $awal, $akhir) = @_;
    my $m = $awal > 20 ? $awal - 20 : 0;
    my $p = $akhir - $m + 60;
    return substr($$teks, $m, $p > 180 ? 180 : $p);
}

# Cari semua aturan. Jika teks asli bersih, coba versi yang komentar dan sambungan string-nya dibuang.
sub periksa {
    my ($asli, $normal, $aturan, $lok, $catat_baris) = @_;
    $normal = undef if defined $normal && $$normal eq $$asli;
    my @kecil = (lc $$asli, defined $normal ? lc $$normal : '');
    for my $r (@$aturan) {
        my ($tk, $nama, $re) = @$r;
        for my $i (0, 1) {
            my $t = $i ? $normal : $asli;
            next if !defined $t || ($SYARAT{$nama} && $kecil[$i] !~ $SYARAT{$nama});
            my ($n, $a, $b) = (0);
            while ($$t =~ /$re/g) {
                ($a, $b) = ($-[0], $+[0]) unless $n++;
                last if $n >= 1000 || $+[0] == $-[0];
            }
            next unless $n;
            my $baris = $catat_baris ? 1 + (substr($$t, 0, $a) =~ tr/\n//) : '-';
            lapor($tk, $nama, $lok, $baris, $n, cuplik($t, $a, $b));
            last;
        }
    }
}

sub normalkan {
    my $t = shift;
    $t =~ s{/\*(.*?)\*/}{my $k = $1; "\n" x ($k =~ tr/\n//)}gse;
    1 while $t =~ s/(['"])\s*\.\s*\1//g;
    return $t;
}

sub baca {
    my ($f, $maks) = @_;
    open my $h, '<:raw', $f or do { push @gagal, "$f ($!)"; return };
    local $/;
    my $isi;
    if ($maks) { read $h, $isi, $maks } else { $isi = <$h> }
    close $h;
    return $isi // '';
}

# ---------------------------------------------------------------- mode file
sub mode_file {
    my $EXT_PHP  = qr/\.(?:php\d?|phtml|phar|pht|phps|inc|module)$/i;
    my $EXT_LAIN = qr/\.(?:js|mjs|html?|jsp|jspx|asp|aspx|ashx|cgi|pl|py|sh)$/i;
    my $CONF     = qr/^(?:\.htaccess|\.user\.ini|php\.ini|web\.config)$/i;
    my $WAJAR    = qr/\.(?:md|rst|stub|tpl|twig|dist|example|sample|po|pot|map|sql|log|xml|json|neon|lock|ya?ml)$/i;
    my $UNGGAH   = qr{/(?:uploads?|images?|img|foto|gambar|files?|media|berkas|dokumen|lampiran|avatars?|tmp)/}i;
    my $maks     = $maks_mb * 1024 * 1024;
    my $n        = 0;
    find({ no_chdir => 1, follow => 0, wanted => sub {
        my $f = $File::Find::name;
        if (defined $lewati && $f =~ /$lewati/) { $File::Find::prune = 1; return }
        my @s = lstat $f or do { push @gagal, "$f ($!)"; return };
        if (-d _) { push @gagal, "$f (folder tidak bisa dibaca)" unless -r $f && -x $f; return }
        return unless -f _;
        return if $diabaikan{ abs_path($f) // '' };
        $n++;
        print STDERR "\r  $n file..." if $n % 500 == 0 && -t STDERR;
        my ($nama, $uk, $mt) = (basename($f), $s[7], $s[9]);
        my $php = $nama =~ $EXT_PHP;

        if ($php && $mt > time - $hari * 86400) {
            lapor('RENDAH', "php-berubah-$hari-hari", $f, '-', 1, strftime('%Y-%m-%d %H:%M', localtime $mt));
        }
        lapor('SEDANG', 'ekstensi-ganda', $f, '-', 1, $nama)
            if $nama =~ /\.(?:php\d?|phtml|phar)\.(?:jpe?g|png|gif|ico|pdf|txt|bak|old|suspected)$/i;
        lapor('SEDANG', 'php-tersembunyi', $f, '-', 1, $nama)
            if $php && $nama =~ /^\./ && $nama !~ /^\.(?:php[-_]cs(?:[-_]fixer)?(?:\.dist)?|phpstorm\.meta)\.php$/;

        if ($php || $nama =~ $EXT_LAIN) {
            if ($uk > $maks) { push @gagal, "$f (dilewati, lebih dari $maks_mb MB)"; return }
            my $isi = baca($f) // return;
            my $rel = substr($f, length $ARGV[0]);
            lapor('SEDANG', 'php-di-folder-unggahan', $f, '-', 1, substr($isi, 0, 120))
                if $php && $rel =~ $UNGGAH && $rel !~ m{/(?:vendor|node_modules)/} && $isi =~ /<\?(?:php|=)/i;
            my $nor = normalkan($isi);
            periksa(\$isi, \$nor, \@A_KODE, $f, 1);
            # nama fungsi berbahaya yang baru terlihat setelah potongan string disambung
            if ($php) {
                my $re = qr/['"](?:eval|assert|system|shell_exec|passthru|base64_decode|gzinflate|create_function)['"]/i;
                lapor('TINGGI', 'nama-fungsi-disamarkan', $f, 1 + (substr($nor, 0, $-[0]) =~ tr/\n//), 1, $&)
                    if $isi !~ $re && $nor =~ $re;
            }
        }
        elsif ($nama =~ $CONF) {
            my $isi = baca($f, 1_000_000) // return;
            periksa(\$isi, undef, [
                ['TINGGI', 'php-lewat-ekstensi-lain', qr/^\s*(?:AddType|AddHandler)\s[^\n]*php[^\n]*\.(?:jpe?g|png|gif|ico|txt|pdf|css|html?)\b/im],
                ['SEDANG', 'handler-php-dipaksa',     qr/^\s*SetHandler\s[^\n]*php[^\n]*/im],
                ['SEDANG', 'auto-prepend-append',     qr/^[^#;\n]*\bauto_(?:prepend|append)_file\b[^\n]+/im],
                ['SEDANG', 'alihkan-berdasar-bot',    qr/HTTP_(?:USER_AGENT|REFERER)[^\n]*(?:google|bing|yahoo)/i],
                ['SEDANG', 'spam-judi-online',        $JUDOL],
            ], $f, 1);
        }
        elsif ($nama !~ $WAJAR && $uk) {
            # gambar, txt, atau tanpa ekstensi yang ternyata berisi PHP
            my $isi = baca($f, $maks) // return;
            push @gagal, "$f (hanya $maks_mb MB pertama diperiksa)" if $uk > $maks;
            if ($isi =~ /<\?php\s/i) {
                my $a = $-[0];
                lapor($nama =~ /\.(?:jpe?g|png|gif|ico|webp|svg|bmp|css|pdf|woff2?)$/i ? 'TINGGI' : 'SEDANG',
                    'php-dalam-file-bukan-php', $f, '-', 1, substr($isi, $a, 150));
                my $nor = normalkan($isi);
                periksa(\$isi, \$nor, \@A_KODE, $f, 1);
            }
        }
    } }, $ARGV[0]);
    print STDERR "\r" if -t STDERR;
    return "$n file";
}

# ---------------------------------------------------------------- mode sistem
sub mode_sistem {
    (my $r = $akar) =~ s{/+$}{};
    print STDERR "PERINGATAN: bukan root, banyak bagian tidak akan terbaca.\n" if $> != 0;
    my $n = 0;
    my $batas = time - $hari * 86400;
    my @jadwal = grep { -f } (glob("$r/etc/crontab"), glob("$r/etc/cron.*/*"), glob("$r/var/spool/cron/*"),
        glob("$r/var/spool/cron/crontabs/*"), glob("$r/etc/anacrontab"), glob("$r/etc/rc.local"),
        glob("$r/etc/rc.d/rc.local"), glob("$r/etc/init.d/*"), glob("$r/etc/profile"), glob("$r/etc/profile.d/*"),
        glob("$r/etc/bash.bashrc"), glob("$r/etc/bashrc"), glob("$r/root/.{bashrc,profile,bash_profile}"),
        glob("$r/home/*/.{bashrc,profile,bash_profile}"),
        glob("$r/etc/systemd/system/*.{service,timer}"), glob("$r/{usr/lib,lib}/systemd/system/*.{service,timer}"));
    for my $f (@jadwal) {
        $n++;
        my $isi = baca($f, 2_000_000) // next;
        periksa(\$isi, undef, \@A_CRON, $f, 1);
        my $mt = (stat $f)[9];
        lapor('RENDAH', "autostart-berubah-$hari-hari", $f, '-', 1, strftime('%Y-%m-%d %H:%M', localtime $mt)) if $mt > $batas;
        if ($f =~ m{/var/spool/cron/}) {
            lapor('RENDAH', 'isi-crontab-pengguna', $f, '-', 1, $_) for grep { /^\s*[^#\s]/ } split /\n/, $isi;
        }
    }
    for my $f (grep { -f } "$r/etc/ld.so.preload") {
        $n++;
        my $isi = baca($f) // next;
        lapor('TINGGI', 'ld-so-preload-terisi', $f, '-', 1, $isi) if $isi =~ /\S/;
    }
    if (-f "$r/etc/passwd") {
        $n++;
        for (split /\n/, baca("$r/etc/passwd") // '') {
            my @p = split /:/;
            next unless @p >= 6;
            lapor('TINGGI', 'akun-setara-root', "$r/etc/passwd", '-', 1, $_) if $p[2] =~ /^0+$/ && $p[0] ne 'root';
            lapor('SEDANG', 'akun-layanan-bisa-login', "$r/etc/passwd", '-', 1, $_)
                if $p[0] =~ /^(?:www|www-data|nginx|apache|mysql|nobody|daemon|bin|mail)$/ && ($p[6] // '') =~ /(?:ba|da|z)?sh$/;
        }
    }
    for my $f (grep { -f } glob("$r/root/.ssh/authorized_keys*"), glob("$r/home/*/.ssh/authorized_keys*"),
               glob("$r/var/www/.ssh/authorized_keys*"), glob("$r/home/www/.ssh/authorized_keys*")) {
        $n++;
        for (grep { /^\s*[^#\s]/ } split /\n/, baca($f) // '') {
            my ($kunci, $ket) = /(\S{12})(?:\s+(.*))?$/;
            my ($akhir) = /(?:ssh-\S+|ecdsa-\S+|sk-\S+)\s+\S*?(\S{1,16})(?:\s+.*)?$/;
            lapor($f =~ m{/(?:www|var/www)/} ? 'TINGGI' : 'RENDAH', 'kunci-ssh-terpasang', $f, '-', 1,
                '...' . ($akhir // $kunci // '?') . ' ' . (/\s(\S+)\s*$/ ? $1 : ''));
        }
    }
    for my $d (grep { -d } map { "$r$_" } '/tmp', '/var/tmp', '/dev/shm') {
        find({ no_chdir => 1, follow => 0, wanted => sub {
            return unless lstat($_) && -f _;
            $n++;
            my $isi = baca($_, 4096) // return;
            my $jenis = $isi =~ /^\x7fELF/ ? 'program-biner-di-temp' : $isi =~ /^#!/ ? 'skrip-di-temp'
                      : $isi =~ /<\?php\s/i ? 'php-di-temp' : return;
            lapor($jenis =~ /biner/ ? 'TINGGI' : 'SEDANG', $jenis, $_, '-', 1, $jenis =~ /biner/ ? 'ELF' : $isi);
        } }, $d);
    }
    for my $e (glob("$r/proc/[0-9]*/exe")) {
        my $t = readlink $e // next;
        $n++;
        my ($pid) = $e =~ m{/(\d+)/exe$};
        my $cmd = do { local $SIG{__WARN__} = sub { }; my $h; open($h, '<', "$r/proc/$pid/cmdline") ? <$h> // '' : '' };
        $cmd =~ tr/\0/ /;
        if ($t =~ m{^(?:/tmp|/var/tmp|/dev/shm)/|^/memfd:}) { lapor('TINGGI', 'proses-dari-temp', "pid $pid", '-', 1, "$t | $cmd") }
        elsif ($t =~ / \(deleted\)$/) { lapor('SEDANG', 'proses-file-sudah-dihapus', "pid $pid", '-', 1, "$t | $cmd") }
    }
    return "$n berkas/proses";
}

# ---------------------------------------------------------------- mode db
sub mode_db {
    my $src = $ARGV[0];
    my $h;
    if    ($src eq '-')       { $h = \*STDIN }
    elsif ($src =~ /\.gz$/i)  { open $h, '-|', 'gzip', '-dc', '--', $src or die "gzip: $!\n" }
    else                      { open $h, '<', $src or die "Tidak bisa membuka $src: $!\n" }
    binmode $h;
    my ($n, $db, $tabel, $rutin, $isi_rutin, $brs_rutin, $selesai) = (0, '', '?', undef, '', 0, 0);
    my %per;    # maksimal 200 baris laporan per tabel+aturan supaya laporan tidak meledak
    my $tutup = sub {
        return unless defined $rutin;
        lapor('RENDAH', 'rutin-tersimpan', $rutin, $brs_rutin, 1, $isi_rutin);
        periksa(\$isi_rutin, undef, [@A_RUTIN, @A_DB], $rutin, 0);
        ($rutin, $isi_rutin) = (undef, '');
    };
    while (my $l = <$h>) {
        $n++;
        print STDERR "\r  $n baris..." if $n % 20000 == 0 && -t STDERR;
        if ($l =~ /^USE `([^`]+)`/) { $db = "$1."; next }
        if ($l =~ /^-- Dump completed/) { $selesai = 1; next }
        if ($l =~ m{^(?:/\*!\d+\s*)?CREATE\b(?!\s+(?:TABLE|DATABASE))[^`'"]*(?:DEFINER\s*=\s*\S+)?.*?\b(TRIGGER|EVENT|PROCEDURE|FUNCTION)\s+(?:IF NOT EXISTS\s+)?`([^`]+)`}i) {
            $tutup->();
            ($rutin, $brs_rutin) = ($db . lc($1) . " $2", $n);
        }
        if (defined $rutin) {
            if ($l =~ /^DELIMITER ;\s*$/ || $l =~ /^\s*;;\s*$/) { $tutup->() }
            else { $isi_rutin .= $l if length $isi_rutin < 2_000_000; $tutup->() if $l =~ /;;\s*$/ }
            next;
        }
        if ($l =~ /^(?:INSERT|REPLACE)\s[^`]*INTO `([^`]+)`/) { $tabel = $db . $1 }
        elsif ($l =~ /^(?:--|\/\*|DROP |LOCK |UNLOCK |CREATE |\) ENGINE|\s*$)/) { next }
        my $kecil = lc $l;
        next unless $kecil =~ $SYARAT_DB;
        $l =~ s/\\([nrt'"\\])/$1 eq 'n' || $1 eq 'r' || $1 eq 't' ? ' ' : $1/ge;
        $l =~ s/''/'/g;
        my $kena_judol = 0;
        for my $r (@A_DB) {
            my ($tk, $nama, $re) = @$r;
            next if $kecil !~ $SYARAT{$nama};
            next if $nama eq 'spam-judi-online' && $kena_judol;
            my ($jml, $a, $b) = (0);
            while ($l =~ /$re/g) { ($a, $b) = ($-[0], $+[0]) unless $jml++; last if $jml >= 1000 }
            next unless $jml;
            $kena_judol = 1 if $nama eq 'tautan-judi-online';
            my $k = "$tabel\0$nama";
            $per{$k}[0] = $tk;
            next if ++$per{$k}[1] > 200;
            my ($id) = $l =~ /VALUES\s*\(([^,]{1,40}),/i;
            lapor($tk, $nama, "$tabel (baris pertama: " . ($id // '?') . ')', $n, $jml, cuplik(\$l, $a, $b));
        }
    }
    $tutup->();
    print STDERR "\r" if -t STDERR;
    if ($src ne '-') { close $h or push @gagal, "$src (gagal dibaca sampai akhir)" }
    push @gagal, "dump kosong, tidak ada yang diperiksa" unless $n;
    push @gagal, "penanda 'Dump completed' tidak ada; dump mungkin terpotong" if $n && !$selesai;
    for (sort keys %per) {
        my ($t, $a) = split /\0/;
        push @gagal, "$t: aturan $a kena $per{$_}[1] baris, hanya 200 pertama ditulis" if $per{$_}[1] > 200;
    }
    return "$n baris dump";
}

# ---------------------------------------------------------------- jalankan
if ($mode eq 'file') {
    die "Folder tidak ditemukan: $ARGV[0]\n" unless -d $ARGV[0];
    $ARGV[0] =~ s{(?<=.)/+$}{};
}
my $mulai = time;
my $cakupan = $mode eq 'file' ? mode_file() : $mode eq 'sistem' ? mode_sistem() : mode_db();
close $OUT or die "Gagal menulis laporan: $!\n";

printf "\nSelesai: %s diperiksa dalam %d detik.\n", $cakupan, time - $mulai;
printf "Temuan : TINGGI %d | SEDANG %d | RENDAH %d\n", map { $hitung{$_} // 0 } qw(TINGGI SEDANG RENDAH);
if (@tinggi) {
    my %lihat; my @u = grep { !$lihat{$_}++ } @tinggi;
    print "\nTINGGI (periksa dulu, bisa saja salah deteksi):\n";
    print "  $_\n" for @u[0 .. ($#u > 39 ? 39 : $#u)];
    printf "  ... dan %d lagi di laporan\n", @u - 40 if @u > 40;
}
if (@gagal) {
    printf "\nTIDAK TERPERIKSA PENUH (%d):\n", scalar @gagal;
    print '  ', bersih($_), "\n" for @gagal[0 .. ($#gagal > 19 ? 19 : $#gagal)];
    printf "  ... dan %d lagi\n", @gagal - 20 if @gagal > 20;
}
print "\nLaporan lengkap: $laporan\n";
exit(@tinggi ? 1 : 0);
