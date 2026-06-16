#!/usr/bin/env python3
"""
DNS Security Audit Tool
=======================
Alat audit keamanan DNS untuk memeriksa konfigurasi domain sendiri.
Gunakan hanya pada domain yang Anda miliki atau memiliki izin eksplisit untuk diaudit.

Dependensi:
    pip install dnspython requests
"""

import sys
import socket
import datetime
import ipaddress
from dataclasses import dataclass, field
from typing import Optional

try:
    import dns.resolver
    import dns.zone
    import dns.query
    import dns.rdatatype
    import dns.dnssec
    import dns.name
    import dns.flags
    import dns.message
    import dns.exception
except ImportError:
    print("[ERROR] Pustaka 'dnspython' tidak ditemukan.")
    print("Instal dengan: pip install dnspython")
    sys.exit(1)


# =============================================================================
# STRUKTUR DATA
# =============================================================================

@dataclass
class Finding:
    """Merepresentasikan satu temuan audit keamanan DNS."""
    category: str          # Kategori pemeriksaan (mis. AXFR, DNSSEC, SPF)
    title: str             # Judul singkat temuan
    risk_level: str        # CRITICAL / HIGH / MEDIUM / LOW / INFO
    description: str       # Penjelasan temuan
    mitigation: str        # Rekomendasi mitigasi
    details: str = ""      # Data teknis tambahan (opsional)


@dataclass
class AuditReport:
    """Laporan lengkap hasil audit DNS."""
    domain: str
    timestamp: str
    nameservers: list = field(default_factory=list)
    findings: list = field(default_factory=list)

    def add_finding(self, finding: Finding):
        self.findings.append(finding)

    def findings_by_risk(self):
        """Mengelompokkan temuan berdasarkan tingkat risiko."""
        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        return sorted(self.findings, key=lambda f: order.index(f.risk_level)
                      if f.risk_level in order else 99)


# =============================================================================
# KONSTANTA WARNA TERMINAL
# =============================================================================

class Color:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    RED    = "\033[91m"
    ORANGE = "\033[93m"
    YELLOW = "\033[33m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    BLUE   = "\033[94m"
    GRAY   = "\033[90m"

RISK_COLOR = {
    "CRITICAL": Color.RED,
    "HIGH":     Color.ORANGE,
    "MEDIUM":   Color.YELLOW,
    "LOW":      Color.GREEN,
    "INFO":     Color.CYAN,
}


# =============================================================================
# FUNGSI UTILITI
# =============================================================================

def resolve_records(domain: str, record_type: str) -> list:
    """
    Melakukan query DNS untuk jenis rekaman tertentu.
    Mengembalikan list string hasil, atau list kosong jika gagal.
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 10
    try:
        answers = resolver.resolve(domain, record_type)
        return [str(r) for r in answers]
    except (dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            dns.resolver.LifetimeTimeout):
        return []
    except Exception:
        return []


def get_nameservers(domain: str) -> list:
    """Mendapatkan daftar nameserver otoritatif untuk domain."""
    return resolve_records(domain, "NS")


def get_nameserver_ips(ns_name: str) -> list:
    """Mendapatkan daftar IP dari sebuah nameserver."""
    try:
        infos = socket.getaddrinfo(ns_name.rstrip("."), None)
        return list({info[4][0] for info in infos})
    except socket.gaierror:
        return []


# =============================================================================
# MODUL PEMERIKSAAN
# =============================================================================

def check_zone_transfer(domain: str, report: AuditReport):
    """
    [AXFR] Memeriksa apakah zone transfer terbuka secara publik.

    Zone transfer (AXFR) adalah mekanisme sinkronisasi antar nameserver.
    Jika terbuka ke publik, penyerang dapat mengunduh seluruh isi zona DNS,
    mengungkap subdomain internal, IP server, dan topologi jaringan.

    Cara kerja pemeriksaan:
    - Coba kirim permintaan AXFR ke setiap nameserver.
    - Jika berhasil, berarti zone transfer terbuka.
    """
    print("  [*] Memeriksa zone transfer (AXFR)...")
    ns_list = get_nameservers(domain)
    axfr_open = []

    for ns in ns_list:
        ns_clean = ns.rstrip(".")
        ips = get_nameserver_ips(ns_clean)
        for ip in ips:
            try:
                z = dns.zone.from_xfr(
                    dns.query.xfr(ip, domain, timeout=5, lifetime=10)
                )
                if z:
                    axfr_open.append(f"{ns_clean} ({ip})")
            except (dns.exception.FormError,
                    dns.query.TransferError,
                    ConnectionRefusedError,
                    OSError,
                    EOFError):
                # Transfer ditolak — ini perilaku yang diharapkan
                pass
            except Exception:
                pass

    if axfr_open:
        report.add_finding(Finding(
            category="Zone Transfer (AXFR)",
            title="Zone Transfer Terbuka ke Publik",
            risk_level="HIGH",
            description=(
                "Satu atau lebih nameserver mengizinkan zone transfer AXFR "
                "dari alamat IP sembarang. Ini memungkinkan siapa pun mengunduh "
                "seluruh rekaman DNS zona Anda, termasuk subdomain tersembunyi."
            ),
            mitigation=(
                "Batasi zone transfer hanya ke IP nameserver sekunder yang sah "
                "menggunakan opsi 'allow-transfer' di BIND, atau fitur setara "
                "di panel DNS Anda. Contoh BIND: "
                "allow-transfer { <IP_NS_SEKUNDER>; };"
            ),
            details=f"Nameserver yang rentan: {', '.join(axfr_open)}",
        ))
    else:
        report.add_finding(Finding(
            category="Zone Transfer (AXFR)",
            title="Zone Transfer Diblokir",
            risk_level="INFO",
            description="Semua nameserver menolak permintaan zone transfer dari publik.",
            mitigation="Tidak diperlukan tindakan.",
        ))


def check_dnssec(domain: str, report: AuditReport):
    """
    [DNSSEC] Memeriksa apakah DNSSEC dikonfigurasi dengan benar.

    DNSSEC (DNS Security Extensions) menambahkan tanda tangan kriptografi
    pada rekaman DNS sehingga klien dapat memverifikasi keasliannya.
    Tanpa DNSSEC, DNS rentan terhadap serangan cache poisoning.

    Pemeriksaan meliputi:
    - Keberadaan rekaman DNSKEY (kunci publik zona)
    - Keberadaan rekaman RRSIG (tanda tangan rekaman)
    - Keberadaan rekaman DS di zona induk
    - Status bit AD (Authenticated Data) dari resolver validasi
    """
    print("  [*] Memeriksa DNSSEC...")

    has_dnskey = bool(resolve_records(domain, "DNSKEY"))
    has_rrsig  = bool(resolve_records(domain, "RRSIG"))
    has_ds     = bool(resolve_records(domain, "DS"))

    # Periksa bit AD menggunakan Google Public DNS yang mendukung DNSSEC
    ad_bit_set = False
    try:
        request = dns.message.make_query(domain, dns.rdatatype.A,
                                         want_dnssec=True)
        request.flags |= dns.flags.AD
        response = dns.query.udp(request, "8.8.8.8", timeout=5)
        ad_bit_set = bool(response.flags & dns.flags.AD)
    except Exception:
        pass

    if not has_dnskey and not has_rrsig:
        report.add_finding(Finding(
            category="DNSSEC",
            title="DNSSEC Tidak Diaktifkan",
            risk_level="MEDIUM",
            description=(
                "Domain tidak memiliki rekaman DNSKEY maupun RRSIG. "
                "DNSSEC belum dikonfigurasi, sehingga rekaman DNS tidak "
                "dapat diverifikasi keasliannya oleh resolver."
            ),
            mitigation=(
                "Aktifkan DNSSEC melalui panel kontrol registrar atau DNS Anda. "
                "Langkah umum: (1) Generate pasangan kunci ZSK dan KSK, "
                "(2) Tanda tangani zona dengan kunci tersebut, "
                "(3) Publikasikan rekaman DS ke zona induk (.com, .id, dll.)."
            ),
        ))
    elif has_dnskey and has_rrsig and not has_ds:
        report.add_finding(Finding(
            category="DNSSEC",
            title="DNSSEC Tidak Lengkap — Rekaman DS Hilang",
            risk_level="HIGH",
            description=(
                "Zona memiliki DNSKEY dan RRSIG, tetapi rekaman DS tidak "
                "ditemukan di zona induk. Rantai kepercayaan DNSSEC terputus, "
                "sehingga validasi DNSSEC akan gagal bagi resolver yang mendukungnya."
            ),
            mitigation=(
                "Daftarkan rekaman DS ke registrar domain Anda. "
                "Rekaman DS berisi hash dari KSK (Key Signing Key) dan harus "
                "diterbitkan oleh zona induk agar rantai kepercayaan terbentuk."
            ),
        ))
    elif has_dnskey and has_rrsig and has_ds and ad_bit_set:
        report.add_finding(Finding(
            category="DNSSEC",
            title="DNSSEC Dikonfigurasi dengan Benar",
            risk_level="INFO",
            description=(
                "DNSKEY, RRSIG, dan DS ditemukan. Resolver validasi "
                "mengonfirmasi bit AD (Authenticated Data) aktif."
            ),
            mitigation="Tidak diperlukan tindakan. Pantau tanggal kedaluwarsa kunci secara berkala.",
        ))
    elif has_dnskey and has_rrsig and has_ds and not ad_bit_set:
        report.add_finding(Finding(
            category="DNSSEC",
            title="DNSSEC Ada Tetapi Validasi Tidak Terkonfirmasi",
            risk_level="LOW",
            description=(
                "Rekaman DNSSEC ditemukan, namun resolver validasi tidak "
                "menetapkan bit AD. Kemungkinan ada masalah dengan tanda tangan "
                "atau kunci yang kedaluwarsa."
            ),
            mitigation=(
                "Periksa tanggal kedaluwarsa rekaman RRSIG. Pastikan jam sistem "
                "nameserver Anda sinkron (NTP). Gunakan alat seperti "
                "https://dnssec-analyzer.verisignlabs.com/ untuk diagnosis detail."
            ),
        ))


def check_spf(domain: str, report: AuditReport):
    """
    [SPF] Memeriksa konfigurasi Sender Policy Framework.

    SPF mendefinisikan server mana yang berhak mengirim email atas nama domain.
    Konfigurasi SPF yang lemah atau tidak ada membuka peluang email spoofing.

    Yang diperiksa:
    - Keberadaan rekaman SPF (via TXT)
    - Penggunaan mekanisme '+all' (izinkan semua — sangat berbahaya)
    - Penggunaan mekanisme '?all' (netral — tidak efektif)
    - Penggunaan '~all' (softfail — direkomendasikan atau '-all' (hardfail)
    - Duplikasi rekaman SPF
    """
    print("  [*] Memeriksa rekaman SPF...")
    txt_records = resolve_records(domain, "TXT")
    spf_records = [r for r in txt_records if "v=spf1" in r.lower()]

    if not spf_records:
        report.add_finding(Finding(
            category="Email Security (SPF)",
            title="Rekaman SPF Tidak Ditemukan",
            risk_level="HIGH",
            description=(
                "Tidak ada rekaman SPF untuk domain ini. Penyerang dapat "
                "mengirim email palsu yang seolah-olah berasal dari domain Anda "
                "dan berpotensi lolos filter spam."
            ),
            mitigation=(
                "Tambahkan rekaman TXT dengan nilai SPF. Contoh minimal: "
                "'v=spf1 mx -all'  (izinkan server MX domain, blokir semua lainnya). "
                "Sesuaikan dengan layanan email yang Anda gunakan (mis. Google Workspace, "
                "Microsoft 365) dan gunakan '-all' sebagai mekanisme default."
            ),
        ))
        return

    if len(spf_records) > 1:
        report.add_finding(Finding(
            category="Email Security (SPF)",
            title="Duplikasi Rekaman SPF Ditemukan",
            risk_level="MEDIUM",
            description=(
                f"Ditemukan {len(spf_records)} rekaman SPF. RFC 7208 menyatakan "
                "hanya boleh ada satu rekaman SPF per domain. "
                "Beberapa mail server akan menggagalkan validasi SPF jika ada duplikat."
            ),
            mitigation=(
                "Gabungkan semua mekanisme SPF ke dalam satu rekaman TXT tunggal. "
                f"Rekaman yang ditemukan: {spf_records}"
            ),
        ))

    for spf in spf_records:
        spf_lower = spf.lower()
        if "+all" in spf_lower:
            report.add_finding(Finding(
                category="Email Security (SPF)",
                title="SPF Menggunakan '+all' (Izinkan Semua)",
                risk_level="CRITICAL",
                description=(
                    "Rekaman SPF menggunakan '+all', yang berarti SEMUA server "
                    "di internet diizinkan mengirim email atas nama domain Anda. "
                    "Ini praktis membuat SPF tidak berguna."
                ),
                mitigation=(
                    "Ganti '+all' dengan '-all' (hardfail, direkomendasikan) atau "
                    "'~all' (softfail). Pastikan semua server email sah sudah "
                    "terdaftar sebelum mengaktifkan '-all'."
                ),
                details=f"Rekaman: {spf}",
            ))
        elif "?all" in spf_lower:
            report.add_finding(Finding(
                category="Email Security (SPF)",
                title="SPF Menggunakan '?all' (Netral)",
                risk_level="MEDIUM",
                description=(
                    "'?all' berarti SPF tidak memberikan keputusan apa pun "
                    "untuk server yang tidak terdaftar. Ini mengurangi efektivitas "
                    "SPF dalam mencegah spoofing."
                ),
                mitigation="Ganti '?all' dengan '-all' atau minimal '~all'.",
                details=f"Rekaman: {spf}",
            ))
        elif "~all" in spf_lower:
            report.add_finding(Finding(
                category="Email Security (SPF)",
                title="SPF Menggunakan '~all' (Softfail)",
                risk_level="LOW",
                description=(
                    "'~all' menandai email dari server tidak sah sebagai 'softfail'. "
                    "Email masih mungkin diterima tergantung kebijakan penerima."
                ),
                mitigation=(
                    "Pertimbangkan untuk beralih ke '-all' (hardfail) setelah "
                    "memastikan semua server email sah sudah terdaftar di SPF."
                ),
                details=f"Rekaman: {spf}",
            ))
        elif "-all" in spf_lower:
            report.add_finding(Finding(
                category="Email Security (SPF)",
                title="SPF Dikonfigurasi dengan Benar ('-all')",
                risk_level="INFO",
                description="Rekaman SPF menggunakan '-all' (hardfail). Konfigurasi optimal.",
                mitigation="Tidak diperlukan tindakan. Tinjau daftar mekanisme secara berkala.",
                details=f"Rekaman: {spf}",
            ))


def check_dmarc(domain: str, report: AuditReport):
    """
    [DMARC] Memeriksa konfigurasi Domain-based Message Authentication,
    Reporting & Conformance.

    DMARC menentukan kebijakan apa yang diterapkan saat email gagal
    validasi SPF/DKIM, dan ke mana laporan dikirim.

    Yang diperiksa:
    - Keberadaan rekaman DMARC di _dmarc.<domain>
    - Nilai kebijakan (p=none, quarantine, reject)
    - Keberadaan tag rua/ruf untuk pelaporan
    """
    print("  [*] Memeriksa rekaman DMARC...")
    dmarc_domain = f"_dmarc.{domain}"
    records = resolve_records(dmarc_domain, "TXT")
    dmarc_records = [r for r in records if "v=dmarc1" in r.lower()]

    if not dmarc_records:
        report.add_finding(Finding(
            category="Email Security (DMARC)",
            title="Rekaman DMARC Tidak Ditemukan",
            risk_level="HIGH",
            description=(
                "Tidak ada rekaman DMARC. Tanpa DMARC, tidak ada kebijakan "
                "terpadu untuk menangani email yang gagal otentikasi SPF/DKIM, "
                "dan Anda tidak mendapatkan visibilitas penggunaan domain untuk email."
            ),
            mitigation=(
                "Tambahkan rekaman TXT pada _dmarc.<domain> Anda. "
                "Mulai dengan kebijakan 'none' untuk pemantauan: "
                "'v=DMARC1; p=none; rua=mailto:dmarc-reports@<domain>;' "
                "Setelah menganalisis laporan, tingkatkan ke 'quarantine' lalu 'reject'."
            ),
        ))
        return

    dmarc = dmarc_records[0]
    dmarc_lower = dmarc.lower()

    if "p=none" in dmarc_lower:
        has_rua = "rua=" in dmarc_lower
        report.add_finding(Finding(
            category="Email Security (DMARC)",
            title="Kebijakan DMARC 'none' — Hanya Mode Monitor",
            risk_level="MEDIUM",
            description=(
                "DMARC dikonfigurasi dengan p=none, yang berarti tidak ada "
                "tindakan yang diambil terhadap email yang gagal — hanya "
                "pelaporan (jika rua/ruf dikonfigurasi). Email palsu tetap "
                "dapat terkirim ke penerima."
            ),
            mitigation=(
                "Gunakan p=none sebagai tahap awal monitoring, analisis laporan "
                "rua selama 2-4 minggu, lalu tingkatkan ke p=quarantine kemudian p=reject. "
                + ("Tag rua ditemukan — laporan akan dikirim." if has_rua
                   else "PERHATIAN: Tag rua tidak ditemukan — Anda tidak akan menerima laporan!")
            ),
            details=f"Rekaman: {dmarc}",
        ))
    elif "p=quarantine" in dmarc_lower:
        report.add_finding(Finding(
            category="Email Security (DMARC)",
            title="Kebijakan DMARC 'quarantine'",
            risk_level="LOW",
            description=(
                "DMARC menggunakan p=quarantine. Email yang gagal validasi "
                "akan dikirim ke folder spam/karantina penerima."
            ),
            mitigation=(
                "Pertimbangkan peningkatan ke p=reject setelah memverifikasi "
                "semua aliran email sah Anda lulus validasi SPF/DKIM."
            ),
            details=f"Rekaman: {dmarc}",
        ))
    elif "p=reject" in dmarc_lower:
        report.add_finding(Finding(
            category="Email Security (DMARC)",
            title="Kebijakan DMARC 'reject' — Optimal",
            risk_level="INFO",
            description=(
                "DMARC dikonfigurasi dengan p=reject. Email yang gagal "
                "validasi akan ditolak sepenuhnya. Ini adalah perlindungan "
                "tertinggi terhadap spoofing email."
            ),
            mitigation="Tidak diperlukan tindakan. Pantau laporan rua secara berkala.",
            details=f"Rekaman: {dmarc}",
        ))


def check_dkim(domain: str, report: AuditReport):
    """
    [DKIM] Memeriksa keberadaan rekaman DKIM untuk selector umum.

    DKIM (DomainKeys Identified Mail) menambahkan tanda tangan digital
    pada header email. Pemeriksaan ini mencari rekaman DKIM di selector
    yang umum digunakan oleh penyedia email populer.

    Catatan: Selector DKIM bersifat kustom per organisasi.
    Tidak ditemukannya selector umum TIDAK berarti DKIM tidak dikonfigurasi.
    """
    print("  [*] Memeriksa rekaman DKIM (selector umum)...")

    # Selector DKIM umum dari penyedia email populer
    common_selectors = [
        "default", "google", "selector1", "selector2",
        "k1", "mail", "dkim", "s1", "s2", "smtp",
        "mimecast", "proofpoint", "sendgrid",
    ]

    found_selectors = []
    for selector in common_selectors:
        dkim_domain = f"{selector}._domainkey.{domain}"
        records = resolve_records(dkim_domain, "TXT")
        if records:
            for r in records:
                if "v=dkim1" in r.lower() or "p=" in r.lower():
                    found_selectors.append(f"{selector} → {r[:80]}...")
                    break

    if found_selectors:
        report.add_finding(Finding(
            category="Email Security (DKIM)",
            title=f"Rekaman DKIM Ditemukan ({len(found_selectors)} selector)",
            risk_level="INFO",
            description="Rekaman DKIM ditemukan untuk satu atau lebih selector umum.",
            mitigation="Pastikan kunci DKIM dirotasi secara berkala (direkomendasikan setiap 6-12 bulan).",
            details="\n".join(found_selectors),
        ))
    else:
        report.add_finding(Finding(
            category="Email Security (DKIM)",
            title="Rekaman DKIM Tidak Ditemukan (Selector Umum)",
            risk_level="MEDIUM",
            description=(
                "Tidak ada rekaman DKIM ditemukan untuk selector umum yang diuji. "
                "DKIM mungkin dikonfigurasi dengan selector kustom (tidak terdeteksi), "
                "atau memang belum dikonfigurasi."
            ),
            mitigation=(
                "Aktifkan DKIM di layanan email Anda dan publikasikan rekaman TXT "
                "di <selector>._domainkey.<domain>. Jika menggunakan selector kustom, "
                "verifikasi secara manual melalui panel DNS Anda."
            ),
        ))


def check_mx_records(domain: str, report: AuditReport):
    """
    [MX] Memeriksa konfigurasi rekaman MX (Mail Exchanger).

    Rekaman MX menentukan server yang menerima email untuk domain.
    Masalah umum: MX mengarah ke domain yang tidak ada (dangling record)
    atau tidak memiliki rekaman A/AAAA.
    """
    print("  [*] Memeriksa rekaman MX...")
    mx_records = resolve_records(domain, "MX")

    if not mx_records:
        report.add_finding(Finding(
            category="Mail Exchanger (MX)",
            title="Rekaman MX Tidak Ditemukan",
            risk_level="INFO",
            description=(
                "Tidak ada rekaman MX. Domain ini mungkin memang tidak "
                "digunakan untuk menerima email. Jika domain digunakan untuk email, "
                "ini adalah masalah konfigurasi."
            ),
            mitigation=(
                "Jika domain digunakan untuk email, tambahkan rekaman MX "
                "yang mengarah ke server email Anda. Jika tidak, tambahkan "
                "rekaman SPF dengan 'v=spf1 -all' untuk mencegah penyalahgunaan."
            ),
        ))
        return

    dangling = []
    for mx in mx_records:
        # Format: "priority hostname"
        parts = mx.split()
        if len(parts) >= 2:
            mx_host = parts[-1].rstrip(".")
            a_records  = resolve_records(mx_host, "A")
            aaaa_records = resolve_records(mx_host, "AAAA")
            if not a_records and not aaaa_records:
                dangling.append(mx_host)

    if dangling:
        report.add_finding(Finding(
            category="Mail Exchanger (MX)",
            title="MX Mengarah ke Host Tanpa Alamat IP",
            risk_level="HIGH",
            description=(
                "Satu atau lebih rekaman MX mengarah ke hostname yang tidak "
                "memiliki rekaman A atau AAAA. Email yang dikirim ke domain ini "
                "akan gagal diantarkan, dan host yang 'kosong' berpotensi diambil alih."
            ),
            mitigation=(
                "Hapus atau perbaiki rekaman MX yang mengarah ke host tidak valid. "
                "Pastikan setiap hostname MX memiliki rekaman A/AAAA yang valid."
            ),
            details=f"Host tidak valid: {', '.join(dangling)}",
        ))
    else:
        report.add_finding(Finding(
            category="Mail Exchanger (MX)",
            title="Rekaman MX Valid",
            risk_level="INFO",
            description=f"Ditemukan {len(mx_records)} rekaman MX, semua mengarah ke host yang valid.",
            mitigation="Tidak diperlukan tindakan.",
            details="\n".join(mx_records),
        ))


def check_subdomain_takeover_signals(domain: str, report: AuditReport):
    """
    [Subdomain Takeover] Memeriksa sinyal subdomain umum yang mengarah
    ke layanan pihak ketiga yang mungkin sudah tidak aktif.

    Subdomain takeover terjadi ketika rekaman CNAME mengarah ke layanan
    eksternal yang tidak lagi diklaim, sehingga pihak lain bisa
    mendaftarkan layanan tersebut dan "mengambil alih" subdomain.

    Catatan keamanan:
    - Script ini HANYA memeriksa rekaman DNS, tidak melakukan HTTP request
      atau verifikasi kepemilikan layanan eksternal.
    - Ini adalah pemeriksaan sinyal awal, bukan konfirmasi takeover.
    """
    print("  [*] Memeriksa sinyal subdomain takeover...")

    # Subdomain umum yang sering dikonfigurasi ke layanan pihak ketiga
    common_subdomains = [
        "www", "mail", "blog", "shop", "store", "dev", "staging",
        "api", "app", "help", "support", "docs", "status",
        "cdn", "media", "assets", "static", "images",
    ]

    # Pola CNAME yang menunjukkan layanan pihak ketiga umum
    # (daftar ini untuk indikasi saja — bukan eksploitasi)
    third_party_patterns = [
        "github.io", "githubapp.com",
        "herokudns.com", "herokuapp.com",
        "amazonaws.com", "s3.amazonaws.com",
        "cloudfront.net",
        "azurewebsites.net", "azure.com",
        "shopify.com", "myshopify.com",
        "tumblr.com", "wordpress.com",
        "unbounce.com", "hubspot.com",
        "netlify.app", "netlify.com",
        "vercel.app",
        "surge.sh",
        "readme.io",
        "zendesk.com",
        "freshdesk.com",
    ]

    risky_cnames = []

    for sub in common_subdomains:
        fqdn = f"{sub}.{domain}"
        cname_records = resolve_records(fqdn, "CNAME")
        a_records = resolve_records(fqdn, "A")

        for cname in cname_records:
            cname_lower = cname.lower()
            for pattern in third_party_patterns:
                if pattern in cname_lower:
                    # Periksa apakah target CNAME dapat di-resolve
                    target_host = cname.rstrip(".")
                    target_ips = []
                    try:
                        target_ips = resolve_records(target_host, "A")
                    except Exception:
                        pass

                    status = "AKTIF (ada IP)" if target_ips else "TIDAK RESOLVE (potensi risiko)"
                    risky_cnames.append(
                        f"{fqdn} → {cname} [{pattern}] — {status}"
                    )
                    break

    if risky_cnames:
        report.add_finding(Finding(
            category="Subdomain Takeover",
            title="Subdomain CNAME ke Layanan Pihak Ketiga Terdeteksi",
            risk_level="MEDIUM",
            description=(
                "Beberapa subdomain memiliki rekaman CNAME yang mengarah ke "
                "layanan pihak ketiga. Jika layanan tersebut tidak lagi diklaim "
                "atau dikonfigurasi, subdomain tersebut rentan terhadap takeover. "
                "Subdomain dengan status 'TIDAK RESOLVE' memerlukan perhatian segera."
            ),
            mitigation=(
                "Untuk setiap CNAME yang mengarah ke layanan eksternal:\n"
                "1. Verifikasi bahwa Anda masih aktif menggunakan layanan tersebut.\n"
                "2. Pastikan resource di layanan tersebut masih aktif dan diklaim.\n"
                "3. Jika layanan tidak lagi digunakan, hapus rekaman CNAME.\n"
                "4. Pantau subdomain secara berkala menggunakan alat monitoring DNS."
            ),
            details="\n".join(risky_cnames),
        ))
    else:
        report.add_finding(Finding(
            category="Subdomain Takeover",
            title="Tidak Ada Sinyal Subdomain Takeover Terdeteksi",
            risk_level="INFO",
            description=(
                "Tidak ada CNAME ke layanan pihak ketiga yang umum ditemukan "
                "pada subdomain yang diperiksa."
            ),
            mitigation="Pantau perubahan rekaman DNS secara berkala.",
        ))


def check_caa_records(domain: str, report: AuditReport):
    """
    [CAA] Memeriksa rekaman Certification Authority Authorization.

    Rekaman CAA membatasi CA (Certificate Authority) mana yang diizinkan
    menerbitkan sertifikat TLS/SSL untuk domain. Tanpa CAA, semua CA
    yang terpercaya di browser dapat menerbitkan sertifikat untuk domain Anda.
    """
    print("  [*] Memeriksa rekaman CAA...")
    caa_records = resolve_records(domain, "CAA")

    if not caa_records:
        report.add_finding(Finding(
            category="Certificate Authority Authorization (CAA)",
            title="Rekaman CAA Tidak Ditemukan",
            risk_level="LOW",
            description=(
                "Tidak ada rekaman CAA. Tanpa CAA, semua CA yang diakui "
                "browser dapat menerbitkan sertifikat TLS untuk domain Anda, "
                "meningkatkan risiko penerbitan sertifikat tanpa izin."
            ),
            mitigation=(
                "Tambahkan rekaman CAA untuk membatasi CA yang diizinkan. Contoh:\n"
                "<domain> CAA 0 issue 'letsencrypt.org'\n"
                "<domain> CAA 0 issuewild 'letsencrypt.org'\n"
                "<domain> CAA 0 iodef 'mailto:security@<domain>'"
            ),
        ))
    else:
        report.add_finding(Finding(
            category="Certificate Authority Authorization (CAA)",
            title="Rekaman CAA Ditemukan",
            risk_level="INFO",
            description="Rekaman CAA dikonfigurasi untuk membatasi CA yang diizinkan.",
            mitigation="Tinjau daftar CA secara berkala dan pastikan sesuai kebutuhan.",
            details="\n".join(caa_records),
        ))


def check_wildcard_dns(domain: str, report: AuditReport):
    """
    [Wildcard] Memeriksa apakah wildcard DNS dikonfigurasi.

    Wildcard DNS (*.domain.com → IP) menyebabkan SEMUA subdomain yang
    tidak ada rekaman eksplisitnya akan resolve ke IP tersebut.
    Ini dapat menyembunyikan subdomain takeover dan mempersulit audit DNS.
    """
    print("  [*] Memeriksa wildcard DNS...")
    # Gunakan prefix acak yang hampir pasti tidak ada
    test_subdomain = f"audit-wildcard-check-99xzq.{domain}"
    a_records  = resolve_records(test_subdomain, "A")
    aaaa_records = resolve_records(test_subdomain, "AAAA")

    if a_records or aaaa_records:
        all_ips = a_records + aaaa_records
        report.add_finding(Finding(
            category="Wildcard DNS",
            title="Wildcard DNS Dikonfigurasi",
            risk_level="MEDIUM",
            description=(
                "Domain menggunakan wildcard DNS (*.domain). Semua subdomain "
                "yang tidak memiliki rekaman eksplisit akan resolve ke IP yang sama. "
                "Ini mempersulit deteksi subdomain tidak aktif dan dapat "
                "menyembunyikan masalah keamanan."
            ),
            mitigation=(
                "Evaluasi apakah wildcard DNS memang diperlukan. Jika tidak, "
                "hapus rekaman wildcard dan definisikan subdomain secara eksplisit. "
                "Jika diperlukan, pastikan web server menolak host header yang tidak dikenal."
            ),
            details=f"Subdomain acak test resolve ke: {', '.join(all_ips)}",
        ))
    else:
        report.add_finding(Finding(
            category="Wildcard DNS",
            title="Wildcard DNS Tidak Dikonfigurasi",
            risk_level="INFO",
            description="Subdomain acak tidak resolve — wildcard DNS tidak aktif.",
            mitigation="Tidak diperlukan tindakan.",
        ))


# =============================================================================
# LAPORAN OUTPUT
# =============================================================================

def print_report(report: AuditReport):
    """Menampilkan laporan audit dalam format yang mudah dibaca di terminal."""
    W = 70  # Lebar baris laporan

    print()
    print(Color.BOLD + "=" * W + Color.RESET)
    print(Color.BOLD + "  LAPORAN AUDIT KEAMANAN DNS".center(W) + Color.RESET)
    print(Color.BOLD + "=" * W + Color.RESET)
    print(f"  Domain    : {Color.BOLD}{report.domain}{Color.RESET}")
    print(f"  Waktu     : {report.timestamp}")
    print(f"  Nameserver: {', '.join(report.nameservers) or 'Tidak ditemukan'}")
    print("=" * W)

    # Ringkasan statistik
    risk_counts = {}
    for f in report.findings:
        risk_counts[f.risk_level] = risk_counts.get(f.risk_level, 0) + 1

    print()
    print(Color.BOLD + "  RINGKASAN TEMUAN" + Color.RESET)
    print("-" * W)
    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = risk_counts.get(level, 0)
        if count > 0:
            color = RISK_COLOR.get(level, "")
            print(f"  {color}{level:<10}{Color.RESET} : {count} temuan")

    print()
    print(Color.BOLD + "  DETAIL TEMUAN" + Color.RESET)
    print("=" * W)

    for i, finding in enumerate(report.findings_by_risk(), 1):
        color = RISK_COLOR.get(finding.risk_level, "")
        risk_badge = f"{color}[{finding.risk_level}]{Color.RESET}"

        print()
        print(f"  {i}. {Color.BOLD}{finding.title}{Color.RESET}")
        print(f"     Kategori : {finding.category}")
        print(f"     Risiko   : {risk_badge}")
        print()

        # Word-wrap deskripsi
        desc_words = finding.description.split()
        line = "     "
        for word in desc_words:
            if len(line) + len(word) + 1 > W:
                print(line)
                line = "     " + word + " "
            else:
                line += word + " "
        if line.strip():
            print(line)

        print()
        print(f"     {Color.GREEN}Mitigasi:{Color.RESET}")
        for mline in finding.mitigation.split("\n"):
            mit_words = mline.split()
            line = "     "
            for word in mit_words:
                if len(line) + len(word) + 1 > W:
                    print(line)
                    line = "     " + word + " "
                else:
                    line += word + " "
            if line.strip():
                print(line)

        if finding.details:
            print()
            print(f"     {Color.GRAY}Detail teknis:{Color.RESET}")
            for dline in finding.details.split("\n")[:5]:  # Maks 5 baris detail
                print(f"     {Color.GRAY}{dline[:W-5]}{Color.RESET}")

        print("  " + "-" * (W - 2))

    print()
    print(Color.BOLD + "=" * W + Color.RESET)
    print(Color.BOLD + "  AKHIR LAPORAN".center(W) + Color.RESET)
    print(Color.BOLD + "=" * W + Color.RESET)
    print()


# =============================================================================
# FUNGSI UTAMA
# =============================================================================

def run_audit(domain: str) -> AuditReport:
    """
    Menjalankan seluruh rangkaian pemeriksaan audit DNS untuk domain tertentu.
    Mengembalikan objek AuditReport yang berisi semua temuan.
    """
    domain = domain.strip().lower().rstrip(".")

    print()
    print(Color.BOLD + f"[DNS AUDIT] Memulai audit untuk: {domain}" + Color.RESET)
    print(Color.GRAY + "Harap tunggu, ini mungkin memerlukan beberapa saat..." + Color.RESET)
    print()

    # Inisialisasi laporan
    report = AuditReport(
        domain=domain,
        timestamp=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        nameservers=get_nameservers(domain),
    )

    # Jalankan semua modul pemeriksaan
    checks = [
        check_zone_transfer,
        check_dnssec,
        check_spf,
        check_dmarc,
        check_dkim,
        check_mx_records,
        check_subdomain_takeover_signals,
        check_caa_records,
        check_wildcard_dns,
    ]

    for check_fn in checks:
        try:
            check_fn(domain, report)
        except Exception as e:
            # Jangan biarkan satu pemeriksaan yang gagal menghentikan audit
            report.add_finding(Finding(
                category="Error Audit",
                title=f"Pemeriksaan '{check_fn.__name__}' Gagal",
                risk_level="INFO",
                description=f"Terjadi error tidak terduga: {type(e).__name__}: {e}",
                mitigation="Jalankan kembali audit atau periksa koneksi jaringan Anda.",
            ))

    return report


def main():
    """Entry point utama — parsing argumen dan menjalankan audit."""
    print()
    print(Color.BOLD + "╔══════════════════════════════════════════╗" + Color.RESET)
    print(Color.BOLD + "║      DNS Security Audit Tool v1.0        ║" + Color.RESET)
    print(Color.BOLD + "╚══════════════════════════════════════════╝" + Color.RESET)
    print()
    print(Color.YELLOW +
          "PENTING: Gunakan hanya pada domain yang Anda miliki\n"
          "         atau memiliki izin eksplisit untuk diaudit."
          + Color.RESET)
    print()

    # Dapatkan domain dari argumen command line atau input interaktif
    if len(sys.argv) > 1:
        domain = sys.argv[1]
    else:
        domain = input("Masukkan domain yang akan diaudit: ").strip()

    if not domain:
        print("[ERROR] Domain tidak boleh kosong.")
        sys.exit(1)

    # Validasi format domain sederhana
    if " " in domain or not "." in domain:
        print(f"[ERROR] Format domain tidak valid: '{domain}'")
        sys.exit(1)

    # Jalankan audit
    report = run_audit(domain)

    # Tampilkan laporan
    print_report(report)


if __name__ == "__main__":
    main()
