#!/usr/bin/env python3
"""
Simulator PPL — mengurai raw log dan menjalankan query, seluruhnya di memori.

Tidak butuh Wazuh, tidak butuh indexer, tidak butuh jaringan. Dipakai
ppl_lab.py agar lab bisa berjalan di mana saja, termasuk Streamlit Cloud.

BATASANNYA SENGAJA MENIRU ENGINE
================================
Simulator ini hanya mendukung bentuk PPL yang juga didukung transpiler
produksi (`transpile_ppl_to_dsl`). Itu keputusan sadar, bukan kemalasan:
kalau simulator menerima bentuk yang nanti DITOLAK produksi, orang akan
menulis rule yang lulus di lab lalu gagal saat dipasang. Jadi yang ditolak
di sini juga ditolak di sana:

  didukung  : source=, where (=, !=, >, >=, <, <=, like, isnotnull, isnull),
              stats count() [as alias] by <satu field>, sort +/-, head N,
              fields a, b, c
  DITOLAK   : eval, dedup, rename, parse, stats selain count(),
              stats dengan lebih dari satu field 'by',
              '| where' SESUDAH 'stats' (itu HAVING, bukan filter dokumen)

YANG TIDAK BISA DITIRU, DAN DIKATAKAN TERUS TERANG
==================================================
Simulator memakai data yang Anda tempel sendiri, jadi ia TIDAK bisa
memperlihatkan cacat composite aggregation pada jalur PPL produksi (batas
1000 bucket, urut abjad). Di lab semua baris ikut dihitung. Untuk data
kecil hasilnya sama; untuk data besar produksi bisa berbeda.
"""

import json
import re

# ── penjaga regex dari pengguna ─────────────────────────────
# Python re TIDAK punya timeout, dan Streamlit menjalankan handler di thread
# sehingga signal.alarm tidak bisa dipakai. Satu regex katastrofik dari satu
# pengunjung akan menggantung SELURUH app buat semua orang.
# Diuji: '^(a+)+$' terhadap 29 karakter menggantung lebih dari 5 detik; pada
# masukan lebih panjang, berjam-jam.
# Jadi penjagaannya di muka: tolak kuantifier bersarang, dan batasi panjang
# masukan. Heuristik, bukan jaminan — tetapi menutup bentuk yang dikenal.
BATAS_BARIS = 8192          # karakter per baris untuk mode regex
BATAS_POLA = 500            # panjang pola
# Grup yang DIBERI kuantifier dan isinya juga memuat kuantifier ATAU alternasi.
# Dua-duanya bisa katastrofik: '(a+)+' lewat kuantifier bersarang, '(a|a)*'
# lewat cabang alternasi yang tumpang tindih. Detektor yang hanya mencari
# kuantifier di dalam grup MELEWATKAN bentuk kedua — diuji, tetap menggantung.
_QUANT_BERSARANG = re.compile(r"\([^()]*[+*|][^()]*\)\s*(?:[+*]|\{\d*,\}?)")


class SimError(Exception):
    pass


def periksa_pola(pola):
    """Tolak pola yang berpotensi katastrofik SEBELUM dijalankan."""
    if not pola:
        raise SimError("mode regex membutuhkan pola. Isi dulu, atau pilih cara "
                       "mengurai yang lain.")
    if len(pola) > BATAS_POLA:
        raise SimError(f"pola terlalu panjang ({len(pola)} karakter, batas "
                       f"{BATAS_POLA}).")
    if _QUANT_BERSARANG.search(pola):
        raise SimError(
            "pola ini memberi kuantifier pada grup yang isinya juga memuat "
            "'+', '*', atau '|' — misalnya '(a+)+' atau '(a|a)*'. Bentuk itu "
            "bisa membuat pencocokan berjalan berjam-jam dan menggantung "
            "seluruh aplikasi untuk semua pengunjung, jadi ditolak. "
            "Gunakan grup tanpa penangkap '(?:...)' bila hanya untuk "
            "mengelompokkan, atau tulis ulang tanpa kuantifier bertumpuk.")
    try:
        return re.compile(pola)
    except re.error as e:
        raise SimError(f"pola regex tidak sah: {e}")


# ── pengurai raw log ────────────────────────────────────────
_KV = re.compile(r'([A-Za-z_][\w.\-]*)=("([^"]*)"|\'([^\']*)\'|(\S+))')
_SYSLOG = re.compile(
    r'^(?P<bulan>[A-Z][a-z]{2})\s+(?P<hari>\d{1,2})\s+(?P<jam>\d\d:\d\d:\d\d)\s+'
    r'(?P<host>\S+)\s+(?P<program>[^\s\[:]+)(\[(?P<pid>\d+)\])?:\s*(?P<pesan>.*)$')


def urai_baris(baris, mode="auto", pola=None):
    """Satu baris -> dict field. Return None kalau tidak terurai."""
    b = baris.strip()
    if not b:
        return None

    if mode == "regex":
        c = pola if hasattr(pola, "search") else periksa_pola(pola)
        if len(b) > BATAS_BARIS:
            raise SimError(f"baris terlalu panjang untuk mode regex "
                           f"({len(b)} karakter, batas {BATAS_BARIS}).")
        m = c.search(b)
        if not m:
            return None
        # Grup bernama jadi field; kalau tidak ada, pakai grup bernomor.
        d = m.groupdict()
        if not d:
            d = {f"grup{i}": v for i, v in enumerate(m.groups(), 1)}
        return {k: v for k, v in d.items() if v is not None}

    if mode in ("auto", "json") and b.startswith("{"):
        try:
            j = json.loads(b)
            if isinstance(j, dict):
                return _ratakan(j)
        except Exception:
            if mode == "json":
                return None

    if mode in ("auto", "kv"):
        pasangan = {m.group(1): (m.group(3) if m.group(3) is not None
                                 else m.group(4) if m.group(4) is not None
                                 else m.group(5))
                    for m in _KV.finditer(b)}
        # Butuh minimal dua pasangan supaya baris syslog biasa yang kebetulan
        # memuat satu 'x=y' tidak salah dikira log key=value.
        if len(pasangan) >= 2:
            return pasangan
        if mode == "kv":
            return None

    if mode in ("auto", "syslog"):
        m = _SYSLOG.match(b)
        if m:
            d = {k: v for k, v in m.groupdict().items() if v is not None}
            # Pesan syslog sering masih memuat key=value di dalamnya.
            dalam = {mm.group(1): (mm.group(3) or mm.group(4) or mm.group(5))
                     for mm in _KV.finditer(d.get("pesan", ""))}
            if len(dalam) >= 2:
                d.update(dalam)
            return d
        if mode == "syslog":
            return None

    return {"pesan": b} if mode == "auto" else None


def _ratakan(o, awalan=""):
    """{'a':{'b':1}} -> {'a.b':1}, meniru bentuk field bertitik di Wazuh."""
    keluar = {}
    for k, v in o.items():
        kk = f"{awalan}{k}"
        if isinstance(v, dict):
            keluar.update(_ratakan(v, kk + "."))
        elif isinstance(v, list):
            keluar[kk] = ", ".join(str(x) for x in v)
        else:
            keluar[kk] = v
    return keluar


def urai(teks, mode="auto", pola=None, awalan_data=True):
    """Seluruh teks -> (baris, jumlah_gagal). awalan_data: bungkus field ke
    'data.<nama>' meniru decoder Wazuh, supaya query di lab memakai nama yang
    sama dengan produksi."""
    if mode == "regex":
        pola = periksa_pola(pola)     # sekali, bukan tiap baris
    baris, gagal = [], 0
    for b in teks.splitlines():
        if not b.strip():
            continue
        d = urai_baris(b, mode, pola)
        if not d:
            gagal += 1
            continue
        if awalan_data:
            d = {(k if k.startswith("data.") else f"data.{k}"): v
                 for k, v in d.items()}
        d["full_log"] = b.strip()
        baris.append(d)
    return baris, gagal


# ── evaluator PPL ───────────────────────────────────────────
_SOURCE = re.compile(r"^source\s*=\s*(\S+)$", re.I)
_WHERE = re.compile(r"^where\s+(.+)$", re.I | re.S)
_STATS = re.compile(r"^stats\s+count\(\)\s*(?:as\s+([\w.]+)\s*)?by\s+([\w.@]+)$", re.I)
_SORT = re.compile(r"^sort\s+([+-]?)\s*([\w.@]+)$", re.I)
_HEAD = re.compile(r"^head\s+(\d+)$", re.I)
_FIELDS = re.compile(r"^fields\s+(.+)$", re.I)
_TOLAK = re.compile(r"^(eval|dedup|rename|parse|top|rare)\b", re.I)

_LIKE = re.compile(r"^like\(\s*([\w.@]+)\s*,\s*'([^']*)'\s*\)$", re.I)
_LIKE2 = re.compile(r'^like\(\s*([\w.@]+)\s*,\s*"([^"]*)"\s*\)$', re.I)
_NOTNULL = re.compile(r"^isnotnull\(\s*([\w.@]+)\s*\)$", re.I)
_NULL = re.compile(r"^isnull\(\s*([\w.@]+)\s*\)$", re.I)
_BAND = re.compile(r"^([\w.@]+)\s*(>=|<=|!=|=|>|<)\s*(.+)$")


def _angka(v):
    try:
        return float(str(v).strip().strip("'\""))
    except Exception:
        return None


def _cocok(kond, baris):
    k = kond.strip()
    m = _NOTNULL.match(k)
    if m:
        return baris.get(m.group(1)) not in (None, "")
    m = _NULL.match(k)
    if m:
        return baris.get(m.group(1)) in (None, "")
    m = _LIKE.match(k) or _LIKE2.match(k)
    if m:
        if _LIKE2.match(k):
            raise SimError(
                "like() harus memakai kutip TUNGGAL. Kutip ganda ditolak "
                "transpiler produksi, jadi ditolak di sini juga.")
        pola = "^" + re.escape(m.group(2)).replace(r"\%", ".*").replace(r"\_", ".") + "$"
        return re.match(pola, str(baris.get(m.group(1), "")), re.S) is not None
    m = _BAND.match(k)
    if not m:
        raise SimError(
            f"kondisi tidak didukung: '{k}'. Yang didukung: like(), =, !=, "
            f">, >=, <, <=, isnotnull(), isnull(). Satu kondisi per '| where'.")
    f, op, nilai = m.group(1), m.group(2), m.group(3).strip()
    kiri, kanan = baris.get(f), nilai.strip("'\"")
    if kiri is None:
        return False
    ka, kb = _angka(kiri), _angka(kanan)
    if ka is not None and kb is not None:
        kiri, kanan = ka, kb
    else:
        kiri, kanan = str(kiri), str(kanan)
    try:
        return {"=": kiri == kanan, "!=": kiri != kanan, ">": kiri > kanan,
                ">=": kiri >= kanan, "<": kiri < kanan, "<=": kiri <= kanan}[op]
    except TypeError:
        return False


def _tahap(query):
    """Pisah query jadi tahap, seperti _split_stages di engine."""
    q = " ".join(l.strip() for l in query.strip().splitlines() if l.strip())
    bagian = [b.strip() for b in q.split("|")]
    return [b for b in bagian if b]


def jalankan(query, baris):
    """Return (kolom, hasil, catatan). Melempar SimError untuk bentuk yang
    juga ditolak produksi."""
    tahap = _tahap(query)
    if not tahap:
        raise SimError("query kosong")
    if not _SOURCE.match(tahap[0]):
        raise SimError("tahap pertama harus 'source=<index>'")

    catatan, hasil = [], list(baris)
    sudah_stats = False
    alias = None

    for t in tahap[1:]:
        if _TOLAK.match(t):
            raise SimError(
                f"stage '{t.split()[0]}' TIDAK didukung transpiler produksi, "
                f"jadi tidak didukung di sini. Rule yang memakainya akan "
                f"jatuh ke jalur PPL dan hasilnya tidak bisa dipercaya.")
        m = _WHERE.match(t)
        if m:
            if sudah_stats:
                raise SimError(
                    f"'{t}' ditulis SESUDAH 'stats'. Itu menyaring hasil "
                    f"agregasi (HAVING), bukan filter dokumen, dan transpiler "
                    f"produksi menolaknya. Pakai trigger threshold di header "
                    f"rule: '{alias or 'kolom'}>=<N>'.")
            hasil = [b for b in hasil if _cocok(m.group(1), b)]
            continue
        m = _STATS.match(t)
        if m:
            if sudah_stats:
                raise SimError("hanya boleh satu 'stats ... by' per query")
            alias, field = (m.group(1) or "count()"), m.group(2)
            hitung = {}
            for b in hasil:
                v = b.get(field)
                if v in (None, ""):
                    continue          # terms agg mengabaikan dokumen tanpa field
                hitung[str(v)] = hitung.get(str(v), 0) + 1
            hasil = [{alias: n, field: k} for k, n in hitung.items()]
            hasil.sort(key=lambda r: -r[alias])
            sudah_stats = True
            continue
        m = _SORT.match(t)
        if m:
            turun = m.group(1) == "-"
            f = m.group(2)
            hasil.sort(key=lambda r: (_angka(r.get(f)) if _angka(r.get(f)) is not None
                                      else str(r.get(f, ""))), reverse=turun)
            continue
        m = _HEAD.match(t)
        if m:
            n = int(m.group(1))
            if len(hasil) >= n:
                catatan.append(
                    f"head {n} dan dapat {n}: cap MENGIKAT, baris ke-{n+1} ke "
                    f"atas tidak pernah diambil.")
            hasil = hasil[:n]
            continue
        m = _FIELDS.match(t)
        if m:
            kol = [f.strip() for f in m.group(1).split(",") if f.strip()]
            hasil = [{k: b.get(k) for k in kol} for b in hasil]
            continue
        if re.match(r"^head\b", t, re.I):
            raise SimError(f"'{t}' tidak sah. Bentuknya 'head N' dengan N "
                           f"bilangan bulat positif.")
        if re.match(r"^stats\b", t, re.I):
            raise SimError(
                f"'{t}' tidak didukung. Yang didukung hanya "
                f"'stats count() [as alias] by <satu field>' — sama seperti "
                f"transpiler produksi.")
        raise SimError(f"tahap tidak dikenal: '{t}'")

    kolom = []
    for b in hasil:
        for k in b:
            if k not in kolom:
                kolom.append(k)
    if not sudah_stats and "full_log" in kolom:
        kolom = [k for k in kolom if k != "full_log"] + ["full_log"]
    return kolom, hasil, catatan


# ── bentuk dokumen Wazuh ────────────────────────────────────
# Struktur ini disalin dari dokumen yang BENAR-BENAR ada di index
# wazuh-alerts-*, bukan dikarang: @timestamp, agent.name, manager.name,
# location, rule.{id,level,description,groups,firedtimes,mail}, decoder.name,
# data.*, full_log. Memakai bentuk yang sama berarti query yang Anda tulis di
# lab memakai nama field yang persis sama dengan di produksi.
import datetime as _dt


def bentuk_wazuh(baris, location="workshop", agent="lab",
                 rule_id="100000", level=3, deskripsi="Rule buatan lab",
                 grup=("lab",), decoder="lab-decoder"):
    keluar = []
    for i, b in enumerate(baris):
        data = {k[len("data."):]: v for k, v in b.items() if k.startswith("data.")}
        keluar.append({
            "@timestamp": (_dt.datetime.now(_dt.timezone.utc)
                           - _dt.timedelta(seconds=len(baris) - i)).isoformat(),
            "agent": {"id": "000", "name": agent},
            "manager": {"name": agent},
            "location": location,
            "decoder": {"name": decoder},
            "rule": {"id": str(rule_id), "level": int(level),
                     "description": deskripsi, "groups": list(grup),
                     "firedtimes": i + 1, "mail": False},
            "data": data,
            "full_log": b.get("full_log", ""),
        })
    return keluar


# ── cetak decoder & rule ────────────────────────────────────
def _xml_aman(t):
    return (str(t).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def buat_decoder(nama, pola, field, prematch=None):
    """XML decoder siap tempel ke /var/ossec/etc/decoders/.

    Selalu memakai type="pcre2". OS_Regex adalah sintaks lain dengan jebakan
    terkenal ('\\.' berarti SEMBARANG karakter, bukan titik), dan tidak ada
    alasan menulis decoder baru dengan sintaks itu.
    """
    n = re.sub(r"[^A-Za-z0-9_-]", "-", nama).strip("-") or "custom"
    baris = [f'<decoder name="{n}">']
    if prematch:
        baris.append(f'  <prematch type="pcre2">{_xml_aman(prematch)}</prematch>')
    else:
        baris.append(f'  <program_name>{n}</program_name>')
    baris.append("</decoder>")
    baris.append("")
    baris.append(f'<decoder name="{n}-fields">')
    baris.append(f"  <parent>{n}</parent>")
    baris.append(f'  <regex type="pcre2">{_xml_aman(pola)}</regex>')
    baris.append(f"  <order>{_xml_aman(', '.join(field))}</order>")
    baris.append("</decoder>")
    return "\n".join(baris)


def buat_rule(rule_id, level, deskripsi, decoder_nama, kondisi=None, grup="lab"):
    """XML rule siap tempel ke /var/ossec/etc/rules/.

    Peringatan yang sengaja disertakan: rule bersaudara dievaluasi dari LEVEL
    TERTINGGI, bukan urutan berkas. Rule catch-all berlevel tinggi akan
    menelan rule spesifik di bawahnya.
    """
    b = [f'<group name="{grup},">', "",
         f'  <rule id="{rule_id}" level="{level}">',
         f"    <decoded_as>{decoder_nama}</decoded_as>"]
    for f, v in (kondisi or {}).items():
        b.append(f'    <field name="{_xml_aman(f)}">{_xml_aman(v)}</field>')
    b.append(f"    <description>{_xml_aman(deskripsi)}</description>")
    b.append("  </rule>")
    b.append("")
    b.append("</group>")
    return "\n".join(b)


def tebak_pola(baris_contoh, field_diinginkan=None):
    """Dari satu baris contoh, usulkan regex PCRE2 + daftar field.

    Menangani dua bentuk paling umum: key=value dan angka/IP di dalam teks.
    Dikembalikan sebagai USULAN untuk diperiksa manusia, bukan jawaban final.
    """
    b = baris_contoh.strip()
    kv = list(_KV.finditer(b))
    if len(kv) >= 2:
        pola, field = [], []
        for m in kv:
            k = m.group(1)
            field.append(k)
            pola.append(re.escape(k) + r"=(?P<" + re.sub(r"\W", "_", k) + r">\S+)")
        return r"\s+".join(pola), field
    # jatuh ke: IP, angka, dan kata setelah kata kunci umum
    pola, field, sisa = [], [], b
    for nama, rx in (("srcip", r"\d{1,3}(?:\.\d{1,3}){3}"),
                     ("srcport", r"port (\d+)")):
        if re.search(rx, sisa):
            field.append(nama)
    if field:
        p = b
        p = re.sub(r"\d{1,3}(?:\.\d{1,3}){3}", "(?P<srcip>\\\\d{1,3}(?:\\\\.\\\\d{1,3}){3})", p, count=1)
        p = re.sub(r"port \d+", "port (?P<srcport>\\\\d+)", p, count=1)
        return re.sub(r"\s+", r"\\s+", re.escape(p).replace(r"\(\?P", "(?P")), field
    return r"(?P<pesan>.+)", ["pesan"]
