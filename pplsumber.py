#!/usr/bin/env python3
"""
Backend sumber rule: ambil rule & decoder Wazuh dari repositori GitHub
atau dari disk, lalu uraikan jadi data yang bisa ditelusuri.

Dipakai oleh ppl_lab.py, tetapi berdiri sendiri — bisa dipanggil dari CLI:

    python3 pplsumber.py --sumber socfortress --cari crowdstrike
    python3 pplsumber.py --daftar

KENAPA GIT TREES API, BUKAN CONTENTS API
========================================
GitHub membatasi 60 request/jam tanpa token. Menelusuri repo lewat
`/contents/` berarti satu request PER DIREKTORI — SOCFortress punya puluhan,
dan kuota habis sebelum selesai. `/git/trees/<branch>?recursive=1` memberi
SELURUH daftar berkas dalam SATU request. Diuji 2026-08-29: SOCFortress 713
entri dan Wazuh 6.417 entri, dua-duanya `truncated: false`.

Isi berkasnya diambil lewat raw.githubusercontent.com, yang TIDAK dihitung
terhadap rate limit API.

CACHE
=====
Hasil disimpan di ~/.cache/ppl-lab/. Tanpa itu, membuka ulang halaman berarti
menembak GitHub lagi dan kuota 60/jam cepat habis. Cache juga membuat lab
tetap berguna saat sedang tidak ada internet.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import time

import requests

CACHE = os.path.join(os.path.expanduser("~"), ".cache", "ppl-lab")
UMUR_CACHE = 24 * 3600          # daftar berkas dianggap segar sehari
TIMEOUT = 30

SUMBER = {
    "wazuh": {
        "judul": "Wazuh resmi (wazuh/wazuh)",
        "repo": "wazuh/wazuh", "branch": "master",
        "awalan": ("ruleset/rules/", "ruleset/decoders/"),
    },
    "socfortress": {
        "judul": "SOCFortress (socfortress/Wazuh-Rules)",
        "repo": "socfortress/Wazuh-Rules", "branch": "main",
        "awalan": ("",),
    },
    "lokal": {
        "judul": "Disk lokal (/var/ossec/ruleset)",
        "dir": "/var/ossec/ruleset",
    },
}


# ── cache ───────────────────────────────────────────────────
def _jalur_cache(kunci):
    os.makedirs(CACHE, exist_ok=True)
    return os.path.join(CACHE, hashlib.sha256(kunci.encode()).hexdigest()[:32] + ".json")


def _cache_baca(kunci, umur=UMUR_CACHE):
    p = _jalur_cache(kunci)
    try:
        if time.time() - os.path.getmtime(p) < umur:
            with open(p) as f:
                return json.load(f)
    except OSError:
        pass
    return None


def _cache_tulis(kunci, nilai):
    try:
        with open(_jalur_cache(kunci), "w") as f:
            json.dump(nilai, f)
    except OSError:
        pass
    return nilai


# ── pengambilan ─────────────────────────────────────────────
def daftar_berkas(kode, token=None, paksa=False):
    """Daftar berkas XML pada sebuah sumber. Satu request untuk repo GitHub."""
    s = SUMBER.get(kode)
    if not s:
        raise ValueError(f"sumber tidak dikenal: {kode}")

    if "dir" in s:
        keluar = []
        for sub in ("rules", "decoders"):
            d = os.path.join(s["dir"], sub)
            if os.path.isdir(d):
                keluar += [os.path.join(sub, n) for n in sorted(os.listdir(d))
                           if n.endswith(".xml")]
        return keluar

    kunci = f"tree:{s['repo']}:{s['branch']}"
    if not paksa:
        c = _cache_baca(kunci)
        if c is not None:
            return c

    url = f"https://api.github.com/repos/{s['repo']}/git/trees/{s['branch']}?recursive=1"
    h = {"Accept": "application/vnd.github+json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    r = requests.get(url, headers=h, timeout=TIMEOUT)
    if r.status_code == 403 and "rate limit" in r.text.lower():
        raise RuntimeError(
            "Kuota GitHub habis (60/jam tanpa token). Tunggu, atau isi token "
            "GitHub di sidebar — token apa pun menaikkan kuota jadi 5.000/jam.")
    r.raise_for_status()
    d = r.json()
    if d.get("truncated"):
        # Belum pernah terjadi pada dua repo ini, tetapi kalau repo tumbuh
        # besar hasilnya akan terpotong DIAM-DIAM. Lebih baik berisik.
        raise RuntimeError(f"daftar berkas {s['repo']} terpotong GitHub; "
                           f"perlu penelusuran per direktori")
    xml = [t["path"] for t in d.get("tree", [])
           if t["type"] == "blob" and t["path"].lower().endswith(".xml")
           and any(t["path"].startswith(a) for a in s["awalan"])]
    return _cache_tulis(kunci, sorted(xml))


def ambil_berkas(kode, jalur, token=None):
    """Isi satu berkas XML. raw.githubusercontent TIDAK menghitung rate limit."""
    s = SUMBER[kode]
    if "dir" in s:
        with open(os.path.join(s["dir"], jalur), errors="replace") as f:
            return f.read()

    kunci = f"isi:{s['repo']}:{s['branch']}:{jalur}"
    c = _cache_baca(kunci, umur=7 * 24 * 3600)
    if c is not None:
        return c["teks"]
    url = (f"https://raw.githubusercontent.com/{s['repo']}/{s['branch']}/"
           + requests.utils.quote(jalur))
    h = {"Authorization": f"Bearer {token}"} if token else {}
    r = requests.get(url, headers=h, timeout=TIMEOUT)
    r.raise_for_status()
    _cache_tulis(kunci, {"teks": r.text})
    return r.text


# ── penguraian ──────────────────────────────────────────────
_RULE = re.compile(r'<rule\s+id="(\d+)"[^>]*?level="(\d+)"[^>]*>(.*?)</rule>', re.S)
_DEC = re.compile(r'<decoder\s+name="([^"]+)"\s*>(.*?)</decoder>', re.S)


def urai_rule(teks, berkas, sumber):
    keluar = []
    for m in _RULE.finditer(teks):
        isi = m.group(3)
        d = re.search(r"<description>(.*?)</description>", isi, re.S)
        g = re.search(r"<group>(.*?)</group>", isi, re.S)
        keluar.append({
            "id": m.group(1), "level": int(m.group(2)),
            "deskripsi": re.sub(r"\s+", " ", d.group(1)).strip() if d else "",
            "grup": re.sub(r"\s+", " ", g.group(1)).strip() if g else "",
            "field": ", ".join(sorted(set(re.findall(r'<field name="([^"]+)"', isi)))),
            "decoded_as": (re.search(r"<decoded_as>(.*?)</decoded_as>", isi).group(1)
                           if "<decoded_as>" in isi else ""),
            "berkas": berkas, "sumber": sumber,
        })
    return keluar


def urai_decoder(teks, berkas, sumber):
    keluar = []
    for m in _DEC.finditer(teks):
        isi = m.group(2)
        # <order> menyebut nama field yang diekstrak decoder. Itulah yang
        # nanti bisa dipakai di rule PPL, jadi kolom paling berguna di sini.
        keluar.append({
            "nama": m.group(1),
            "parent": (re.search(r"<parent>(.*?)</parent>", isi).group(1)
                       if "<parent>" in isi else ""),
            "field": ", ".join(f.strip() for o in re.findall(r"<order>(.*?)</order>", isi)
                               for f in o.split(",")),
            "prematch": ("ya" if "<prematch>" in isi else ""),
            "berkas": berkas, "sumber": sumber,
        })
    return keluar


def muat(kode, token=None, batas=None, paksa=False):
    """Ambil dan uraikan seluruh sumber. Return (rules, decoders, catatan)."""
    berkas = daftar_berkas(kode, token, paksa)
    if batas:
        berkas = berkas[:batas]
    rules, decoders, gagal = [], [], []
    for b in berkas:
        try:
            teks = ambil_berkas(kode, b, token)
        except Exception as e:
            gagal.append(f"{b}: {e}")
            continue
        rules += urai_rule(teks, b, kode)
        decoders += urai_decoder(teks, b, kode)
    return rules, decoders, {"berkas": len(berkas), "gagal": gagal}


def main():
    ap = argparse.ArgumentParser(description="Sumber rule Wazuh dari GitHub atau disk.")
    ap.add_argument("--sumber", default="socfortress", choices=list(SUMBER))
    ap.add_argument("--cari", default="")
    ap.add_argument("--token", default=os.environ.get("GITHUB_TOKEN"))
    ap.add_argument("--batas", type=int, default=None, help="batasi jumlah berkas")
    ap.add_argument("--daftar", action="store_true", help="tampilkan sumber lalu keluar")
    ap.add_argument("--paksa", action="store_true", help="abaikan cache")
    a = ap.parse_args()

    if a.daftar:
        for k, v in SUMBER.items():
            print(f"  {k:<12} {v['judul']}")
        return 0

    t0 = time.time()
    rules, decoders, info = muat(a.sumber, a.token, a.batas, a.paksa)
    print(f"\n  {SUMBER[a.sumber]['judul']}")
    print(f"  {info['berkas']} berkas · {len(rules)} rule · {len(decoders)} decoder "
          f"· {time.time() - t0:.1f}s")
    for g in info["gagal"][:5]:
        print(f"    gagal: {g}")

    if a.cari:
        c = a.cari.lower()
        hr = [r for r in rules if c in json.dumps(r).lower()]
        hd = [d for d in decoders if c in json.dumps(d).lower()]
        print(f"\n  '{a.cari}': {len(hr)} rule, {len(hd)} decoder\n")
        for r in hr[:10]:
            print(f"    {r['id']:<8} lv{r['level']:<3} {r['deskripsi'][:64]}")
        if hd:
            print()
            for d in hd[:10]:
                print(f"    decoder {d['nama']:<28} field: {d['field'][:50]}")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
