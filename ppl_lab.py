#!/usr/bin/env python3
"""
PPL Lab — tempat mencoba rule Wazuh PPL sebelum dipasang ke produksi.

    streamlit run ppl_lab.py

Empat hal, satu halaman:

  1. DECODE   tempel raw log, format dideteksi otomatis, lihat field aslinya
              (memakai decoder + rule Wazuh yang sungguhan lewat API /logtest)
  2. INDEX    dorong hasilnya ke index uji ppl-workshop-<nama>
  3. QUERY    tulis PPL, jalankan, lihat tabelnya
  4. RULESET  telusuri ribuan rule & decoder bawaan Wazuh

TIDAK MENYENTUH PRODUKSI. Satu-satunya tulisan adalah index uji berprefiks
'ppl-workshop-'. Tidak menulis agent.conf, tidak menulis alert.

PARITAS DENGAN PRODUKSI — BACA INI
==================================
Engine produksi TIDAK menjalankan 'stats' lewat PPL. PPL mengompilasinya jadi
composite aggregation berukuran 1000 yang diurut ABJAD, sehingga nilai
terbesar bisa hilang sama sekali dan 'sort' sesudahnya tidak menolong.
Engine memakai run_auto() yang menulis ulang query itu jadi terms aggregation
yang benar.

Karena itu lab ini mencari `pplrules.py` di folder yang sama:
  - ADA     -> memakai run_auto(), hasilnya identik dengan produksi
  - TIDAK   -> jatuh ke PPL mentah, dan memberi PERINGATAN di layar
Taruh pplrules.py di samping berkas ini kalau ingin hasil yang bisa dipercaya.

Butuh: streamlit, requests. Kredensial tidak pernah disimpan ke disk.
"""

import json
import os
import re
import sys

import requests
import streamlit as st
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

PREFIKS = "ppl-workshop-"
FORMAT_COBA = ["syslog", "json", "snort-full", "squid", "eventchannel"]

# ── paritas dengan engine produksi ──────────────────────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import pplrules as E
    E.TEST_MODE = True
    PARITAS = True
except Exception:
    E, PARITAS = None, False

# Backend sumber rule: GitHub (Wazuh resmi, SOCFortress) atau disk.
try:
    import pplsim as SIM
    SIM_OK = True
except Exception as _e2:
    SIM, SIM_OK, SIM_ERR = None, False, str(_e2)

try:
    import pplsumber as S
    SUMBER_OK = True
except Exception as _e:
    S, SUMBER_OK, SUMBER_ERR = None, False, str(_e)


# ── panggilan jaringan ──────────────────────────────────────
def api_token(api, user, pw):
    r = requests.post(f"{api}/security/user/authenticate?raw=true",
                      auth=(user, pw), verify=False, timeout=30)
    r.raise_for_status()
    return r.text.strip()


def logtest(api, tok, event, fmt, location, sesi=None):
    body = {"log_format": fmt, "location": location, "event": event}
    if sesi:
        body["token"] = sesi
    r = requests.put(f"{api}/logtest", json=body, verify=False, timeout=60,
                     headers={"Authorization": f"Bearer {tok}"})
    r.raise_for_status()
    d = r.json().get("data") or {}
    return d.get("output") or None, d.get("token")


def deteksi_format(api, tok, contoh, location):
    """Coba beberapa format pada satu baris. Memaksa pengguna memilih format
    itu pertanyaan yang jawabannya belum tentu mereka tahu."""
    urut = (["json"] + [f for f in FORMAT_COBA if f != "json"]
            if contoh.lstrip().startswith("{") else FORMAT_COBA)
    for f in urut:
        try:
            out, _ = logtest(api, tok, contoh, f, location)
        except Exception:
            continue
        if out:
            return f
    return None


def buat_index(indexer, auth, index):
    """Mapping string -> keyword, meniru wazuh-alerts.

    Tanpa ini mapping dinamis membuat setiap string jadi 'text', dan 'text'
    tidak bisa diagregasi: 'stats by data.srcip' gagal HTTP 400 di index uji
    padahal berhasil di produksi. Lab yang menolak rule yang sebenarnya benar
    lebih berbahaya daripada tidak ada lab.
    """
    if requests.head(f"{indexer}/{index}", auth=auth, verify=False,
                     timeout=30).status_code == 200:
        return
    body = {"mappings": {
        "dynamic_templates": [{"strings_as_keyword": {
            "match_mapping_type": "string",
            "mapping": {"type": "keyword", "ignore_above": 1024}}}],
        "properties": {"@timestamp": {"type": "date"}}}}
    r = requests.put(f"{indexer}/{index}", json=body, auth=auth,
                     verify=False, timeout=60)
    if r.status_code >= 300:
        raise RuntimeError(f"gagal membuat {index}: {r.text[:200]}")


def bulk(indexer, auth, index, docs):
    baris = []
    for d in docs:
        baris.append(json.dumps({"index": {}}))
        baris.append(json.dumps(d, default=str))
    r = requests.post(f"{indexer}/{index}/_bulk?refresh=wait_for",
                      data=("\n".join(baris) + "\n").encode(), auth=auth,
                      verify=False, timeout=120,
                      headers={"Content-Type": "application/x-ndjson"})
    r.raise_for_status()
    item = r.json().get("items", [])
    gagal = [i for i in item if (i.get("index") or {}).get("status", 500) >= 300]
    return len(item) - len(gagal), gagal


def jalankan_ppl(indexer, auth, query):
    """Return (kolom, baris, jalur). Memakai run_auto() bila pplrules.py ada."""
    if PARITAS:
        meta, ppl = E.parse_rule_comment(
            f"#lab | info | any_rows | lab\n{query}")
        if meta.get("engine") == "dsl":
            cols, rows = E.run_dsl(indexer, auth, meta["dsl_index"], ppl)
            return cols, rows, "dsl-manual"
        return E.run_auto(indexer, auth, ppl, rule_name="lab")
    r = requests.post(f"{indexer}/_plugins/_ppl", auth=auth, verify=False,
                      timeout=90, json={"query": query})
    r.raise_for_status()
    d = r.json()
    cols = [c.get("name") for c in d.get("schema", [])]
    return cols, [dict(zip(cols, row)) for row in d.get("datarows", [])], "ppl-mentah"


def field_index(indexer, auth, index):
    r = requests.get(f"{indexer}/{index}/_field_caps",
                     params={"fields": "*", "ignore_unavailable": "true"},
                     auth=auth, verify=False, timeout=30)
    r.raise_for_status()
    return sorted(n for n in r.json().get("fields", {}) if not n.startswith("_"))


# ── saran group berdasarkan jendela waktu ───────────────────
# Konvensi ini diverifikasi dari katalog yang sudah jalan: group rule5m
# seluruhnya memakai now-5m, rule15m seluruhnya now-15m, rule1h seluruhnya
# now-1h. Nama group MENYATAKAN seberapa sering ia dijalankan.
#
# Kenapa harus cocok, dan kenapa salahnya senyap:
#   jendela LEBIH PENDEK dari interval -> ada rentang waktu yang tidak pernah
#       diperiksa. Rule kelihatan sehat, temuan hilang diam-diam.
#   jendela LEBIH PANJANG dari interval -> rentang yang sama diperiksa
#       berulang. Alert yang sama dikirim berkali-kali.
# Dua-duanya tidak menghasilkan pesan kesalahan apa pun.
GROUP_JENDELA = {
    ("5", "m"): "rule5m", ("15", "m"): "rule15m",
    ("30", "m"): "rule30m", ("1", "h"): "rule1h",
    ("60", "m"): "rule1h",
}
SATUAN = {"s": "detik", "m": "menit", "h": "jam", "d": "hari", "w": "pekan"}


def baca_jendela(query):
    """('1','h') dari body ber-'now-1h'. Memakai pembaca engine bila ada,
    supaya definisinya tidak pernah bercabang dari produksi."""
    if PARITAS:
        return E._window_of(query)
    m = re.search(r"\bnow-(\d+)([smhdw])\b", str(query))
    return (m.group(1), m.group(2)) if m else None


def saran_group(query):
    """Return (tingkat, pesan). tingkat: 'ok' | 'warn' | 'error'."""
    w = baca_jendela(query)
    if not w:
        return ("error",
                "Body ini TIDAK punya jendela waktu. Penjadwal berjalan berkala "
                "tetapi query-nya menyapu seluruh riwayat index, sehingga "
                "himpunan yang diperiksa membeku dan data baru tidak pernah "
                "naik ke atas. Tambahkan `| where @timestamp >= now-1h`.")
    n, u = w
    label = f"{n} {SATUAN.get(u, u)}"
    g = GROUP_JENDELA.get((n, u))
    if g:
        return ("ok", f"Jendela **now-{n}{u}** ({label}). Tempel ke group "
                      f"**`{g}`**, yang dijalankan tiap {label}.")
    return ("warn",
            f"Jendela **now-{n}{u}** ({label}) tidak cocok dengan group mana pun "
            f"yang ada ({', '.join(sorted(set(GROUP_JENDELA.values())))}). "
            f"Buat group baru dengan interval {label}, atau samakan jendelanya "
            f"dengan salah satu group di atas. Jendela dan interval WAJIB sama: "
            f"lebih pendek berarti ada waktu yang tidak diperiksa, lebih panjang "
            f"berarti alert dikirim berulang.")


# ── deteksi kemampuan lingkungan ────────────────────────────
# Dideteksi dari KEMAMPUAN, bukan dari nama lingkungan: tidak ada penanda
# resmi untuk Streamlit Cloud, dan menebak lewat variabel lingkungan gampang
# meleset. Yang menentukan cuma satu hal: apakah Wazuh benar-benar terjangkau.
def wazuh_terjangkau(url, detik=3):
    try:
        requests.get(url, verify=False, timeout=detik)
        return True
    except Exception:
        return False


# ── halaman ─────────────────────────────────────────────────
st.set_page_config(page_title="PPL Lab", layout="wide")
st.title("PPL Lab")
st.caption("Coba rule Wazuh PPL tanpa menyentuh produksi. "
           f"Satu-satunya tulisan: index uji `{PREFIKS}*`.")

with st.sidebar:
    st.header("Koneksi")
    indexer = st.text_input("Indexer", "https://127.0.0.1:9200")
    api = st.text_input("API Wazuh", "https://127.0.0.1:55000")
    user = st.text_input("User", "admin")
    pw = st.text_input("Password", type="password")
    nama_ws = st.text_input("Nama workshop", "coba")
    st.divider()
    st.header("Sumber rule")
    # 'lokal' hanya masuk daftar bila foldernya benar-benar ada. Di Streamlit
    # Cloud tidak ada /var/ossec, dan menawarkan pilihan yang pasti kosong itu
    # menyesatkan.
    _pilihan = ([k for k in S.SUMBER
                 if "dir" not in S.SUMBER[k] or os.path.isdir(S.SUMBER[k]["dir"])]
                if SUMBER_OK else ["(pplsumber.py tidak ada)"])
    sumber = st.selectbox(
        "Repositori", _pilihan,
        format_func=lambda k: S.SUMBER[k]["judul"] if SUMBER_OK else k)
    gh_token = st.text_input(
        "GitHub token (opsional)", type="password",
        help="Tanpa token kuota GitHub 60 permintaan/jam. Token apa pun "
             "menaikkannya jadi 5.000/jam. Hanya dipakai untuk membaca "
             "repositori publik.")
    paksa = st.checkbox("Abaikan cache", value=False)
    st.divider()
    if PARITAS:
        st.success("pplrules.py terdeteksi — jalur query identik dengan produksi.")
    else:
        st.warning(
            "**pplrules.py TIDAK ditemukan.** Query dijalankan sebagai PPL "
            "mentah. Untuk `stats`, PPL memakai composite agg berukuran 1000 "
            "yang diurut ABJAD, sehingga nilai terbesar bisa hilang dan "
            "`sort` tidak menolong. Letakkan `pplrules.py` di folder yang "
            "sama agar hasilnya bisa dipercaya.")

if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", nama_ws or ""):
    st.error("Nama workshop hanya boleh huruf, angka, '-' dan '_'.")
    st.stop()
index = PREFIKS + nama_ws
auth = (user, pw)

t0, t1, t2, t3 = st.tabs(
    ["Simulasi (tanpa Wazuh)", "Decode & Index", "Query", "Ruleset Wazuh"])

# ── 0. simulasi penuh, nol koneksi ──
with t0:
    if not SIM_OK:
        st.error(f"`pplsim.py` tidak bisa dimuat: {SIM_ERR}")
    else:
        st.caption(
            "Seluruhnya berjalan di memori: tidak butuh Wazuh, indexer, "
            "maupun jaringan. Tempel log, tulis PPL, lihat hasilnya.")
        kiri, kanan = st.columns([1, 1])
        with kiri:
            st.markdown("**1. Raw log**")
            mode = st.selectbox(
                "Cara mengurai",
                ["auto", "json", "kv", "syslog", "regex"],
                format_func=lambda m: {
                    "auto": "auto — coba JSON, key=value, lalu syslog",
                    "json": "JSON per baris",
                    "kv": "key=value (Fortigate, Palo Alto)",
                    "syslog": "syslog",
                    "regex": "regex PCRE2 saya sendiri"}[m])
            pola = ""
            if mode == "regex":
                pola = st.text_input(
                    "Pola",
                    r"from (?P<srcip>\d+\.\d+\.\d+\.\d+) port (?P<srcport>\d+)",
                    help="Pakai grup bernama `(?P<nama>...)`. Nama grup menjadi "
                         "nama field, dan otomatis diberi awalan `data.` supaya "
                         "sama dengan hasil decoder Wazuh.")
            raw_sim = st.text_area(
                "Tempel log", height=210, key="rawsim",
                placeholder="Aug 29 10:00:01 srv sshd[1]: Failed password for "
                            "root from 45.148.10.141 port 40222 ssh2")
        with kanan:
            st.markdown("**2. Query PPL**")
            q_sim = st.text_area(
                "Query", height=210, key="qsim",
                value="source=lab\n| where isnotnull(data.srcip)\n"
                      "| stats count() as gagal by data.srcip\n| sort - gagal\n| head 20")

        if st.button("Jalankan simulasi", type="primary"):
            try:
                brs, gagal = SIM.urai(raw_sim, mode, pola or None)
                if not brs:
                    st.error(f"Tidak ada baris yang terurai (gagal: {gagal}). "
                             f"Coba cara mengurai yang lain, atau tulis regex.")
                else:
                    st.info(f"{len(brs)} baris terurai"
                            + (f", {gagal} gagal" if gagal else "")
                            + f" · field: `"
                            + "`, `".join(sorted({k for b in brs for k in b
                                                  if k != 'full_log'})) + "`")
                    kol, hasil, catatan = SIM.jalankan(q_sim, brs)
                    st.success(f"{len(hasil)} baris hasil")
                    for c in catatan:
                        st.warning(c)
                    if hasil:
                        st.dataframe([{k: h.get(k) for k in kol} for h in hasil],
                                     use_container_width=True)
                    else:
                        st.info("Query berhasil, tetapi tidak ada baris yang cocok.")
                    tk, tp = saran_group(q_sim)
                    {"ok": st.success, "warn": st.warning, "error": st.error}[tk](tp)
            except SIM.SimError as e:
                st.error(f"**Ditolak:** {e}")
            except Exception as e:
                st.error(f"{type(e).__name__}: {e}")

        # ── hasil turunan: dokumen Wazuh, decoder, rule, pencarian repo ──
        if raw_sim.strip():
            try:
                _brs, _ = SIM.urai(raw_sim, mode, pola or None)
            except Exception:
                _brs = []
            if _brs:
                st.divider()
                st.markdown("**3. Hasil turunan**")
                c1, c2 = st.columns(2)

                with c1:
                    with st.expander("Dokumen bentuk Wazuh"):
                        st.caption(
                            "Struktur ini disalin dari dokumen yang benar-benar "
                            "ada di index wazuh-alerts-*, jadi nama field di lab "
                            "sama persis dengan produksi.")
                        lok = st.text_input("location", "workshop", key="wloc")
                        st.json(SIM.bentuk_wazuh(_brs, location=lok)[0])

                with c2:
                    with st.expander("Sudah ada decoder untuk log ini?"):
                        st.caption(
                            "Ini **pencarian**, bukan ekstraksi. Decoder Wazuh "
                            "memakai prematch, parent, dan urutan yang tidak bisa "
                            "ditiru di luar Wazuh — mencocokkan regex-nya saja "
                            "menghasilkan banyak salah tangkap. Jadi yang "
                            "ditampilkan kandidat untuk Anda periksa sendiri.")
                        kunci = st.text_input(
                            "Kata kunci sumber log", "", key="cd",
                            placeholder="sshd, fortigate, palo, crowdstrike…")
                        if kunci and st.session_state.get("rs"):
                            rs = st.session_state["rs"]
                            kd = [d for d in rs["dec"] if kunci.lower() in
                                  f"{d['nama']} {d['field']} {d['berkas']}".lower()]
                            st.write(f"{len(kd)} decoder cocok di `{rs['sumber']}`")
                            st.dataframe(kd[:60], use_container_width=True, height=200)
                        elif kunci:
                            st.info("Muat sumber dulu di tab **Ruleset Wazuh**.")

                st.markdown("**4. Kalau belum ada — buat decoder dan rule**")
                d1, d2, d3 = st.columns([1, 1, 1])
                with d1:
                    dn = st.text_input("Nama decoder", "custom-lab", key="dn")
                    pm = st.text_input("Prematch (PCRE2, boleh kosong)",
                                       "", key="pm",
                                       placeholder="^srcip=  atau  ^\\w+ sshd")
                with d2:
                    rid = st.text_input("Rule id", "100801", key="rid")
                    rlv = st.number_input("Level", 0, 16, 7, key="rlv")
                with d3:
                    rds = st.text_input("Deskripsi rule", "Temuan dari lab", key="rds")
                    rgp = st.text_input("Group rule", "lab", key="rgp")

                usul_pola, usul_field = SIM.tebak_pola(
                    _brs[0].get("full_log", ""))
                pola_final = st.text_input(
                    "Regex PCRE2 (usulan otomatis, silakan disunting)",
                    usul_pola, key="pf")
                field_final = [f.strip() for f in st.text_input(
                    "Urutan field", ", ".join(usul_field), key="ff").split(",")
                    if f.strip()]

                st.code(SIM.buat_decoder(dn, pola_final, field_final, pm or None),
                        language="xml")
                st.caption("Tempel ke `/var/ossec/etc/decoders/`")
                st.code(SIM.buat_rule(rid, int(rlv), rds, dn, grup=rgp),
                        language="xml")
                st.caption(
                    "Tempel ke `/var/ossec/etc/rules/`. **Ingat:** rule "
                    "bersaudara dievaluasi dari LEVEL TERTINGGI, bukan urutan "
                    "berkas. Rule catch-all berlevel tinggi akan menelan rule "
                    "spesifik di bawahnya.")

        with st.expander("Apa yang bisa dan tidak bisa ditiru simulator ini"):
            st.markdown("""
**Didukung** — sama persis dengan yang didukung transpiler produksi:
`source=`, `where` (`=`, `!=`, `>`, `>=`, `<`, `<=`, `like()`,
`isnotnull()`, `isnull()`), `stats count() [as alias] by <satu field>`,
`sort +/-`, `head N`, `fields a, b, c`.

**Ditolak** — karena produksi juga menolaknya, jadi lebih baik ketahuan di
sini: `eval`, `dedup`, `rename`, `parse`, agregasi selain `count()`,
`stats` dengan lebih dari satu field `by`, dan `| where` sesudah `stats`
(itu HAVING, bukan filter dokumen). `like()` wajib kutip tunggal.

**Tidak bisa ditiru:** simulator memakai data yang Anda tempel sendiri,
sehingga tidak memperlihatkan cacat composite aggregation pada jalur PPL
produksi (batas 1000 bucket, urut abjad). Untuk data kecil hasilnya sama;
untuk data besar produksi bisa berbeda.
""")

# ── 1. decode + index ──
with t1:
    if not st.session_state.get("cek_wazuh"):
        st.session_state["cek_wazuh"] = (
            "ya" if wazuh_terjangkau(indexer) else "tidak")
    if st.session_state["cek_wazuh"] == "tidak":
        st.error(
            f"**{indexer} tidak terjangkau dari sini.** Tab ini dan tab Query "
            f"membutuhkan Wazuh indexer serta API yang bisa dihubungi. "
            f"Di Streamlit Cloud keduanya tidak akan pernah terjangkau, karena "
            f"Wazuh Anda berada di jaringan internal — dan memang **jangan** "
            f"dibuka ke internet demi ini. Jalankan lab ini di mesin yang "
            f"sejaringan dengan Wazuh untuk memakai kedua tab tersebut. "
            f"Tab **Ruleset** tetap berfungsi penuh di mana pun, karena "
            f"sumbernya GitHub.")
    st.subheader("Tempel raw log")
    raw = st.text_area("Satu baris per event. Format dideteksi otomatis.",
                       height=200, key="raw",
                       placeholder="Aug 29 10:00:01 srv sshd[1]: Failed password "
                                   "for root from 45.148.10.141 port 40222 ssh2")
    if st.button("Decode dan kirim ke index uji", type="primary"):
        baris = [b.rstrip() for b in raw.splitlines() if b.strip()]
        if not baris:
            st.error("Tempel raw log dulu.")
        elif not pw:
            st.error("Isi password di sidebar.")
        else:
            try:
                with st.spinner("Mendekode lewat decoder Wazuh…"):
                    tok = api_token(api, user, pw)
                    fmt = deteksi_format(api, tok, baris[0], nama_ws)
                    if not fmt:
                        st.error("Format tidak terdeteksi. Coba baris yang lebih lengkap.")
                        st.stop()
                    docs, sesi, lewat = [], None, 0
                    for b in baris:
                        out, sesi = logtest(api, tok, b, fmt, nama_ws, sesi)
                        if out:
                            out.setdefault("location", nama_ws)
                            docs.append(out)
                        else:
                            lewat += 1
                    if not docs:
                        st.error(f"Format '{fmt}' terdeteksi tetapi tidak ada baris "
                                 f"yang menghasilkan alert. Mungkin belum ada "
                                 f"decoder untuk sumber log ini.")
                        st.stop()
                    buat_index(indexer, auth, index)
                    masuk, gagal = bulk(indexer, auth, index, docs)
                st.success(f"Format **{fmt}** · {len(baris)} baris dibaca · "
                           f"{len(docs)} jadi alert"
                           + (f" · {lewat} dilewati" if lewat else "")
                           + f" · {masuk} masuk ke `{index}`")
                st.session_state["fields"] = field_index(indexer, auth, index)
                st.write("**Field hasil decoder**")
                st.code("\n".join(f for f in st.session_state["fields"]
                                  if f.startswith("data.")) or "(tidak ada data.*)")
                with st.expander("Contoh dokumen utuh"):
                    st.json(docs[0])
            except Exception as e:
                st.error(f"{type(e).__name__}: {e}")

    if st.button("Hapus index uji"):
        try:
            r = requests.delete(f"{indexer}/{index}", auth=auth,
                                verify=False, timeout=30)
            st.info(f"`{index}`: {'dihapus' if r.status_code < 300 else r.text[:150]}")
        except Exception as e:
            st.error(str(e))

# ── 2. query ──
with t2:
    if st.session_state.get("cek_wazuh") == "tidak":
        st.error(f"**{indexer} tidak terjangkau.** Query membutuhkan indexer "
                 f"yang bisa dihubungi. Lihat keterangan di tab Decode & Index.")
    st.subheader("Jalankan PPL")
    st.caption(f"Pakai `source={index}` untuk menguji data lab, "
               "atau `source=wazuh-alerts-*` untuk data sungguhan.")
    q = st.text_area("Query", height=160, key="q",
                     value=f"source={index}\n| stats count() as hits by data.srcip\n"
                           f"| sort - hits\n| head 20")
    if st.button("Jalankan", type="primary"):
        if not pw:
            st.error("Isi password di sidebar.")
        else:
            try:
                with st.spinner("Menjalankan…"):
                    cols, rows, jalur = jalankan_ppl(indexer, auth, q)
                buang = {"_id", "_index", "_score", "_type"}
                cols = [c for c in (cols or []) if c not in buang]
                st.success(f"{len(rows)} baris · jalur `{jalur}`")
                if jalur == "ppl-mentah" and re.search(r"\bstats\b", q, re.I):
                    st.warning("Query ini memakai `stats` dan dijalankan lewat PPL "
                               "mentah. Peringkatnya BELUM TENTU benar. Lihat "
                               "catatan pplrules.py di sidebar.")
                if rows:
                    st.dataframe([{c: r.get(c) for c in cols} for r in rows],
                                 use_container_width=True)
                else:
                    st.info("Tidak ada baris. Nol di sini belum tentu salah: "
                            "bisa jadi memang tidak ada datanya.")
            except Exception as e:
                st.error(f"{type(e).__name__}: {e}")

    st.divider()
    st.subheader("Group mana yang cocok")
    tingkat, pesan = saran_group(q)
    {"ok": st.success, "warn": st.warning, "error": st.error}[tingkat](pesan)
    st.caption("Kalau sudah cocok, ganti `source=` kembali ke `wazuh-alerts-*` "
               "sebelum ditempel ke agent.conf.")
    with st.expander("Blok siap tempel"):
        n = st.text_input("Nama rule", "rule-baru", key="bn")
        sev = st.selectbox("Severity", ["info", "low", "medium", "high", "critical"], 2)
        trg = st.text_input("Trigger", "any_rows", key="bt")
        des = st.text_input("Deskripsi", "", key="bd")
        badan = "\n".join(b.rstrip() for b in q.splitlines() if b.strip())
        st.code(f"<!--\n#{n} | {sev} | {trg} | {des}\n{badan}\n-->", language="xml")

# ── 3. ruleset ──
with t3:
    st.subheader("Telusuri rule & decoder")
    if not SUMBER_OK:
        st.error(f"`pplsumber.py` tidak bisa dimuat: {SUMBER_ERR}. "
                 f"Letakkan berkas itu di folder yang sama.")
    else:
        st.caption(
            "Repo GitHub diambil sekali lalu di-cache di `~/.cache/ppl-lab/`. "
            "Pengambilan pertama memakan waktu karena berkas diambil satu per "
            "satu: SOCFortress ~30 detik (75 berkas), Wazuh resmi ~113 detik "
            "(286 berkas). Sesudah itu seketika.")
        if st.button("Muat sumber", type="primary"):
            try:
                with st.spinner(f"Mengambil {S.SUMBER[sumber]['judul']}…"):
                    rl, dc, info = S.muat(sumber, gh_token or None, paksa=paksa)
                st.session_state["rs"] = {"rule": rl, "dec": dc,
                                          "info": info, "sumber": sumber}
            except Exception as e:
                st.error(f"{type(e).__name__}: {e}")

        rs = st.session_state.get("rs")
        if not rs:
            st.info("Klik **Muat sumber** untuk mulai.")
        else:
            i = rs["info"]
            st.success(f"`{rs['sumber']}` · {i['berkas']} berkas · "
                       f"{len(rs['rule'])} rule · {len(rs['dec'])} decoder")
            for g in i["gagal"][:3]:
                st.warning(f"gagal: {g}")
            cari = st.text_input("Cari (id, deskripsi, grup, field, nama decoder)", "")
            c = cari.lower()
            k1, k2 = st.columns(2)
            with k1:
                hit = [r for r in rs["rule"]
                       if not c or c in f"{r['id']} {r['deskripsi']} {r['grup']} "
                                        f"{r['field']} {r['decoded_as']} {r['berkas']}".lower()]
                st.write(f"**Rule** — {len(hit)} cocok")
                st.dataframe(hit[:500], use_container_width=True, height=420)
            with k2:
                hd = [d for d in rs["dec"]
                      if not c or c in f"{d['nama']} {d['field']} {d['parent']} "
                                       f"{d['berkas']}".lower()]
                st.write(f"**Decoder** — {len(hd)} cocok")
                st.dataframe(hd[:500], use_container_width=True, height=420)
            st.caption(
                "Kolom **field** pada decoder berisi isi `<order>` — itulah nama "
                "field yang diekstrak, dan yang bisa Anda pakai di rule PPL. "
                "Kolom **field** pada rule berisi `<field name=...>` yang "
                "dipakai rule itu sebagai kondisi.")
