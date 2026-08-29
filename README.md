# PPL Lab

Tempat mencoba rule Wazuh PPL sebelum dipasang ke produksi. Satu berkas
Streamlit, tidak menyentuh data maupun konfigurasi produksi.

```bash
pip install -r requirements-lab.txt
streamlit run ppl_lab.py
```

## Empat tab

| tab | isi |
|---|---|
| **Simulasi (tanpa Wazuh)** | tempel log, tulis PPL, lihat hasilnya — seluruhnya di memori, nol koneksi |
| **Decode & Index** | tempel raw log, format dideteksi otomatis, lihat field aslinya, dorong ke index uji |
| **Query** | tulis PPL, jalankan, lihat tabelnya, cetak blok siap tempel ke `agent.conf` |
| **Ruleset Wazuh** | telusuri rule & decoder dari repositori GitHub atau disk |

Pendekodean memakai **decoder dan rule Wazuh yang sungguhan** lewat API
`PUT /logtest`, jadi nama field di lab sama persis dengan yang nanti muncul di
produksi. Itu inti gunanya: berhenti menebak nama field.

## Yang ditulis dan tidak ditulis

Satu-satunya tulisan adalah index uji berprefiks `ppl-workshop-`. Lab ini
tidak menulis `agent.conf`, tidak menulis alert, dan tidak menyentuh
`wazuh-alerts-*`. Kredensial hanya ada di memori dan tidak pernah disimpan ke
disk.

## Paritas dengan produksi — baca ini

Engine produksi TIDAK menjalankan `stats` lewat PPL. PPL mengompilasinya
menjadi composite aggregation berukuran 1000 yang diurut **abjad**, sehingga
nilai terbesar bisa hilang sama sekali dan `sort` sesudahnya tidak menolong
karena pemotongan terjadi lebih dulu. Engine memakai `run_auto()` yang
menulis ulang query itu menjadi terms aggregation yang benar.

Karena itu lab mencari `pplrules.py` di folder yang sama:

- **ada** — memakai `run_auto()`, jalur dan hasilnya identik dengan produksi
- **tidak ada** — jatuh ke PPL mentah, dan memberi peringatan di layar

Letakkan `pplrules.py` di samping `ppl_lab.py` kalau ingin hasil yang bisa
dipercaya.

## Simulasi — cara utama memakai lab ini

Tab pertama tidak menyentuh jaringan sama sekali. Tempel raw log, pilih cara
menguraikannya, tulis PPL, lihat tabel hasilnya.

Lima cara mengurai: **auto** (coba JSON, key=value, lalu syslog), **JSON**,
**key=value** (Fortigate, Palo Alto), **syslog**, dan **regex PCRE2 sendiri**
dengan grup bernama `(?P<srcip>...)`. Nama grup menjadi nama field dan diberi
awalan `data.` supaya sama dengan hasil decoder Wazuh.

**Batasan simulator sengaja meniru batasan engine.** Yang ditolak transpiler
produksi juga ditolak di sini — `eval`, `dedup`, `rename`, agregasi selain
`count()`, `| where` sesudah `stats`, dan `like()` berkutip ganda. Simulator
yang menerima bentuk yang nanti ditolak produksi akan membuat Anda menulis
rule yang lulus di lab lalu gagal saat dipasang.

Satu hal yang **tidak** bisa ditiru: simulator memakai data yang Anda tempel
sendiri, sehingga tidak memperlihatkan cacat composite aggregation pada jalur
PPL produksi (batas 1000 bucket, urut abjad). Untuk data kecil hasilnya sama.

## Kalau belum ada decoder-nya

Tab Simulasi menghasilkan tiga hal turunan dari log yang Anda tempel:

**Dokumen bentuk Wazuh** — `@timestamp`, `agent.name`, `manager.name`,
`location`, `decoder.name`, `rule.{id,level,description,groups}`, `data.*`,
`full_log`. Struktur ini disalin dari dokumen yang benar-benar ada di index
`wazuh-alerts-*`, sehingga nama field di lab sama persis dengan produksi.

**Decoder dan rule XML siap tempel** — regex PCRE2 diusulkan otomatis dari
baris contoh, lalu bisa Anda sunting. Selalu `type="pcre2"`, tidak pernah
OS_Regex: sintaks itu punya jebakan terkenal (`\.` berarti SEMBARANG
karakter, bukan titik) dan tidak ada alasan memakainya untuk decoder baru.

**Pencarian decoder yang sudah ada** — supaya Anda tidak membuat ulang yang
sudah tersedia di repo.

### Kenapa decoder repo dipakai untuk MENCARI, bukan mengekstrak

Diukur pada ruleset Wazuh: **1.242 dari 1.580 decoder (79%) memakai
OS_Regex**, sintaks buatan Wazuh, bukan PCRE. Hanya 151 yang PCRE2.

Konversi OS_Regex ke PCRE bisa dilakukan — 98% berhasil dikompilasi — tetapi
menjalankannya di luar Wazuh tetap salah, karena Wazuh tidak sekadar
mencocokkan regex. Ia memakai `<prematch>` sebagai gerbang, `<parent>`
sebagai hierarki, `offset="after_prematch"`, dan yang cocok duluan yang
menang.

Diuji pada satu baris sshd: **tujuh decoder "cocok", dua menghasilkan sampah**
(`srcip=Failed`, `user=from`). Salah tangkap pada ekstraksi field jauh lebih
berbahaya daripada tidak ada ekstraksi sama sekali, karena Anda akan menulis
rule di atas field yang keliru. Karena itu repo dipakai untuk menyarankan
kandidat, bukan mengekstrak.

## Batas keamanan pada masukan pengguna

Regex dari pengguna dijalankan di server, dan Python `re` tidak punya timeout.
Satu pola katastrofik dari satu pengunjung akan menggantung seluruh aplikasi
untuk semua orang. Diuji: `^(a+)+$` terhadap 29 karakter menggantung lebih
dari 5 detik; pada masukan lebih panjang, berjam-jam.

Karena itu pola diperiksa SEBELUM dijalankan. Ditolak bila memberi kuantifier
pada grup yang isinya juga memuat `+`, `*`, atau `|` — misalnya `(a+)+`,
`(a|a)*`, `(x|y)+`. Panjang pola dibatasi 500 karakter dan baris 8.192
karakter untuk mode regex.

Heuristik, bukan jaminan. Tetapi menutup bentuk yang dikenal, dan pola wajar
seperti `from (?P<srcip>\d+\.\d+\.\d+\.\d+) port (?P<srcport>\d+)`
tetap lolos.

## Sumber rule

Backend `pplsumber.py` mengambil rule dan decoder dari tiga tempat:

| sumber | isi (diukur 2026-08-29) |
|---|---|
| `wazuh` — repo resmi `wazuh/wazuh` | 286 berkas, **4.423 rule**, 1.573 decoder |
| `socfortress` — `socfortress/Wazuh-Rules` | 75 berkas, **2.210 rule**, 105 decoder |
| `lokal` — `/var/ossec/ruleset` | 288 berkas, 4.515 rule, 1.581 decoder |

Bisa dipakai sendiri dari CLI:

```bash
python3 pplsumber.py --daftar
python3 pplsumber.py --sumber socfortress --cari crowdstrike
```

**Kuota GitHub.** Tanpa token, GitHub membatasi 60 permintaan per jam.
Karena itu backend memakai `git/trees?recursive=1` yang mengambil SELURUH
daftar berkas dalam **satu** permintaan, bukan `contents/` yang butuh satu
permintaan per direktori. Isi berkasnya diambil lewat
`raw.githubusercontent.com`, yang tidak dihitung terhadap kuota.

Hasilnya di-cache di `~/.cache/ppl-lab/`. Pengambilan pertama memakan waktu
karena setiap berkas diambil satu per satu: **SOCFortress ~30 detik**
(75 berkas), **Wazuh resmi ~113 detik** (286 berkas). Sesudah itu seketika
(0,0 detik). Angka-angka ini diukur, bukan perkiraan. Isi token GitHub di sidebar bila
kuotanya kurang — token apa pun menaikkannya jadi 5.000/jam.

## Saran group berdasarkan jendela waktu

Tab Query menyarankan group mana yang cocok, dibaca dari jendela waktu di
body Anda:

| jendela | group | dijalankan tiap |
|---|---|---|
| `now-5m` | `rule5m` | 5 menit |
| `now-15m` | `rule15m` | 15 menit |
| `now-30m` | `rule30m` | 30 menit |
| `now-1h` | `rule1h` | 1 jam |

**Jendela dan interval WAJIB sama**, dan salahnya senyap:

- jendela lebih **pendek** dari interval — ada rentang waktu yang tidak
  pernah diperiksa; rule kelihatan sehat, temuan hilang diam-diam
- jendela lebih **panjang** dari interval — rentang yang sama diperiksa
  berulang; alert yang sama dikirim berkali-kali

Body tanpa jendela waktu ditolak dengan penjelasan: penjadwal berjalan
berkala tetapi query menyapu seluruh riwayat index, sehingga himpunan yang
diperiksa membeku.

## Di Streamlit Community Cloud

Streamlit Cloud berjalan di internet publik dan **tidak bisa menjangkau Wazuh
indexer maupun API Anda**, yang berada di jaringan internal. Jangan membuka
Wazuh ke internet demi ini.

Yang berfungsi di sana:

| tab | Streamlit Cloud | dijalankan sendiri (sejaringan dengan Wazuh) |
|---|---|---|
| **Simulasi** | **ya** | ya |
| **Ruleset** | **ya** | ya |
| Decode & Index | tidak | ya |
| Query | tidak | ya |

Dua tab utama berjalan penuh di Streamlit Cloud. Tab Decode dan Query
membutuhkan Wazuh sungguhan dan hanya berguna bila lab dijalankan sejaringan
dengannya.

App ini memeriksa sendiri apakah indexer terjangkau, lalu menjelaskan
keadaannya di layar alih-alih menampilkan tombol yang pasti gagal.
Pemeriksaannya berdasarkan **kemampuan**, bukan menebak nama lingkungan.

Sumber `lokal` (`/var/ossec/ruleset`) otomatis disembunyikan bila foldernya
tidak ada, jadi di Streamlit Cloud hanya sumber GitHub yang ditawarkan.

Catatan lain untuk Streamlit Cloud: filesystem-nya sementara, sehingga cache
`~/.cache/ppl-lab/` hilang setiap redeploy dan pengambilan pertama akan
memakan ~30 detik lagi. Kuota GitHub 60/jam berlaku per alamat IP kontainer,
jadi untuk app yang ramai sebaiknya isi token GitHub.

**Main file path** saat deploy: `ppl_lab.py`

## Kebutuhan

- Wazuh indexer yang bisa dijangkau (default `https://127.0.0.1:9200`)
- API Wazuh (default `https://127.0.0.1:55000`) untuk pendekodean
- Folder `/var/ossec/ruleset` bila ingin tab Ruleset terisi; salin foldernya
  bila lab dijalankan di luar manager

Streamlit menarik sekitar 37 paket (~107 MB wheel, ~437 MB terbuka). Lab ini
dirancang untuk **mesin pengembangan**, bukan untuk dipasang di manager
airgap. Yang menyeberang ke airgap cukup blok rule hasil racikannya.

## Alur kerja yang dimaksudkan

```
dev box (lab ini)                    manager airgap
──────────────────                   ──────────────
raw log dari client
   ↓ Decode & Index
ppl-workshop-<nama>
   ↓ Query, sampai cocok
   ↓ ganti source ke wazuh-alerts-*
blok rule  ─────── salin ──────────▶ tempel ke agent.conf
                                     wodle menjalankannya tiap jam
```
