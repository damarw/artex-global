---
name: artex-local-tools
description: Use when running the local tooling inside the ARTEX container.
version: 1.0.0
metadata:
  hermes:
    tags: [artex, tools, bughunter, guardrail]
---

# Tool lokal di dalam container ARTEX

Tiga tool ini tersedia di setiap sesi agent. Pakai sebelum menulis ulang fungsinya.

## 1. claude-bughunter CLI — `/opt/claude-bughunter/scripts/cbh.py`

Runner deterministik, tanpa LLM:

```
python3 /opt/claude-bughunter/scripts/cbh.py {recon,surface,diff,classify,triage,report,scope}
```

- `recon <url>` — inventaris permukaan serangan
- `surface <url>` — daftar endpoint/parameter
- `diff` — bandingkan dua hasil recon
- `classify <url>` — petakan endpoint ke kelas kerentanan
- `triage`, `report`, `scope` — validasi temuan dan susun laporan

85 skill pendamping ada di `/app/skills/bb-*` (metodologi, hunt per kelas, triage, hygiene bukti).

## 2. deeptool — `/opt/deeptool`

Kill switch + anggaran percobaan untuk aksi tingkat eksploitasi (L2+).

```
python3 /opt/deeptool {enable,disable,stop,status,run,record,log,serve}
```

Aturan pakai: setiap aksi proof-of-access atau impact terkontrol WAJIB lewat `deeptool run`.
Ini guardrail, bukan sandbox — destructive (enkripsi, drop, delete massal) tetap diblokir;
RCE dan shell boleh di mode deep dengan persetujuan manusia.

## 3. Sigma rules — `/app/detections/sigma`

Lima aturan deteksi untuk aktivitas ARTEX sendiri (user-agent enrich, guard audit framing,
recording proxy CA, self-update egress, destructive command hunting). Rujuk saat menulis
laporan yang butuh sudut pandang defender.


## 4. Binary pemindaian (sudah ada di image)

```
nuclei · sqlmap · ffuf · httpx · katana · dalfox · jwt_tool · searchsploit
commix · ysoserial · interactsh-client · nuclei-templates (31 set ter-bake)
```

Jangan menulis ulang fungsinya. Panggil langsung dengan batas waktu dan satu target per perintah.

## 5. `pentest` — satu pintu untuk semua alat

```
pentest info                  versi semua alat
pentest recon   <target>      httpx -> katana -> ffuf ringkas
pentest probe   <target>      httpx saja
pentest crawl   <target>      katana (JS-aware)
pentest paths   <target>      ffuf wordlist path
pentest scan    <target>      nuclei template kritis/tinggi
pentest sqli    <url>         sqlmap (gerbang deep)
pentest xss     <url>         dalfox (gerbang deep)
pentest poc     <cve|produk>  searchsploit
pentest exploit <module>      metasploit (tidak terpasang bila INSTALL_MSF=0)
pentest shell   <cmd...>      shell di balik gerbang deep
pentest gate    <enable|disable|stop|status|log>
```

Setiap perintah tercatat di audit deeptool dan keluarannya disimpan di `/app/data/deep/runs/`,
jadi bisa langsung dilampirkan sebagai bukti temuan.

## Urutan kerja yang disarankan

```
pentest probe → pentest crawl → pentest scan → cbh classify → hunt-* skill →
pentest sqli/xss (L2+, lewat gerbang) → triage → report
```
