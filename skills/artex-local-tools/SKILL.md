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

## Urutan kerja yang disarankan

```
cbh recon → cbh surface → classify → hunt-* skill → deeptool run (L2+) → triage → report
```
