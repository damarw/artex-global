---
name: strix-deep-scan
description: Use when handing one target to the Strix autonomous agent.
version: 1.0.0
metadata:
  hermes:
    tags: [artex, strix, autonomous, deep-scan]
---

# Strix sebagai alat di dalam ARTEX

Strix adalah agen pentest otonom kedua. Ia **bukan pengganti** ARTEX: ARTEX memegang
scope, task, dan laporan; Strix dipakai untuk satu target yang butuh eksplorasi
panjang dengan banyak langkah.

Dua custom tool yang tersedia di setiap sesi agent:

```
strix_scan(target, instruction?, mode=quick|standard|deep, max_turns?)
   -> {"id": "...", "status": "queued"}
strix_status(id)
   -> status, detik, ekor log, direktori hasil
```

## Kapan memakai

- Target tunggal dengan permukaan luas (banyak modul, banyak peran) dan kamu ingin
  eksplorasi bertahap tanpa menyusun intent sendiri.
- Sebagai pembanding: jalankan ARTEX lebih dulu, lalu `strix_scan` pada endpoint
  yang paling mencurigakan untuk melihat apakah agen kedua menemukan jalur lain.

## Aturan

1. **Satu target per panggilan.** Jangan kirim daftar host.
2. `instruction` diisi fokus konkret (mis. "fokus IDOR dan otorisasi per peran"),
   bukan kalimat umum.
3. `mode=quick` untuk 3–5 menit, `standard` untuk eksplorasi normal, `deep` hanya
   bila diminta eksplisit — deep memakai banyak token.
4. Jangan menunggu di dalam satu langkah: panggil `strix_scan`, lanjut kerja lain,
   lalu `strix_status(id)` beberapa menit kemudian.
5. Hasil Strix masuk sebagai **bukti tambahan**, bukan temuan final. Verifikasi
   ulang request/response-nya sebelum masuk laporan.
6. Patuhi scope task dan batas non-destruktif yang sama seperti ARTEX.

## Batas teknis

Strix berjalan di host pentest-server (venv `/opt/strix-venv`, runner
`strix-runner.service` di :8899), membuat sandbox Docker sendiri, dan menyimpan hasil
di `/opt/strix-runs/<id>/`. Container ARTEX menghubunginya lewat `172.17.0.1:8899`
dengan token di `/opt/strix-runner/.token`.
