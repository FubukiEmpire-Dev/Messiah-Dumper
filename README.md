# Messiah Offset Dumper — AI Skill

**Credit: @Only_yukiDev**

Skill AI untuk analisis library Android ARM64, terutama `libGame.so` berbasis
Messiah. Berisi analyzer ELF offline, pembaca relocation Android APS2,
pencarian RTTI/vtable dan referensi kode, ekstraktor library APK, serta
pencatat dan pemeriksa bukti offset per build.

## Instalasi

Python 3.10+ dan Capstone 5:

```sh
python -m pip install -r requirements.txt
```

Di Termux, gunakan interpreter yang memiliki Capstone. Contoh:

```sh
pkg install python
python -m pip install -r requirements.txt
```

Clone repository ini sebagai direktori skill OpenCode:

```sh
git clone https://github.com/USERNAME/messiah-offset-dumper.git ~/.config/opencode/skills/messiah-offset-dumper
```

Untuk pemasangan per proyek, letakkan isi repository di
`.opencode/skills/messiah-offset-dumper/`. OpenCode juga mendukung
`.agents/skills/` dan `.claude/skills/`. Pada agent lain, gunakan direktori
skill yang didukung agent tersebut; entry point-nya tetap `SKILL.md`.

Mulai sesi baru lalu panggil `@messiah-offset-dumper`, atau minta agent
memuat skill dengan ID `messiah-offset-dumper`.

Contoh prompt:

> Pakai @messiah-offset-dumper untuk analisis work/libGame.so. Cari
> ActorComponent dan layout bone, sertakan alamat instruksi, lalu simpan
> manifest bukti. Bedakan temuan statis dari hasil uji runtime.

## Pemakaian langsung

Jalankan dari direktori repository; semua path input ditentukan lewat argumen:

```sh
python scripts/extract_apk_lib.py game.apk --list
python scripts/extract_apk_lib.py game.apk --member lib/arm64-v8a/libGame.so --out work/libGame.so
python scripts/elf_analyze.py info --so work/libGame.so
python scripts/elf_analyze.py types 'ActorComponent|Skeleton|Pose' --so work/libGame.so
python scripts/elf_analyze.py vtables ActorComponent --so work/libGame.so
python scripts/elf_analyze.py disasm 0x329c7c4 --so work/libGame.so --size 32
```

| Perintah analyzer | Hasil |
| --- | --- |
| `info` | SHA-256, build ID, segmen, jumlah simbol/relocation, cakupan unwind |
| `types REGEX` | Nama RTTI C++ dan alamat typeinfo |
| `vtables REGEX` | Kandidat vtable, slot, alamat metode, disassembly awal |
| `disasm ADDRESS...` | Disassembly ARM64 pada ELF virtual address |
| `function ADDRESS...` | Disassembly dari awal fungsi perkiraan unwind |
| `xrefs ADDRESS...` | Referensi lokal ADR/ADRP + ADD/load/store |
| `callers ADDRESS...` | Cabang langsung B/BL ke target |
| `refs ADDRESS...` | Pointer yang diselesaikan dari relocation |
| `ptrs ADDRESS...` | Pembacaan pointer dengan relocation diterapkan |

`--size` dinyatakan dalam byte, mendukung desimal maupun `0x...`.
ELF harus little-endian, 64 bit, AArch64. Input dengan section table yang
dihapus masih bisa di-fingerprint, dibaca via PT_LOAD, dan di-disassemble;
fitur yang memerlukan section metadata melaporkan keterbatasannya.

## Bukti yang bisa diulang

```sh
python scripts/verify_evidence.py capture --so work/libGame.so --site '0x329c7c4:4:Encoded component index' --out work/evidence.json
python scripts/verify_evidence.py verify --so work/libGame.so --manifest work/evidence.json --disasm
```

Contoh hasil analisis terdahulu disimpan di
[`references/example-layout.md`](references/example-layout.md) dan
[`references/example-build-evidence.json`](references/example-build-evidence.json).
Manifest contoh hanya cocok dengan SHA-256 yang tercatat. Offsetnya perlu
dianalisis ulang jika fingerprint library berubah. Verifikasi gagal dengan
exit code nonzero ketika fingerprint atau byte bukti tidak cocok.

## Uji dan GitHub

```sh
python -m unittest discover -s tests -v
```

Upload **isi folder ini** sebagai root repository GitHub. `SKILL.md`,
`scripts/`, `references/`, `tests/`, dan `requirements.txt` sudah lengkap.
Tidak ada binary game, APK, dependensi vendor, maupun path perangkat asal
yang dibutuhkan untuk menjalankan tool. `.gitignore` mengecualikan artefak
binary dan direktori kerja. ZIP pendamping memiliki satu direktori teratas
`messiah-offset-dumper/`; ekstrak lalu upload isinya.

Tool ini dikemas ulang dari analyzer dan verifier yang dipakai selama analisis
offset ARM64. MessiahDumper live merupakan proyek terpisah dan tidak disalin
ke paket ini. Lihat [alur analisis](references/workflow.md) untuk batasan teknis.
