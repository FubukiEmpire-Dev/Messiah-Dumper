# Contoh analisis satu build

Hasil berikut berasal dari analisis statis `libGame.so` ARM64 berukuran
118845672 byte. Fingerprint lengkap dan 28 rekaman instruksi ada di
[`example-build-evidence.json`](example-build-evidence.json). Binary tidak
disertakan. Jangan menerapkan nilainya ke build lain tanpa analisis ulang.

## Entity dan komponen

| Field | Offset | Pemilik -> isi | Bukti instruksi/fungsi |
| --- | --- | --- | --- |
| `ActorBase` | `0x744c0b0` | Global -> actor manager | Getter `0x48f5054` |
| `PStruct` | `0x40` | IEntity -> array pointer komponen | `0x329c7cc` |
| `LocalActorComponent` | `0xA1` | IEntity -> byte indeks encoded | `0x329c7c4` |
| `ActorComponent` | `0x18` | MessiahAvatarPropsImp -> native ActorComponent | Constructor `0x48f5c38`, store `0x48f5c60`, reader `0x328f6f8` |
| `Actor` | `0xB8` | ActorComponent -> Actor/Skeleton | `0x329c7dc`, sinkronisasi `0x3256b78` |
| `ActorProps` | `0x238` | Actor -> MessiahAvatarPropsImp | `0x48ec3e8`, `0x48ec48c` |
| `InWorld` | `0x173` | Actor/Skeleton -> bool | `0x3256078` |
| `CharCtrlComponent` | `0x18` | PyCharCtrlComponent -> native CharCtrlComponent | `0x5697b40` -> pemanggilan metode `0x548c654` |
| `PhysicsSpaceComponent` | `0xA8` | Native CharCtrlComponent -> physics space | `0x5484a80`, juga `0x5484e6c` |
| `IEntity` | `0x40` | Native component -> IEntity | `0x328f6fc` |
| `IEntityPosition` | `0x7C` | IEntity -> tiga float posisi | `0x5484a1c`, `0x5484a20` |
| `WorldMatrix` | `0x58` | IEntity -> transform dunia 48 byte | `0x328f710`, pemakaian `0x4c48108` |

Pembacaan lokal mengikuti indeks per entity:

```text
encoded = read_u8(entity + 0xA1)
if (encoded & 0x80) == 0: komponen tidak tersedia
array = read_u64(entity + 0x40)
component = read_u64(array + (encoded & 0x7F) * 8)
actor = read_u64(component + 0xB8)
```

Instruksi asli memakai `ldrsb` lalu menguji bit tanda pada register 32 bit;
menguji bit `0x80` dari byte unsigned ekuivalen. Periksa null pada tiap
pointer saat mengimplementasikan pembaca. Slot tetap `array+0x10` tidak
mengikuti mekanisme seleksi komponen yang terlihat pada binary.

## Bone dan nama

| Field | Offset/nilai | Pemilik -> isi | Bukti |
| --- | --- | --- | --- |
| `AnimationCore` | `0x18` | Actor/Skeleton -> Pose | `0x25bb66c` |
| `BoneArray` | `0x10` | Pose -> awal array bone | `0x25ac8c4` |
| `BoneStride` | `0xA0` | Ukuran tiap elemen bone | `0x25ac8c0` |
| `BoneTransform` | `0x30` | Bone -> transform skeleton-space 48 byte | `0x4c48090` |
| `BoneParentIndex` | `0x94` | Bone -> signed int16, `-1` tanpa parent | `0x4c48280` |
| `BoneInformation` | `0x88` | Bone -> metadata | `0x25aa978`, store pada end-`0x18` |
| `BoneName` | `0x58` | Metadata -> entry nama | `0x25aaa00`, accessor `0x2b84504` |

Urutan nama:

```text
metadata = read_u64(bone + 0x88)
entry = read_u64(metadata + 0x58)
characters = read_u64(entry)
length = read_u32(entry + 0x0C)
hash = read_u32(entry + 0x10)
```

Accessor `0x2b84504` membaca pointer karakter melalui entry. Panjang dibaca
di `0x2b844ec` dan hash di `0x2b8469c`. `BoneName` bukan C-string langsung.
Transform bone dimulai pada `+0x30`, dengan translasi mulai `+0x54`;
`bone+0x58` berada di dalam transform, sedangkan `IEntity+0x58` memiliki
makna transform entity tersendiri.

## Batas validasi

Semua nilai di atas merupakan hasil analisis statis. Tidak ada proses game
aktif ketika validasi terakhir dilakukan. Iterasi actor manager, pointer
runtime, dan indeks bone per model belum tervalidasi lewat memori live.
Pemeriksaan sintaks C++ pada pembaca yang diubah lulus; itu bukan full build
atau bukti perilaku runtime.

Jika memiliki binary dengan fingerprint yang cocok, jalankan dari root skill:

```sh
python scripts/verify_evidence.py verify --so work/libGame.so --manifest references/example-build-evidence.json --disasm
```
