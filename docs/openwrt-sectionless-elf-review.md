# Field firmware to sectionless ELF: OpenWrt AArch64

This review extends the [real FIT validation](nested-firmware-release-check.md#openwrt-24105-bpi-r3-mini-recovery-fit)
under Beads epic `r2corpus-lxy`. Radare2 6.2.7 (`2796651a59`) and the tools
below ran without networking inside Bubblewrap with read-only inputs and
private scratch storage. No firmware or ELF was executed. No names or types
were assigned from signature scores.

## Firmware and initramfs ranges

Reused the approved OpenWrt 24.10.5 BPI-R3 Mini mini-initramfs recovery FIT,
SHA-256 `eca557afdeb3fce102d743191617f5d4bbaec817ba9cf9a0c7b4d2e63f5ad946`.
The verified inline FIT range at file offset **4,136,636**, length **5,182,304**,
was decoded as XZ with 128 MiB decoder memory, 64 MiB output cap, EOF reached,
and no unused input. The resulting 30,288,896-byte CPIO SHA-256 is
`51d726688abc262d1df826045d4e3d9781c6ee009d6c8dbaf26a3a31b09b7825`.

Gross extraction is unnecessary: GNU `cpio -i --to-stdout lib/libc.so` and
`bsdtar -xOf ... lib/libc.so` agreed byte-for-byte on the selected member. The
raw CPIO record begins at offset **11,408,024** in the *decoded archive*.
`pfj.cpio_newc @ 11408024` reports magic `070701`, filename length 12 including
the NUL, and payload length **590,852**. The aligned data starts at
**11,408,148**, not at the same offset in the compressed firmware. The slice
and both extractors yielded ELF SHA-256
`0b969c17c907ade793c1c78027ebbde89147f11ca1b72c237cbc11280d1f2ecb`.

## ELF metadata and address kinds

The ELF is AArch64, 64-bit LE, with no section-header table. Ordinary
`readelf --dyn-syms` returned no rows, which is not evidence of no symbols.
Use `readelf -sWD` (dynamic information) and `readelf -lW` (program headers),
then compare selected names, addresses and sizes to Radare2 `isj`/`iSSj`.
All six selected exported functions agreed. Radare2 accepted two `LOAD`
ranges with the same coordinates as GNU `readelf`:

| Permissions | File offset | Image VA | File bytes | Memory bytes |
| --- | ---: | ---: | ---: | ---: |
| `R E` | `0x0` | `0x0` | `0x89964` | `0x89964` |
| `RW` | `0x8ea60` | `0x9ea60` | `0x19a4` | `0x44b8` |

`optind` is file-backed: image VA `0xa03dc` maps to file offset `0x903dc`.
`environ` is at image VA `0xa2008` in the zero-filled `LOAD` tail. It has no
file bytes and Radare2 uses `0xffffffffffffffff` as its `paddr` sentinel.
Use `p_filesz`, not `p_memsz`, when converting a VA into a raw file offset.
A symbol index or image VA is not a file address or runtime ASLR address.

## A clean load yielded a mix of hits and misses

The generic corpus `musl/aarch64/musl-libc.zsig` reloaded **7,985/7,985**
(SHA-256 `308970fcddf1fc232a92f8e9b26b0a503ce5a0d03831e85539f960af64df13d0`).
This is not a claimed exact-build pack for the firmware ELF. From a clean
session, load only that pack, enable `zign.bytes`, disable
`zign.graph`, `zign.refs`, `zign.offset`, `zign.types`, and `zign.hash`.
For each oracle image VA run `af @ VA; zb 8 @ VA`. These are ranking results,
not labels applied by `z/`; none of the displayed rankings saturated at
an exact score (all eighth-place or last available results were below 1.0).

| Export | Image VA | Bytes | Best displayed byte candidate | Exact-score result |
| --- | ---: | ---: | --- | --- |
| `strlen` | `0x63074` | 88 | `strlen` (0.60870) | miss |
| `memset` | `0x171a0` | 260 | `memset` (1.00000) | correct |
| `memcmp` | `0x62380` | 48 | `memcmp` (1.00000) | correct |
| `memcpy` | `0x17010` | 396 | `memcpy` (0.82576) | miss |
| `strchr` | `0x62c40` | 44 | `getprotobynumber` (0.53846) | miss |
| `strcmp` | `0x62d1c` | 40 | `strcmp` (1.00000) | correct |

This one build is evidence for three correctly ranked exact-score candidates
and three misses. It does not identify the source build, quantify general
precision, test the entire libc, or justify relaxing the score threshold.

## Follow-up validation in Beads

| Bead | Completion evidence |
| --- | --- |
| `r2corpus-lxy.9` (done) | [Exact, near, and unrelated field controls](openwrt-musl-precision.md), with an independently identified temporary exact pack and separate measurements for the shipped generic pack. |
| `r2corpus-lxy.10` (done) | [Sectionless ELF provenance regression](../symbols/README.md): dynamic oracle, file-backed vs. virtual-only and unmapped addresses, and wrong-build rejection. |
| `r2corpus-lxy.11` (done) | [External FIT regression](fit-external-data-check.md) against both U-Boot offset forms and an inline control. |

This review does not duplicate the [verified Jammy pilot](zlib-candidate-check.md)
from `r2corpus-lxy.2`. The legacy zlib pack's source remains unknown;
`r2corpus-6t2` has a separate [matching-toolchain measurement](rust-pack-validation.md#measured-rust-1950-reference).
