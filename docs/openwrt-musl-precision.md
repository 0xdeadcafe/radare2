# AArch64 musl: exact, near, and unrelated field benchmarks

Bead `r2corpus-lxy.9`. Tested on Radare2 6.2.7 (`2796651a59`) with a
network-disabled Bubblewrap sandbox, read-only release artifacts, and private
scratch storage. The test consumes known symbol addresses but applies neither
candidate labels nor prototypes and never executes an extracted binary.

## Inputs and independent oracle

| Role | Public artifact and selected member | FIT file SHA-256 | ELF SHA-256 |
| --- | --- | --- | --- |
| Exact reference for the **temporary** pack | [OpenWrt 24.10.5 BPI-R3 Mini recovery FIT](https://downloads.openwrt.org/releases/24.10.5/targets/mediatek/filogic/openwrt-24.10.5-mediatek-filogic-bananapi_bpi-r3-mini-initramfs-recovery.itb), `lib/libc.so` | `eca557afdeb3fce102d743191617f5d4bbaec817ba9cf9a0c7b4d2e63f5ad946` | `0b969c17c907ade793c1c78027ebbde89147f11ca1b72c237cbc11280d1f2ecb` |
| Distinct near build | [OpenWrt 25.12.0 BPI-R3 Mini recovery FIT](https://downloads.openwrt.org/releases/25.12.0/targets/mediatek/filogic/openwrt-25.12.0-mediatek-filogic-bananapi_bpi-r3-mini-initramfs-recovery.itb), `lib/libc.so` | `d7ea5788136ae0e014531c24d8c4907f630f0fecd098655344965e00befc6a81` | `2df39ef76b658fa2d8c7b6f3cff5cb0963508ce2d15250590ba5aa29efb80e4f` |
| Unrelated AArch64 library | 24.10.5 FIT, `lib/libubox.so.20240329` | Same as exact | `ca02f3a3b93406a793fb3ff5fc0544f0a04c52cd26b924129b926e5cce27e456` |

The FIT hashes matched the published `sha256sums` for their releases. The
24.10.0 and 24.10.4 recovery files were checked but rejected as *near* libc
controls: their extracted libc bytes exactly match 24.10.5. A different
firmware hash does not necessarily mean a different library build.

Use libfdt `fdt_check_full` and the inline `/images/initrd-1` `data` property
to verify `(file offset, size)` as `(4136636, 5182304)` on 24.10.5 or
`(4300196, 5515952)` on 25.12.0. Decode that XZ span alone (128 MiB decoder
memory, 64 MiB output limit) and require EOF with no unused input. Extract
only the listed regular member to stdout with `bsdtar -xOf` and hash the
binary. These are the same range rules as the [prior field check](nested-firmware-release-check.md).

`readelf -sWD` provides an oracle even when the ELF has no section headers.
The distinct image VAs below are not raw offsets by definition. The unrelated
control uses the first six alphabetically sorted defined global `FUNC` symbols
of at least 12 bytes from the separately compiled `libubox` library.

| Export | Reference VA | Near VA |
| --- | ---: | ---: |
| `strlen` | `0x63074` | `0x5f93c` |
| `memset` | `0x171a0` | `0x13740` |
| `memcmp` | `0x62380` | `0x5ec4c` |
| `memcpy` | `0x17010` | `0x135b0` |
| `strchr` | `0x62c40` | `0x5f508` |
| `strcmp` | `0x62d1c` | `0x5f5e4` |

## Ranking and outcomes

For each reference symbol, use `af @ VA; zaf sym.NAME NAME` in a fresh
reference session. `zos candidate.sdb` saves the temporary candidate.
`reload_pack` independently counted and reloaded **6/6** records, SHA-256
`81a233b982485f24af42e433d99f09a23e2ab3fc134690b9ccf915ab670d4c23`.
On each binary, load only one pack, set `zign.bytes=true` and disable graph,
refs, offset, types, and hash metrics. Run `af @ VA; zb 6 @ VA` for the
candidate or `zb 8` for the generic pack. Exact score is what Radare2 displays
as `1.00000`. No claim of provenance follows from that score.

| Pack | Sites | Correct unique | Wrong unique | Ambiguous | Misses for expected names | No exact candidate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Temporary candidate / exact libc | 6 | 6 | 0 | 0 | 0 | 0 |
| Temporary candidate / near libc | 6 | 5 | 0 | 0 | 1 | 1 |
| Temporary candidate / unrelated libubox | 6 | 0 | 0 | 0 | — | 6 |
| Shipped generic pack / exact-reference libc | 6 | 3 | 0 | 0 | 3 | 3 |
| Shipped generic pack / near libc | 6 | 3 | 0 | 0 | 3 | 3 |
| Shipped generic pack / unrelated libubox | 6 | 0 | 0 | 0 | — | 6 |

The generic pack is `musl/aarch64/musl-libc.zsig`, SHA-256
`308970fcddf1ec232a92f8e9b26b0a503ce5a0d03831e85539f960af64df13d0`. Its exact
source remains unverified; “exact reference” refers to the temporary pack
only. The candidate's five matches on the independently shipped libc are
useful for recognition, not for identifying the precise release. No pack
was changed or published, and this small sample does not estimate
corpus-wide precision.
