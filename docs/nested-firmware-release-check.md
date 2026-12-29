# Nested payload validation on two firmware releases

Bead `r2corpus-lxy.7`. Checked on Radare2 6.2.7 (`2796651a59`), with
read-only inputs and disposable scratch space in a network-disabled
Bubblewrap sandbox. Neither image was booted or executed. Both image hashes
matched the publishers' lists. All offsets below are absolute **file offsets**
and all numbers are decimal unless noted. These checks establish payload
ranges, not authenticity, safe flashing, or runtime mapping.

## LineageOS `bluejay` vendor_boot v4 (2026-12-26)

[Download](https://mirrorbits.lineageos.org/full/bluejay/20261226/vendor_boot.img),
[publisher metadata](https://download.lineageos.org/api/v2/devices/bluejay/builds).
File size 67,108,864; SHA-256 `86593bc8ca7dbab034bdb5b244da705d5831c571e808796f8daed516c8913a3b`.

Use the [pinned AOSP unpacker](firmware-artifact-intake.md#public-release-validation-on-radare2-627-2796651a59)
(`--boot_img vendor_boot.img --out scratch`) as the extraction oracle. Read
`pfj.android_vendor_boot_v4` with `-NN -n` and a little-endian baseline.
The 2,128-byte header spans two 2,048-byte pages. The corpus header matched
all checked size/count fields. The aggregate ramdisk is `(4096, 29016083)`;
the table is `(29558784, 216)` with two 108-byte entries. Apply
`pfj.android_vendor_ramdisk_entry_v4` at the table plus the indexed stride.
Compare type, offset and size to the little-endian entry bytes and AOSP.
Before slicing, check each fragment stays inside the aggregate; the second
fragment begins at aggregate-relative offset 22,889,277, not an absolute
file offset. Each slice below matched the AOSP output byte for byte.

| File | File offset | Declared bytes | SHA-256 |
| --- | ---: | ---: | --- |
| vendor ramdisk 00 | 4,096 | 22,889,277 | `c31c620a54339f1257ebe36f91f1f51bf657e5ebf091fc78a9c4263ab8f825fc` |
| vendor ramdisk 01 | 22,893,373 | 6,126,806 | `b0b06ca01d5a5afe14fae2622d4110ccbe61413e73a49ca65ebe9bcba258f326` |
| DTB | 29,022,208 | 536,176 | `3c7ded98045a87db61ad2a17b4f9185e58d29f1fecf2c01754eea00974136a0e` |
| bootconfig | 29,560,832 | 77 | `3eb26344acf84de358460ffc481c7438f93f750a3acbbedcb1ecb4cdf146cba8` |

Both ramdisk fragments have legacy LZ4 magic and decoded from only the
bounded slices via `lz4 -dc` with a 64 MiB per-fragment output cap. Outputs
start with CPIO newc; inner files were not extracted. Outputs are 46,846,208
bytes (`30f4ddba9bd35ee1576f3a03508e781b0e637bf60e98d7ed5d88a98f7e88f44c`)
and 21,363,456 bytes (`ce7f38ce350ff24e79f71e4a9556719895a02fca70cc01db8d692b9fc92b5bac`).
AOSP's declared input lengths were verified; LZ4 internal input consumption
was not separately instrumented. The [DTB sequence and bootconfig follow-up](vendor-boot-dtb-sequence-check.md)
checks both blobs in the DTB range and the separate bootconfig bounds.

## OpenWrt 24.10.5 BPI-R3 Mini recovery FIT

[Download](https://downloads.openwrt.org/releases/24.10.5/targets/mediatek/filogic/openwrt-24.10.5-mediatek-filogic-bananapi_bpi-r3-mini-initramfs-recovery.itb),
[publisher checksums](https://downloads.openwrt.org/releases/24.10.5/targets/mediatek/filogic/sha256sums).
File size 9,371,648; SHA-256 `eca557afdeb3fce102d743191617f5d4bbaec817ba9cf9a0c7b4d2e63f5ad946`.

`pfj.fit_header @ 0 @e:cfg.bigendian=false` matched the fixed big-endian
header fields. FDT `totalsize` is 9,350,200, **not** the file length.
libfdt 1.8.1 (`fdt_check_full`) accepted that declared span. Using `fdtget`,
`/configurations` selects `config-mt7986a-bananapi-bpi-r3-mini`, which names
`kernel-1`, `initrd-1`, and `fdt-1`. For each `/images` node, libfdt
`fdt_getprop(..., "data", &size)` gave an inline data pointer and length;
subtract the input buffer base to get the file offset and verify the slice
fits within `totalsize`. This procedure is for **inline** FIT data only.
`fdtget`/libfdt were used from a signature-verified Arch package, extracted
into temporary storage, not installed.

| FIT node | File offset | Declared bytes | SHA-256 |
| --- | ---: | ---: | --- |
| `kernel-1` | 232 | 4,136,083 | `8bcf0d34a77e831fba0a75e56ca37680e4df0ff47773a18fbb3993f98d517a6b` |
| `initrd-1` | 4,136,636 | 5,182,304 | `b768c2408020d9c6e764f35a244e88b08a0a6a9befca54b5bf7c5615f871fc44` |
| `fdt-1` | 9,319,212 | 29,582 | `5c0eba6d7c63ea420c112294758af278f6fbc575b6ee18565734ab3699c19db4` |

The kernel declares LZMA. The initrd **omits** the FIT `compression` property,
but its bytes are XZ (independent `file` identification and XZ decode), not an
uncompressed CPIO stream. Python `LZMADecompressor` in explicit ALONE/XZ
modes reached EOF with no unused input. Both outputs were capped at 64 MiB;
the XZ decoder required a 128 MiB memory cap (64 MiB was insufficient). Kernel
output was 12,625,928 bytes, SHA-256
`4599d3956cfaad8cd736e532c8ffd1bc8ee74248657546f1c84be0b7c09ba1d7`.
The initrd decoded to 30,288,896 bytes beginning `070701`, SHA-256
`51d726688abc262d1df826045d4e3d9781c6ee009d6c8dbaf26a3a31b09b7825`.
The FIT trailer and signed/external-data configurations were not interpreted.
