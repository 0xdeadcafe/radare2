# Format Definitions

Structure definitions for parsing firmware headers with r2's `pf` command.
Available under `~/.local/share/radare2/format/` in a standalone checkout.

## Usage

```r2
# Load all format definitions
. \~/.local/share/radare2/format/firmware.pf

# Parse a header at a file offset, without changing the session endianness
pf.uimage_header @ 0x1000 @e:cfg.bigendian=false

# List all loaded formats
pf.
```

### Endian selection

On Radare2 6.2.7, `@e:cfg.bigendian=...` changes the setting for one print
command and restores it afterwards. The `pf` format character `e` *flips* that
baseline; it does not set big-endian unconditionally.

| Template | Scoped value |
| --- | --- |
| `uimage_header`, `seama_header`, `ubi_ec_header`, `ubi_vid_header`, `fit_header` (leading `e`, big-endian data) | `@e:cfg.bigendian=false` |
| LE templates with no flip, including TRX, SquashFS v4, Android and decoded ARM64 Linux Image | `@e:cfg.bigendian=false` |
| JFFS2 node or dirent (no flip) | `false` for LE magic bytes `85 19`, `true` for BE bytes `19 85` |
| ASCII-only formats such as CPIO newc | No endian setting needed |

Scope data-header decoding separately from code analysis. The
[synthetic smoke test](../docs/firmware-smoke-test.md) checks asymmetric fields
and file offsets for its toggling formats and LE/BE controls, starting from
both ambient modes. The separate [UBI layout check](../docs/ubi-volume-validation.md)
exercises EC/VID coordinates. These fixtures do not certify field layouts.
For a verified MIPS BE ELF ABI record, load `format/mips-elf.pf` and scope
`pfj.mips_abiflags_v0` to `@e:cfg.bigendian=true` at the program header's
file offset. See the [live MIPS check](../docs/mips-pe-fit-validation.md#mips-soft-float-preflight).

## Quick Triage Workflow

```r2
# 1. Identify the format via magic scan
/m $(%HOME)/.local/share/radare2/magic/firmware.magic
s hit0_0

# 2. Load all formats
. \~/.local/share/radare2/format/firmware.pf

# 3. For example, parse a legacy U-Boot header at the current offset
pf.uimage_header @e:cfg.bigendian=false
```

## Available Formats

### Generic Firmware

| Format | Magic | Size | Description |
|--------|-------|------|-------------|
| `pf.uimage_header` | 0x27051956 | 64 B | U-Boot image header (big-endian) |
| `pf.arm64_linux_image` | `ARMd` at +56 | 64 B | Modern decoded ARM64 Linux Image (LE). `image_size` is not a readable file bound. See [validation](../docs/readiness-unwind-image-validation.md#decoded-arm64-linux-images). |
| `pf.trx_header` | "HDR0" | 28 B | Broadcom TRX firmware |
| `pf.seama_header` | 0x5EA3A417 | 12 B | SEAMA fixed prefix (BE); an image entity's 16 B digest follows |
| `pf.squashfs_super` | "hsqs" | 96 B | SquashFS v4 LE superblock; legacy `sqsh` layout not verified |
| `pf.squashfs_meta` | None | 2 B | LE metadata header at a verified block start; mask with `0x7fff` for stored length. See [nested metadata validation](../docs/squashfs-metadata-validation.md). |
| `pf.ubi_ec_header` | "UBI#" | 64 B | UBI erase counter (big-endian) |
| `pf.ubi_vid_header` | "UBI!" | 64 B | UBI volume ID, at `PEB base + vid_hdr_offset` (big-endian) |
| `pf.jffs2_node` | 0x1985 | 12 B | JFFS2 node header |
| `pf.cpio_newc` | `070701` / `070702` | 110 B | CPIO newc/CRC ASCII header, including `check` at +102 |
| `pf.android_boot` | "ANDROID!" | 1632 B | Android boot v0 (LE, legacy name) |
| `pf.android_boot_v1` | "ANDROID!" | 1648 B | Android boot v1 (LE) |
| `pf.android_boot_v2` | "ANDROID!" | 1660 B | Android boot v2 (LE) |
| `pf.android_boot_v3` | "ANDROID!" | 1580 B | Android boot v3 (LE) |
| `pf.android_boot_v4` | "ANDROID!" | 1584 B | Android boot v4 (LE) |
| `pf.android_vendor_boot_v3` | "VNDRBOOT" | 2112 B | Android vendor boot v3 (LE) |
| `pf.android_vendor_boot_v4` | "VNDRBOOT" | 2128 B | Android vendor boot v4 (LE) |
| `pf.android_vendor_ramdisk_entry_v4` | — | 108 B | One vendor ramdisk table entry (LE) |
| `pf.fit_header` | 0xD00DFEED | 40 B | FDT v17 header (BE); shared by DTB and FIT |

### DJI xV4 Container

| Format | Size | Description |
|--------|------|-------------|
| `pf.dji_xv4_header` | 64 B | xV4 package header (Phantom, Mavic, Spark, Inspire) |
| `pf.dji_xv4_entry` | 52 B | xV4 module entry (follows header, one per module) |

```r2
. ~/.local/share/radare2/format/firmware.pf
pf.dji_xv4_header @ 0
# Jump to first module entry (at header size offset)
pf.dji_xv4_entry @ 64
```

### DJI IM\*H Signed Module

| Format | Size | Description |
|--------|------|-------------|
| `pf.dji_imah_header` | 192 B | IM\*H module header (name, type, version, crypto params) |
| `pf.dji_imah_chunk` | 32 B | IM\*H chunk header (offset, size, flash address) |

```r2
pf.dji_imah_header @ 0
# Payload starts after header_size + signature_size
```

### Ambarella Camera Firmware

| Format | Size | Description |
|--------|------|-------------|
| `pf.amba_a9_header` | 40 B | Ambarella A9 main header (model, version, CRC) |
| `pf.amba_mod_entry` | 8 B | Ambarella module entry |
| `pf.amba_part_header` | 256 B | Ambarella partition header (magic at +24) |
| `pf.amba_romfs_header` | 2048 B | Ambarella ROMFS partition |
| `pf.amba_romfs_entry` | 128 B | Ambarella ROMFS file entry |

### DJI DUPC Protocol

| Format | Description |
|--------|-------------|
| `pf.dji_dupc55_hdr` | DUPC 0x55 packet header (4 B: magic + length_ver + hcrc) |
| `pf.dji_dupc55_full` | DUPC 0x55 full 13-byte header (src, dst, seq, cmd_type, cmd_set, cmd_id) |
| `pf.dji_wifi_cmd_exec` | DUPC EXEC_COMMAND frame (cmd_set=7, cmd_id=0x10) — RCE injection frame |
| `pf.dji_wifi_set_ssid` | DUPC SET_SSID frame |
| `pf.dji_wifi_set_password` | DUPC SET_PASSWORD frame |
| `pf.dji_dupcab_hdr` | DUPC 0xAB packet header |

### DJI Other

| Format | Description |
|--------|-------------|
| `pf.dji_mvfc_header` | Mavic FC encrypted container (41 B) |
| `pf.dji_flyc_param` | FlyC parameter table entry (hash + type + name) |
| `pf.dji_key_info` | DJI encryption key info block |

## Selecting an Android boot layout

Open with `r2 -NN -n boot.img` to use file offsets. Confirm the first eight
bytes are `ANDROID!` and the file contains at least `0x2c` bytes. Set
`e cfg.bigendian=false` and read `pv4 @ 0x28`. Then load `firmware.pf` and use
the matching layout above, after checking the file is at least that header
size. Use `. \~/.local/share/radare2/format/firmware.pf` to load the formats
from the default corpus location. Do not guess a layout for an unknown version.
`VNDRBOOT` uses the vendor boot layouts below instead. Header sizes exclude
padding. Android boot v3/v4 use 4096-byte pages; for raw file positions the
kernel starts at `4096`, and the ramdisk starts at `4096 + align_up(kernel_size, 4096)`.
Check both spans against the file length before printing data. Radare2 6.2.7's
built-in loader presents incorrect section offsets for the v3/v4 fixtures;
use raw mode until the [native mapping check](../docs/firmware-smoke-test.md#checking-native-android-mapping)
passes on the version being used. Named fields do not validate signatures.

## Selecting an Android vendor_boot layout

Open in raw mode (`r2 -NN -n vendor_boot.img`), confirm `VNDRBOOT` and at least
12 bytes, set `e cfg.bigendian=false`, and read `pv4 @ 0x08`. Select the v3 or
v4 header format only after confirming the file contains the full header.
V3 has no ramdisk table. The page size comes from this header, not `boot.img`.

For v4, use the following file offsets, where `align_up(n)` rounds *each* size
up to the header's `page_size`:

```text
ramdisk_base = align_up(header_size)
dtb_base     = ramdisk_base + align_up(vendor_ramdisk_size)
table_base   = dtb_base + align_up(dtb_size)
entry_i      = table_base + i * vendor_ramdisk_table_entry_size
fragment_i   = ramdisk_base + ramdisk_offset   # offset from entry i
```

`kernel_addr`, `ramdisk_addr`, `tags_addr`, and `dtb_addr` are load addresses,
not file offsets. Before printing entries, check the header size matches the
version, the page size is valid and nonzero, each computed span fits the file,
and the count and stride fit the declared table. The supplied entry template
expects a 108-byte stride. A fragment's offset and length must stay in the
vendor ramdisk section. `board_id` contains vendor-defined words; the format
does not interpret them. See AOSP's
[`unpack_bootimg.py`](https://android.googlesource.com/platform/system/tools/mkbootimg/+/refs/heads/main/unpack_bootimg.py)
for the section layout and the [synthetic fixture](../docs/firmware-smoke-test.md)
for a worked comparison of table and fragment offsets. The [real vendor_boot
and FIT check](../docs/nested-firmware-release-check.md) distinguishes declared
container lengths, inner payload offsets, and compression evidence.

## FIT external data

For standalone FIT files, the [external-data check](../docs/fit-external-data-check.md)
verifies that `data-offset` is relative to the aligned FDT end, while
`data-position` is relative to the FIT start. Neither offset comes from a load
address, and the FDT tree size need not equal the file size.

## zlib memory structures

Load `. \~/.local/share/radare2/format/zlib.pf` and use `pf.z_stream_lp64` /
`pf.gz_header_lp64` on verified x86-64 Linux targets, or the `_ilp32` versions
on i386 Linux. These formats describe in-memory, little-endian structures, not
file headers. See the [compiler-oracle check](../docs/zlib-abi-smoke-test.md).
Native zlib-ng has a different stream layout: use `pf.zng_stream_lp64` only
for the verified [Linux x86-64 native API](../docs/zlib-ng-abi-check.md).

## Format String Syntax

| Char | Type | Size |
|------|------|------|
| `d` | dword | 4 B |
| `w` | word | 2 B |
| `b` | byte | 1 B |
| `q` | qword | 8 B |
| `z` | null-terminated string | variable |
| `[N]z` | fixed-length string | N B |
| `[N]d` | array of N dwords | 4N B |
| `e` | toggle endianness | — |
| `x` | hex dword | 4 B |

See `pf??` in r2 for the complete format specifier list.
