# Validate an approved firmware image without booting it

Bead: **`r2corpus-lxy.3`**. See the public release results below. Use
explicitly approved local regular files in an approved isolated environment.
Do not extract from a running device or publish the image. `-NN` disables
startup scripts and external plugins; it does not isolate a parser.

1. **Record identity and scope.** Record the approved source/release, SHA-256,
   byte count, Radare2 version, and whether the artifact starts at the actual
   header or is an outer container. Keep working copies and independently
   extracted payloads temporary. Record the offset relative to the original
   file if testing a selected inner image.
2. **Android boot v3/v4:** use AOSP `unpack_bootimg --boot_img IMAGE --out OUT`
   as the independent parser. Confirm `ANDROID!` and version first; the
   instructions do not apply to `VNDRBOOT`. Compare its kernel and ramdisk
   file sizes and hashes with the raw slices. Kernel starts at 4096, ramdisk
   at `4096 + align_up(kernel_size, 4096)`. For v4, reconcile any nonempty
   boot signature separately; do not interpret a decoded size as validation
   of a signature. Confirm offsets and sizes from the corpus header with:

   ```sh
   r2 -NN -nq -e scr.color=0 -c '. format/firmware.pf; pfj.android_boot_v4 @ 0 @e:cfg.bigendian=false' "$image"
   ```

   Use `android_boot_v3` for version 3. Separately run `r2 -NN -q -e scr.color=0
   -c iSj "$image"` and compare native `(paddr, size)` to each independently
   verified range. Keep native mismatches under `r2corpus-5pq`; do not allow
   them to overwrite raw file-offset evidence.
3. **Legacy U-Boot uImage:** start with a standalone single-payload legacy image;
   use U-Boot `dumpimage -l IMAGE` for the format and sizes. Compare with
   `pfj.uimage_header @ 0 @e:cfg.bigendian=false` in a raw r2 session after
   sourcing `format/firmware.pf`. Payload starts at file offset 64, not the
   header's load or entry address. Cross-check the header-reported length
   against `dumpimage` and raw bounds; verify the data CRC32 over exactly that
   span using an independent CRC32 implementation. CRC32 detects accidental
   corruption, not authenticity. Record native mapping only if the loader
   offers one. Stop and use a format-specific parser for FIT, multi-image,
   compressed wrappers or vendor-specific trailers; a magic hit is not a
   verified extraction.
4. **Compare raw slices without trusting the default block size.** For each
   payload, reject negative offsets/sizes, an offset past EOF, or any length
   exceeding `file_size - offset` before reading. Compare hashes with the
   independent extraction where available. Record `artifact digest, payload,
   expected (file offset, size), observed (file offset, size), SHA-256` and
   exact commands. Header decoding, native mapping, and payload extraction
   each get their own pass/fail/skip result.

Do not substitute the [synthetic firmware regression](firmware-smoke-test.md)
for results on a field image. Record any unavailable artifact or tool as a skip.

## Public release validation on Radare2 6.2.7 (`2796651a59`)

The operator approved downloading public release images into `/tmp`. Both
files matched their publishers' listed SHA-256. Parsers ran in Bubblewrap
without networking, with read-only input mounts and a private writable `/tmp`
for AOSP extraction. No firmware was booted, executed, or modified.

### OpenWrt 24.10.5, TP-Link Archer C7 v5

[Initramfs kernel image](https://downloads.openwrt.org/releases/24.10.5/targets/ath79/generic/openwrt-24.10.5-ath79-generic-tplink_archer-c7-v5-initramfs-kernel.bin)
(6,620,256 bytes), [release checksums](https://downloads.openwrt.org/releases/24.10.5/targets/ath79/generic/sha256sums).
SHA-256: `10c4ec58433df5402de95ec64463ec1fbf83840e427665525595df7fbadbbeda`.

`file -b` (libmagic) and raw `pfj.uimage_header` agreed on a legacy MIPS/Linux
kernel image with LZMA compression, payload size 6,620,192, and load and entry
addresses `0x80060000`. A separate raw read validated header CRC32 `9e89f44b`
with its field zeroed and data CRC32 `8c7fe4a0` over `[64, 6620256)`. No
trailing bytes. Payload SHA-256:
`c0363365016a4e80c0416297e3a8ce8361e16f9ecd87b3d15045ac3eb3c4292f`.
Unforced `iIj` did not recognize a binary format and `iSj` returned `[]`;
there is no native section mapping to compare on this build. This is not a
failure of the raw uImage format. `dumpimage` was not used; libmagic was the
independent header parser and Python `zlib.crc32` checked the raw spans.

### LineageOS 24.0 nightly `bluejay`, 2026-12-26

[Boot image](https://mirrorbits.lineageos.org/full/bluejay/20261226/boot.img)
(67,108,864 bytes), [release metadata](https://download.lineageos.org/api/v2/devices/bluejay/builds).
SHA-256: `7f9d120cfb023fdfdd21596e26eaae3c6f3dd4822653d319ffc2f222243ef8c7`.

Independent unpacker: [AOSP `unpack_bootimg.py`, `android-15.0.0_r1`](https://android.googlesource.com/platform/system/tools/mkbootimg/+/refs/tags/android-15.0.0_r1/unpack_bootimg.py),
Git blob `a3f1a508796b5af54216397b05637f1f5e692a3d`.
Raw `pfj.android_boot_v4` matched the v4 header fields at their file offsets:
`ANDROID!`, kernel size at +8, ramdisk size at +12, OS version 0 at +16,
header size 1584 at +20, version 4 at +40, signature size 0 at +1580.
The raw kernel slice matched AOSP's extracted file byte for byte. Its SHA-256
is `567bb743a7d43f6dd10fbf5bcc2f468491bdc4cae6978ef2757305a6e5466bad`.

| Section | Verified raw `(file offset, size)` | Native `iSj` `(paddr, size)` |
| --- | --- | --- |
| Header fields | `(0, 1584)` | `(0, 1632)` |
| Kernel | `(4096, 16646044)` | `(0, 16646044)` |
| Ramdisk | `(16650240, 0)`; AOSP extracted an empty file | Not reported |

The real-image kernel offset reproduces `r2corpus-5pq`. The native header
length is the legacy v0 length, not the decoded v4 header length. This image
has no nonempty ramdisk or v4 boot signature; the positive nonempty ramdisk
mapping check remains synthetic. AVB verification was out of scope.
