# Android vendor_boot v4: concatenated DTBs and bootconfig

Bead `r2corpus-ds8.3`. On the pinned
[LineageOS Bluejay vendor_boot](nested-firmware-release-check.md), the checked
AOSP `unpack_bootimg.py` and independent raw v4 header/page arithmetic agree
on the DTB and bootconfig byte ranges. The DTB section is not a single FDT:

| Blob | DTB-section offset | Outer image file offset | Length |
| --- | ---: | ---: | ---: |
| First DTB | 0 | 29,022,208 | 268,095 |
| Second DTB | 268,095 | 29,290,303 | 268,081 |

The two FDT `totalsize` values consume the entire 536,176-byte section. Do
not round up the second start simply because outer vendor_boot sections are
page-aligned. libfdt 1.8.1 accepted each bounded copy and rejected each
one-byte-shifted or one-byte-short view. Radare2 6.2.7 `pfj.fit_header`
matched all ten words and their offsets on both the embedded and standalone
views, starting from each ambient endian setting and restoring it afterward.
The format name describes the common FDT header here, not FIT identity.

The 77-byte bootconfig view at outer offset 29,560,832 matches AOSP output.
The bounds check rejects a containing view one byte too short; the stored
slice does not end in `#BOOTCONFIG\n`. Nothing was added or inferred about the
boot-time representation, and this does not resolve the separate Android
native boot-image loader issue. [Pinned per-blob evidence](evidence/vendor-boot-dtb-sequence.json).

From the corpus root with the already approved inputs and tools staged:

```sh
a=/tmp/r2corpus-nested-fautd2co
f=/tmp/r2corpus-firmware-fsvoi5w5
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$a/vendor_boot.img" /vendor_boot.img --ro-bind "$a/libfdt.so.1" /libfdt.so.1 \
  --ro-bind "$f/unpack_bootimg.py" /unpack_bootimg.py \
  --ro-bind "$PWD/format/firmware.pf" /firmware.pf \
  --ro-bind "$PWD/tool/check_vendor_boot_dtbs.py" /check.py --chdir /tmp python3 /check.py
```
