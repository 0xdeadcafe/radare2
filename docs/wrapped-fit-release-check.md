# OpenWrt release: FIT external data inside a disk image

Bead `r2corpus-h57.5`. The OpenWrt 24.10.5 BPI-R3 releases were read only,
with network disabled during parsing, capped decompression, and private
scratch. No image was booted, mounted, flashed, or modified.

[Publisher `sha256sums`](https://downloads.openwrt.org/releases/24.10.5/targets/mediatek/filogic/sha256sums):

| File suffix (`openwrt-24.10.5-mediatek-filogic-bananapi_bpi-r3-` prefix) | SHA-256 |
| --- | --- |
| `sdcard.img.gz` | `e0cd3d3497a112cbc6fbddce756d35e8a726bfb3db9e64e471accad8a1c67c42` |
| `squashfs-sysupgrade.itb` | `e4960b641a812f03596cf8adfae3be4a4576e823feaa73158a39d73b415c3f3d` |

The decompressed disk image is 78,905,348 bytes. The primary GPT header and
entry-array CRCs validate. The `production` entry begins at LBA 131,072
(**67,108,864 bytes** with 512-byte sectors) and declares an end at byte
536,870,912 exclusive, beyond the available file. This is a short release
image, not a full-sized disk with an available backup GPT. `sfdisk` did not
expose the production GPT entry on the short file; do not substitute its DOS
view or use the declared partition end as a readable file bound.

Radare2 6.2.7's `pfj.fit_header` reports the same ten fields at disk offset
67,108,864 and extracted offset 0. `fdtget` found `data-position` (not
`data-offset`) for all **eight** nodes, with the same positions and sizes in
the extracted production FIT and the independently published sysupgrade FIT.
`dumpimage` from both views returned the same eight byte slices as raw disk
reads. In each case the disk offset is `production_base + data-position`.

| Example | FIT-relative offset | Decompressed disk offset | Length |
| --- | ---: | ---: | ---: |
| Kernel | 4,096 | 67,112,960 | 5,648,604 |
| First DTB | 5,656,576 | 72,765,440 | 31,935 |
| Root filesystem | 5,709,824 | 72,818,688 | 5,951,488 |

The one-byte shifted-base control changed the bytes at all eight sites;
the one-byte-short containing range was rejected. Use both the actual file
length and the partition end when bounding reads. Offsets in this table
are not positions in the gzip stream or memory load addresses. Do not infer
whole-file identity or trailer meaning from the matching payloads. The
[full per-node evidence](evidence/sd-wrapped-fit.json) covers structure and
payload equality, not signature authenticity or secure-boot behavior.

From the corpus root, with the verified release files and tools staged:

```sh
w=/tmp/r2corpus-sd-fit.XGuQtN
a=/tmp/r2corpus-nested-fautd2co
t=/tmp/r2corpus-lean-fit-8ug7zzpd
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$w" /inputs --ro-bind "$a/libfdt.so.1" /libfdt.so.1 \
  --ro-bind "$a/fdtget" /fdtget --ro-bind "$t/dumpimage" /dumpimage \
  --ro-bind "$PWD/format/firmware.pf" /firmware.pf \
  --ro-bind "$PWD/tool/check_sd_wrapped_fit.py" /check.py \
  --setenv LD_LIBRARY_PATH / --chdir /tmp python3 /check.py
```
