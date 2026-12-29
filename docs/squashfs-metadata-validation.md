# Nested SquashFS metadata on three OpenWrt releases

Bead `r2corpus-88p.3`. Replayed the pinned BPI-R3 [SD-card production FIT](wrapped-fit-release-check.md),
BPI-R3 Mini [NAND UBI/FIT](ubi-volume-validation.md), and Acer Predator W6
[sysupgrade tar](firmware-recognition-check.md). The wrapper checkers validated
the source digests and recovered each bounded `rootfs` payload. No new firmware was
fetched. All parsing was read-only, offline and in private scratch.

| Wrapper | First rootfs byte in wrapper | Payload bytes | SquashFS `bytes_used` | Root inode |
| --- | ---: | ---: | ---: | ---: |
| BPI-R3 decompressed SD-card image | 72,818,688 | 5,951,488 | 5,951,388 | 1,570 |
| BPI-R3 Mini NAND factory image | 9,674,752 | 5,988,352 | 5,986,912 | 1,557 |
| Acer W6 sysupgrade tar | 4,165,120 | 6,521,856 | 6,520,980 | 1,546 |

The NAND first byte is **not** the base of a contiguous span in the factory
file; later data crosses UBI eraseblocks. The metadata offsets below are
relative to the reconstructed filesystem, not to a FIT, GPT partition, UBI
volume, or tar header. Only `bytes_used` was given to the independent reader;
100, 1,440, and 876 bytes respectively lie outside that boundary but inside
their wrappers' rootfs payloads.

## Cross-check

The raw decoder followed the root reference to its inode metadata block,
then the basic directory inode to its directory metadata. It read selected
ID, fragment and export index pointers, checked each stored block span and
bounded XZ decoding to 8 KiB output and 16 MiB decoder memory. The root's
export-index entry pointed back to its exact inode reference in all three
files. The three root ID blocks independently illustrate uncompressed
metadata: header word `0x8004` means four stored bytes, not 32,772 bytes.
Radare2 6.2.7 `pfj.squashfs_meta` agreed on each selected block's two-byte
header and offset from both ambient endian modes, with explicit LE scope.

| Root | Root inode block `[start,end)` | Root directory block `[start,end)` | ID block `[start,end)` |
| --- | --- | --- | --- |
| BPI-R3 SD | `[5933056,5933822)` | `[5947966,5949084)` | `[5951374,5951380)` |
| BPI-R3 Mini NAND | `[5968700,5969390)` | `[5983554,5984584)` | `[5986898,5986904)` |
| Acer W6 | `[6503084,6503698)` | `[6517826,6518664)` | `[6520966,6520972)` |

The independently staged `unsquashfs` 4.7.5 agreed on the superblock values,
root mode `drwxr-xr-x`, UID/GID 0/0, directory size 248 and all 16 first-level
names on each image. Its listing independently checks what the offsets
resolve to, not the numeric table offsets themselves. The XZ code uses
liblzma on both sides; this is independent filesystem parsing, not an
independent compression implementation. Shifted, one-byte-short and
out-of-bounds table coordinates were rejected on a synthetic control by the
local checker. No filesystem was mounted or extracted as a directory tree.
This is not a full filesystem validation; file payloads, other directory
inodes, other codecs, and xattrs were not checked. See the [JSON evidence](evidence/squashfs-metadata-validation.json).

## Reproduce

The independent reader was extracted, not installed, from the local Arch
repo's `squashfs-tools-4.7.5-1-x86_64.pkg.tar.zst`, pinned by repository
SHA-256 `ebb145471e5a1c47b5bc49bbc21f83c6ab6ee61940ab5aeb5fea51d936407c9b`.
The extracted executable pin is
`461e1fd9eac39c12e673042807459985636030d5557319343fc3a6ed4ba1677c`.
From the corpus root, with the approved inputs staged:

```sh
s=/tmp/r2corpus-sd-fit.XGuQtN
u=/tmp/r2corpus-ubi-suffix.hLK0UY
a=/tmp/r2corpus-nested-fautd2co
t=/tmp/r2corpus-lean-fit-8ug7zzpd
b=/tmp/r2corpus-bsd-tar.rDco3w
w=/tmp/r2corpus-squashfs.Ke8OHO
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$PWD" /corpus --ro-bind "$w/reader.pkg.tar.zst" /reader.pkg.tar.zst \
  --ro-bind "$s/sdcard.img.gz" /inputs/sdcard.img.gz \
  --ro-bind "$s/squashfs-sysupgrade.itb" /inputs/squashfs-sysupgrade.itb \
  --ro-bind "$u/factory.bin" /inputs/factory.bin --ro-bind "$u/ubi_reader.whl" /inputs/ubi_reader.whl \
  --ro-bind "$b/w6.bin" /inputs/w6.bin --ro-bind "$a/libfdt.so.1" /libfdt.so.1 \
  --ro-bind "$a/fdtget" /fdtget --ro-bind "$t/dumpimage" /dumpimage \
  --ro-bind "$PWD/format/firmware.pf" /firmware.pf --setenv LD_LIBRARY_PATH / \
  --chdir /tmp bash -euo pipefail -c '
    printf "%s  /reader.pkg.tar.zst\n" ebb145471e5a1c47b5bc49bbc21f83c6ab6ee61940ab5aeb5fea51d936407c9b | sha256sum --status -c -
    zstd --memory=128MB -dc /reader.pkg.tar.zst | head -c 4194304 |
      bsdtar -xOf - usr/bin/unsquashfs | head -c 1048576 > /tmp/unsquashfs
    chmod 500 /tmp/unsquashfs
    mkdir /tmp/{sd,nand,w6}
    (cd /tmp/sd; python3 /corpus/tool/check_sd_wrapped_fit.py > layout.json)
    (cd /tmp/nand; python3 /corpus/tool/check_openwrt_ubi_volume.py > layout.json)
    (cd /tmp/w6; python3 /corpus/tool/check_openwrt_sysupgrade_tar.py > layout.json)
    python3 /corpus/tool/check_squashfs_metadata.py
  '
```
