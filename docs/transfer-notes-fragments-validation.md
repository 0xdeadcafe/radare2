# File-transfer ABI, ELF notes, and SquashFS file data

Beads `r2corpus-5sm.1`–`.3`. Used previously approved pins in network-disabled
Bubblewrap, with read-only inputs, bounded decompression and private scratch.
No target ran and no filesystem was mounted. Tools: Radare2 6.2.7, GNU
binutils 2.47, LLVM/Clang 23.1.5, and staged `unsquashfs` 4.7.5.

## File-transfer interfaces

The generic Linux declarations no longer guess `sendfile` and `splice`.
The checked provider overlays now use `ssize_t` returns, `size_t` counts,
and file-offset **pointers** for Linux. `splice` has unsigned flags. In
both tested Linux modes the `off_t` type is signed 64-bit; `size_t` is eight
bytes on glibc x86-64 and musl AArch64, four bytes on MIPS o32. glibc
`_FILE_OFFSET_BITS=64` selects `sendfile64` at the same release VA as
`sendfile`; both musl C headers keep `sendfile`. The compiler accepted the
corrected declarations, GNU confirmed the dynamic symbols, and the musl
release and SDK VAs and first 16 bytes agreed. Full-profile r2 views agreed
on scoped type names and widths; these are not calling convention proofs.

FreeBSD AMD64 `sendfile` returns an **`int` status**, takes `off_t` **by
value** and `size_t` count, and writes the sent length through `off_t *`.
Clang verified the exact declaration against the FreeBSD 14.4 release
sysroot. GNU and r2 agree on `sendfile@@FBSD_1.0` at `0x1390e0` and r2's
FreeBSD profile shows the corrected count width and pointer roles. Eleven
compiler negatives cover stale/cross-provider prototype shapes. No socket,
file transfer, or runtime calls were executed. We did not model `sf_hdtr`
contents or change unsupported provider overlays.
[JSON](evidence/file-transfer-abi.json).

For Linux replay the [pinned live POSIX command](live-posix-profile-check.md)
with `--abi-headers` and `--toolchain-libc`. For FreeBSD, reuse the approved
[`base.txz` pin](bsd-macos-preflight-check.md) and bounded offline extraction:

```sh
w=/tmp/r2corpus-bsd-tar.rDco3w
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$w/base.txz" /base.txz --ro-bind "$PWD" /home/corpus/.local/share/radare2 \
  --setenv HOME /home/corpus --setenv XDG_DATA_HOME /home/corpus/.local/share --chdir /tmp \
  bash -euo pipefail -c '
    printf "%s  /base.txz\n" 769f60a6eea2938ad6b7943cfbcc17dfaf7d1f7ba59a32b869a00349302df853 | sha256sum --status -c -
    mkdir sdk
    xz -dc --memlimit-decompress=128MiB /base.txz | head -c 1258291200 |
      bsdtar -xf - -C sdk ./usr/include ./lib/libc.so.7
    mv sdk/lib/libc.so.7 /tmp/libc-freebsd.so
    python3 /home/corpus/.local/share/radare2/tool/check_transfer_abi.py
  '
```

## ELF notes and segment aliasing

On pinned glibc x86-64 the raw walker counted **three unique note spans**
across **four** segment views: `PT_NOTE` and `PT_GNU_PROPERTY` name the same
80 bytes at file offset `0x2149c8`. Their aliased bytes are counted once.
GNU/LLVM display the expected property names and confirm the build ID;
raw property IDs and words are preserved in the evidence. Radare2 `iSSj`
agrees on the file/image coordinates. Pinned ripgrep has two note spans
but no GNU property segment. An empty `iIj.guid` is not evidence of a
missing ELF build ID.

A compiler fixture retained the property words, build-ID and program
header coordinates after section headers were stripped. The section note
comparison is **skipped by scope** on that derived view; raw/r2 replay
still passed. Four local controls reject a shifted note, short segment,
unterminated owner and short property padding. Producer bits are not
runtime enforcement, authenticity, or a profile gate.
[JSON](evidence/elf-note-scopes.json). From the corpus root:

```sh
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$PWD/tool/check_elf_note_scopes.py" /check.py --chdir /tmp python3 /check.py
```

## SquashFS file bytes versus fragment and wrapper offsets

Replayed the pinned [SD FIT, NAND UBI/FIT, and Acer W6 sysupgrade roots](squashfs-metadata-validation.md).
A raw directory/inode walk reconstructed **two regular files per image**
and independently matched the pinned `unsquashfs -cat` reader:

| File | Verified bytes each | Result across all three wrappers |
| --- | ---: | --- |
| `etc/openwrt_release` | 226 | Fragment index 2 in each; different compressed spans and decoded slice offsets, identical payload |
| `bin/busybox` | 458,773 | Two regular data blocks per root, no fragment; identical payload |

The raw decoder treats compressed block positions as SquashFS-relative
file offsets, and offsets into a decoded fragment as an entirely different
coordinate. No file bytes are obtained beyond `bytes_used`; the NAND view
must be reconstructed through UBI, not treated as contiguous in the
factory image. Twelve local negatives rejected invalid fragment IDs,
decoded-slice overruns and stored spans with wrong bases or bounds. The
comparison uses independent filesystem parsers, not different XZ codec
implementations. It does not certify other files, sparse extents, or the
full filesystem. [JSON](evidence/squashfs-file-bytes.json). Reuse the
[three-wrapper replay](squashfs-metadata-validation.md#reproduce), replacing
its final `check_squashfs_metadata.py` invocation with
`python3 /corpus/tool/check_squashfs_file_bytes.py`.
