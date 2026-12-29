# Next corpus pass: file-transfer ABIs, ELF notes, and SquashFS fragments

Beads epic `r2corpus-5sm`, after the [resolver, ELF versions, and CPIO pass](resolver-versions-cpio-validation.md).
The priority is semantics after recognition: file-transfer prototypes differ
by OS even when an export name matches; two ELF program headers can describe
the same note bytes; and a file may live inside a decompressed fragment, not
at a direct offset in firmware. No signatures, profiles, or routing changed
in this review.

| Bead | Priority | Acceptance |
| --- | --- | --- |
| `r2corpus-5sm.1` | P1 | **File-transfer ABI.** Verify Linux `sendfile`/`splice` on pinned glibc x86-64 and OpenWrt musl AArch64/o32 release and SDK pairs, including any large-file dispatch. Verify FreeBSD 14.4 x86-64 `sendfile` against its release headers and libc with a bounded compiler sysroot. Reject old signed counts, swapped offset/result roles and wrong-provider declaration. Correct only scoped headers; do not infer cross-OS equivalence. |
| `r2corpus-5sm.2` | P2 | **ELF note bounds.** Replay raw, GNU/LLVM and r2 on pinned glibc and Linux ripgrep. Verify note padding, build-ID descriptor bounds, `PT_NOTE`/`PT_GNU_PROPERTY` aliasing, and the declared property words. Add a sectionless control and shifted/short/wrong note controls. No inference of authenticity, runtime enforcement or automatic profile selection. |
| `r2corpus-5sm.3` | P2 | **SquashFS regular-file bytes.** Replay the three scoped OpenWrt wrapper paths and independently locate `etc/openwrt_release` from the directory, inode and fragment index; compare bytes with pinned `unsquashfs`. Add one regular extent-backed case (real where available or explicitly synthetic). Reject wrong outer/file bases and truncated stored/decoded spans. No filesystem mounting or general extraction claim. |

## Completion

All three beads are complete. See the [validation report](transfer-notes-fragments-validation.md)
for scoped Linux/FreeBSD declarations, bounded GNU notes, and six verified
regular file payloads across the three firmware wrappers. The standard
baseline passed 25/25.

## Live intake evidence

Previously approved, checksum-pinned releases were parsed in network-disabled
Bubblewrap with read-only inputs, capped reads/decoders and private scratch.
No targets were run and no new releases were downloaded. Radare2 6.2.7,
GNU binutils 2.47, LLVM/Clang 23.1.5, staged `unsquashfs` 4.7.5.

### File-transfer interfaces: matching names, different signatures

On pinned host glibc, GNU readelf reports `sendfile@@GLIBC_2.2.5` and
`sendfile64@@GLIBC_2.3` at `0x111fd0`, and `splice@@GLIBC_2.5` at
`0x121850`. After loading the corpus header, r2 `tfj` still reports
`int sendfile(..., void *offset, int count)` and an `int` return, count,
and flags for `splice`. Clang rejected the stale Linux declaration.
On the installed glibc headers and both pinned OpenWrt SDKs Clang accepted
Linux `ssize_t` returns, `off_t *` offset parameters, `size_t` lengths and
unsigned splice flags. `off_t` is eight bytes on all three; the MIPS o32
`size_t` is four bytes versus eight on the LP64 targets. Matching actual
musl release exports and feature redirects remains follow-up work.

From the [pinned FreeBSD 14.4 AMD64 base archive](bsd-macos-preflight-check.md),
bounded extraction selected `lib/libc.so.7` (SHA-256
`acfb3a68c1b499e081e13928f441b52554fb2334f240506e10464944ca95fca8`) and
`usr/include/sys/socket.h` (`7ab243feda1c278515d663c855e7cf4b99dc1424690d190e6cc41ce353acb435`).
The real ELF export `sendfile@@FBSD_1.0` is at `0x1390e0`.
The shipped header describes seven arguments with `off_t` by value,
`size_t nbytes`, `struct sf_hdtr *`, `off_t *sbytes`, and an `int` status.
The BSD corpus view still uses a four-byte `int nbytes` and erases the
output pointer type. The pilot compared the pinned BSD header and binary;
it did not yet compile a full FreeBSD sysroot or check provider precedence.

### ELF notes: count unique bytes, not listing entries

Raw ELF64 PHDRs, GNU readelf and r2 `iSSj` agree that the pinned glibc
`PT_GNU_PROPERTY` spans **80 bytes** at file offset and image VA `0x2149c8`.
GNU's program-header table shows a `PT_NOTE` with that **same** range.
The raw GNU note has owner `GNU`, type 5, and four 8-byte-aligned property
records (IDs/values `c0000002:3`, `c0008002:1`, `c0010001:83b`, `c0010002:f`).
GNU and LLVM agree on IBT/SHSTK declaration and baseline ISA-needed metadata.
This is producer metadata, not a measurement of enabled runtime features.

Pinned ripgrep has no `PT_GNU_PROPERTY` in the raw PHDRs, GNU/LLVM note
views, or r2 segment inventory. GNU and LLVM report build IDs
`6961407ef2e7877eabf5ed8c5a39aea9de7194c1` and
`e1ec27ddfb2fd4759674d5f98bb07435b6884255` for glibc and ripgrep respectively;
`iIj.guid` is empty on both. An empty generic field does not establish a
missing build ID. Bounded descriptor/padding and sectionless controls
remain to be made reproducible in the bead.

### SquashFS: the same file resides at three different fragment slices

Replayed the [pinned rootfs wrappers and reader](squashfs-metadata-validation.md):
SD FIT, NAND UBI/FIT and Acer W6 sysupgrade tar. A scoped raw walk from the root
inode through `etc/openwrt_release` found a 226-byte regular file in **fragment
index 2** each time. The fragment table maps to a compressed filesystem
byte offset, and the inode's file-data offset is into the **decoded** fragment.
The raw bounded XZ slices match `unsquashfs -cat` byte-for-byte in all three.

| Wrapper | Fragment start in SquashFS | Stored bytes | Decoded bytes | File offset in decoded fragment |
| --- | ---: | ---: | ---: | ---: |
| BPI-R3 SD | 295,936 | 137,940 | 261,384 | 1,823 |
| BPI-R3 Mini NAND | 295,936 | 137,720 | 261,120 | 1,767 |
| Acer W6 tar | 295,932 | 137,904 | 261,297 | 1,736 |

All three file payloads hash to
`9621e6dcb24c4476fb54335277133bcaf143233496155d78b7176a459b43faf8`.
XZ implementations share liblzma; the independent comparison is the
filesystem reader, not codec diversity. The compressed NAND filesystem
coordinates cannot be projected to a single contiguous span in the factory
wrapper. No filesystem was mounted or extracted as a directory tree.
Regular non-fragment data blocks and invalid span controls remain planned.

## Closeout

Reuse staged pins and ask before acquiring new releases. Record scope,
independent oracles, negative controls and skips separately. Replay the
standard corpus baseline, profile-scope hashes and `git diff --check`.
Keep work in the standalone corpus and its local Beads database.
