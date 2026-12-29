# Next corpus pass: validate what profiles and file views imply

Epic `r2corpus-88p`. This follows the [closed deep validation pass](deep-validation-next.md).
The weakest area is **semantic coverage of shared declarations and address
mappings**, not the number of profiles or signatures. Of 44 positive profile
rows, only six have a semantic evidence link, and those links certify selected
claims, not an entire profile. Previous pack reloads and the two-version suffix
comparison measure loading, not recognition. Adding broad signatures would
not resolve the discrepancies below.

## Priority and acceptance

| Bead | Priority | Next validation and stop condition |
| --- | --- | --- |
| `r2corpus-88p.1` | P1 | **File-operation ABI.** Inventory the 26 profiles referencing `fcntl*.h` and separate architecture-neutral constants from target `stat`, `dirent`, and time layouts. Start with glibc x86-64 and the approved OpenWrt AArch64/MIPS o32 libc and paired SDK headers. Cross-check selected exports and source-level redirects, compiler type/layout probes and r2 declaration/byte views. Distinguish libc interfaces from kernel UAPI and explicitly test feature modes or mark them unverified. Reject the wrong provider/layout before sourcing; keep unrelated constants working. Do not impose one layout on vendor or non-Linux profiles. |
| `r2corpus-88p.2` | P2 | **Mach-O coordinates.** Extend the staged macOS x86-64 release comparison from `LC_MAIN` to a small, independently decoded export set and file-backed segment bounds. Add an approved publisher-pinned macOS arm64 release and a synthetic fat/slice-offset control; reject truncated input, non-macOS platform, wrong slice and non-file-backed addresses. No dyld fixups or runtime binding. |
| `r2corpus-88p.3` | P2 | **Nested filesystem bounds.** Compare selected SquashFS root inode and metadata/index block spans on the staged BPI-R3 SD FIT, BPI-R3 Mini NAND UBI/FIT, and Acer W6 sysupgrade against a separate, pinned read-only SquashFS parser. Keep outer offsets, partition/container spans and `bytes_used` distinct; include shifted, truncated and invalid-table controls. No mount, boot, flash or full-filesystem claim. |
| `r2corpus-88p.4` | P2 | **Exact-build gate scope.** `tool/verify-artifact-provenance.py` gates ELF identity and load mapping; it does not prove individual label spans and currently rejects PE. Use pinned Microsoft AMD64/I386 `kernel32.dll`, LLVM and raw PE sections to distinguish RVA, image VA, forwarder data and file-backed code. On the pinned ELF plus a synthetic BSS boundary, reject non-file-backed/unmapped label spans, wrong-build hashes and RVA-as-VA. No automatic annotation or promotion of the seven manual-review session packs. Leave raw-label gating out of scope until a reviewed mapping manifest exists. |

## Implementation status

- `.1` completed: see [file ABI evidence](file-abi-validation.md) for the constants split, full feature-mode matrix, and opt-in byte views.
- `.2` completed: [Mach-O evidence](macho-coordinate-validation.md) compares real x86-64 and ARM64 releases, as thin files and as slices in a locally composed universal file.
- `.3` completed: [SquashFS metadata evidence](squashfs-metadata-validation.md) compares three production wrappers, bounded raw metadata and an independent root listing.
- `.4` completed: [exact-build label evidence](exact-label-spans-validation.md) and a narrow schema-2 span gate cover pinned PE and ELF releases. Schema 1 remains identity-only; raw overlays remain unverified.

All four children are complete. Final baseline: 25/25.

## Release pilots run during the initial review

All target data was read-only in network-disabled Bubblewrap with bounded
reads or extraction and private scratch. No new downloads. Radare2 was
6.2.7 (`2796651a59`), Clang/LLVM 23.1.5, GNU binutils 2.47. No target ran,
no relocations were applied, and no corpus declarations were changed.

### ABI: a shared filename hides incompatible layouts

On the [pinned host libc](coverage-evidence.md#glibc-x64), GNU `readelf -sWD`
found `stat`, `lstat`, and `fstat` at `0x112010`, `0x1111b0`, and `0x10ba70`.
Radare2 `to types/libc/functions.h;tfj stat;tfj fstat;tfj lstat` showed `void *`
output parameters and a mutable `char *` for the pathname variants. These
are r2 type observations, not calling-convention or prototype evidence.
`profiles/libc/glibc-arm64.r2`, `glibc-x86.r2`, and `uclibc-mips32.r2` all
source `types/libc/fcntl.h`, which describes its `struct stat` as x86-64.
`fcntl-arm32.h` also labels one `stat` definition for both glibc and musl ARM32;
that equivalence remains unverified.

Clang emitted these constants from `<sys/stat.h>` (`-S -emit-llvm`, no execution).
For cross targets it used the [pinned OpenWrt SDK headers](live-posix-profile-check.md)
with `-nostdinc -isystem .../include`, `--target=aarch64-linux-musl` or
`--target=mips-linux-musl -mabi=o32`:

| Headers | `sizeof(stat)` | `st_mode` | `st_nlink` | `st_size` | `st_mtim` | `sizeof(st_mtim.tv_sec)` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| glibc x86-64 | 144 | 24 | 16 | 48 | 88 | 8 |
| OpenWrt musl AArch64 LE | 128 | 16 | 20 | 48 | 88 | 8 |
| OpenWrt musl MIPS BE o32 | 160 | 24 | 28 | 56 | 120 | 8 |

The standalone corpus x86-64 declaration compiled for AArch64 as 144 bytes
with `st_mode` at 24: compiler assertions for 128 and 16 both failed, as
expected. The cross rows are SDK header results, not a claim about all
musl releases or proof that a particular musl profile sources the wrong header.
`r2 tss stat` returned 92 on the host view, so it cannot certify the layout.

### Mach-O: one real entrypoint, not a function or export audit

The [pinned macOS x86-64 ripgrep 15.1.0 member](bsd-macos-preflight-check.md)
(`3bafa7e6ee51ba3ac4ed065883484a309be09b26ea6dad561ae4049bfe049c50`)
was extracted with a 16 MiB cap. `llvm-objdump --macho --private-headers`
and raw bounded load-command decoding agreed on `LC_MAIN.entryoff=1,052,544`.
Raw `__TEXT` starts at file offset 0, VA `0x100000000`, with 4,190,208
file-backed bytes. Radare2 `iej` agreed with the resulting image VA
`0x100100f80` and file offset `0x100f80`. The raw parser rejected a shifted
view and a load-command region truncated by one byte. Export decoding,
nonzero slice-base handling, and macOS arm64 remain unverified.

### Firmware: FIT payload length is not the filesystem boundary

On the [pinned BPI-R3 (not Mini) SD release's standalone FIT](wrapped-fit-release-check.md),
`fdtget` and `dumpimage` independently matched the raw `rootfs-1` slice at FIT
byte 5,709,824, length 5,951,488, SHA-256
`56ac69e2401bd1e024d0a765fa80d4dd8f2feac4f162486ead4fcada6dae8287`.
Raw `<5I6H8Q` and r2 `pfj.squashfs_super` agreed on the superblock:
`bytes_used=5,951,388`, leaving 100 bytes in the FIT payload after the
filesystem. The ID, inode, directory, fragment, and export table positions
were below `bytes_used`; xattrs used the all-ones sentinel. A one-byte-shifted
rootfs and a view cut one byte below `bytes_used` failed the raw bounds check.
This checks offsets, not the metadata that those table entries point to.
The independent filesystem parser and the other two wrappers are follow-ups.

## Closeout rules

Reuse staged pins first. Ask before acquiring new release artifacts or an
independent filesystem reader; record publisher digest and exact tool build
before parsing. Re-run `python3 tool/run-corpus-checks.py --json`,
`sha256sum -c docs/evidence/profile-scope.sha256`, and `git diff --check`
after changes. Count skipped checks separately. Add only claim-specific
evidence links; no broad coverage promotion, new routing, or commits/pushes
as part of this review.
