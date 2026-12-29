# Next corpus pass: readiness ABI, ELF unwind indexes, and ARM64 Images

Epic `r2corpus-svy`, after the [thread, TLS and DTB pass](thread-tls-fdt-validation.md).
The weakest points found are semantic: one shared declaration truncates a
count on LP64, one loader view does not explain how an unwind index resolves,
and a real kernel's declared `image_size` exceeds the bytes available to read.
The corpus has 44 profile entries, only six with claim-specific semantic links.
Adding signature inventory would not resolve these issues.

| Bead | Priority | Next check and acceptance |
| --- | --- | --- |
| `r2corpus-svy.1` | P1 | **Event readiness ABI.** Check `poll`, `ppoll`, `epoll_ctl` and `epoll_wait` on pinned real glibc and OpenWrt AArch64/MIPS o32 libcs with paired headers. Compare selected export identities, compiler declarations, r2 profile precedence and `pollfd`/`epoll_event` byte views. Reject foreign widths and packing. Check `select`/`pselect`/time64 only with evidence; do not infer Linux types for other providers. |
| `r2corpus-svy.2` | P2 | **ELF unwind index.** Make the raw `PT_GNU_EH_FRAME` and GNU/LLVM comparison reproducible, validate both start and FDE coordinates, and check representative mapped ranges and r2 metadata. Use a linked scope control and wrong-relative-base/short-table controls. If testing sectionless input, separate the independent raw/segment result from tools requiring section headers. Do not equate unwind coverage and inferred function size. |
| `r2corpus-svy.3` | P2 | **ARM64 Linux Image.** Recheck real OpenWrt and Bluejay wrapper slices and bounded decompression, then validate the decoded Image flags, widths and conditional EFI offset against the Linux boot contract and independent tools. Retain the non-EFI/EFI contrast and shifted, short, wrong-size controls. Do not use declared load size as a readable span or infer bootability, authenticity or a runtime address. |

## Completion

All three children are complete. See the [live validation report](readiness-unwind-image-validation.md)
for scoped poll/epoll views, the ELF unwind index including the sectionless
control, and the two decoded ARM64 Images. The standard baseline passed 25/25.

## Live pilots at intake

Used previously approved, SHA-256-pinned files, offline in Bubblewrap with
private scratch, read-only mounts and bounded reads/decoders. No new
artifacts, target execution, relocations, annotations or routing changes.
Radare2 6.2.7, GNU binutils 2.47, LLVM/Clang 23.1.5.

### Readiness interfaces

On the [pinned x86-64 glibc](coverage-evidence.md#glibc-x64), GNU dynamic
symbols identify `poll` at `0x1116a0`, `ppoll` at `0x111d70`, `epoll_ctl`
at `0x121d90`, and `epoll_wait` at `0x120f70`. The corpus `tfj poll` still
shows `nfds` as four-byte signed `int`. Clang rejected the old count type
against all three header sets. `epoll_ctl` currently uses an untyped event
pointer. Widths below are compiler observations using the pinned [OpenWrt
SDK headers](live-posix-profile-check.md), not yet a match to the release
exports for that API subset.

| Headers | `nfds_t` | `sizeof(pollfd)` | `sizeof(epoll_event)` | `epoll_event.data` offset |
| --- | --- | ---: | ---: | ---: |
| glibc x86-64 | unsigned, 8 bytes | 8 | 12 | 4 |
| OpenWrt musl AArch64 | unsigned, 8 bytes | 8 | 16 | 8 |
| OpenWrt musl MIPS BE o32 | unsigned, 4 bytes | 8 | 16 | 8 |

An eight-byte count is not a universal fix, and a 12-byte event stride
would misread the two musl views. Avoid `tfj` slot display as a calling
convention oracle or `tss` as a substitute for compiler offsets.

### ELF unwind index versus code ranges

On that same pinned glibc, GNU readelf and Radare2 `iSSj` agreed that
`PT_GNU_EH_FRAME` starts at file offset and image VA `0x1c4c00`, with 31,596
bytes. The raw header uses encodings `01 1b 03 3b` (version, EH-frame pointer,
entry count, table entries). Its PC-relative pointer resolves to
`.eh_frame` VA `0x1cc770`; the table pairs are signed data-relative words.
All **3,948** decoded pairs matched GNU FDE starts and offsets. LLVM
`--eh-frame` independently agreed on those 3,948 FDE offsets and starts.
The first indexed pair is code start `0x24000`, FDE VA `0x1cc788`. That second
coordinate is metadata, not another code address. No function discovery,
CFI execution or inferred function extent was checked in this pilot.

### Decoded Linux Image header versus wrapper bounds

The [BPI-R3 Mini recovery FIT](nested-firmware-release-check.md) stored a
4,136,083-byte LZMA kernel at FIT offset 232. Bluejay's pinned
[boot v4](firmware-artifact-intake.md) stored a 16,646,044-byte legacy LZ4
kernel at file offset 4,096. Their producer and payload pins matched prior
reports. LZMA decoding was capped at 32 MiB output and 64 MiB decoder memory;
legacy LZ4 output was capped at 64 MiB. On the decoded views, raw 64-byte
header reads and r2 `p8` agreed, libmagic reported Linux ARM64 LE 4 KiB-page
Images, and a one-byte shift lost the expected `ARMd` magic.

| Release | Decoded bytes | `image_size` | `text_offset` | `flags` | EFI evidence |
| --- | ---: | ---: | ---: | ---: | --- |
| OpenWrt BPI-R3 Mini | 12,625,928 | 12,976,128 | 0 | `0xa` | No `MZ`; final header word zero |
| LineageOS Bluejay | 35,707,392 | 36,372,480 | 0 | `0xa` | `MZ`, PE header at decoded byte 64; LLVM reports ARM64 EFI application |

Full decoded SHA-256: OpenWrt
`4599d3956cfaad8cd736e532c8ffd1bc8ee74248657546f1c84be0b7c09ba1d7`,
Bluejay `db494fcbbe96b4e6695c0691001251c8e0c7018cad4b806fecaf8eac43702962`.
These are distinct decoded coordinate spaces: neither `image_size` nor
the EFI header pointer is an outer FIT or `boot.img` file offset. The
stored wrapper, decoded bytes and declared in-memory extent need separate
bounds. The existing raw Android workflow remains unchanged.

## Closeout

Keep the work in this corpus and its local Beads database. Reuse staged
pins and ask before acquiring new releases. Each promoted claim needs an
independent oracle, a negative control, and explicit evidence limits.
Record skips separately and replay the standard baseline, profile pins,
and `git diff --check` before closing the epic.
