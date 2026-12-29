# Next corpus pass: resolver ABI, ELF version requirements, and CPIO entry semantics

Beads `r2corpus-8de`, after the [MIPS, PE and FIT pass](mips-pe-fit-validation.md).
The weak point is meaning after recognition: a prototype can erase output
indirection, a loader's name list can omit a symbol version, and an archive
listing can hide differences in raw entry bytes. None is fixed by growing
signature inventory. These are separate from whole-profile validation.

| Bead | Priority | Next validation and stop condition |
| --- | --- | --- |
| `r2corpus-8de.1` | P1 | Verify `getaddrinfo`, `freeaddrinfo`, `getnameinfo` and `gai_strerror` on pinned real glibc x86-64 and OpenWrt AArch64/MIPS o32 libc. Check paired compiler prototypes, C member offsets where needed, real export identities and effective r2 profile declarations. Reject stale result pointer/const, wrong length width, and unverified overlays. Do not test live DNS/NSS or publish generic layouts for other providers. |
| `r2corpus-8de.2` | P2 | Verify imported symbols' declared ABI versions on pinned ELF using bounded `PT_DYNAMIC`/`PT_LOAD` mapping, `DT_VERNEED`, `DT_VERSYM` and dynamic symbol indices. Reconcile raw, GNU/LLVM and r2 views for a scoped set, distinguish `DT_NEEDED` inventory from version-required provider names, and reject wrong offsets or malformed chains with synthetic controls. No runtime load-path or provider binding claim. |
| `r2corpus-8de.3` | P2 | Check CPIO symlink target bytes and device metadata in two real OpenWrt releases. Compare GNU/libarchive with raw/r2; verify scoped regular hard-link group metadata on a synthetic control using `(devmajor, devminor, ino)` and its data-bearing member. Reject wrong type, shifted or short views and false group merges across devices; report absent classes separately. No extraction into a live filesystem, device creation, or claim about restored runtime state. |

## Completion

All three beads are complete. The [live validation report](resolver-versions-cpio-validation.md)
records scoped resolver overlays, all 147 versioned undefined-symbol joins,
and two firmware archive checks with a synthetic hard-link control. The
standard baseline passed 25/25.

## Real-artifact pilots

All parsing was read-only and offline in Bubblewrap, with private scratch,
bounded input and decoder memory/output. No targets ran, no relocations
were applied, and no artifacts were downloaded. Tool versions: r2 6.2.7,
GNU binutils 2.47 and LLVM/Clang 23.1.5.

### Resolver declarations lose the output type

On [pinned x86-64 glibc](coverage-evidence.md#glibc-x64), GNU readelf found
`getaddrinfo` (`0x14fee0`), `freeaddrinfo` (`0x152320`), `getnameinfo`
(`0x153680`) and `gai_strerror` (`0xec3a0`). Radare2 `tfj` after loading
`types/libc/functions.h` displays mutable `char *` and `void *res` for
`getaddrinfo`, instead of a `struct addrinfo **` output for a list pointer.
Clang rejected the old declaration against the installed glibc headers and
both pinned [OpenWrt SDK headers](live-posix-profile-check.md). The compiler
accepted `const char *(*)(int)` for `gai_strerror` on all three.

The checked C `addrinfo` layouts agreed with the previously scoped byte
views: size **48**, `ai_addr`/`ai_canonname`/`ai_next` at **24/32/40** on
both LP64 targets; **32**, **20/24/28** on o32. `socklen_t` is four bytes
on all three here. This is primarily a prototype gap, not a reason to replace
the verified byte layouts. The release/SDK export and profile precedence
checks are follow-ups.

### `iij` names are not version-provider pairs

Pinned system ripgrep (`d5176268d4015a67063d00c3b4844c2daf9a775550565c05115945d514680822`)
has three `DT_VERNEED` groups and **21 requirements**. A raw segment-mapped
walk of `Elf64_Verneed`/`Vernaux`, GNU and LLVM agree on the complete index
map: 17 requirements for `libc.so.6`, three for `libgcc_s.so.1`, and one
for `libpcre2-8.so.0`. GNU dynamic symbols tie the examples below to the
version indices. Plain r2 `iij` lists the undecorated names with no linked
provider field in this canary. Its `iv` prints version-table information
separately; the join needs a bounded replay rather than guessing by name.

| Undefined dynamic name | Index | Declared version / needed file |
| --- | ---: | --- |
| `pthread_create` | 2 | `GLIBC_2.34` / `libc.so.6` |
| `_Unwind_Resume` | 4 | `GCC_3.0` / `libgcc_s.so.1` |
| `memcpy` | 5 | `GLIBC_2.14` / `libc.so.6` |
| `pcre2_compile_8` | 6 | `PCRE2_10.47` / `libpcre2-8.so.0` |

Those are on-disk requirements, not a guarantee about which file is loaded
or which implementation a relocation resolves to.

### CPIO listing hides a one-byte symlink difference

Reused the pinned [MIPS Archer C7 v5 uImage](firmware-artifact-intake.md) and
[AArch64 BPI-R3 Mini recovery FIT](nested-firmware-release-check.md). Bounded
LZMA/XZ decode and raw aligned `newc` record walks found the following:

| Release archive | Records before trailer | Symlinks | Character nodes | `bin/sh` header offset / stored target |
| --- | ---: | ---: | ---: | --- |
| Archer C7 v5 MIPS | 1,431 | 210 | 8 | 481,820 / `busybox` followed by NUL (8 B) |
| BPI-R3 Mini AArch64 | 1,557 | 235 | 0 | 680,288 / `busybox` (7 B, no NUL) |

The offsets are **decoded archive-relative**, not offsets in the compressed
image. On both, libarchive `bsdtar -tvf` prints `bin/sh -> busybox`; the
raw target bytes differ. Raw header values agree with the existing
`pfj.cpio_newc`. MIPS `dev/console` is an empty character entry with mode
`020600` and `rdev` **5:1** at decoded header 16,749,008; libarchive agrees.
No regular entry advertises link count above one on either release, so live
regular hard-link coverage is absent. Add a synthetic control, not a live
pass for a class that wasn't present. No archive contents were installed.

## Closeout

Reuse staged pins, ask before new acquisitions, and keep artifacts out of
Git. Promote only scoped claims with independent oracles and negative
controls; record skips distinctly. Re-run corpus baseline, profile-scope
hashes and `git diff --check`. Keep the work in the standalone corpus and
its local Beads database.
