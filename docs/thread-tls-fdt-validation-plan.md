# Next corpus pass: thread ABI, TLS, and device-tree coordinates

Beads epic `r2corpus-lll` follows the [closed semantic pass](semantic-validation-plan.md).
At intake `coverage.json` has 44 installed profiles, two load evidence links,
11 scoped links and six semantic links (stages overlap). Those links are not
whole-profile certifications. This review prioritizes three verified gaps:
a shared declaration can report the wrong return type, an ELF TLS offset
can look like an image VA, and a valid DTB header says nothing about the width
of a device-address tuple. Existing packs, profiles, and routing were not changed.

| Bead | Priority | Acceptance |
| --- | --- | --- |
| `r2corpus-lll.1` | P1 | **Thread and semaphore ABI.** Trace which profiles load the shared declarations or later musl overlays. Compare a small set (`pthread_create`, `pthread_join`, `pthread_self`, `pthread_getspecific`, `pthread_cond_timedwait`, `sem_init`) against glibc x86-64 and pinned OpenWrt AArch64/MIPS o32 release exports and paired headers. Verify callback/return types and any observed time64 aliases independently. Use provider-specific overlays or remove unsupported declarations; do not model synchronization object internals. Rejected controls must cover the stale prototype and cross-provider `pthread_t`. |
| `r2corpus-lll.2` | P2 | **ELF TLS.** Extend the pinned glibc pilot to an independent raw/ELF/r2 replay with a compiler-built initialized/zero-fill TLS control. Reuse staged musl artifacts when they have comparable evidence and record skips otherwise. Compare thread-local offsets, initialized template file bytes, zero-fill and unmapped spans; do not treat TLS symbols as an image label or infer a thread pointer. |
| `r2corpus-lll.3` | P2 | **Nested DTB addressing.** Decode scoped `reg`/`ranges` on the pinned OpenWrt and Bluejay DTBs with libfdt, an independent token walker and r2 byte views. Exercise a nonempty bus translation on an approved artifact where present or label a synthetic translation control separately. Distinguish an empty `ranges` from an absent property and intermediate bus address from a translated parent address. Reject wrong cell widths and shifted/truncated property views. Keep DTB file offsets distinct from device addresses and do not infer runtime reservations. |

## Completion

All three children are complete. See the [live validation report](thread-tls-fdt-validation.md)
for the scoped thread overlays, release/fixture TLS replay and live FDT bus
translation. The standard baseline passed 25/25. The two musl release libcs
are explicitly skipped for TLS symbol validation (no `PT_TLS`).

## Initial live pilots

Read-only, network-disabled Bubblewrap, bounded slices, private scratch. No
targets executed, no relocations applied, and no new downloads. Radare2
6.2.7 (`2796651a59`), GNU binutils 2.47, LLVM/Clang 23.1.5, and the previously
staged libfdt 1.8.1. Negative controls checked the corpus's interpretations,
not parser vulnerabilities.

### Shared pthread declarations: wrong return type and untyped callback

On [pinned host glibc](coverage-evidence.md#glibc-x64) (SHA-256
`5884f2c5fdfcfca450fe536c1fba8c36d89d84fb0f851522078343b402bbccd9`),
GNU `readelf -sWD` confirmed six default-version exports including
`pthread_getspecific` at `0x99d60`, `pthread_create` at `0x982a0`, and
`sem_init` at `0x9fca0`. Radare2 `to types/libc/functions.h; tfj ...` shows
an `int` return for `pthread_getspecific`, a `void *` callback parameter
for `pthread_create`, and a signed `int` for `sem_init.value`. Clang
rejected each old shape against the system headers. The export symbol
proves name/address, not the C prototype.

Clang header-only probes gave these public-type observations using the
[pinned SDK headers](live-posix-profile-check.md) for the cross targets:

| Header set | `pthread_t` | `sizeof(pthread_key_t)` | `sizeof(pthread_mutex_t)` | `sizeof(pthread_cond_t)` | `sizeof(sem_t)` |
| --- | --- | ---: | ---: | ---: | ---: |
| glibc x86-64 | integer, 8 bytes | 4 | 40 | 48 | 32 |
| OpenWrt musl AArch64 LE | pointer, 8 bytes | 4 | 40 | 48 | 32 |
| OpenWrt musl MIPS BE o32 | pointer, 4 bytes | 4 | 24 | 48 | 16 |

Equal size is not type identity. These are SDK observations for the cross
rows; they are not yet tied to each release's selected pthread exports or
feature redirects. Do not use these sizes to invent structure definitions.

### ELF TLS: file-backed template is separate from the zero-filled tail

Raw ELF64 program headers, GNU and LLVM agreed on host glibc `PT_TLS`:
file offset `0x214b98`, template image VA `0x215b98`, `p_filesz=0x30` and
`p_memsz=0x80`. Radare2 `iSSj` agreed. GNU and LLVM reported `STT_TLS`
positions `0x28` (`__resp`, 8 bytes) and `0x30` (`errno`, 4 bytes).
`__resp` is backed by `[0x214bc0,0x214bc8)` in the template. The next
four `errno` bytes are TLS zero-fill even though `0x214bc8` is a valid
file position for other content. Radare2 `isj` lists both with TLS offsets
in `vaddr` and an all-ones `paddr` sentinel—even for the initialized symbol.
Do not use either field as an ordinary image-VA/file mapping. No resolver
or runtime TLS storage was inspected.

### Firmware DTB: the parent controls the tuple width

Reused the [BPI-R3 Mini recovery FIT](nested-firmware-release-check.md)
(DTB at outer file offset 9,319,212, length 29,582) and the first DTB in
[Bluejay vendor boot v4](vendor-boot-dtb-sequence-check.md) (29,022,208,
length 268,095). Both wrapper and slice digests matched the recorded pins.
An independent Python token walk found the raw `reg` spans; `fdtget -tx`
and Radare2 raw `p8` at the outer file offsets agreed on every cell.
Both parents have present, zero-length `ranges`.

| Artifact / child of `/reserved-memory` | Address / size cells | `reg` property outer file offset | Device address / length |
| --- | --- | ---: | --- |
| BPI-R3 Mini `ramoops@42ff0000` | 2 / 2 | 9,320,292 | `0x42ff0000` / `0x10000` |
| Bluejay `tpu_fw@93000000` | 2 / 1 | 29,022,676 | `0x93000000` / `0x1000000` |

Swapping the size-cell width rejected these exact property byte lengths.
These are on-disk declarations, not evidence that physical memory was
reserved at runtime. Nonempty `ranges` translation and property-boundary
controls remain to be verified in `.3`.

## Closeout

Reuse these staged artifacts and checksums first; request approval before
acquiring more. Preserve artifact/tool identity, pass/skip distinctions,
and an independent oracle plus a negative control for each promoted claim.
Re-run the corpus baseline, profile-scope hashes, and `git diff --check`.
Keep all work in the standalone corpus and its local Beads database.
