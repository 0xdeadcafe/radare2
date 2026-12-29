# Next corpus validation: descriptor ABIs, RELRO and truncated GPT

Completed epic `r2corpus-a93` (`.1`–`.3`). See the
[validation report](descriptor-relro-gpt-validation.md) for results, controls
and reproducible commands. Review followed the completed
[file-transfer, ELF notes and SquashFS file-data pass](transfer-notes-fragments-validation.md).
Both passes' implementation and evidence are still **uncommitted**: leave those changes
intact; do not reset or treat the working tree as clean. Prioritize unsound
semantic claims over new signature inventory. Work remains corpus-local;
no new release was downloaded, no profile routing was changed, and no target
binary or firmware was run. Intake used previously approved checksum-pinned
artifacts in network-disabled Bubblewrap with read-only inputs, bounded
reads and private scratch. `-NN` is not isolation.

| Bead | Priority | Evidence gap and acceptance |
| --- | --- | --- |
| `r2corpus-a93.1` | P1 | Generic `types/libc/functions.h` guesses signed `eventfd` initial count and erases the `signalfd` mask and `timerfd` struct pointer types. Verify C declarations, layout *only where actually needed*, loaded r2 views, matching release symbols and paired SDK addresses/bytes on glibc x86-64 and OpenWrt musl AArch64/MIPS o32. Explicitly check MIPS time64 redirects; reject wrong signedness, const and pointer roles. Do not infer runtime event/timer behavior or unverified opaque layouts. |
| `r2corpus-a93.2` | P2 | Compare raw PHDR and dynamic tags to GNU/LLVM and r2 `iSSj`/`iIj` for pinned glibc/ripgrep. Distinguish RELRO *file* versus *memory* span, BIND_NOW versus no BIND_NOW, and sectionless variants. Add a malformed PHDR and non-full policy negative. Do not infer runtime protections. |
| `r2corpus-a93.3` | P2 | Bounded primary GPT and protective MBR check on published BPI-R3 SD archive, independently compare a userspace partition reader and image coordinates. Check backup/header/partition extents against actual bytes; CRC, truncated array and offset negatives. Distinguish primary metadata from an absent backup and do not promote a partition's declared end to actual firmware size. |

## Pilot: Linux descriptor-family declarations

`types/libc/functions.h` currently has `int eventfd(int initval, int flags)`,
`int signalfd(int fd, void *mask, int flags)` and `timerfd_settime/gettime`
with `void *` arguments. In contrast, the pinned host glibc headers and
both approved OpenWrt musl SDKs declare `eventfd(unsigned int, int)` and
`signalfd(int, const sigset_t *, int)`. On MIPS o32, the SDK headers
redirect `timerfd_settime` and `timerfd_gettime` to
`__timerfd_settime64` and `__timerfd_gettime64` (not to the legacy
unprefixed exports). Clang compiled these headers in host x86-64, musl
AArch64 and musl o32 modes and emitted that exact alias distinction; the
SDKs report `eventfd_t` 8 B, `sigset_t` and `signalfd_siginfo` 128 B,
and `itimerspec` 32 B for these three specific build modes. Do **not**
infer all musl architectures have these sizes.

The pinned glibc release SHA-256 is
`5884f2c5fdfcfca450fe536c1fba8c36d89d84fb0f851522078343b402bbccd9`.
The previously approved SDK musl libc digests are AArch64
`b0721dc35cb7b507f1b86d7bd9e96d63d54d6e45ccf481cb3c2e1e84a5561621`
and MIPS `85f2cc7619506766eb23608719f34a24d6e50361fd48b764d29823b5adf31f12`.
GNU `readelf -sWD` reports the relevant named exports on these three
libcs, including the legacy MIPS names *as well as* the two selected
time64 names. SDK presence alone is **not** a release/firmware match;
matching shipped OpenWrt release addresses, bytes and profile loads is
pending. This was intake evidence; the scoped declarations were corrected in the
[completed pass](descriptor-relro-gpt-validation.md).

## Pilot: RELRO declaration versus enforcement

On both pinned host ELFs, GNU and LLVM report `PT_GNU_RELRO` and dynamic
`BIND_NOW`/`NOW`; raw and r2 `iSSj` coordinates agree. For glibc the
file and memory lengths are both `0x3468` (file offset `0x214b98`,
linked VA `0x215b98`). For system ripgrep the file length is `0x35370`
and memory length is **`0x356b0`** (file offset `0x3db950`, linked VA
`0x3dd950`): treating the file extent as all memory-backed, or vice
versa, would be wrong. r2 `iIj.relro` says `full` for both, but this is a
*static summary*, not an observation of actual runtime page permissions.
Ripgrep pin:
`d5176268d4015a67063d00c3b4844c2daf9a775550565c05115945d514680822`.
Those negative and sectionless checks passed in the completed pass.

## Pilot: production SD image is deliberately incomplete

The pinned BPI-R3 SD gzip (`e0cd3d3497a112cbc6fbddce756d35e8a726bfb3db9e64e471accad8a1c67c42`)
decodes to **78,905,348 bytes**, i.e. 154,112 complete 512-byte sectors
plus four bytes. The CRC-valid *primary* GPT header at LBA 1 points to
its backup header at LBA **1,048,608** (byte **536,887,296**), well beyond
the image. The CRC-valid primary entry array has 128 × 128-byte entries
at LBA 2. Its declared usable range is LBAs 34–1,048,575; `production`
declares LBAs 131,072–1,048,575 (end-exclusive byte 536,870,912).
The protective MBR contains a `0xee` entry starting LBA 1, length
1,048,607. `sfdisk --json` on these actual bytes presents `label: dos`
with protective and legacy MBR entries rather than a complete GPT view;
this is a **reader observation**, not evidence the valid primary header
is absent. The earlier FIT check found its production start at byte
67,108,864, which is inside the actual bytes. Bounds controls and a
replayable independent partition-table comparison were completed in the
[validation report](descriptor-relro-gpt-validation.md).
See also [the existing FIT wrapper boundary](mips-pe-fit-validation.md)
and [partial media caveat](wrapped-fit-release-check.md).

## Closeout contract

For each bead publish a minimal scoped reproducer with pinned identities,
raw/independent/r2 comparisons, corrupt/negative controls and explicit
skips. Replay `python3 tool/run-corpus-checks.py --json` (expect 25
baseline passes), `sha256sum -c docs/evidence/profile-scope.sha256` and
`git diff --check`. The three individually verified beads were closed. Leave any
unsupported ABI, runtime loader or missing-backup claim open or explicitly
limited. No Git commit or push was requested.
