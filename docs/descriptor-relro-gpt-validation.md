# Descriptor ABIs, ELF RELRO, and partial GPT: scoped checks

Closed Beads `r2corpus-a93.1`–`.3`. Checked previously approved checksum-pinned
inputs read-only inside network-disabled Bubblewrap with private scratch,
bounded extraction and decompression; **none of the target binaries or
firmware was executed, mounted or relocated**. Radare2 6.2.7, GNU binutils
2.47, LLVM/Clang 23.1.5, and installed userspace partition readers were
independent metadata oracles. These are structural, not runtime checks.

## `.1`: event, signal and timer descriptor prototypes

Removed five unsupported declarations from the 44-profile shared
`types/libc/functions.h`. Loaded scoped `types/libc/descriptor.h` **after**
`readiness.h` for glibc x86-64 and musl AArch64/MIPS o32. Only MIPS o32
loads `types/musl/descriptor-time64-o32.h` for its two selected `__...64`
exports. Other consumers of the generic file no longer inherit the wrong
signed count and erased pointer roles; they do **not** gain untested new
claims. `sigset_t` and `struct itimerspec` remain opaque in the corpus.

Clang re-declared all five prototypes against the matching host/SDK headers;
it rejected five wrong-type declarations per ABI (15 total), including
signed `eventfd` initial count, non-const/void `signalfd` mask, and
incorrect `timerfd` pointer constness. Compiler asserts scoped the C-header
`eventfd_t` to 8 B and the header's `sigset_t` and
`signalfd_siginfo` to 128 B and `itimerspec` to 32 B for **these three**
ABI/header combinations; these are not imported struct layouts. Both the
default and 64-bit feature modes selected the same names here, but MIPS o32
selected `__timerfd_settime64` and `__timerfd_gettime64` rather than the
legacy `timerfd_settime/gettime` symbols which also exist in the binary.

GNU symbol tables and loaded r2 profile type views agree on five selected
exports in each **shipped** glibc/musl release. Both musl SDK binaries have
identical selected VAs and first 16 bytes to their respective pinned release
binaries. This checks identity anchors, **not** a whole-libc digest, calling
convention or live kernel behavior. See
[evidence](evidence/descriptor-abi.json). Reproduce with the existing
[POSIX profile replay](live-posix-profile-check.md) (`--abi-headers`
**and** `--toolchain-libc`), which invokes `tool/check_descriptor_abi.py`.

## `.2`: declared GNU RELRO file and memory coordinates

Raw ELF64 program headers and dynamic tags, GNU/LLVM `-lW`/`-dW`, and
Radare2 `iSSj`/`iIj` agree on pinned glibc and system ripgrep:

| Artifact | File offset | Linked VA | File bytes | Memory bytes | Declared NOW; r2 static summary |
| --- | ---: | ---: | ---: | ---: | --- |
| glibc x86-64 | `0x214b98` | `0x215b98` | `0x3468` | `0x3468` | yes; `full` |
| ripgrep x86-64 | `0x3db950` | `0x3dd950` | `0x35370` | **`0x356b0`** | yes; `full` |

A compiler-built `-z now` positive and `-z lazy` negative distinguish
`full` and `partial`. Stripping **section headers** from the lazy fixture
retains the raw PHDR/dynamic and r2 result; section-based dynamic-tag
comparison is **skipped** on that derived view. Three additional negatives
reject a RELRO span beyond the actual file, `p_memsz < p_filesz`, and
truncated PHDRs. No DT_NEEDED resolution, relocation application, observed
page permissions or runtime protection was tested. See
[evidence](evidence/relro-scopes.json). Reproduce from the corpus root:

```sh
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$PWD/tool/check_relro_scopes.py" /check.py --chdir /tmp python3 /check.py
```

## `.3`: bounded primary GPT on a published partial SD image

The previously approved BPI-R3 SD gzip pin decodes to **78,905,348**
bytes: 154,112 whole 512-byte sectors plus four bytes. Raw checks confirm
protective MBR signature/entry, primary GPT header and entry-array CRCs,
seven named partitions, and a stored FIT header at the `production` start
(byte **67,108,864**). Its first FDT `totalsize` is 4,096 bytes: the
existing [FIT check](mips-pe-fit-validation.md) verifies the external
payloads separately; 4,096 is **not** the overall FIT storage length.
`production` declares end-exclusive byte 536,870,912, beyond available
bytes; its backed portion is **11,796,484** bytes. The primary GPT declares
backup header LBA **1,048,608**, also beyond the file. The published image
therefore cannot verify backup GPT or complete declared partitions.

On exactly those bytes `fdisk` and `sfdisk` show **DOS/PMBR fallback**, not
the independently CRC-valid primary GPT; `parted` reports unknown table
with an end-of-file error. These are different reader choices, not proof
that any partition or header is authentic. Six negatives reject changed
header/entry CRCs, short entry tables, missing FIT bytes, changed PMBR,
and mutated header coordinates. See
[evidence](evidence/truncated-primary-gpt.json). Reproduce with the
previously approved `/tmp/r2corpus-sd-fit.XGuQtN/sdcard.img.gz`:

```sh
w=/tmp/r2corpus-sd-fit.XGuQtN
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$w/sdcard.img.gz" /inputs/sdcard.img.gz \
  --ro-bind "$PWD/tool/check_truncated_primary_gpt.py" /check.py \
  --setenv LC_ALL C --chdir /tmp python3 /check.py
```

## Closeout and limitations

No downloaded inputs, changed signatures, r2 loader patches, threshold
changes or external routing. This pass rotates **only** the two explicitly
changed hashes in `docs/evidence/profile-scope.sha256` for
`linux-glibc-x64.r2` and `openwrt-mips_24kc.r2`; all other pins remained
unchanged. Corpus baseline: 25/25; profile-scope hashes and `git diff
--check` pass. New descriptor, RELRO and GPT checks are opt-in evidence
replayers, **not** part of the 25 baseline checks. The earlier `r2corpus-5sm`
work remains uncommitted together with this pass; no commit/push requested.
