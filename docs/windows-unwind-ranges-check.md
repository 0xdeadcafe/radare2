# PE x64 unwind ranges versus inferred function extents

Bead `r2corpus-ds8.2`. On the pinned Microsoft
[`kernel32.dll` AMD64 10.0.26100.1882](windows-runtime-profile-check.md)
(SHA-256 `0ef1d5fbf26da8daa38abc232340bb8c63f370896e8b910f4eb2e6b1c9e07d4a`),
LLVM 23.1.5 and raw 12-byte records agree on **1,519 top-level** exception
directory entries. The directory spans `0x4734` bytes, at RVA `0xbf000` or
raw offset `0xbe000`. LLVM displays **43** additional nested chained
triples; those are not extra directory entries. Section virtual/raw extents
and actual file bounds independently verify the executable code spans and
file-backed unwind-data headers. The six code exports from the previous PE
check have no exact top-level directory start; this alone says nothing about
their callers or runtime unwind behavior.

Radare2 6.2.7, one fresh `af`/`afij` per first 12 directory starts, preserved
all 12 queried starts, but `afij.size` differed from the contiguous unwind
range at **9/12** sites. These are distinct metrics; unwind regions can
cover fragments, and `size` or `realsz` can reflect instruction analysis
rather than unwind boundaries. For example:

| Image RVA | `EndAddress - StartAddress` | r2 `size` | r2 `realsz` |
| --- | ---: | ---: | ---: |
| `0x1440` | 45 | 240 | 238 |
| `0x14e5` | 43 | 9 | 9 |
| `0x1538` | 3,412 | 3,412 | 3,411 |

The Clang/GNU ld labeled fixture exports a one-byte `leaf` at RVA `0x1000`
with no unwind entry and `nonleaf` at RVA `0x1010` with a **14-byte** range.
LLVM export names/RVAs identify both starts independently. Radare2 still
finds the leaf body when asked at its verified start. The fixture and live
[sampled results](evidence/windows-unwind-ranges.json) support checking
unwind ranges separately from r2 analysis. Do not convert an unwind record
into a whole-function extent or infer absence of code from a gap. No
labels or signatures were applied and no binaries were executed.

From the corpus root, with the pinned Microsoft artifact staged:

```sh
w=/tmp/r2corpus-win-ndk.n3yig8
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$w/kernel32-x64.dll" /kernel32.dll \
  --ro-bind "$PWD/tool/check_pe_unwind_ranges.py" /check.py \
  --ro-bind "$PWD/tool/fixtures/pe-unwind-control.s" /control.s \
  --chdir /tmp python3 /check.py
```
