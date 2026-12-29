# Live ELF symbol versions, aliases, and relocation destinations

Bead `r2corpus-h57.6`. Tested on Radare2 6.2.7 (`2796651a59`), GNU binutils
2.47 and LLVM 23.1.5. `bin.relocs.apply=false`; all work was static and
network-isolated. No IFUNC resolver ran, no returned implementation address
was inferred, and no labels or prototypes were assigned.

## Findings

| Pinned ELF | Relocation destinations and numeric types, GNU/LLVM/r2 agree | File offsets from GNU/LLVM `PT_LOAD` agree with `irj` |
| --- | ---: | ---: |
| Installed Arch x86-64 glibc | 1,244 (including 1,096 expanded RELR) | 1,244/1,244 |
| OpenWrt 24.10.5 firmware AArch64 musl (sectionless) | 649 | 649/649 |

`readelf -rWD` and `llvm-readelf --dyn-relocations` agree on image VAs and
numeric relocation types. The packed RELR entries are decoded to destination
addresses by the independent tools; counting packed words gives the wrong
number of destinations. Records were joined by destination and numeric type,
not array order. For these pinned ELFs the compared destinations were all
file-backed. The check uses the `p_filesz` limit, not `p_memsz`, and its
shifted-LOAD control rejects a one-byte file-offset error. It does not certify
how Radare2 reports relocations into zero-fill or unmapped ranges.

The 46 glibc `IRELATIVE` entries have the same destination/addend pairs in
all three tools, and the addends point into an executable file-backed load.
The destination is the relocation slot; the addend identifies the resolver,
not the implementation selected at runtime. Neither `IRELATIVE` nor GNU
`IFUNC` implies that a particular call target was observed.

GNU and LLVM agree on both `memcpy` symbol versions in glibc: the legacy
`memcpy@GLIBC_2.2.5` function at `0xb3df0` and default `memcpy@@GLIBC_2.14`
IFUNC resolver at `0xac5c0`. Radare2 `isj` reports both by base name and
renders IFUNC as `LOOS` in this build. It agrees on all eight scoped symbol
tuples after that normalization; `iEj` omits `calloc`, `write` and `__write`
under those names. The two calloc aliases share one address, as do the two
write aliases. Musl has five unversioned `FUNC` symbols in the comparison,
all visible in both r2 views. Its sectionless release symbol view was checked
with GNU `readelf -sWD` and compared to LLVM's `--dyn-syms` on the matching
toolchain libc; both tools' relocation reads used the release ELF itself.

**Corpus workflow:** Keep the symbol version, kind, binding, and image VA
from a version-aware dynamic symbol view. Check `isj` and `iEj` rather than
using the latter as an exhaustive oracle. Match raw offsets through an
independently checked executable or data `PT_LOAD`, as appropriate. No
change to the supplied libc packs or type declarations is warranted by this
metadata check. [Machine-readable evidence](evidence/live-elf-views.json).

## Repeat on the pinned files

The script verifies the local glibc digest, the [release FIT and selected
musl payload](openwrt-musl-precision.md), and the previously verified SDK
libc. Before reusing results after an upgrade, pin and check the new build.

```sh
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind /usr/lib/libc.so.6 /glibc.so \
  --ro-bind /tmp/r2corpus-nested-fautd2co/recovery.itb /recovery.itb \
  --ro-bind /tmp/r2corpus-musl-sysroots.OxwZqG/staged/arm/lib/libc.so /sdk-libc.so \
  --ro-bind "$PWD/tool/check_live_elf_views.py" /check.py \
  --chdir /tmp python3 /check.py
```
