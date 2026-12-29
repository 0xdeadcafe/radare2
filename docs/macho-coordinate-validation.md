# Mach-O coordinates: x86-64 and ARM64 release slices

Bead `r2corpus-88p.2`. The [previous preflight](bsd-macos-preflight-check.md)
checked macOS identity and profile settings. This check compared static loader
metadata for the two publisher releases of ripgrep 15.1.0, in read-only,
network-disabled Bubblewrap. Tool versions: Radare2 6.2.7 (`2796651a59`) and
LLVM 23.1.5. No target ran and no fixups were applied.

| Release | Publisher archive SHA-256 | Extracted `rg` SHA-256 |
| --- | --- | --- |
| [macOS x86-64](https://github.com/BurntSushi/ripgrep/releases/download/15.1.0/ripgrep-15.1.0-x86_64-apple-darwin.tar.gz) | `64811cb24e77cac3057d6c40b63ac9becf9082eedd54ca411b475b755d334882` | `3bafa7e6ee51ba3ac4ed065883484a309be09b26ea6dad561ae4049bfe049c50` |
| [macOS ARM64](https://github.com/BurntSushi/ripgrep/releases/download/15.1.0/ripgrep-15.1.0-aarch64-apple-darwin.tar.gz) | `378e973289176ca0c6054054ee7f631a065874a352bf43f0fa60ef079b6ba715` | `4fdf1d8365af224bc70e3c1490d8461d859c37cc70e739a11e987af0215f3e94` |

Raw load commands and LLVM agree on all segment mappings and `LC_MAIN`.
Radare2 `iSSj` agrees on the three file-backed x86-64 segments and four
file-backed ARM64 segments. It does not list `__PAGEZERO`, which has no file
bytes. The ARM64 file identifies macOS via `LC_BUILD_VERSION`; the x86-64
file uses `LC_VERSION_MIN_MACOSX`. Both locate the export trie via
`LC_DYLD_INFO_ONLY`: slice offsets 4,429,392 (x86-64) and 4,003,224 (ARM64),
1,856 bytes each. Raw trie decoding, LLVM `--exports-trie`, and r2 `iEj`
agree that the only export is `__mh_execute_header`. It maps to the Mach-O
header, not a function.

`llvm-lipo` built a universal-file control from the two byte-identical
release members. The independent FAT table decode verified the nonzero
slice bases and byte equality before comparison. Whole-file offsets changed
by the slice base; image addresses and `LC_MAIN.entryoff` did not.

| View | Slice base in file | `LC_MAIN.entryoff` (slice) | r2 `iej.paddr` (file) | r2 `iej.vaddr` (image) | Export file / image address |
| --- | ---: | ---: | ---: | --- | --- |
| Thin x86-64 | 0 | 1,052,544 | 1,052,544 | `0x100100f80` | 0 / `0x100000000` |
| Fat x86-64 | 4,096 | 1,052,544 | 1,056,640 | `0x100100f80` | 4,096 / `0x100000000` |
| Thin ARM64 | 0 | 1,107,744 | 1,107,744 | `0x10010e720` | 0 / `0x100000000` |
| Fat ARM64 | 4,456,448 | 1,107,744 | 5,564,192 | `0x10010e720` | 4,456,448 / `0x100000000` |

The raw checker rejected six controls: a shifted file, one-byte-short load
commands, the wrong slice CPU, an iOS ARM64 object, a truncated FAT slice,
and an entry at the end of a synthetic segment's file-backed bytes. See
[JSON evidence](evidence/macho-coordinate-validation.json). The check does not
cover reexports, resolver exports, chained fixups, runtime binding, or
ARM64 profile defaults and signatures. No profile or routing changed.

With the pinned archives staged, from the corpus root:

```sh
x=/tmp/r2corpus-bsd-tar.rDco3w
a=/tmp/r2corpus-macho-arm64.sPRQ8z
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$x/rg.tar.gz" /rg.tar.gz --ro-bind "$a/rg-arm64.tar.gz" /rg-arm64.tar.gz \
  --ro-bind "$PWD/tool/check_macho_coordinates.py" /check.py --chdir /tmp python3 /check.py
```
