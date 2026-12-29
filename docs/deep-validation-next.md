# Next Radare2 corpus validation: ABI widths, unwind ranges, and firmware layout

Beads epic **`r2corpus-ds8`** follows the [completed profile and firmware pass](corpus-validation-next.md).
The [coverage index](coverage-evidence.md) has 44 positive profile rows,
10 scoped links and 6 semantic links. More links or signature files are not
the immediate priority. The review found three places where a plausible r2
result may be mistaken for stronger evidence. Reused previously approved,
SHA-256-pinned files, read-only in network-disabled Bubblewrap with private
scratch. No targets ran; no new target artifacts were downloaded. Tests used
Radare2 6.2.7 (`2796651a59`), GNU readelf 2.47, GCC 16.2.1, LLVM 23.1.5,
and the previously staged libfdt 1.8.1.

## Confirmed pilots

### Shared libc declarations: high impact, narrow claims

`types/libc/functions.h` is referenced by 44 profile files. On pinned local
x86-64 glibc (`/usr/lib/libc.so.6`, SHA-256
`5884f2c5fdfcfca450fe536c1fba8c36d89d84fb0f851522078343b402bbccd9`),
`readelf -sWD` identifies the five exported names below. GCC `-fsyntax-only`
on `<stdio.h>`, `<stdlib.h>`, and `<stdarg.h>` accepted type assertions
against the installed glibc declarations; the old `int`-based `fread`
function type failed the control. A raw `to` and `tfj` on the same ELF show:

| Export | Corpus observation | Header oracle |
| --- | --- | --- |
| `fread`, `fwrite` | `int` return, 4-byte `size` and `nmemb` | `size_t` return and both counts, 8 bytes on this ABI |
| `vsnprintf` | 4-byte buffer length, `void *` for the variadic state | `size_t` buffer length, platform `va_list` |
| `asprintf` | Two fixed args, untyped output pointer | `char **`, `const char *`, then variadic arguments |
| `strtoul` | Signed `long` result and untyped end-pointer argument | `unsigned long` result, `const char *` input and `char **` end pointer |

The binary proves identity and export VAs; it does not prove the prototypes.
The previous POSIX pass intentionally excluded `FILE`/`va_list` and unsupported
feature modes. Don't fix those internals by assuming glibc LP64 for every profile;
keep `FILE` opaque and withhold any `va_list` representation not verified for
that ABI. No declarations changed in this planning pass.

### PE unwind coverage is not inferred function size

On the [approved AMD64 Microsoft `kernel32.dll`](windows-runtime-profile-check.md)
build 10.0.26100.1882, SHA-256
`0ef1d5fbf26da8daa38abc232340bb8c63f370896e8b910f4eb2e6b1c9e07d4a`,
the exception directory at RVA `0xbf000` (file offset `0xbe000`) spans
`0x4734` bytes. Independently decoded little-endian `<III` records and
`llvm-readobj --unwind` agreed on all **1,519 top-level** rows. Counting
nested output as directory entries would incorrectly give 1,562.

Fresh `af`/`afij` queries at the first 12 table starts agreed on the start
address but returned sizes unequal to `EndAddress - StartAddress` at **9/12**
sites. For example, the unwind range starting at RVA `0x1440` is 45 code
bytes versus `afij.size=240`; the range starting at `0x14e5` is 43 code
bytes versus `afij.size=9`. This demonstrates
non-equivalence, not that either view is necessarily wrong: unwind records
can describe fragments and omit leaf routines. The six earlier checked API
export RVAs have no exact top-level unwind start in this directory. Do not
infer extent or label identity from an unwind span alone. The original PE
forwarder/IAT comparison stays valid in its own scope.

### Android vendor_boot DTB span is a sequence, not one aligned object

On the [approved LineageOS Bluejay vendor_boot v4](nested-firmware-release-check.md)
(SHA-256 `86593bc8ca7dbab034bdb5b244da705d5831c571e808796f8daed516c8913a3b`),
AOSP `unpack_bootimg.py` (Git blob `a3f1a508796b5af54216397b05637f1f5e692a3d`)
and raw file slicing agree on the complete 536,176-byte DTB span.
`libfdt` accepted each exact slice and rejected both one-byte-shifted and
one-byte-short views. Radare2 `pfj.fit_header` (shared FDT header layout,
not FIT identity) agreed with all ten raw BE words both at the outer file
positions and standalone at offset zero, using scoped LE ambient mode.

| Blob | DTB-span-relative start | Image file start | Length | SHA-256 |
| --- | ---: | ---: | ---: | --- |
| First DTB | 0 | 29,022,208 | 268,095 | `457dd9bc5a286b8d7948318c594a6d08d9ed7e8db6cab1f60444ea663dc1c3a4` |
| Second DTB | 268,095 | 29,290,303 | 268,081 | `51ade8d1c5cd89ba84c846e01874ab6c891a8dc553e855333408d32f07b1a762` |

There is **no padding** between the two blobs in this artifact. Do not align
the second start just because the outer sections are page-aligned. The
separate **77-byte** bootconfig slice at 29,560,832 matches AOSP output
(SHA-256 `3eb26344acf84de358460ffc481c7438f93f750a3acbbedcb1ecb4cdf146cba8`)
and does not end in `#BOOTCONFIG\n`. This is an on-disk observation, not a
claim about the boot-time trailer or authenticity. The known native Android
boot-image loader issue remains separate; retain the raw-mode workflow.

## Queue and acceptance criteria

| Bead | Priority | What to validate next |
| --- | --- | --- |
| `r2corpus-ds8.1` | Done | [24 live stdio/conversion checks](stdio-abi-validation.md), nine rejected compiler controls, and no unverified override of `va_list` types. |
| `r2corpus-ds8.2` | Done | [PE unwind directory and labeled leaf/non-leaf controls](windows-unwind-ranges-check.md), with executable/raw mapping and separate extents. |
| `r2corpus-ds8.3` | Done | [Reproducible Bluejay v4 DTB and bootconfig bounds](vendor-boot-dtb-sequence-check.md), including both ambient endian modes and shifted/short controls. |
| `r2corpus-ds8.4` | Done | [BPI-R3 Mini NAND factory UBI](ubi-volume-validation.md): independent readers agreed on the 93-block `fit` volume, and its FIT prefix matches the standalone publisher digest. Shifted, wrong-stride and short controls failed. |
| `r2corpus-ds8.5` | Done | [Byte-identical suffix matrix](signature-suffix-compatibility.md) agrees on 6.2.6 and 6.2.7; VS2012 `.zsig` false success reproduced. No bulk rename. |

All five children are complete. The standard baseline passed **25/25**.
For future work, require artifact
and tool pins, bounded input, an independent oracle and a negative control
before making each coverage claim. Do not change AETHER, the vault, or
external routing. Keep downloaded files out of Git, and ask before fetching
new inputs. Record skipped versus passed lanes at closeout.
