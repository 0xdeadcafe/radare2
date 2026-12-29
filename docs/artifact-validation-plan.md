# Radare2 corpus: artifact validation plan

Tracked in local Beads epic **`r2corpus-lxy`**. This follows the completed
[baseline roadmap](validation-roadmap.md). The immediate priority is reliable
identification and offsets, not increasing signature volume. Local tools
actively parsed the artifacts below in read-only sessions; no binary or
firmware was executed, booted, or patched. The [second-pass review](artifact-validation-second-pass.md)
adds live runtime import and nested firmware evidence. The [OpenWrt sectionless
ELF review](openwrt-sectionless-elf-review.md) adds a live firmware-to-ELF
range check and AArch64 musl ranking evidence. The later [runtime and archive
boundary review](runtime-archive-boundary-review.md) records the matching Rust
benchmark and complete field ramdisk archive checks. The new [profile semantics
validation plan](profile-semantics-validation-plan.md) tracks remaining shared
ABI, profile selection, and firmware coordinate-space gaps.

## Epic closeout

All **11 child beads** are complete. On Radare2 6.2.7 (`2796651a59`), all
**20 baseline checks** passed with the optional U-Boot/FIT tools available.
The full reload audit passed **334/334 active shared packs**; seven
manual-review session packs were intentionally skipped. The selected-profile
[evidence hashes](evidence/profile-scope.sha256) matched. The strict Android
native check still fails on both v3 and v4 as expected; the regular baseline
validates the raw-mode workaround instead.

These results close the reviewed artifact and fixture scope, not every
profile, ABI, or pack's semantic accuracy. The Jammy pilot does not establish
the legacy zlib pack's origin; a compat-mode zlib-ng build and signed or
wrapped FIT images remain unverified. A clean reload or
high byte score is not exact-build provenance. Only reviewed evidence and
reproducers live in the corpus; no firmware or target binaries were added.

## Confirmed in the initial review

Radare2 6.2.7 (`2796651a59`): **17 baseline checks passed**. The reload sample
increased from 35 to **44 clean packs out of 341**. The other **297** are
unsampled, including 177 Windows and 83 Debian packs. This is a deterministic
sample, not a statistical estimate. The 39 positive coverage rows identify
existing profiles; only two link to full profile-load evidence. A clean load,
a plausible label, a verified ABI or payload offset, and an exact-build match
are separate claims.

### Installed Linux ELF: a clean reload does not mean a match

The installed, stripped Arch `zlib` `1:1.4-1` image, `/usr/lib/libz.so.1.4`,
is ELF64 x86-64 LE. Build ID `de25847f2113414a7523cf8ca657ab4d6cbb30e0`,
SHA-256 `c2c5f54b3ec754b47e843ca661ada7448d73a33d7fa241f342550f1ed87c7f82`.
`readelf -sW` supplied the exported-symbol oracle, and `readelf -lW` verified
that the executable segment starts at both image VA and file offset `0x3000`.
The Debian amd64 corpus pack reloaded 125/125 with no diagnostics. It is not
an exact-build pack for this installed ELF.

| Exported symbol | Image VA | Best displayed byte score |
| --- | ---: | ---: |
| `compress2` | `0xfab0` | 0.26230 |
| `deflateInit_` | `0xad00` | 0.41860 |
| `inflateInit_` | `0xcb40` | 0.65000 (tie) |
| `deflateEnd` | `0xa760` | 0.30570 |
| `inflateEnd` | `0xecf0` | 0.29446 |

No site returned its expected name among the top three; there were no
exact-score candidates, and no labels or prototypes were applied. A policy
of blindly accepting the top-ranked candidate would give the wrong name at
all five sites. This is evidence about a foreign build and five sites only;
it does not quantify the pack's same-build precision. To repeat on the exact
artifact, from the corpus root:

```sh
r2 -NN -q -e scr.color=0 -c 'e zign.graph=false;e zign.refs=false;e zign.types=false;e zign.offset=false;e zign.hash=false;e zign.bytes=true;zo zigns/debian/amd64/zlib.zsig;zk~?;af @ 0xfab0;zb 3 @ 0xfab0;af @ 0xad00;zb 3 @ 0xad00;af @ 0xcb40;zb 3 @ 0xcb40;af @ 0xa760;zb 3 @ 0xa760;af @ 0xecf0;zb 3 @ 0xecf0' /usr/lib/libz.so.1.4
```

If the package changes, rederive symbol VAs and mapping, and record the new
artifact hash rather than reusing the offsets.

The calibration and negative controls are reproducible with
`python3 tool/check_zlib_precision.py /usr/lib/libz.so.1.4`. The tool uses
`nm` for the image-VA oracle, considers the full pack's displayed byte
ranking at each site, and never applies candidate labels or types.

| Pack / artifact | Sites | Correct | Wrong unique | Ambiguous | Misses | No exact candidate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Temporary calibration pack / same installed ELF | 5 | 5 | 0 | 0 | 0 | 0 |
| Shipped Debian pack / installed Arch ELF | 5 | 0 | 0 | 0 | 5 | 5 |
| Shipped Debian pack / unrelated stripped C ELF | 2 | 0 | 0 | 0 | 0 | 2 |

The calibration only demonstrates that the ranking method can see positive
matches. It does not substitute for the shipped pack's recorded source:
Ubuntu 22.04 `zlib1g-dev` `libz.a`, exact version and hash unknown. No
prototype inference was tested here.

### Initramfs: the template was eight bytes short

Parsing GNU cpio 2.15 `newc` and `crc` archives exposed an incomplete corpus
format: `pfs.cpio_newc` reported 102 bytes, while the archive's header is 110.
If used to locate the filename, the old size points into the checksum field,
not the filename. The template now prints `check` at offset 102. The
[new regression](cpio-initramfs-check.md) checks the filename at 110, file
bytes at 124, and the next record at 140 against GNU cpio and raw bytes,
from both ambient endian modes. This is a tool-generated fixture, not a test
of a field firmware image. Android native v3/v4 mapping still disagrees with
the independent fixture oracle; raw file offsets remain the workaround.

## Completed work and evidence

| Bead | Work and completion evidence |
| --- | --- |
| `r2corpus-lxy.1` (done) | Complete and regression-test the CPIO header. |
| `r2corpus-lxy.2` (done, scoped pilot) | [Candidate archive benchmark](zlib-candidate-check.md) produced a separate, opt-in, provenance-pinned five-record pack. The [legacy pack](zlib-pack-provenance.md) was unchanged and its exact source remains unknown. |
| `r2corpus-lxy.3` (done) | [Public release validation](firmware-artifact-intake.md) checked OpenWrt legacy uImage and LineageOS Android v4 against independent parsers and raw bytes. Native Android mapping remains wrong. |
| `r2corpus-lxy.4` (done) | [MIPS BE/LE and PE x64 checks](mips-pe-profile-check.md) cover selected output from whole profile loads, opposite-endian and wrong-build controls, and corrected Windows timer return types. |
| `r2corpus-lxy.5` | [Full shared-pack audit](pack-reload-matrix.md): corrected Windows suffixes without changing file contents; retired the rejected DJI pack with its original preserved in Git. |
| `r2corpus-lxy.6` | [Classic and native zlib-ng](zlib-ng-abi-check.md): compiler-verified layouts, selected prototypes, and a wrong-family control. |
| `r2corpus-lxy.7` | [Nested vendor boot and FIT images](nested-firmware-release-check.md): independent unpackers, bounded ranges, and payload digests. |
| `r2corpus-lxy.8` | [Three-profile pilot](profile-evidence-pilot.md): scoped claims with incompatible controls and input pins. |
| `r2corpus-lxy.9` | [AArch64 musl ranking](openwrt-musl-precision.md): exact, near, and unrelated artifacts benchmarked separately. |
| `r2corpus-lxy.10` | [Sectionless ELF provenance](../symbols/README.md): file-backed, virtual-only and unmapped cases plus wrong-build rejection. |
| `r2corpus-lxy.11` | [Inline and external FIT](fit-external-data-check.md): both relative offset and absolute position checked against U-Boot tooling. |

The local bead `r2corpus-5pq` is closed as upstream-owned, not fixed. The
strict native Android mapping check and raw workaround remain. The separate
`r2corpus-6t2` [matching Rust benchmark](rust-pack-validation.md#measured-rust-1950-reference)
is now measured, without extrapolating to other builds.

For each follow-up, record approval, artifact SHA-256 and build identity,
architecture/ABI/endianness, relevant offsets and address kind, pack/profile
identity, Radare2 version and settings, and an independent oracle with a
negative control. Inspect only approved local artifacts; untrusted files
require an approved isolated environment. Save reproducible commands and
reviewed results, not raw binaries or target findings, in the corpus.
