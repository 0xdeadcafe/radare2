# Artifact validation: runtime imports and nested firmware

Follow-up to the [artifact validation plan](artifact-validation-plan.md),
tracked in `r2corpus-lxy`. Radare2 6.2.7 (`2796651a59`) passed all **18
baseline checks** and reloaded **333 active shared packs**. Seven legacy
session packs remain manual-review. Clean reload and verified type or format
coverage are different claims; most profile rows still record presence only.

## Installed ELF: check runtime family before attaching types

| Arch package / artifact | SHA-256 | Linked runtime (GNU `readelf -dW`) |
| --- | --- | --- |
| `libarchive 3.8.11-2`, `/usr/lib/libarchive.so.13.8.11` | `b8656faeadaa4622fcb6d1e58bd84ac83589db12ecae59e27e57abe895750b14` | `libz.so.1` |
| `git 2.56.1-1`, `/usr/bin/git` | `022c1f8ad9730bcd06f9fd4426a627be1579f2173d8ea31c33e66a11d6faad60` | `libz-ng.so.2` |

Radare2 `iij` agreed with `readelf -Ws` on the selected libarchive imports
`deflateInit2_`, `inflateInit2_`, `deflateEnd`, `inflateEnd`, and `zlibVersion`.
Git is the wrong-family control: imports included `zng_deflateEnd` and
`zng_inflateEnd`, not the classic names. That is evidence for runtime selection,
not a claim that compatible function names alone identify a provider. No
signatures or labels were applied. Check only imported rows in `readelf -Ws`
(`Ndx=UND`), and corroborate with the runtime dependencies.

The corpus returned `char *` for `zlibVersion`; the public `<zlib.h>`
declares `const char *`. Fixed the declaration in `types/zlib/zlib.h` and
verified `tk func.zlibVersion.ret` now reports `const char *` for the loaded
corpus header. The [zlib ABI check](zlib-abi-smoke-test.md) now checks the
upstream declaration in compiler-only x86-64 and i386 builds as well as the
Radare2 type. This does not validate zlib-ng prototypes or struct layouts.

## Approved field firmware: follow the payload, not just the header

Reused the two SHA-256-pinned public release images from the [intake
report](firmware-artifact-intake.md). All parsing and decompression ran in
Bubblewrap with networking off, read-only image mounts, private scratch space,
and capped outputs. No firmware or installed target binary was executed.

| Release image and independently verified input range | Bounded decode evidence | Decoded bytes / SHA-256 |
| --- | --- | --- |
| OpenWrt Archer C7 v5 uImage, `[64,6620256)` | Python `lzma` format-alone decoded with 64 MiB decoder memory and 32 MiB output cap; reached EOF without leftover input. `xz --format=lzma` returned identical bytes under the same caps. Both use liblzma, so this is frontend agreement, not independent decoder verification. | 25,482,125 / `5b1ad96ca254fc74d34e4dff918980269ad6ca48c901c0ba2fe70756be5a0ccf` |
| LineageOS bluejay boot v4, `[4096,16650140)` | Kernel prefix `02 21 4c 18`: LZ4 legacy, independently classified by `file`. `lz4 -dc` ran on that slice with a 64 MiB output cap and returned successfully. Decoded bytes contain Linux AArch64 Image magic at +56. | 35,707,392 / `db494fcbbe96b4e6695c0691001251c8e0c7018cad4b806fecaf8eac43702962` |

To reproduce the scoped magic check, mount the exact approved boot image and
corpus magic file read-only in the sandbox. Read 260 bytes starting at file
offset 4096 into a scratch file and run
`r2 -NN -nq -e scr.color=0 -c '/m /firmware.magic' /tmp/kernel-prefix` against
that prefix. Offset zero in the output is relative to the prefix, not the
outer boot image. Radare2 previously missed the legacy magic. The new corpus
rule reports a **legacy stream candidate**, and the firmware regression checks
that the legacy and modern frame bytes select different rules. Magic is not
validation; the full decode used only the bounded kernel slice. No native
loader mapping was changed. These results do not establish an OpenWrt runtime
load address, Android AVB validity, or ramdisk coverage on this release.

## Follow-ups completed in Beads

| Bead | Priority and completion evidence |
| --- | --- |
| `r2corpus-lxy.6` | [Classic and native zlib-ng checks](zlib-ng-abi-check.md) verify selected prototypes and distinct LP64 layouts. Compat mode was unavailable. |
| `r2corpus-lxy.7` | [Nested release validation](nested-firmware-release-check.md) checks two Android vendor ramdisks and an OpenWrt FIT against independent tools. |
| `r2corpus-lxy.8` | [Three-profile pilot](profile-evidence-pilot.md) links scoped evidence and pins exercised assets without asserting full semantic coverage. |

Existing work is not duplicated: `r2corpus-lxy.2` delivered a separate
[Jammy pilot](zlib-candidate-check.md) without establishing legacy pack
provenance; `r2corpus-6t2` was measured in the later [boundary review](runtime-archive-boundary-review.md);
`r2corpus-5pq` is closed locally as upstream-owned, with its native regression and raw
workaround retained.
