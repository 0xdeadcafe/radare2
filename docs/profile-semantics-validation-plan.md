# Radare2 corpus: profile semantics and artifact validation

Tracked in local Beads epic **`r2corpus-h57`**. This starts a new pass after
[artifact validation](artifact-validation-plan.md) and the [runtime and archive
follow-ups](runtime-archive-boundary-review.md). The 334 clean active pack
reloads are an integrity baseline, not a precision estimate.

## Review findings, in priority order

1. **Shared ABI declarations carry the widest risk.** A wrong declaration in
   `types/libc/functions.h` is reused across profiles and can truncate size or
   result values. The first compiler-backed pass fixed eight width and
   signedness errors; the rest of file, socket, mapping, and variadic APIs
   remain unverified. Audit families against target headers, not inferred
   C from decompilation or library names. The [pilot](libc-function-abi-check.md)
   compares the installed ELF against GNU binutils and shows that Radare2's
   export view omits two aliases that its symbol view reports.
2. **Profile coverage is mostly inventory.** `coverage.json` has 41 positive
   profile rows, four with linked scoped behavior and none with a semantic
   evidence link. The old Go `87% named` lacked a pinned artifact and
   denominator; it was replaced with a measured reload count, not a recognition
   rate. Prove selection against known incompatible artifacts, and verify
   function starts independently of byte scores. Prefer Go and one under-tested
   userspace ABI over expanding inventory.
3. **Firmware boundary evidence is strongest for direct layouts.** Classic
   uImage, Android raw header mapping, and inline FIT have public release
   evidence; external FIT forms have tool-generated controls. The nested DTB
   check below validates both outer and inner coordinate spaces for one real
   inline release. It does not establish behavior for a wrapper or external
   payload on a release. Keep the known Android native-loader issue distinct:
   use the existing raw mode unless both strict v3/v4 cases pass on a new loader.

| Bead | Status | Acceptance focus |
| --- | --- | --- |
| `r2corpus-h57.1` | Done | 8 shared LP64 libc declarations: compiler, width control, Radare2 and live symbol oracle. |
| `r2corpus-h57.2` | Done | Real OpenWrt nested DTB, scoped format, standalone versus nested offsets, truncated control. |
| `r2corpus-h57.3` | Done | [27 prototype and live export checks](live-posix-profile-check.md) on glibc LP64 and release-matched OpenWrt musl MIPS32 BE and AArch64. |
| `r2corpus-h57.4` | Done | [Pinned Go and MIPS32 musl profile checks](live-posix-profile-check.md) with incompatible controls; no exact-build pack claim. |
| `r2corpus-h57.5` | Done | [OpenWrt production FIT in a published SD-card image](wrapped-fit-release-check.md): all eight external payload ranges match both extracted and standalone views. |
| `r2corpus-h57.6` | Done | [Live ELF loader views](live-elf-views.md): glibc versioned aliases and resolver entries, and 1,893 relocation destinations across glibc and sectionless musl. |

Record approval, digest, build, tool version, address kind, settings, oracle,
and negative control per artifact. Do not count a skipped check as a pass or
infer a prototype from a name match. Keep released binaries and firmware out
of the repo, and analyze them statically only.

## Live firmware pilot: OpenWrt BPI-R3 Mini recovery FIT

Reused the approved [OpenWrt 24.10.5 recovery FIT](nested-firmware-release-check.md#openwrt-24105-bpi-r3-mini-recovery-fit)
and the previously verified libfdt tooling. `fdt_check_full` accepted the
outer FDT (`totalsize` 9,350,200); `fdt_getprop` located `/images/fdt-1/data`
at outer offsets **[9,319,212, 9,348,794)**. Its pinned 29,582-byte DTB also
passed `fdt_check_full`; a 29,581-byte view was rejected. `fdtget` independently
read `bananapi,bpi-r3-mini` and `mediatek,mt7986a`. Radare2 6.2.7 agreed with
all ten raw big-endian header words and field locations when read at both
9,319,212 in the FIT and 0 in the extracted DTB. From both ambient endian
settings the scoped `@e:cfg.bigendian=false` gave the correct results and
restored the ambient setting. Without the scope, a BE ambient session
printed byte-reversed numbers, as expected from the template's endian flip.

Reproduce with the already verified local inputs from the earlier pass:

```sh
work=/tmp/r2corpus-nested-fautd2co
bwrap --unshare-net --ro-bind /usr /usr \
  --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
  --proc /proc --dev /dev --tmpfs /tmp \
  --ro-bind "$work/recovery.itb" /input.itb \
  --ro-bind "$work/libfdt.so.1" /libfdt.so.1 --ro-bind "$work/fdtget" /fdtget \
  --ro-bind "$PWD/format/firmware.pf" /firmware.pf \
  --ro-bind "$PWD/tool/check_openwrt_nested_dtb.py" /check.py \
  --setenv LD_LIBRARY_PATH / --chdir /tmp python3 /check.py
```

This proves structural bounds and product metadata for the pinned DTB,
not boot behavior or authenticity. No target was executed or modified.
