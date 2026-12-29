# Corpus coverage evidence

`coverage.json` is an index, not a certification matrix. `profile: true`
means that `profile_path` resolves under `profiles/`. `profile_scope`
distinguishes direct profiles, fallbacks and libc layers; none imply an
automatic routing policy. `symbols` and `zsigs` indicate inventory, not
correct recognition, successful reloads, or exact-build provenance.

| `evidence` stage | Meaning |
| --- | --- |
| `load` | A full profile was sourced on a documented fixture, with specific load checks. |
| `scoped` | Only the named settings, selection, metadata, or comparisons were checked. |
| `semantic` | A named ABI declaration, layout, or loader view was checked against an independent oracle. It does not cover the rest of the profile. |

Missing or null means **unverified here**, not failed and not passed. Stage
counts overlap. At the close of `r2corpus-3ah.6`, **44** positive rows include
**2** load, **10** scoped, and **6** semantic links. Three rows were added for
existing profiles with real evidence (AArch64 musl, Android ARM64, Windows
x86). Untested vendor fallbacks and sibling architectures were not promoted.

Record the exact profile, artifact SHA-256, the observation, independent
oracle, a negative control, and tool versions. For section links use a stable
explicit HTML ID (`<a id="claim-name"></a>` on its own line). The static
validator checks that both the document and ID resolve; it cannot prove the
claim or replace rechecking the artifacts. A skipped check stays skipped.

## Claim-specific canaries

The default r2 version for the canaries below was **6.2.7 (`2796651a59`)**;
GNU binutils **2.47**, LLVM/Clang **23.1.5**. Previously approved real files
were read-only in network-disabled Bubblewrap; nothing was executed or
booted. Pack counts are inventory, not recognition rates.

<a id="glibc-x64"></a>
### Linux glibc x86-64

`linux-glibc-x64.r2` on `/usr/lib/libc.so.6`, SHA-256
`5884f2c5fdfcfca450fe536c1fba8c36d89d84fb0f851522078343b402bbccd9`.
**Scoped:** GNU dynamic symbols independently identify the checked exports.
**Semantic:** compiler headers and checked r2 byte views agree on eight
socket layouts; a wrong `int` length declaration is rejected. Do not use
r2 `tss`/`tsj` as a size/offset oracle for these structures. See
[socket layout evidence](socket-layout-validation.md),
[file ABI validation](file-abi-validation.md), and the separate
[ELF version/relocation comparison](live-elf-views.md). The libc sublayer's
`load` link covers only its documented synthetic fixture.

<a id="openwrt-musl-o32"></a>
### OpenWrt MIPS32 BE o32

`openwrt-mips_24kc.r2` on the Archer C7 v5 release's musl libc, SHA-256
`ef143152643796cebb1826de3a1ebaf70e0b8050d0b958a827077a8b6f8e813b`.
**Scoped:** GNU ELF metadata and the profile agreed on MIPS/32/BE; the
`PT_INTERP` path on the matching firmware BusyBox identifies musl. AArch64 musl
fails the MIPS gate, and zero of six foreign-build ranking sites were exact.
**Semantic:** pinned SDK headers, Clang and r2 confirm the eight socket
layouts and the `mmap` offset/`ioctl` request widths; wrong-width controls
failed. See [live POSIX checks](live-posix-profile-check.md),
[socket layouts](socket-layout-validation.md), and [file ABI layouts](file-abi-validation.md).

<a id="openwrt-musl-aarch64"></a>
### Linux AArch64 musl, OpenWrt canary

`linux-musl-arm64.r2` on the 24.10.5 BPI-R3 Mini firmware libc, SHA-256
`0b969c17c907ade793c1c78027ebbde89147f11ca1b72c237cbc11280d1f2ecb`.
**Scoped:** the sectionless release ELF and pinned SDK libc agreed on
27 dynamic export VAs and their first 16 file-backed bytes, not the whole
file. **Semantic:** SDK headers and r2 agree on the AArch64 musl padding
and 32-bit length fields. Clang rejected the wrong `size_t` iovec-count control. See
[live POSIX checks](live-posix-profile-check.md), [socket layouts](socket-layout-validation.md),
[file ABI layouts](file-abi-validation.md), and [sectionless relocation views](live-elf-views.md). No general musl pack
precision claim follows from these results.

<a id="go-amd64"></a>
### Linux Go x86-64

`linux-go-amd64.r2` on installed stripped `runc`, SHA-256
`cafd4ebcc13a2efc27004673e688f9caa8aabeed724244f0cb0a6be7b748eb0d`.
**Scoped:** GNU section boundaries and an independent `.gopclntab` reader
confirmed six r2 symbol VAs. The Go 1.23 pack gave zero exact candidates at
those six sites; the names came from the table, not the pack. Same-CPU `rg`
failed Go selection. See [live Go evidence](live-posix-profile-check.md).

<a id="musl-riscv64-fixture"></a>
### RISC-V musl: synthetic settings only

`linux-musl-riscv64.r2` on a Clang `riscv64-linux-gnu` relocatable compiled
from `int fixture(void) { return 7; }` plus newline (`-x c -c` from stdin),
SHA-256 `ad1dcb595d582484c52a2af0a6dbbfca584a10544442dcf20dfa4ebefc68829c`.
**Scoped:** GNU `readelf -hW` identified ELF64 LE RISC-V. The [replayed
settings/types subset](profile-smoke-test.md#cross-platform-migration-checks)
enabled `anal.jmptbl` and introduced `__malloc_alloc_meta` (three args);
the no-profile control had neither. No musl runtime or prototype ABI claim.

<a id="freebsd-x64"></a>
### FreeBSD x86-64

`freebsd-x64.r2` on official 14.4-RELEASE `ls`, SHA-256
`c0a8e36142f6767a90dee0ddc98d2a0fee704ff1dbc647e98bae8b351b9f4fa5`.
**Scoped:** GNU ELF notes and the FreeBSD interpreter agreed with r2; the
profile had the expected settings and loaded zero pack records. Same-CPU
Linux `rg` was rejected. A FreeBSD-branded `ET_REL` is not positive userland
evidence. See the [preflight check](bsd-macos-preflight-check.md). BSD ABI
layouts were not certified.

<a id="macos-x64"></a>
### macOS x86-64

`macos-x64.r2` on release ripgrep 15.1.0, SHA-256
`3bafa7e6ee51ba3ac4ed065883484a309be09b26ea6dad561ae4049bfe049c50`.
**Scoped:** LLVM confirmed x86-64 Mach-O and `LC_VERSION_MIN_MACOSX`, and the
profile loaded 1,329 Apple-candidate records. An iOS ARM64 object is rejected
by platform metadata despite sharing a format and CPU with a macOS ARM64
object. See the [preflight check](bsd-macos-preflight-check.md) and the
[Mach-O coordinate comparison](macho-coordinate-validation.md). Loading
candidate packs does not measure their matching accuracy.

<a id="macos-arm64"></a>
### macOS ARM64 loader coordinates

Release ripgrep 15.1.0, SHA-256
`4fdf1d8365af224bc70e3c1490d8461d859c37cc70e739a11e987af0215f3e94`.
**Scoped:** raw Mach-O, LLVM and r2 agreed on the ARM64 entrypoint, segment
ranges and sole header export both standalone and in a universal-file
control. An iOS object and the wrong slice failed the raw gate. See the
[Mach-O coordinate comparison](macho-coordinate-validation.md). This is a
loader check only; `macos-arm64.r2` profile loading and pack matching were
not tested.

<a id="windows-x64"></a>
### Windows x64

`windows-x64.r2` on Microsoft `kernel32.dll` 10.0.26100.1882, SHA-256
`0ef1d5fbf26da8daa38abc232340bb8c63f370896e8b910f4eb2e6b1c9e07d4a`.
**Scoped:** LLVM confirmed AMD64 and the embedded CodeView identity; the
x86 DLL failed the x64 gate. **Semantic:** LLVM, raw bytes and r2 agreed on
13 IAT slots, six executable exports, and two forwarder strings (not code).
Nine loaded declarations agree with SDK parameter widths. See [live Windows
evidence](windows-runtime-profile-check.md); no CRT signature claim.

<a id="windows-x86"></a>
### Windows x86

`windows-x86.r2` on the same-build I386 control, SHA-256
`02947a75d9a1bc642bff61e48e6cc3dd081bf687ee7971036e0eecdb3fe7202b`.
**Scoped:** LLVM confirmed I386 and CodeView. **Semantic:** four IAT slots,
six code exports, two forwarder strings, and the same nine 32-bit-profile
declarations passed. Treating an IAT RVA as a raw offset fails on this DLL.
See [live Windows evidence](windows-runtime-profile-check.md); no calling
convention or runtime binding claim.

<a id="android-arm64"></a>
### Android ARM64 userspace

`android-arm64.r2` on Bluejay recovery bionic libc, SHA-256
`e2af256494297b0124368f4583a199fbd135eeea7968f3f58801868bc45ac314`.
**Scoped:** GNU ELF notes, Toybox interpreter and recovery properties identify
ARM64 bionic API 37; same-CPU musl fails selection. **Semantic:** six r2
export VAs/sizes matched GNU; `strlcpy`/`strlcat` agreed with compiler checks
using packaged NDK r27d headers. GNU and LLVM plus the NDK headers reject
`memfd_create` at API 29 but confirm it at 30. The NDK ZIP SHA-256 is
`601246087a682d1944e1e16dd85bc6e49560fe8b6d61255be2829178c8ed15d9`.
See [Android report and stub hashes](android-userspace-profile-check.md).
No app target SDK, JNI-wide ABI, or native boot-loader fix is inferred.

## Firmware evidence is not a profile row

The [Acer Predator W6 archive](firmware-recognition-check.md) (SHA-256
`cf365160b41813e2252f53812555ab3eded48ed0ebbc4c8ffb2d8b316df17bbb`) is a
format canary: GNU tar, libarchive, Python, U-Boot, libfdt, and raw ranges
agreed on member and nested DTB/SquashFS offsets. Shifted/short controls
reject; r2's default SquashFS magic detail values are still wrong. The
[BPI-R3 wrapped FIT](wrapped-fit-release-check.md) separately verifies the
GPT/FIT-relative mapping and eight external payloads. Do not promote an
OpenWrt executable profile based on archive recognition, or infer authenticity.

Recheck live claims using the linked commands and pins; run
`python3 tool/run-corpus-checks.py --json` for the standard baseline.
`--core-only` reports the optional checks as skipped; it does not pass them.
