# Live POSIX and profile checks: Go amd64 and OpenWrt MIPS32 BE

Beads `r2corpus-h57.3` and `r2corpus-h57.4`; Radare2 6.2.7 (`2796651a59`).
No artifact was executed. The sandbox check is pinned to local binaries and
previously approved firmware. Do not reuse the offsets on a different digest.

## POSIX declarations and their limits

`python3 tool/test_posix_prototypes.py` compiles the corpus's 27 selected
prototypes against installed x86-64 glibc headers, including duplicate file
I/O declarations from both `fcntl` overlays. Four controls reject a missing
ellipsis, a narrow mapping offset, a wrong ioctl request type, and a wrong
socket length-pointer type. `tfj` checks argument types, scalar widths and
ellipsis retention after loading overlays. The profile loaded on live glibc
also retains the corrections. `tfj` argument locations were not tested.

The shared header is now referenced directly by 47 profiles; 29 profiles
load one or both `fcntl` overlays. These counts do not validate all callers
or platforms. `mmap`, `lseek`, `pread`, `pwrite`, and `ioctl` have separate
headers for the two glibc x86-64 profiles and the two measured musl profiles
(`openwrt-mips_24kc.r2` and `linux-musl-arm64.r2`). Don't apply either overlay
by bit width alone. `FILE`/`va_list` declarations, glibc ILP32 and non-default
feature modes, and musl internal helpers are outside this test.

`readelf -sWD` finds **27/27** selected public `FUNC` names in installed
x86-64 glibc and in both release musl libraries (MIPS32 BE and AArch64 LE).
For MIPS32, the firmware's BusyBox is an actual installed-userspace image
with a musl `PT_INTERP`, not a synthetic 32-bit object. This proves symbol
availability, not prototypes. The headers were checked separately as
shown below. For all 27 exports on each OpenWrt architecture, the toolchain
libc and the released libc have the same image VA and same first 16 bytes
at independently mapped file offsets. Their full file hashes differ; this
agreement supports the scoped header check, not whole-file equivalence.

### Release-matched musl headers

OpenWrt's 24.10.5 toolchain archives were verified against `sha256sums` from
the respective release directories. Only regular `toolchain-*/include/**/*.h`
and `toolchain-*/lib/libc.so` members were staged in an offline sandbox. The
archive pass bounded expanded content to 1 GiB and selected output to 32 MiB
per input. No compiler or other binary from the archives was run.

| Target | Archive SHA-256 |
| --- | --- |
| [ath79/generic](https://downloads.openwrt.org/releases/24.10.5/targets/ath79/generic/sha256sums), `openwrt-toolchain-24.10.5-ath79-generic_gcc-13.3.0_musl.Linux-x86_64.tar.zst` | `123e83a102d032cf85ae373b72eeee080487c40938cf13e21aa86fc4f3740808` |
| [mediatek/filogic](https://downloads.openwrt.org/releases/24.10.5/targets/mediatek/filogic/sha256sums), `openwrt-toolchain-24.10.5-mediatek-filogic_gcc-13.3.0_musl.Linux-x86_64.tar.zst` | `0dd4efea2a323dcade87b104f5e3476fa6241afcc0e854f533a96d866752cef4` |

Installed Clang compiled the 27 declarations against both target header trees
using `-nostdlibinc`. Both targets rejected the glibc-style `unsigned long`
`ioctl` request and a narrow `mmap` offset. On MIPS o32, `size_t` is 4 bytes
but `off_t` is a signed 8 bytes; on AArch64 both are 8 bytes. Musl's variadic
`ioctl` takes a 4-byte `int` request on both, unlike glibc LP64's 8-byte
`unsigned long`. Radare2's `tfj` confirmed these widths after loading the
full profiles on the release ELFs.

```sh
sdk=/tmp/r2corpus-musl-sysroots.OxwZqG/staged
python3 tool/test_posix_prototypes.py --musl-headers "$sdk/mips/include" "$sdk/arm/include"
```

## Scoped profile behavior and candidate ranking

| Profile | Positive artifact and independent oracle | Result | Incompatible control |
| --- | --- | --- | --- |
| `linux-go-amd64.r2` | Installed stripped `runc`; GNU `readelf` section locations, independent bounded `.gopclntab` decoding, and `.go.buildinfo` (`go1.27.4-X:nodwarf5`) | All six selected pclntab names mapped to the correct image VAs in `isj`. Profile loaded 3,450 records. Fresh-session byte ranking produced **0 exact candidates at 6/6 sites** for the Go 1.23 pack. | Installed amd64 `rg` was rejected at the Go language gate. Two valid glibc function entries separately forced through the Go ranking setup also yielded zero exact candidates. |
| `openwrt-mips_24kc.r2` | OpenWrt 24.10.5 Archer C7 v5 `lib/libc.so`; GNU `readelf` confirms MIPS32 BE and supplies six export VAs | Profile loaded 1,929 records and selected MIPS/32/BE. Byte ranking produced **0 exact candidates at 6/6 sites** with the 24.10.6-origin pack as described by the profile. | The already approved 24.10.5 BPI-R3 Mini release libc is AArch64/64/LE and fails the MIPS profile gate. |

Ranked Go sites: `runtime.main`, `runtime.gopanic`, `runtime.newproc`,
`bytes.Index`, `fmt.Sprintf`, `os.Getenv`. Ranked MIPS sites: `open`, `read`,
`mmap`, `accept`, `send`, `snprintf`. Each `zb 5` was preceded by an `afij`
start check in a new session with non-byte metrics disabled. Both positives
are **profile-selection positives**, not exact-build positives for the
signature packs. Go's six recovered names come from pclntab, not signatures.
No thresholds, types, labels or pack bytes were inferred from rankings.
The scoped MIPS result complements the [original profile pilot](profile-evidence-pilot.md).

Pack SHA-256 pins:

- Go: `b498de7168d3d41b8b65f6f38b89a028b477be4666780708da32cd0b05d0d231`
- OpenWrt: `f2988a34e9dab52c07a85787d88f77e3583e165719c1568319a05ac17f372b2a`

## Reproduce live evidence

From the corpus root. The script verifies input and extracted-ELF hashes.
It uses read-only input mounts, an offline namespace, private `/tmp`, capped
LZMA/XZ outputs, and `bsdtar -xOf` to read only pinned regular payloads. The
MIPS offsets are in the LZMA-decoded kernel, not in the outer uImage file;
the ARM initrd span is the already validated inline FIT property.

```sh
bwrap --unshare-net --ro-bind /usr /usr \
  --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
  --proc /proc --dev /dev --tmpfs /tmp \
  --ro-bind "$PWD" /home/corpus/.local/share/radare2 \
  --setenv HOME /home/corpus --setenv XDG_DATA_HOME /home/corpus/.local/share \
  --ro-bind /usr/bin/runc /runc --ro-bind /usr/bin/rg /rg \
  --ro-bind /usr/lib/libc.so.6 /libc.so.6 \
  --ro-bind /tmp/r2corpus-firmware-fsvoi5w5/openwrt.img /mips.img \
  --ro-bind /tmp/r2corpus-nested-fautd2co/recovery.itb /arm.itb \
  --ro-bind "$sdk" /sdk \
  --chdir /tmp python3 /home/corpus/.local/share/radare2/tool/check_live_posix_profiles.py \
  --toolchain-libc /sdk/mips/lib/libc.so /sdk/arm/lib/libc.so \
  --abi-headers /sdk/mips/include /sdk/arm/include
```

The optional `--abi-headers` lane checks [socket layouts](socket-layout-validation.md),
[stdio declarations](stdio-abi-validation.md), [file ABI](file-abi-validation.md),
[thread ABI and ELF TLS](thread-tls-fdt-validation.md),
[poll/epoll ABI](readiness-unwind-image-validation.md#poll-and-epoll),
[MIPS ABI records](mips-pe-fit-validation.md#mips-soft-float-preflight),
[resolver prototypes](resolver-versions-cpio-validation.md#resolver-declarations), and
[Linux file-transfer prototypes](transfer-notes-fragments-validation.md#file-transfer-interfaces),
and [event/signal/timer descriptor prototypes](descriptor-relro-gpt-validation.md).
It uses Clang;
the TLS comparison additionally uses `cc` and `llvm-readelf`.
`--socket-headers` remains an alias.
