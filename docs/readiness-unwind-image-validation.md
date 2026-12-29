# Readiness ABI, ELF unwind indexes, and ARM64 Linux Images

Beads `r2corpus-svy.1`–`.3`. Reused pinned releases in read-only,
network-disabled Bubblewrap with private scratch. No targets ran, no
relocations were applied, and no new artifacts were fetched. Tools:
Radare2 6.2.7, GNU binutils 2.47, LLVM/Clang 23.1.5.

## Poll and epoll

Removed the stale shared `poll`, `epoll_ctl` and `epoll_wait` declarations.
`types/libc/readiness.h` is loaded only by the checked glibc x86-64 and
OpenWrt musl AArch64/MIPS o32 profiles. Clang accepted four prototypes per
ABI (`poll`, `ppoll`, `epoll_ctl`, `epoll_wait`) against the paired C
headers. It rejected a signed `int` count, an opposite-width count and
wrong event packing on each ABI. GNU dynamic symbols identify the four
header-selected names on each release; the SDK VAs and first 16 bytes
agree with their musl release counterparts. `tfj` agrees after the full
profiles load; it is not a calling-convention oracle.

| Checked ABI | `nfds_t` (unsigned long) | `pollfd` stride | `epoll_event` stride / `data` offset |
| --- | ---: | ---: | ---: |
| glibc x86-64 | 8 | 8 | 12 / 4 |
| musl AArch64 LE | 8 | 8 | 16 / 8 |
| musl MIPS BE o32 | 4 | 8 | 16 / 8 |

`format/linux-readiness.pf` provides byte views rather than guessing C
packing in r2. Synthetic two-record views matched compiler offsets and
strides from both ambient endian settings. `data` is raw union bits, not
necessarily a pointer. Both tested MIPS header modes select
`__ppoll_time64`; the verified alias is scoped to that profile. No legacy
time32 structure, `select`/`pselect` ABI, or other libc is certified.
[Evidence](evidence/readiness-abi.json); replay using the pinned [live POSIX
command](live-posix-profile-check.md) with `--abi-headers` and `--toolchain-libc`.

## ELF GNU unwind index

The [pinned glibc](coverage-evidence.md#glibc-x64) `PT_GNU_EH_FRAME` spans
31,596 bytes at equal file offset and image VA `0x1c4c00`. Raw decoding,
GNU `readelf` and LLVM `llvm-dwarfdump` agree on all **3,948** indexed code
starts and FDE locations and GNU/LLVM agree on the decoded end PCs.
Each raw FDE and referenced CIE was checked against file-backed `PT_LOAD`
spans; the first and last six code intervals were independently checked
against executable file-backed segments. r2 `iSSj` agrees on the header
span. Wrong relative base and a one-byte-short table are negative controls.

The linked two-FDE fixture also matches after section headers are removed:
raw index pairs and FDE backing are unchanged, and r2 still exposes the
header segment. Section-based FDE oracles are **skipped** on that
sectionless view. The check does not infer complete function boundaries,
execute call-frame instructions, or claim runtime unwinding.
[Evidence](evidence/elf-unwind-index.json). Replay from the corpus root:

```sh
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$PWD/tool/check_elf_unwind_index.py" /check.py --chdir /tmp python3 /check.py
```

## Decoded ARM64 Linux Images

`pfj.arm64_linux_image` prints the modern 64-byte LE header described by
[Booting AArch64 Linux](https://docs.kernel.org/arch/arm64/booting.html).
Raw slices matched independent `dumpimage` and pinned AOSP unpacker output.
The bounded OpenWrt LZMA and Bluejay legacy LZ4 decoders reached the same
decoded hashes recorded in the pilot. Raw words and r2 agreed in both
ambient endian modes. Libmagic identified both as LE Linux ARM64 Images
with 4 KiB pages, matching the flag bits. LLVM independently identifies the
Bluejay `MZ`/PE header at decoded byte 64 as an ARM64 EFI application. The
OpenWrt header has no EFI marker and its final word is zero.

| Release | Stored offset / bytes | Decoded bytes | Header `image_size` |
| --- | --- | ---: | ---: |
| BPI-R3 Mini FIT | 232 / 4,136,083 | 12,625,928 | 12,976,128 |
| Bluejay boot v4 | 4,096 / 16,646,044 | 35,707,392 | 36,372,480 |

`image_size` is not a read bound or a wrapper offset. Requests to read that
many file bytes were rejected on both images, as were shifted and short
headers. Synthetic controls rejected a size smaller than the fixed header
and an EFI pointer beyond the available bytes (eight total negatives).
This checks structure, not bootability, signatures, or runtime identity.
No change to the native Android loader or its raw workaround.
[Evidence](evidence/arm64-linux-image.json); replay from the corpus root:

```sh
a=/tmp/r2corpus-nested-fautd2co
b=/tmp/r2corpus-firmware-fsvoi5w5
t=/tmp/r2corpus-lean-fit-8ug7zzpd
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$a/recovery.itb" /inputs/recovery.itb --ro-bind "$b/android.img" /inputs/android.img \
  --ro-bind "$b/unpack_bootimg.py" /unpack_bootimg.py --ro-bind "$a/fdtget" /fdtget \
  --ro-bind "$a/libfdt.so.1" /libfdt.so.1 --ro-bind "$t/dumpimage" /dumpimage \
  --ro-bind "$PWD/format/firmware.pf" /firmware.pf \
  --ro-bind "$PWD/tool/check_arm64_linux_image.py" /check.py \
  --setenv LD_LIBRARY_PATH / --chdir /tmp python3 /check.py
```
