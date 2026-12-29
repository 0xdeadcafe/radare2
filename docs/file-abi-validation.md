# Linux libc file ABI validation

Bead `r2corpus-88p.1`. The old `fcntl.h` and `fcntl-arm32.h` mixed file
constants, libc prototypes, and purported reusable `stat`, `dirent`, and
time layouts. They had 26 direct profile consumers. The replacement `fcntl.h`
contains only the 65 constants that matched the three checked header sets;
`fcntl-arm32.h` is still a compatibility path to it. ARM32 profile references
now use the canonical path. JunOS PPC32 and VxWorks no longer source this
Linux header. File declarations live in `functions.h`; the removed headers
no longer override them or add ABI-ambiguous file-offset prototypes.

This is not one Linux-wide set of constants. For example `O_DIRECTORY` is
65,536 in the checked glibc x86-64 and musl MIPS o32 headers, but 16,384 in
musl AArch64. `MAP_ANONYMOUS` is 32 on the checked LP64 targets and 2,048 on
MIPS o32. Such values are omitted from the common set rather than guessed.
Radare2 still resolves `SEEK_END` and `S_IFREG` from the replacement.

## Pinned files and independent oracles

The [live POSIX check](live-posix-profile-check.md) provides the replay
command, target and SDK hashes and bounded extraction. No targets ran.
The glibc x86-64 file, OpenWrt release MIPS BE o32 and AArch64 LE libcs, and both
SDK pairs were read-only in offline Bubblewrap. GNU `readelf -sWD/-lW` 2.47
checked eight header-selected names against the exports and executable
file-backed ranges on each release. Both SDK libcs matched each release's
selected VAs and first 16 code bytes, not the whole file. glibc
`gettimeofday` is an IFUNC: the address is the on-disk resolver only.

Clang 23.1.5 accepted six corpus declarations (`stat`, `lstat`, `fstat`,
`opendir`, `readdir`, `closedir`) against all three header sets and emitted
link names for those six plus `gettimeofday` and `clock_gettime`. Radare2
6.2.7 agreed on the scoped opaque pointer declarations after profiles loaded;
it does not infer the libc layout from those pointers.

| Header set | `sizeof(stat)` | `mode / nlink / size` offsets | `mtime.sec / .nsec` offset:width | Feature controls |
| --- | ---: | --- | --- | --- |
| glibc x86-64 | 144 | 24 / 16 / 48 | 88:8 / 96:8 | Default names; `_FILE_OFFSET_BITS=64` redirects `stat`, `lstat`, `fstat`, and `readdir` to `*64` at the same VAs. Both flags together keep those redirects. `_TIME_BITS=64` alone is rejected. |
| OpenWrt musl AArch64 | 128 | 16 / 20 / 48 | 88:8 / 96:8 | Default, file64-only, time64-only, and both agree on layouts and link names. |
| OpenWrt musl MIPS BE o32 | 160 | 24 / 28 / 56 | 120:8 / 132:4 | All four modes select `__stat_time64`, `__lstat_time64`, `__fstat_time64`, `__gettimeofday_time64`, and `__clock_gettime64`; directory link names are unchanged. Legacy unversioned time32 layouts were not verified. |

All accepted modes were tested with `_GNU_SOURCE`; unrelated feature modes,
ARM32/glibc i386, kernel UAPI, and other releases are not covered. Wrong
prototype and wrong layout controls fail on each ABI; the earlier wrong
AArch64 application of the x86-64 layout also fails, as does substituting
the LP64 mmap value on o32. See [measured layouts and export VAs](evidence/file-abi.json).

## Use only after verifying the provider and ABI

```r2
. format/linux-file.pf
pfj.stat_glibc_x64 @ 0x2000 @e:cfg.bigendian=false
pfj.stat_musl_o32_time64 @ 0x2000 @e:cfg.bigendian=true
```

These are selective libc byte views, not kernel syscall structures or full
r2 C types. The checked libc `dirent` fields before `d_name` span 19 bytes;
read the name separately, bounded by the actual record's `d_reclen`. `timeval`
is two eight-byte fields on the three tested interfaces; the MIPS BE time64
`timespec` has four-byte padding before its four-byte `tv_nsec`. Compiler
field offsets and distinctive synthetic bytes agree with the `pfj` views in
both ambient endian modes, with the ambient setting restored afterward.
Do not use `tss` or `tsj` as a substitute for target compiler offsets.
