# Resolver ABI, ELF import versions, and initramfs entry semantics

Beads `r2corpus-8de.1`–`.3`. Replayed pinned binary and firmware inputs in
network-disabled Bubblewrap with read-only mounts and private scratch. No
targets ran, no new artifacts were fetched, and no relocations were applied.
Radare2 6.2.7, GNU binutils 2.47 and LLVM/Clang 23.1.5.

## Resolver declarations

Removed the generic untyped resolver declarations. `types/libc/resolver.h`
now scopes `getaddrinfo`, `freeaddrinfo`, `getnameinfo`, and `gai_strerror`
to glibc x86-64, musl AArch64, and musl MIPS BE o32. In these C interfaces
`getaddrinfo` has a `struct addrinfo **` result, `getnameinfo` uses unsigned
four-byte `socklen_t` values, and `gai_strerror` returns `const char *`.

The compiler and real release ELF checks passed all four APIs on all three
ABIs. Both SDKs match the scoped release export VAs and the first 16 bytes,
not necessarily the full binary. Full-profile `tfj` agreed on pointer depth,
const qualifiers and widths. Existing `addrinfo` byte views agreed with
compiler offsets (LP64 24/32/40, o32 20/24/28 for the three pointers) in
both ambient endian modes. Nine compiler negatives rejected the old
untyped signature, a one-level result pointer and a wrong length width.
There is no DNS, NSS, resolver allocation or other-provider runtime claim.
[Evidence](evidence/resolver-abi.json); use the [live POSIX replay](live-posix-profile-check.md)
with `--abi-headers` and `--toolchain-libc`.

## ELF required-version joins

On pinned system ripgrep, the bounded raw `PT_DYNAMIC`/`PT_LOAD` parser,
GNU readelf and LLVM agreed on **21 `VERNEED` indices** and **147 versioned
undefined symbols**. The raw join uses the dynamic symbol index into
`DT_VERSYM`, masks the hidden bit, then resolves the requirement through
`DT_VERNEED` and bounded `DT_STRTAB` strings. For example, symbol index 11
(`memcpy`) requires `GLIBC_2.14` from `libc.so.6`; symbol index 34
(`pcre2_compile_8`) requires `PCRE2_10.47` from `libpcre2-8.so.0`.

Radare2 `ilj` and `ivj.verneed` agree on dependencies and all requirement
indices. `iij` shows undecorated names without provider names at the sampled
sites. On this build, `ivj.versym` exposes only **68 of 147** checked rows;
all 68 agree once the version number is read as **hex without `0x`**. For
example `10 (GLIBC_2.18)` is version index 16, not 10. Use bounded raw data
or the independent tools for a complete join; a missing r2 row does not
mean the symbol is unversioned. A needed filename is not a resolved runtime
path or binding. Four synthetic negatives cover short metadata, a truncated
string, an out-of-range string offset and an unknown version index.
[Evidence](evidence/elf-version-needs.json). Replay from the corpus root:

```sh
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$PWD/tool/check_elf_version_needs.py" /check.py --chdir /tmp python3 /check.py
```

## CPIO symlink, device and hard-link metadata

Replayed the pinned [Archer C7 v5](firmware-artifact-intake.md) and
[BPI-R3 Mini recovery](nested-firmware-release-check.md) OpenWrt releases.
Raw walks, GNU cpio and libarchive agreed on the **1,431** MIPS and
**1,557** AArch64 entry counts. GNU and libarchive display both links as
`bin/sh -> busybox`; bounded raw reads show eight bytes (`busybox` plus
NUL) on MIPS and seven bytes on AArch64. MIPS `dev/console` is an empty
character device with mode `020600` and device numbers **5:1**, also
confirmed by both listings. Radare2 `pfj.cpio_newc` agreed on all fields of
the three selected headers at their decoded archive offsets.

Neither archive provides live regular hard-link coverage. In the synthetic
fixture, two groups reuse inode 17 on different device IDs; grouping uses
`(devmajor, devminor, ino)`, not the inode number alone. Each group's last
member carries data; GNU and libarchive agree on the payload when written
only to stdout. Shifted and short release views and a synthetic character
entry with file bytes were rejected by the local decoder. No device node,
symlink or hard link was recreated and no restoration behavior is asserted.
[Evidence](evidence/cpio-entry-semantics.json). Replay from the corpus root:

```sh
m=/tmp/r2corpus-firmware-fsvoi5w5
a=/tmp/r2corpus-nested-fautd2co
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$m/openwrt.img" /mips.img --ro-bind "$a/recovery.itb" /arm.itb \
  --ro-bind "$PWD" /corpus --chdir /tmp python3 /corpus/tool/check_cpio_entry_semantics.py
```
