# MIPS ABI records, PE resources, and FIT configuration references

Beads `r2corpus-9e3.1`–`.3`. Used pinned releases in network-disabled
Bubblewrap with private scratch and read-only inputs. No targets ran, no
relocations or overlays were applied, and no new artifacts were acquired.
Versions: Radare2 6.2.7, GNU binutils 2.47, LLVM/Clang 23.1.5 and the
previously staged FIT/libfdt tools.

## MIPS soft-float preflight

On the pinned [Archer C7 v5 BusyBox and release libc](live-posix-profile-check.md),
GNU and raw parsing located 24-byte `PT_MIPS_ABIFLAGS` records even without
section headers. r2 native `iIj` agreed on the ELF flags and interpreter;
the new `pf.mips_abiflags_v0` matched every raw record field using a scoped
BE read. The release libc record matches the SDK libc record; GNU section
attributes identify soft float on the latter. The ABI record is distinct
from `e_flags` and the interpreter is distinct from both.

| Artifact | Record file offset | `e_flags` | FP ABI field | Interpreter |
| --- | ---: | --- | ---: | --- |
| Release BusyBox | `0x170` | `0x74001005` | 3 (soft) | `/lib/ld-musl-mips-sf.so.1` |
| Release libc and paired SDK libc | `0x138` | `0x70001007` | 3 (soft) | None |

The hard/soft compiler controls have identical r2 flags and CPU metadata;
GNU and raw records report **5 (FPXX hard)** versus **3 (soft)**. Only the
soft record satisfies the FP rule in an otherwise matching executable
view. An alternate interpreter, an AArch64 file, revised byte order, and a
one-byte-short record do not pass the preflight. The libc DSO can be
compared by identity and ABI record, not identified as an OpenWrt executable
by the absence of an interpreter. This is not a signature matching claim
or a per-symbol MIPS16 mode or calling-convention oracle.

Before manually sourcing the profile for a reviewed executable, use
`python3 tool/check_mips_abi.py --require-openwrt-soft-float /path/to/elf`
in an offline read-only session. It checks the scoped ELF family, FP
record, and exact loader path; it does not authenticate the file or load
anything. [Evidence](evidence/mips-abi-flags.json). Replay the release/SDK
and compiler controls using the pinned [live POSIX command](live-posix-profile-check.md)
with `--abi-headers` and `--toolchain-libc`.

## PE resource directories and fixed version info

On the [pinned AMD64 and I386 kernel32.dll pair](windows-runtime-profile-check.md),
the raw resource tree, LLVM and `r2 iuj` agree on the named `MUI` and numeric
`VERSIONINFO` type 16 resource, both name ID 1 and language ID 1033. The
leaf data-entry structures are at directory-root offsets `0x80` and `0x90`;
do not seek to those values as raw file offsets or use them as payload RVAs.

| Release | MUI payload RVA → file | VERSIONINFO payload RVA → file |
| --- | --- | --- |
| AMD64 | `0xc5458` → `0xc4458` | `0xc50b0` → `0xc40b0` |
| I386 | `0xd0458` → `0x9c458` | `0xd00b0` → `0x9c0b0` |

Each of the 200-byte MUI and 932-byte VERSIONINFO payloads is byte-identical
across architectures. VERSIONINFO declares a 928-byte root followed by
four zero bytes within the PE resource. Its raw `VS_FIXEDFILEINFO` fields
agree with `r2 iVj`, including the file and product version **10.0.26100.1882**.
The string table and MUI semantics were not validated. Fourteen negative
checks rejected relative offsets or image VAs passed as payload RVAs,
truncated structures, and duplicate directory pointers. This proves scoped
resource interpretation, not code identity, authenticity, or PDB trust.
[Evidence](evidence/pe-resource-tree.json). From the corpus root:

```sh
w=/tmp/r2corpus-win-ndk.n3yig8
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$w/kernel32-x64.dll" /inputs/kernel32-x64.dll \
  --ro-bind "$w/kernel32-x86.dll" /inputs/kernel32-x86.dll \
  --ro-bind "$PWD/tool" /tools --chdir /tmp python3 /tools/check_pe_resource_tree.py
```

## FIT configuration references and overlays

Raw FDT tokens, `fdtget`, and `dumpimage` agree on each scoped configuration
edge in the [standalone and production BPI-R3 FIT](wrapped-fit-release-check.md)
and the [BPI-R3 Mini recovery FIT](nested-firmware-release-check.md).
Radare2 verified bytes for selected graph properties and payload headers at
the standalone and outer file coordinates. Each referenced payload was
re-extracted with `dumpimage` and compared in full. The standalone and
production BPI-R3 graphs and all eight payload digests agree.

- The BPI-R3 default references a kernel, a base DTB and a `rootfs-1`
  loadable. All five siblings have only an FDT edge, each to a fragment
  overlay. The SD overlay is 836 bytes at FIT byte **5,701,632**, which is
  byte **72,810,496** in the decompressed SD-card image. Neither is a device
  address. The production replay reused the existing GPT and actual-file
  checks; it did not use the declared partition end as a readable bound.
- The BPI-R3 Mini recovery default is different and references an inline
  `initrd-1` ramdisk rather than a rootfs loadable. Swapping default names
  between releases is rejected. Dangling edges, a shifted payload start,
  and a one-byte-short selected payload were also rejected.

No boot selection, overlay application, or device compatibility was
asserted. [Historical graph evidence](evidence/fit-config-graph.json).
The same reproducer now also validates scoped stored CRC32/SHA1 nodes; see
[the follow-up evidence](hash-cert-fit-validation.md). From the corpus root:

```sh
w=/tmp/r2corpus-sd-fit.XGuQtN
a=/tmp/r2corpus-nested-fautd2co
t=/tmp/r2corpus-lean-fit-8ug7zzpd
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$w/sdcard.img.gz" /inputs/sdcard.img.gz \
  --ro-bind "$w/squashfs-sysupgrade.itb" /inputs/squashfs-sysupgrade.itb \
  --ro-bind "$a/recovery.itb" /inputs/recovery.itb --ro-bind "$a/fdtget" /fdtget \
  --ro-bind "$a/libfdt.so.1" /libfdt.so.1 --ro-bind "$t/dumpimage" /dumpimage \
  --ro-bind "$PWD/format/firmware.pf" /firmware.pf --ro-bind "$PWD/tool" /tools \
  --setenv LD_LIBRARY_PATH / --chdir /tmp bash -euc '
    python3 /tools/check_sd_wrapped_fit.py > sd-fit.json
    python3 /tools/check_fit_config_graph.py
  '
```
