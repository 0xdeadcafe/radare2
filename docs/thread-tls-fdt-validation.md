# Live thread ABI, TLS, and device-tree checks

Beads `r2corpus-lll.1`–`.3`. All release pilots were rerun against previously
approved, pinned files in network-disabled Bubblewrap, with read-only inputs
and private scratch. No targets ran, no relocations were applied, and no
artifacts were downloaded. Tool versions: r2 6.2.7, GNU binutils 2.47,
LLVM/Clang 23.1.5, and staged libfdt 1.8.1.

## Thread declarations on three libc ABIs

The shared `functions.h` no longer guesses the seven scoped pthread and
semaphore declarations. The Linux glibc x86-64, musl AArch64 and MIPS o32
profiles load a verified handle declaration before `types/libc/threads.h`.
Other providers do not inherit these declarations from the corpus; r2
built-ins may still exist. `pthread_t` is `unsigned long` on the checked
glibc C interface and an opaque `struct __pthread *` in the two checked musl
C headers. Mutex, condition-variable, attribute and semaphore objects remain
opaque. No claim is made for C++ header typedefs, private pthread symbols,
calling-convention display, or synchronization internals.

Clang accepted `pthread_create`, `pthread_join`, `pthread_cancel`,
`pthread_self`, `pthread_getspecific`, `pthread_cond_timedwait`, and `sem_init`
on all three ABIs in default and combined file64/time64 modes, with
`_GNU_SOURCE`. The stale return type, untyped callback, signed semaphore
value, and wrong-provider handle were rejected on each ABI (12 rejects).
Readelf found all seven selected exports in each real libc. The two SDK
libcs agreed with their release counterparts on VAs and first 16 file-backed
bytes, not on whole-file hashes. Full-profile `tfj` confirmed 22 declarations
including the scoped musl time64 alias.

- MIPS o32 selected `__pthread_cond_timedwait_time64` in **both** header
  modes; the overlay describes the alias without assigning a `timespec`
  layout to the unversioned legacy symbol.
- On glibc, `pthread_cond_timedwait@@GLIBC_2.3.2` is `0x97580` and the
  historical `@GLIBC_2.2.5` export is `0x95bf0`. Their distinct addresses
  do not imply identical prototypes or structures.

[Evidence JSON](evidence/thread-abi.json). Reproduce the binary and SDK
checks using the [live POSIX replay](live-posix-profile-check.md) with
`--abi-headers` and `--toolchain-libc`.

## ELF TLS symbols are not ordinary image addresses

Raw program headers, GNU and LLVM agreed on glibc's `PT_TLS` at file
`0x214b98`, image `0x215b98`: `p_filesz=0x30`, `p_memsz=0x80`. Radare2
`iSSj` agreed. The independent dynamic symbol views agreed on all four TLS
symbols. Only `__resp` at module offset `0x28` has template file bytes
(`[0x214bc0,0x214bc8)`). `errno`, `__libc_dlerror_result` and `__h_errno`
are zero-fill. Radare2 reports module offsets in `isj.vaddr` and the
all-ones `paddr` sentinel for all four, including backed `__resp`.

The linked synthetic DSO independently exercises initialized bytes
`04 03 02 01` and adjacent zero-fill. Both glibc and the fixture reject a
span crossing the file/zero-fill boundary and a span beyond `p_memsz`.
`p_offset + st_value` can be a valid file coordinate yet not valid TLS
backing. Resolve only initialized offsets through `PT_TLS.p_filesz`, not
ordinary `PT_LOAD` mappings. Neither pinned OpenWrt libc contained a
`PT_TLS` program header; both are **skipped** for TLS symbol checks, not
certified. No thread pointers, runtime addresses or labels were inferred.

[Evidence JSON](evidence/tls-coordinates.json). Use the same live POSIX
replay; this portion also needs `cc` and `llvm-readelf`.

## Device-tree cells and a real bus translation

The raw v17 token walker, libfdt/`fdtget`, and r2 byte reads agreed on
selected property bytes in the pinned BPI-R3 Mini recovery FIT and the
first DTB of pinned Bluejay vendor boot. Outer wrapper and slice digests
are checked before parsing. Both `/reserved-memory` nodes declare an empty
`ranges` property, but they encode `reg` differently: **2+2** cells for
OpenWrt `ramoops@42ff0000` (address `0x42ff0000`, size `0x10000`) and
**2+1** for Bluejay `tpu_fw@93000000` (`0x93000000`, `0x1000000`).

In the live BPI-R3 Mini `/soc/t-phy@11e10000`, `ranges` contains one
**1+2+1** tuple: child base `0`, parent base `0x11e10000`, size `0x1700`.
The child's `usb-phy@700` `reg` is child address `0x700`, size `0x900`;
its full span fits the window and translates to `[0x11e10700,0x11e11000)`.
The next `/soc` translation has a present, empty `ranges` property and is
identity. In contrast, the absent-property control refuses to assume identity.
The `ranges` and child `reg` property values are at outer FIT offsets
**9,331,936** and **9,332,172** respectively; these are not device addresses.

Ten controls rejected swapped tuple widths, short properties, shifted/short
DTBs, an absent translation, and a child span crossing the bus window.
This checks selected simple-bus tuples only, not PCI address-cell flags,
hardware state, or runtime memory reservations.
[Evidence JSON](evidence/fdt-address-cells.json). To replay from the corpus root:

```sh
a=/tmp/r2corpus-nested-fautd2co
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$a/recovery.itb" /inputs/recovery.itb --ro-bind "$a/vendor_boot.img" /inputs/vendor_boot.img \
  --ro-bind "$a/fdtget" /fdtget --ro-bind "$a/libfdt.so.1" /libfdt.so.1 \
  --ro-bind "$PWD/tool/check_fdt_address_cells.py" /check.py \
  --setenv LD_LIBRARY_PATH / --chdir /tmp python3 /check.py
```
