# Linux socket layout validation

`r2corpus-3ah.1`: target compiler headers and pinned live ELFs establish
different `msghdr` and `cmsghdr` layouts even on targets of the same bit width.

| ABI | `msghdr` bytes | `msg_iovlen` | `msg_controllen` | `msg_flags` offset | `cmsghdr` bytes |
| --- | ---: | --- | --- | ---: | ---: |
| Arch glibc x86-64 LP64 | 56 | `size_t`, 8 B | `size_t`, 8 B | 48 | 16 |
| OpenWrt musl AArch64 LE LP64 | 56 | `int`, 4 B | `socklen_t`, 4 B | 48 | 16 |
| OpenWrt musl MIPS BE o32 | 28 | `int`, 4 B | `socklen_t`, 4 B | 24 | 12 |

Musl LE LP64 inserts explicit padding after both lengths and after `cmsg_len`.
MIPS o32 has neither LP64 padding arrangement. The shared Linux address,
`addrinfo`, and `iovec` layouts are in `types/libc/socket-layout.h`, separate
from the generic Linux constants in `types/libc/socket.h`. Do not use those
constants for MIPS (for example, `SOL_SOCKET` differs). The ABI-specific
message headers load only in the measured glibc x64 and OpenWrt musl profiles;
FreeBSD, JunOS, macOS and VxWorks do not receive these Linux socket layouts.
This does not validate other socket ABI or constant families.

## Radare2 views

On 6.2.7, `tsj` reports correct member widths for the checked length fields
but can assign wrong offsets after types such as `unsigned short` and
`size_t`; `tss` can disagree with the C `sizeof`. For example, the corrected
glibc `msghdr` declaration still renders as 48 via `tss`, whereas the native
compiler reports 56 and `tp` places `msg_flags` at +48. Use the named format
when exact offsets matter. After independently confirming libc, architecture
and endianness, for example:

```r2
. format/linux-socket.pf
pfs.msghdr_glibc_lp64
pfj.msghdr_glibc_lp64 @ <address>
```

The live test builds compiler assertions against both vendor/installed
headers and the corpus declarations. All eight structure sizes and selected
field offsets agreed in all three ABIs; three wrong-width controls were
rejected. On the pinned release ELFs `pfs` and `pfj` agreed with those
sizes and offsets, and GNU `readelf -sWD` and Radare2 `isj` agreed on all four
scoped export VAs per ELF (`sendmsg`, `recvmsg`, `getaddrinfo`, `freeaddrinfo`).
No runtime calls or prototype inference from exports were involved. The
recorded `pfj` test checks layout, not that the ELF header bytes at its
fixture address are a live message object.

Use the same offline command and publisher-pinned inputs as the
[live POSIX validation](live-posix-profile-check.md#reproduce-live-evidence),
adding `--socket-headers /sdk/mips/include /sdk/arm/include`. The ordinary
baseline remains runnable without the SDK. The [platform preflight](../profiles/README.md#freebsd-and-macos-identify-before-loading)
tracks the related BSD/macOS profile change; neither OS gained socket types.
