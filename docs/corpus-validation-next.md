# Corpus validation: wrong-ABI, wrong-profile, and firmware boundaries

Tracked in corpus-local Beads epic **`r2corpus-3ah`**. This follows the
[completed profile-semantics pass](profile-semantics-validation-plan.md).
Prioritize silent misinterpretation over signature volume. The previous 334
clean active pack reloads measure integrity; they do not establish precision
or provenance. At intake `coverage.json` had 41 positive profile rows,
5 scoped links, and no semantic links. At closeout the
[claim-specific index](coverage-evidence.md) has 44 positive rows, 10 scoped
links, and 6 semantic links. Unlinked does not mean broken, and a link does
not validate every directive in a profile.

## Confirmed live pilots (Radare2 6.2.7, `2796651a59`)

Reused local approved files; parsed them statically in network-disabled
Bubblewrap with read-only inputs and private scratch. No labels were applied,
no firmware was booted, and no target executable was run.

**The old socket layout was wrong on the pinned glibc build.** At intake, 42
profile files referencing `types/libc/socket.h`, including non-glibc
consumers. Its `struct msghdr` renders as 48 bytes (`tss msghdr`) and `ts
msghdr` prints both length fields as 32-bit values. The installed glibc
headers accept `size_t` for `msg_iovlen` and `msg_controllen`, `msg_flags`
at offset 48, and `sizeof(struct msghdr) == 56`; a compile-only assertion
expecting `int` for `msg_iovlen` fails. `readelf -sWD` on the pinned installed
`/usr/lib/libc.so.6` (SHA-256
`5884f2c5fdfcfca450fe536c1fba8c36d89d84fb0f851522078343b402bbccd9`)
confirms `recvmsg@@GLIBC_2.2.5` at image VA `0x123030` and
`sendmsg@@GLIBC_2.2.5` at `0x1232c0`. The compiler proves the structure
layout, not the symbol table. Use `gcc -fsyntax-only` with `<stddef.h>`
and `<sys/socket.h>` for the assertions; compare to
`to /socket.h; tss msghdr; ts msghdr` on the same ELF. Don't replace the
shared header with the glibc layout for every consumer.

**A FreeBSD profile load does not validate the target OS.** The installed
Linux x86-64 `/usr/bin/rg` (SHA-256
`d5176268d4015a67063d00c3b4844c2daf9a775550565c05115945d514680822`)
has `PT_INTERP=/lib64/ld-linux-x86-64.so.2` (`readelf -lW`). Radare2
reported `linux`, `x86`, `64`, LE before and after manually sourcing
`profiles/freebsd-x64.r2`; the session nevertheless contained 57,306
signature records (`zk~?`, with `dir.zigns` set to the corpus). This tests
manual loading, not any external router or signature recognition rate.
The profile's `>90%` claim and the macOS profiles' “high cross-OS match
rate” claims have no pinned named-site benchmark in the linked evidence.
Prove OS/ABI selection independently of whatever settings a script assigns.

**The BPI-R3 FIT contains a valid SquashFS superblock and trailing bytes.**
On the [pinned sysupgrade FIT](wrapped-fit-release-check.md),
`dumpimage -T flat_dt -p 7 -o /tmp/rootfs /fit.itb` extracted the 5,951,488-byte
`rootfs-1` range with SHA-256
`56ac69e2401bd1e024d0a765fa80d4dd8f2feac4f162486ead4fcada6dae8287`.
Host `file` identified SquashFS 4.0 LE, XZ, 1,570 inodes, and 262,144-byte
blocks. `pfj.squashfs_super @ 0 @e:cfg.bigendian=false` after loading
`format/firmware.pf` matched all 19 raw `<5I6H8Q` values and offsets
in the first 96 bytes (normalize 64-bit sentinel values to unsigned).
Both ambient endian settings restored. The superblock's `bytes_used` is
5,951,388, 100 bytes short of the FIT payload length. The independent bound
`96 <= bytes_used <= available` rejects a view of length 5,951,387 even
though its header would still be readable. Corpus-only `file -m
magic/firmware.magic` reported `data`; that does not by itself warrant a
duplicate rule, or describe Radare2's default magic database. This check
is not filesystem traversal, authenticity, or a verified meaning of the
100-byte tail.

## Work queue and evidence required

| Bead | Priority | Next validation |
| --- | --- | --- |
| `r2corpus-3ah.1` | Done | [24 socket layout checks](socket-layout-validation.md) on pinned glibc x64, AArch64 musl and o32 musl; unverified BSD layouts detached. Use the byte-print formats where `tss`/`tsj` disagree with compiler layouts. |
| `r2corpus-3ah.2` | Done | [FreeBSD 14.4 AMD64 and macOS x86-64 positives](bsd-macos-preflight-check.md) with Linux and unknown controls; unsupported cross-OS claims and automatic Debian pack loads removed. |
| `r2corpus-3ah.3` | Done | [Real BPI-R3 and Acer Predator W6](firmware-recognition-check.md): generic tar and nested FIT/DTB/SquashFS offsets independently verified; misleading tar rules removed and regression-tested. |
| `r2corpus-3ah.4` | Done | [Microsoft `kernel32.dll` AMD64/x86](windows-runtime-profile-check.md): 17 import slots, 12 executable exports, four forwarders, two embedded CodeView identities, and nine memory API declarations per profile. |
| `r2corpus-3ah.5` | Done | [Bluejay recovery and NDK r27d](android-userspace-profile-check.md): bionic declarations and ELF identity, same-CPU musl negative, and packaged API 29/30 header and stub availability. |
| `r2corpus-3ah.6` | Done | [Claim-specific coverage index](coverage-evidence.md) records artifact pins, oracles, and negative controls. The validator rejects document fragment typos. |

## Epic closeout

All six children are complete. Replayed the pinned ELF, PE, Android NDK,
BSD/macOS preflight and OpenWrt archive canaries without new downloads. The
full standard baseline passed **24/24**, and the separate core-only run
reported **6 passed, 18 skipped**. Scoped file pins and `git diff --check`
passed. Optional lanes omitted by request were not counted as passes.

For subsequent work, seek approval before fetching additional release
artifacts. Record publisher/approval, artifact digest, r2 and oracle versions,
ABI, address kind, parser settings, scope and negative control. Keep binaries
out of Git and evidence in this corpus; do not modify AETHER or the vault.
The strict Android boot v3/v4 native lane still fails on this r2; the default
raw workaround stays. Recheck native on an upgrade rather than conflating it
with Android userspace ABI. Signed-FIT authenticity, broad vendor-profile
coverage and legacy zlib provenance remain outside this pass.
