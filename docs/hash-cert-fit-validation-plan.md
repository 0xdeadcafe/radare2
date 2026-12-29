# Next review: ELF lookup indices, PE certificate coordinates, FIT image hashes

Completed Beads epic **`r2corpus-7nk`** (`.1`–`.3`); see the
[validation results](hash-cert-fit-validation.md), independent controls
and reproducible commands. This document retains the initial pilot scope. The [coverage index](coverage-evidence.md)
separates profile load, semantics, recognition and authenticity; prior
[ELF version](resolver-versions-cpio-validation.md), [PE resources](mips-pe-fit-validation.md),
[PE unwind](windows-unwind-ranges-check.md), and [FIT graph](mips-pe-fit-validation.md)
checks do **not** validate these three specific edges. This pass targets
incorrect coordinate or integrity inferences, not another signature pack.
The earlier `5sm` and `a93` work is still **uncommitted**; do not reset,
rebase away, or count this tree as clean.

| Bead | Priority | Acceptance boundary |
| --- | --- | --- |
| `r2corpus-7nk.1` | P1 | **ELF dynamic hash indices.** Pin glibc, ripgrep and paired musl AArch64/MIPS o32 SDK/release ELFs. Compare raw dynamic tags and file-backed GNU/SysV/MIPS-XHASH bounds against GNU/LLVM and r2; independently check representative export-name/index lookups, sectionless views and bad bloom/bucket/chain and wrong-class/endian controls. Do not infer runtime binding, a whole-symbol-table inventory, or that missing `DT_GNU_HASH` means no hash index. |
| `r2corpus-7nk.2` | P1 | **PE certificate versus relocations.** On pinned Windows AMD64/I386 DLLs, check Security Directory *file offsets*, bounded 8-byte-aligned `WIN_CERTIFICATE` records, RVA-to-file section mapping for `.reloc`, and LLVM/r2 views. Negative controls: short/overlong certificate, missing record, wrong coordinate system and overlapping mapped bytes. Certificate *presence* is not PKCS#7, signer, trust-chain, PDB or ASLR verification. |
| `r2corpus-7nk.3` | P2 | **FIT payload hash nodes.** Compare stored crc32/SHA1 values to independently hashed exact payloads for every referenced SD/Mini image (inline vs external), in standalone and production-wrapped coordinates. Cross-check `fdtget`/`dumpimage` and r2 outer byte views. Negative controls: wrong-endian CRC, mutated stored hash, shifted/truncated payload, absent/unknown algorithm. These are payload integrity declarations, not signed FIT/authenticity/verified boot. |

## Approved live pilots (intake evidence, superseded by the closeout report)

Inputs were previously approved, checksum-pinned and read-only in
network-disabled Bubblewrap with private scratch and bounded data reads.
No new release was fetched, even though the user permits it: existing
artifacts suffice for the pilots. No PE/ELF binary or firmware was executed,
relocated, mounted, booted, or labeled. `r2 -NN` does **not** provide the
sandbox. Tools: r2 6.2.7, GNU binutils 2.47, LLVM 23.1.5, pinned staged
`fdtget`/libfdt. If a lane requires an independent build unavailable in
these pins, request/record a new release pin before claiming a live pass.

### ELF: three real lookup families, not one default

The approved glibc x86-64 (SHA-256
`5884f2c5fdfcfca450fe536c1fba8c36d89d84fb0f851522078343b402bbccd9`)
and installed ripgrep (`d5176268d4015a67063d00c3b4844c2daf9a775550565c05115945d514680822`)
both declare `DT_GNU_HASH`; r2 shows `.gnu.hash` file offsets 1000 and
5168 respectively (decimal). Ripgrep's section is **28 bytes**: mere
presence cannot substantiate broad export lookup coverage. The pinned
OpenWrt musl AArch64 SDK libc
(`b0721dc35cb7b507f1b86d7bd9e96d63d54d6e45ccf481cb3c2e1e84a5561621`)
has *both* `DT_HASH` and `DT_GNU_HASH`, with r2 sections at file offsets
400 and 11,128. The MIPS o32 SDK libc
(`85f2cc7619506766eb23608719f34a24d6e50361fd48b764d29823b5adf31f12`)
has `DT_HASH` and `DT_MIPS_XHASH`, **not** `DT_GNU_HASH`; r2 shows
`.hash` at 20,468. GNU and LLVM dynamic-tag views agree. Matching these
SDK views to the already approved firmware libc releases, validating
bucket/chains and a sectionless variant are the follow-up.

### PE: identical integer, incompatible coordinate systems

The approved Windows AMD64 `kernel32.dll` SHA-256 is
`0ef1d5fbf26da8daa38abc232340bb8c63f370896e8b910f4eb2e6b1c9e07d4a`;
I386 is `02947a75d9a1bc642bff61e48e6cc3dd081bf687ee7971036e0eecdb3fe7202b`.
Raw optional-header data directories yield:

| DLL | Security Directory **file offset**, size | Base relocation **RVA**, size | `.reloc` mapped file start | WIN_CERTIFICATE length, revision, type |
| --- | --- | --- | --- | --- |
| AMD64 | `0xc6000`, `0x4218` | `0xc6000`, `0x3fc` | `0xc5000` | 16,920, `0x200`, `0x2` |
| I386 | `0xa2000`, `0x3ce8` | `0xe0000`, `0x4ae8` | `0x9d000` | 15,592, `0x200`, `0x2` |

Both certificate regions fit the actual files and the single visible record
consumes the declared table. LLVM `--coff-basereloc` lists AMD64 `DIR64`
entries; r2 `iSj` agrees with `.reloc` file starts. The AMD64 certificate
file-offset **equals the numeric relocation RVA** but *not* the relocation
file offset; treating it as an RVA would land in mapped `.reloc` bytes.
This is a coordinate hazard, **not** evidence of malformed signing or
trusted identity. The certificate body was not parsed or verified.

### FIT: real checksums, no signed-boot inference

Pinned SD FIT (`e4960b641a812f03596cf8adfae3be4a4576e823feaa73158a39d73b415c3f3d`)
and Mini recovery FIT
(`eca557afdeb3fce102d743191617f5d4bbaec817ba9cf9a0c7b4d2e63f5ad946`)
contain `hash-1` **crc32** (four-byte big-endian stored value) and
`hash-2` **sha1** (20-byte value) for sampled `kernel-1` and SD
`rootfs-1` / Mini `initrd-1`. A bounded raw FDT property reader independently
located the exact payload bytes: SD external kernel offset 4,096/length
5,648,604 and rootfs offset 5,709,824/length 5,951,488; Mini inline
kernel offset 232/length 4,136,083 and initrd offset 4,136,636/length
5,182,304. Python `zlib.crc32` and `hashlib.sha1` match all **eight**
sampled stored values; pinned `fdtget` agrees on algorithms and bytes.
Neither crc32 nor SHA1 establishes authenticity, collision resistance,
signing-key trust or whether a bootloader checks the hashes. Unreferenced
images, overlays and production wrapper coordinates remain to validate.

## Closeout checks

Make each lane a bounded, reproducible replayer and record SHA-256 pins,
raw-versus-tool comparisons, negative controls, and skips **separately**.
Keep work corpus-local in the local Beads database. Replay
`python3 tool/run-corpus-checks.py --json` (25 baseline passes),
`sha256sum -c docs/evidence/profile-scope.sha256`, and `git diff --check`.
Do not change the 5sm/a93 results, shared profile routing or label spans.
No commit or push was requested.
