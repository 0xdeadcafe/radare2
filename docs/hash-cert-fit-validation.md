# ELF hash indices, PE certificate coordinates, and FIT hash nodes

Beads `r2corpus-7nk.1`–`.3`. Only previously approved SHA-256-pinned
binaries and firmware were parsed, read-only in network-disabled Bubblewrap
with private scratch and bounded reads/decompression. The target ELF and PE
files and firmware were **not executed, attached to, relocated, mounted, or
booted**. `r2 -NN` is not a sandbox. No downloaded input, signature, profile
routing, trusted label or threshold changed. The earlier `5sm` and `a93`
changes remain uncommitted alongside this pass.

## `.1`: lookup indices are different on three real libc builds

The raw ELF32/ELF64 program headers and dynamic tags map the lookup tables
into bounded file-backed spans. GNU and LLVM dynamic-tag views and r2
sections agree on their addresses and sizes for sectioned objects. An
independent SysV hash and GNU-style bloom/bucket/chain walker checked
`malloc`, `read`, and `eventfd` indices against GNU dynamic symbol listings:

| Approved artifact | Tables | Sampled `malloc` / `read` / `eventfd` indices |
| --- | --- | --- |
| glibc x86-64 | GNU | 1825 / 1255 / 2317 |
| OpenWrt musl AArch64 SDK and release | SysV **and** GNU | 242 / 445 / 981 in both |
| OpenWrt musl MIPS o32 BE SDK and release | SysV **and MIPS XHASH**, **not** GNU | 1714 / 872 / 517 in both |

For MIPS XHASH the walker uses the additional translation array before
reading the big-endian dynsym; simply treating that array as ordinary GNU
chains produces wrong symbol indices. SDK and independently extracted
pinned firmware release binaries agree on these scoped table coordinates
and three named indices; the earlier POSIX replay also checks their
selected exported VAs and 16-byte code anchors. The pinned ripgrep binary
has a 28-byte GNU hash table **without sampled named exports**; it is a
metadata/empty-lookup control, not a precision result.

A compiler-built SysV+GNU fixture keeps both lookups after section headers
are stripped. The **section-based r2 size oracle is skipped by scope** on
that fixture and on the two sectionless firmware libc releases; raw
file-backed and GNU/LLVM dynamic-tag comparisons still pass. Six controls
reject bad ELF class/endian, wrong bucket/chain indices and a zeroed bloom
filter. These sampled indices do **not** establish runtime binding or full
symbol resolution. [Evidence](evidence/elf-hash-indices.json). Reproduce:

```sh
sdk=/tmp/r2corpus-musl-sysroots.OxwZqG/staged
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/lib /lib \
  --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$PWD" /home/corpus/.local/share/radare2 --setenv HOME /home/corpus \
  --ro-bind /usr/bin/runc /runc --ro-bind /usr/bin/rg /rg \
  --ro-bind /usr/lib/libc.so.6 /libc.so.6 \
  --ro-bind /tmp/r2corpus-firmware-fsvoi5w5/openwrt.img /mips.img \
  --ro-bind /tmp/r2corpus-nested-fautd2co/recovery.itb /arm.itb \
  --ro-bind "$sdk" /sdk --chdir /home/corpus/.local/share/radare2 \
  bash -euo pipefail -c '
    python3 tool/check_live_posix_profiles.py --abi-headers /sdk/mips/include /sdk/arm/include \
      --toolchain-libc /sdk/mips/lib/libc.so /sdk/arm/lib/libc.so >/tmp/posix.json
    python3 tool/check_elf_hash_indices.py
  '
```

## `.2`: PE certificate data is not a mapped relocation address

Raw PE data directories and section bounds, installed `pefile` 2024.8.26,
LLVM headers/base-relocation listings, GNU `objdump -p` and r2 `iSj`
independently agree on two pinned release DLLs:

| DLL | Security Directory **file** offset / bytes | `.reloc` **RVA** / bytes | `.reloc` mapped **file** offset | Certificate length |
| --- | --- | --- | --- | ---: |
| Windows AMD64 kernel32 | `0xc6000` / `0x4218` | `0xc6000` / `0x3fc` | `0xc5000` | 16,920 |
| Windows I386 kernel32 | `0xa2000` / `0x3ce8` | `0xe0000` / `0x4ae8` | `0x9d000` | 15,592 |

Each real Security Directory contains one bounded, 8-byte-aligned
`WIN_CERTIFICATE` record with revision `0x200`, type `0x2`. The first
AMD64 certificate offset has the **same integer** as the relocation RVA,
but is *not* the relocation file offset; no certificate bytes were mapped
as section bytes. Five controls per DLL reject a missing/overlong file
directory, overlap with a mapped section, short record and overlong record.
This is structure and coordinate evidence only: the PKCS#7 body, signer,
certificate chain, code-signing policy, PDB and runtime ASLR are **not**
verified. [Evidence](evidence/pe-cert-coordinates.json). Reproduce:

```sh
w=/tmp/r2corpus-win-ndk.n3yig8
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$w/kernel32-x64.dll" /inputs/kernel32-x64.dll \
  --ro-bind "$w/kernel32-x86.dll" /inputs/kernel32-x86.dll \
  --ro-bind "$PWD/tool/check_pe_cert_coordinates.py" /check.py \
  --chdir /tmp python3 /check.py
```

## `.3`: FIT image hashes protect bytes only when checked

Extended the existing pinned [FIT graph and nested-wrapper replayer](mips-pe-fit-validation.md)
to validate **every referenced image**: eight images in the SD standalone
FIT, the same eight at their production-SD whole-file offsets, and three
inline images in Mini recovery. The bounded raw FDT property parser and
payload coordinate walker compute two independent stored-value comparisons
per image: four-byte big-endian `crc32` and 20-byte `sha1` (**38 scoped
image/hash observations**, counting the two SD views separately). The
pinned `fdtget` values, staged `dumpimage -l` listing and extracted bytes,
and r2 outer-file hash-value and payload **prefix** bytes agree. The SD and production
views have identical image hashes and FIT-relative positions but distinct
whole-file offsets. SHA1/CRC32 are *not* signing or authenticity evidence.

Each of three replays rejects six new controls (shifted and truncated
payload, byte-reversed CRC, corrupted stored value, missing value and
unknown algorithm) as well as the four pre-existing graph/span controls.
Nothing was overlaid, flashed, trusted or booted. No bootloader hash-check
behavior, collision resistance, signed FIT or publisher authenticity follows.
[Evidence](evidence/fit-image-hashes.json). Reproduce using the previously
approved [network-disabled three-view FIT command](mips-pe-fit-validation.md)
which invokes `tool/check_sd_wrapped_fit.py` and the now-extended
`tool/check_fit_config_graph.py`.

## Closeout

Corpus baseline 25/25, profile-scope pins and `git diff --check` passed.
The three new semantic replayers are **opt-in**, not part of the baseline.
The primary GPT remains partial, native Android boot mapping remains
upstream-owned, and these comparisons do not certify whole-profile
recognition. No commit or push was requested.
