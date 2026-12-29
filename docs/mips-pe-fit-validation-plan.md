# Next corpus pass: MIPS ABI metadata, PE resources, and FIT graph edges

Beads epic `r2corpus-9e3`, after the [readiness, unwind and kernel Image pass](readiness-unwind-image-validation.md).
The remaining gap highlighted by this review is **selection and coordinate
semantics**, not signature inventory. A machine tag is not an FP ABI, a PE
resource's directory offset is not its payload RVA, and an FDT payload can
be an overlay rather than a bootable configuration. No corpus assets or
routing changed in this planning pass.

| Bead | Priority | Target and acceptance |
| --- | --- | --- |
| `r2corpus-9e3.1` | P1 | **MIPS profile preflight.** Reuse the Archer C7 v5 BusyBox and sectionless libc plus the pinned SDK. Verify `e_flags`, `PT_MIPS_ABIFLAGS`, ISA/ASE, interpreter and FP ABI independently instead of treating r2 `iIj` or architecture alone as sufficient. Include same-CPU hard/soft, wrong-endian and short record controls. Keep per-function MIPS16 mode and complete calling conventions out of scope. |
| `r2corpus-9e3.2` | P2 | **PE resources.** Reproduce the pinned Microsoft AMD64/I386 resource tree and independently check scoped fixed `VERSIONINFO` fields. Validate named and numeric levels, leaf spans, directory offsets, image RVAs and raw offsets with LLVM and r2. Reject wrong-base, truncated and ambiguous controls. No code labeling, authenticity, or PDB inference. |
| `r2corpus-9e3.3` | P2 | **FIT configurations.** Reconcile raw FDT graph edges with `fdtget`, `dumpimage`, and r2 bytes on the production BPI-R3 FIT and BPI-R3 Mini recovery. Verify default and DT-only siblings, trace at least one referenced overlay through actual wrapper bounds, and reject wrong-board/dangling references and shifted/short views. Do not infer U-Boot's runtime choice or treat an overlay as a standalone board tree. |

## Completion

All three beads are complete. See the [validation report](mips-pe-fit-validation.md)
for the executable ABI preflight, fixed PE version metadata, and the wrapped
FIT graph comparison. The standard baseline passed 25/25.

## Live intake results

Reused previously approved, checksum-pinned data in read-only, network-disabled
Bubblewrap with bounded extraction and private scratch. No targets executed,
no new artifacts were fetched and no relocations were applied. Radare2 6.2.7
(`2796651a59`), GNU binutils 2.47, LLVM/Clang 23.1.5 and the already staged
U-Boot/libfdt tools.

### MIPS: architecture flags do not identify float ABI

On the [pinned OpenWrt Archer C7 v5 release and paired SDK](live-posix-profile-check.md),
raw big-endian parsing found 24-byte `PT_MIPS_ABIFLAGS` records in both
sectionless release ELFs. BusyBox is `e_flags=0x74001005`, ABI record at
file `0x170`, with interpreter `/lib/ld-musl-mips-sf.so.1`. The release libc
is `0x70001007` with the record at file `0x138`; the SDK libc matches that
24-byte record. Both report ISA level/revision 32/2, GPR encoding 1, CPR1
encoding 0 and FP ABI value 3 (soft float). BusyBox's record separately
reports ASE bits `0x400`. GNU readelf identifies soft float on the SDK libc;
its section-dependent attribute view did not decode the release's sectionless
record. This is why the validation should use the ABI program header.

Compiler-built MIPS32r2/o32 BE hard- and soft-float objects both show
`mips/32/big` and `e_flags=0x70001007` in `iIj`; readelf's independent
attribute view distinguishes them (32-bit CPR1 versus no CPR1). This is an
actual wrong-profile control, not a generic inference about all MIPS
calling conventions. No profile gate has changed yet.

### PE: identical resource bytes at different coordinates

On the [pinned `kernel32.dll` pair](windows-runtime-profile-check.md),
LLVM identified a named `MUI` type and numeric `VERSIONINFO` type 16. The
raw resource tree walk independently agreed on name ID 1, language ID 1033
and both payloads. Radare2 `iuj` (resources; `iRj` is a different command)
agreed on the backed file offsets, sizes and image VAs.

| Release | Resource directory RVA | `MUI` payload RVA → file | `VERSIONINFO` payload RVA → file |
| --- | ---: | --- | --- |
| AMD64 | `0xc5000` | `0xc5458` → `0xc4458` (200 B) | `0xc50b0` → `0xc40b0` (932 B) |
| I386 | `0xd0000` | `0xd0458` → `0x9c458` (200 B) | `0xd00b0` → `0x9c0b0` (932 B) |

The leaf data-entry structures are at resource-root-relative `0x80` and
`0x90` in both DLLs, not at the payload locations. Each resource's payload
matches byte-for-byte across the two releases despite different mappings.
The fixed version fields and tight negative controls remain follow-up work.

### FIT: five configuration entries contain only overlays

On the [pinned BPI-R3 standalone sysupgrade FIT](wrapped-fit-release-check.md),
`fdtget` and `dumpimage` agree that default `config-mt7986a-bananapi-bpi-r3`
references `kernel-1`, `fdt-1`, and `rootfs-1` (the latter via `loadables`).
Five other configuration nodes have an `fdt` reference but no kernel property.
The SD sibling resolves to `fdt-mt7986a-bananapi-bpi-r3-sd`. Its external
payload at FIT byte **5,701,632**, length **836**, matched the `dumpimage`
extraction byte-for-byte; `fdtget` shows `fragment@0`, `fragment@1` and
fixup metadata, not a standalone board tree.

The [pinned BPI-R3 Mini recovery](nested-firmware-release-check.md) uses
`config-mt7986a-bananapi-bpi-r3-mini` with `kernel-1`, `fdt-1`, and
`initrd-1` via `ramdisk`. That name is absent in the BPI-R3 FIT (wrong-board
control). This pilot checks named references on disk, not which config or
overlay a bootloader selects. Full raw graph, short/dangling controls and
wrapped-coordinate replay belong to the bead.

## Closeout

Reuse staged pins first and ask before fetching new releases. Put verified
reusable data and evidence only in the standalone corpus and its local
Beads database. Record passes and skips separately, replay the baseline and
profile pins, and do not commit downloaded artifacts.
