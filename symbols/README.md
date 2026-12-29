# Exact-build labels and session signatures

Address labels are overlays for a specific artifact, not part of a generic
analysis profile. A filename, version string, or short hash is not enough.
Existing symbol scripts and inline profile notes without a reviewed provenance
record are **manual-review only**, not eligible to load. The seven legacy
session packs are also marked `manual-review`; their keys and `source_binary`
values are historical identifiers, not artifact identity. Keep the legacy data
as reference rather than guessing full hashes or mappings.

## Verify before loading

For a reviewed exact ELF overlay, keep a `<asset-stem>.provenance.json` sidecar.
For a sectionless ELF, use program headers (`readelf -lW`, Radare2 `iSSj`)
for mappings and dynamic metadata (`readelf -sWD`) for the export oracle.
Do not convert a zero-filled `LOAD` tail to a file offset. The
[OpenWrt libc check](../docs/openwrt-sectionless-elf-review.md#elf-metadata-and-address-kinds)
records one file-backed and one virtual-only symbol. The `elf-provenance`
baseline also generates a sectionless exact/near pair with GNU `objcopy
--strip-section-headers`. It verifies code and backed data, a zero-filled BSS
tail, and an unmapped VA using program headers plus dynamic symbols. The gate
rejects the near build without loading the asset; it is not a general
validator for addresses inside an arbitrary label script.
Set `status` to `verified` only after independently checking that the asset
belongs to the approved source artifact. Do not construct a record from the
candidate artifact just to make validation pass. The required fields are:

| Field | Meaning |
| --- | --- |
| `schema`, `status`, `kind` | `1`, `verified`, and `address-labels` or `session-signatures`. |
| `artifact_sha256`, `asset_sha256` | Full lowercase SHA-256 of the reviewed ELF and its `.r2`, `.zsig`, or `.sdb` asset. |
| `evidence` | Non-sensitive source/build identity and how the labels and mapping were checked. |
| `arch`, `bits`, `endian` | Radare2 architecture, ELF class width (32/64), and `little` or `big`. |
| `elf_abi` | ELF header ints `osabi`, `abi_version`, `e_machine`, `e_flags`; this is not a calling-convention proof. |
| `address_kind` | `image-va` only. File-offset and runtime-rebased overlays are not supported by this preflight. |
| `image_base`, `load_segments` | Expected Radare2 ELF image base and ordered `LOAD` mappings: `paddr` (file offset), `vaddr` (image VA), `size` (file bytes), `vsize` (memory bytes), `perm` (e.g. `-r-x`). |

```sh
cd ~/.local/share/radare2
python3 tool/verify-artifact-provenance.py reviewed.provenance.json /path/to/local.elf /path/to/reviewed.r2
```

The check is read-only. It rejects a wrong hash **before** opening the ELF in
Radare2, then checks its ABI and load mappings. It never runs the asset and
cannot authenticate the provenance record or vouch for individual labels.
Review the asset and ensure it addresses the same, unchanged image mapping
before applying it manually. Do not use an ASLR address, custom base, or raw
file-offset session with an image-VA overlay. A new binary or asset revision
requires new review and hashes. A valid session-pack record does not prove
that every signature match or inferred prototype is correct.

`python3 tool/test_artifact_provenance.py` generates two harmless ELFs with the
same segment mapping but different bytes. It verifies a label overlay and a
session pack on the approved build and rejects the near build, a wrong mapping,
a short digest, a changed pack, and incompatible address metadata. Only ELF
image VAs are covered; raw and PE overlays still need independent review.
