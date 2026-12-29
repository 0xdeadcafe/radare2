# Runtime signatures and archive boundaries

Live follow-up to the [artifact validation closeout](artifact-validation-plan.md)
on Radare2 6.2.7 (`2796651a59`). No fixture binary or firmware was executed.
A clean pack load is not recognition evidence, and a valid first CPIO header
is not evidence that the entire ramdisk archive was parsed.

## Matching Rust toolchain: exact rank versus raw masked bytes

The official Rust 1.95.0 [distribution manifest](https://static.rust-lang.org/dist/channel-rust-1.95.0.toml)
matched its published SHA-256
`821ff14e4c4a1cbe1e8915f35aff0a3fbbdf8d293ad48ab8f31e3b0440c581f9`.
The `rustc` and `rust-std` x86_64-unknown-linux-gnu archives fetched from
`https://static.rust-lang.org/dist/2026-04-16/` matched the manifest's XZ hashes:

| Component | SHA-256 |
| --- | --- |
| `rustc-1.95.0-x86_64-unknown-linux-gnu.tar.xz` | `8426a3d170a5879f5682f5fbdd024a1779b3951e7baba685af2d6dc32a6dfc15` |
| `rust-std-1.95.0-x86_64-unknown-linux-gnu.tar.xz` | `047ea7098803d3500fa1072e9cee5392697e21525559e4458128a2bf874aa382` |

Only the compiler `bin` and `lib` and standard library `lib` trees were
extracted into a temporary sysroot; no installer ran. The compiler reported
commit `59807616e1fa2540724bfbac14d7976d7e4a3860`. Repeat with
`python3 tool/check_rust_precision.py --rustc /path/to/sysroot/bin/rustc`.
See the [scope and results](rust-pack-validation.md) and the
[JSON evidence](evidence/rust-1.95.0-benchmark.json): 3,188 reload cleanly,
**7/12** expected names are unique exact-score hits, **5** are misses, and
neither unrelated C site has an exact candidate.

For each miss, GNU `nm -S` supplied the symbol span. GNU `readelf -lW`
identified the unique executable, file-backed `LOAD` for the stored byte
pattern. Compared stored byte and mask with bytes at
`p_offset + (symbol_va - p_vaddr)` in the stripped ELF. The difference count
below counts byte positions where `(stored ^ actual) & mask` is nonzero.
`afij` supplies the reported r2 extent at the same queried address; this is
observational evidence, not a diagnosis of the ranking algorithm.

| Image VA | `nm` symbol bytes | Reported `afij` size | Stored bytes | Masked differing bytes | Top score |
| --- | ---: | ---: | ---: | ---: | ---: |
| `0x17e6c` | 16011 | 16012 | 500 | 2 | 0.99600 |
| `0x1c130` | 287 | 287 | 288 | 1 | 0.93750 |
| `0x1ce60` | 1081 | 37246 | 500 | 0 | 0.98000 |
| `0x1d2a0` | 1015 | 1015 | 500 | 2 | 0.99800 |
| `0x1d850` | 98 | 99 | 54 | 0 | 0.54545 |

The top-ranked name was the expected symbol at all five sites, but not at
an exact score. Two misses have **zero raw differences under the stored mask**.
One stored pattern extends a byte past its `nm` symbol; that comparison is
file-backed but does not prove every byte belongs to the function. Do not
change thresholds from these 12 address-ordered sites. The original pack's
sysroot provenance is not independently reproduced just because this official
compiler and pack shared symbol names.

## Android vendor ramdisk: check complete CPIO framing

Reused both legacy LZ4 fragments from the approved [LineageOS bluejay
vendor_boot image](nested-firmware-release-check.md#lineageos-bluejay-vendor_boot-v4-2026-12-26).
In an offline Bubblewrap sandbox, rechecked the image and fragment hashes,
then ran `lz4 -dc` on each declared slice with a 64 MiB output cap. Compared
the count of bounded newc records to GNU `cpio -it` and `bsdtar -tf`; neither
tool extracted files. The raw walk validates the 110-byte header, filename
NUL within `namesize`, file bounds, four-byte alignment for names/data, and
an empty `TRAILER!!!` entry. Independently printed the trailer's header in
Radare2 using the decoded archive file offset and `pfj.cpio_newc`.

| Fragment | Decoded bytes | Entries (raw / GNU / bsdtar agree) | Trailer file offset | Logical end | Zero padding after trailer |
| --- | ---: | ---: | ---: | ---: | ---: |
| `vendor_ramdisk00` | 46846208 | 630 | 46845948 | 46846072 | 136 |
| `vendor_ramdisk01` | 21363456 | 211 | 21363084 | 21363208 | 248 |

Both fragments have one complete archive followed only by zero padding.
These offsets are in separately decoded streams, not vendor boot file offsets.
The [fixture regression](cpio-initramfs-check.md) now checks trailer and zero
padding for both newc variants. Neither release fragment exercises a transition
to another archive; that requires a separate fixture and no signature claims.

## Follow-ups completed in Beads

| Bead | Completion evidence |
| --- | --- |
| `r2corpus-rii` | [Rust rank variants](rust-rank-variants.md) compare five components across three builds and demonstrate an analysis-order wrong exact hit with an isolated recovery. |
| `r2corpus-12y` | [Concatenated initramfs check](initramfs-transitions-check.md) verifies raw and gzip transitions against independent source archives, GNU tools, and Radare2. |

`r2corpus-6t2` now has its matching-toolchain benchmark. The local Android
native loader issue remains upstream-owned and unfixed; raw offsets were used.
