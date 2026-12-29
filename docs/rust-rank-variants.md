# Rust byte masks, function boundaries, and ranking

Bead `r2corpus-rii`. This uses the same verified Rust 1.95.0 compiler and
standard library as the [initial benchmark](rust-pack-validation.md), with
Radare2 6.2.7 (`2796651a59`), GNU GCC and its BFD linker. The compiler, pack,
and each stripped ELF are recorded in the [per-site report](evidence/rust-rank-variants.json).
The script requires an explicit local compiler and LLVM `llvm-cxxfilt`;
it does not install a toolchain, execute fixtures, apply labels, or infer
prototypes.

```sh
python3 tool/check_rust_rank_variants.py --rustc /path/to/1.95.0/bin/rustc
```

The build variants keep the prebuilt sysroot unchanged. `relax-o2` and
`no-relax-o2` vary BFD relaxation; `relax-o0` changes user-crate optimization
while retaining relaxation. The results are not a rebuild of std at a
different optimization level. `nm` supplies addresses and symbol sizes before
stripping. From 443 names present at distinct addresses in all three oracles
and with a pattern in the pack, the script takes the first three by name in
each demangled component: `std`, `core`, `alloc`, `gimli`, and `addr2line`.
This 15-site sample is deterministic and stratified, not a population estimate.

For each site, `readelf -lW` supplies the executable file mapping used for
the independent stored-mask comparison. `afij` records what function start
and extent Radare2 sees. `zb 3` records candidates with non-byte metrics
turned off, without using the independent mask result to alter the ranking.
The harness checks that an unrelated C site produces no exact score, a
synthetic wrong name ranks as wrong, and two deliberately identical patterns
with different names are classified as ambiguous.

| Build | Correct unique | Wrong unique | Ambiguous | Misses | Raw masked matches | Inferred start differs | Inferred size differs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `relax-o2` | 5 | 1 | 0 | 9 | 14 | 4 | 10 |
| `no-relax-o2` | 5 | 1 | 0 | 9 | 14 | 4 | 10 |
| `relax-o0` | 5 | 1 | 0 | 9 | 14 | 4 | 10 |

All three stripped ELF hashes differ. Each run has nine sites with full raw
mask agreement but no correct exact score. The equal counts do not establish
that linker relaxation or optimization never affect signatures.

## Confirmed analysis-order failure

In the `relax-o2` fixture, the oracle for `gimli::read::line::parse_attribute`
is at `0x11eb0`, 2,454 bytes. When the neighboring `parse_file_v5` at
`0x11bc0` is analyzed first, `afij @ 0x11eb0` instead reports the neighbor's
start and a 3,206-byte extent. `zb` then returns that neighbor's name with
score **1.00000**. Full raw agreement with the correct stored mask still
holds at `0x11eb0`. Repeating only the target in a fresh session makes
`afij` report `0x11eb0` and 2,454 bytes, and the rank returns the correct name
at **1.00000**. The wrong exact match was recovered by the isolated rerun in
all three builds. Two of the four start mismatches per build became correct
in isolation; two still missed.

Before using `zb` on a stripped binary, confirm that the inferred function
starts at the intended entry and cross-check its extent against independent
evidence. If it resolves to a neighbor, recheck in a clean session; don't
accept or lower the threshold to fix an address mismatch. This is an
analysis-context finding on the tested Radare2 build, not a claim that
isolation repairs every miss or that byte scores establish build identity.
