# Rust sysroot pack validation

The optional `vendor` tier contains `zigns/rust/amd64/rustc-1.95.0.zsig`.
Corpus commit `6746447` introduced this pack and its profile. The profile
records Rust 1.95.0 commit `59807616e1fa2540724bfbac14d7976d7e4a3860` and
x86-64 Linux sysroot code. The original generation inputs and a sysroot digest
are not present in this checkout, so that recorded provenance is not an
independent reproduction. Select the pack only for a compatible little-endian
ELF and verified compiler/sysroot build; crate monomorphizations, LTO, target
features and distribution rebuilds can still change the code.

Radare2 6.2.7 reloads **3,188** records without diagnostics. The earlier 35,181
figure counted multiline display output, not database records. See the
[pinned reload sample](../zigns/reload-baseline.json) for the pack SHA-256.
`zb` can rank byte candidates on an already analyzed function without applying
labels. A displayed score of 1.0 is still a candidate, not identity proof.

```sh
python3 tool/check_rust_precision.py
python3 tool/check_rust_precision.py --rustc /path/to/approved/1.95.0/bin/rustc
```

The default run checks reload and a stripped, independently compiled C
negative control. On 6.2.7, neither of its two known function sites got a
unique `1.00000 B` Rust candidate. Supply the matching local compiler for the
positive case; the benchmark does not install or download it. It checks `rustc -Vv`,
builds a benign Rust fixture, keeps `nm` symbols as an oracle, and strips a copy.
It samples up to 12 distinct function addresses whose oracle symbols occur
in the pack. The JSON separates correct and false unique exact-score
candidates, sites with no exact score, and ambiguous scores. An empty
intersection is a failed attempt, not proof the pack misses every function.
The ranking commands use `af @ <image-va>; zb 3 @ <image-va>` with graph and
other non-byte metrics disabled. No fixture is executed and no labels are
applied. Even a completed result measures only the sampled build/sites,
not arbitrary Rust binaries or signature-derived prototypes.

## Measured Rust 1.95.0 reference

Using the official x86-64 Linux Rust 1.95.0 toolchain (LLVM 22.1.2), Radare2
6.2.7 found **7 correct unique exact-score matches**, **5 misses**, and no
false unique or ambiguous exact-score hits in 12 sampled sites. The two C
control sites had no exact candidates. There were 455 function symbols that
intersected the pack, 443 at unaliased addresses; the 12 lowest selected
addresses are a deterministic smoke sample, not a precision estimate for all
records. See the [benchmark output](evidence/rust-1.95.0-benchmark.json) and
[corroboration and boundary review](runtime-archive-boundary-review.md) for the
compiler and sysroot hashes and a closer look at the misses. The separate
[stratified variant benchmark](rust-rank-variants.md) demonstrates a wrong
exact-score hit when prior analysis overlaps the requested function. Check
`afij` for the actual start before treating a rank as evidence. Matching
this compiler does not independently reproduce the pack's original generation
inputs.
