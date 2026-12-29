# Cross-build label and prototype validation

Run `python3 tool/test_crossbuild_zsign.py` on Linux x86-64 with GCC, binutils,
and Radare2. It builds a small C static library and linked executables from
source, strips copies, and uses `nm`, compiler type assertions, and ELF
mappings as oracles. The artifact SHA-256 and result metrics are printed per
case. No generated binary is executed. Baseline: GCC 16.2.1, Radare2 6.2.7.

The pack comes from the `-O2` reference with debug types. To measure what the
exact-build gate prevents, the test separately tries bounded byte matching in
disposable sessions even for rejected artifacts:

| Case | Exact gate | Correct labels | Misses | False labels | Correct automatic prototypes |
| --- | --- | ---: | ---: | ---: | ---: |
| Same build, stripped | Accept | 2 | 0 | 0 | 0 of 2 |
| Same source, independent `-O0` build | Reject | 0 | 2 | 0 | 0 (no correct labels) |
| Near build, one constant changed | Reject | 1 | 1 | 0 | 0 of 1 |
| Unrelated names with deliberately identical machine code | Reject | 0 | 0 | 2 | N/A |

There were no recovered library names before matching. For the accepted
reference, applying the separately verified source declarations produced
2 of 2 correct displayed prototypes. The two false labels are intentional
byte collisions with different ground-truth identities; an exact byte hit
cannot resolve them. Do not extrapolate rates from two functions, treat a
prototype as correct because its label matched, or globally lower signature
thresholds from this fixture. Rust and external libraries were not tested.
