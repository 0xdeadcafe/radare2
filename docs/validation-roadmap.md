# Corpus validation roadmap

Tracked by **`r2corpus-a1h`** in this repository's local Beads workspace.
All five roadmap implementation tasks are complete. The native Android loader
and the matching Rust-build benchmark remain follow-ups, not passing results.
See the [artifact validation plan](artifact-validation-plan.md) for the current
Beads epic, real-binary evidence, and firmware validation priorities. The
vault remains a read-only reference, not a source of labels without verified
artifact identity.

## Baseline

The [baseline runner](../tool/README.md#run-corpus-checkspy) includes the
failure-reporting control, staged pack publication and cross-build checks on
Radare2 6.2.7 (`2796651a59`), as well as
an [exact-build ELF provenance pilot](../symbols/README.md). Static validation
reported zero errors and three known archival header warnings. A pass does not
imply the built-in Android loader is correct or that all assets were loaded.

| Area | Current evidence | Where deeper validation is needed |
| --- | --- | --- |
| Exact-build labels | A synthetic approved ELF passes the hash/ABI/mapping check; a same-layout near build fails. Seven legacy session packs are marked manual-review and static profiles do not apply fixed labels. | Backfill only from reviewed exact artifact evidence. PE and raw image mappings were not validated. |
| Profiles and packs | The [35-pack sample](pack-reload-matrix.md) reloads cleanly, including the repaired Go pack and the Rust 1.95 pack. Shared merges are staged and verified. | Remaining packs, actual match quality and generator paths outside the staged publisher are unverified. |
| Signature precision | [Independent build and collision controls](crossbuild-zignature-validation.md) now measure labels and automatic prototypes separately. A same-byte unrelated fixture still gives false labels if the build gate is bypassed. | Extend to real libraries and Rust; two functions do not quantify corpus-wide accuracy. |
| Types and decompilation | Three zlib import prototypes verified; zlib layouts and libc `iovec` checked on Linux x86-64 and i386. Same-byte signatures carried different types, and `pdc` misreported an argument value. | Other libc structures remain unverified. Keep prototypes separate from matches and verify recovered argument values against instructions. |
| Firmware | Synthetic headers verify fixed fields; scoped printing passed both ambient endian modes. Raw Android v3/v4 payload offsets pass while the native mapping still fails on 6.2.7. | Keep payload mapping independent of header decoding and rerun the strict native-loader check on a newer build. |
| Coverage matrix | [39 positive rows](coverage-evidence.md) point to real profiles; two stale claims are historical. Notes never bypass the check. | Most rows are inventory-only; add semantic evidence only where independent oracles exist. |

## Execution order

1. **Make the baseline repeatable.** `r2corpus-a1h.1`: collect existing checks
   into a local entry point with explicit failures and skips. Record versions
   and fixture identities. In parallel, do `r2corpus-542`: pilot exact-artifact
   provenance with one approved positive and one wrong-build rejection before
   migrating legacy entries. These are the highest-priority tasks.
2. **Measure load and identification separately.** `r2corpus-a1h.2`: start
   with a small pack matrix, compare expected and observed record counts and
   diagnostics, and verify safe replacement. `r2corpus-a1h.3`: exercise a
   same-build library, a near-build, and an unrelated negative control using
   compiler-backed oracles. Then apply that protocol to Rust (`r2corpus-6t2`);
   the Rust pack is now in the optional vendor tier, but load count is not
   evidence of a match.
3. **Strengthen semantic checks.** `r2corpus-a1h.5`: add one widely loaded libc
   structure checked against two compiler ABIs. `r2corpus-qmb`: independently
   test endian-sensitive firmware formats from both starting modes.
   `r2corpus-5pq`: retain the native Android mapping reproducer and raw-mode
   guidance; do not wait on a native loader change to check the corpus formats.
4. **Publish evidence, not just a coverage percentage.** `r2corpus-a1h.4`:
   after the baseline runner, make positive claims traceable to actual assets
   and distinguish presence, clean loading, verified output, and untested.

A report should identify the minimum evidence used: artifact SHA-256/build and
address kind, Radare2 version, configuration, pack/format source, and oracle.
Keep false matches visible; do not silently tune the test until they vanish.
Do not treat a synthetic result as validation on real firmware or other Radare2
versions. Worktree changes from the earlier corpus passes are not a verified
release baseline until reviewed and committed separately.
