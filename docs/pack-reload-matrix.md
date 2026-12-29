# Signature pack reload matrix

```sh
python3 tool/audit-zsig-packs.py
python3 tool/audit-zsig-packs.py --all  # nonzero if any shared pack fails
python3 tool/test_zsig_integrity.py
```

The [pinned sample](../zigns/reload-baseline.json) covers 47 packs across the
core, vendor, Debian-large, and Windows-large tiers, including x86/i386,
x86-64, ARM32, AArch64, MIPS, PPC, RISC-V and s390x representations. This is
one host's **serialization** check, not target-architecture analysis. The JSON
report includes the current Radare2 version, SHA-256, independent on-disk
CDB record count, loaded count, exit code, and stderr. Missing assets and the
294 files outside the pinned sample are listed separately by the default run.

The [original full audit report](evidence/pack-reload-6.2.7.json) covers 334
shared packs on Radare2 6.2.7: 333 passed and one failed. After retiring the
rejected DJI pack, all 333 then-active shared packs passed. The new opt-in
[Jammy zlib pilot](zlib-candidate-check.md) brings the current total to
**334 active shared packs**, all passing. Seven manual-review session packs were
intentionally skipped. These are reload results, not artifact compatibility
or recognition evidence.

- The x86 VS2012 and VS2013 runtime packs loaded zero records under `.zsig`
  with an unsupported-format error. Renaming them to `.sdb` without changing
  a byte restores 46,638 and 45,459 records, respectively. Both are pinned.
- `dji/libsdk_base-fly121.zsig` was retired (`r2corpus-oqr`). The CDB contains
  17,220 unique signature records and one empty key/value pair. A byte-identical
  `.sdb` copy loaded only 4,632 records. A regenerated `.sdb` dropped only the
  empty pair and preserved all signature keys and values byte-for-byte, but
  still reloaded only 1,523 records with diagnostics despite exiting zero.
  Neither candidate was published. The original is preserved in Git commit
  `a27cf1f7f963a77897a5a05a3f266eec5e7297cc`, SHA-256
  `6c9406b6c788f239bd34267f7e48a9d1fdeb4ec29d8738f434b7a28f3bff60bd`.

The Go amd64 pack previously
loaded 3,449 of 3,450 records with a zero exit code. The historical Go 1.23
record for `_cgo_panic` carried a `t:` declaration with a Go anonymous struct
in it, rejected by Radare2's type parser. The exact source declaration was not
established. Removed only that `t:` field and did not substitute another
prototype. Independent CDB record comparison confirmed all 3,450 keys and
all other values are unchanged, including the affected record's byte pattern
and mask. Reload now returns 3,450 records with no diagnostics. The audited
SHA-256 is pinned in the baseline. The audit returns nonzero on new failures,
changed pinned assets, or missing samples.

The shared merge path and Debian publisher stage candidates on the destination
filesystem and reload them before replacement. Counts must match the raw CDB
record count and, for a merge, the count immediately before saving. Loader
stderr is an error even if the process exits zero. The synthetic negative
control corrupts a record value without changing its count or file length;
both copy and multi-input publication preserve the prior pack when it fails.
This guard tests publication integrity, not names, types, or source coverage.
Generator paths that do not use the shared merger or Debian publisher are not
covered by this guard; no external packages were downloaded or regenerated.
