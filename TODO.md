# r2 Corpus TODO

The standalone corpus tracks review findings and follow-ups in its local Beads database:

```sh
cd ~/.local/share/radare2
bd ready
bd list --status open
```

The database is workspace-local. It is separate from any AETHER or vault tracker.
The completed [resolver, ELF version, and CPIO pass](docs/resolver-versions-cpio-validation.md)
(`r2corpus-8de`) records the latest binary and firmware results. The completed
[MIPS, PE resource, and FIT configuration pass](docs/mips-pe-fit-validation.md)
(`r2corpus-9e3`) records earlier binary and firmware results. The completed
[readiness, unwind, and kernel Image pass](docs/readiness-unwind-image-validation.md)
(`r2corpus-svy`) records the previous binary and firmware results. The completed
[thread, TLS, and device-tree pass](docs/thread-tls-fdt-validation.md)
(`r2corpus-lll`) records the previous binary and firmware validation. The completed
[semantic validation pass](docs/semantic-validation-plan.md) (`r2corpus-88p`)
records the preceding ABI, Mach-O, filesystem, and exact-build checks. Start with the
[coverage evidence index](docs/coverage-evidence.md) for claim scope and
with the [original roadmap](docs/validation-roadmap.md) for baseline history. Run
`python3 tool/run-corpus-checks.py --json` for the baseline or see the
[validator options](tool/README.md#run-corpus-checkspy).
