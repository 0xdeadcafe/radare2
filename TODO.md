# r2 Corpus TODO

The standalone corpus tracks review findings and follow-ups in its local Beads database:

```sh
cd ~/.local/share/radare2
bd ready
bd list --status open
```

The database is workspace-local. It is separate from any AETHER or vault tracker.
The completed [semantic validation pass](docs/semantic-validation-plan.md)
(`r2corpus-88p`) records the latest ABI, Mach-O, filesystem and exact-build
checks. The [previous deep validation pass](docs/deep-validation-next.md)
(`r2corpus-ds8`) is complete. Start with the
[coverage evidence index](docs/coverage-evidence.md) for claim scope and
with the [original roadmap](docs/validation-roadmap.md) for baseline history. Run
`python3 tool/run-corpus-checks.py --json` for the baseline or see the
[validator options](tool/README.md#run-corpus-checkspy).
