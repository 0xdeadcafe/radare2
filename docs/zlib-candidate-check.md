# Candidate Jammy zlib signature benchmark

This benchmark produces a **separate five-record Jammy pilot**, not evidence
that `debian/amd64/zlib.zsig` came from this archive. Both packs are opt-in.
The default run is temporary; `ZLIB_PUBLISH_PILOT=1` stages the uniquely named
pilot after the checks. It will not replace either an existing pilot or the
legacy pack. No fixture is executed.

Use approved local copies of the amd64 `libz.a` from Jammy `zlib1g-dev`
`1:1.2.11.dfsg-2ubuntu9.2` (reference) and `1:1.2.11.dfsg-2ubuntu9` (near
build). See the [archive source and hashes](zlib-pack-provenance.md). Run from
the corpus root with Python 3, GCC, GNU binutils, and Radare2.

```sh
PYTHONPATH=tool python3 - /path/to/reference/libz.a /path/to/near/libz.a <<'PY'
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_zlib_precision import CONTROL, EXPORTS, ROOT, measure, r2, run, sites
from test_artifact_provenance import load_segments
from zsig_integrity import publish_pack, reload_pack

archives = [Path(p).resolve(strict=True) for p in sys.argv[1:]]
assert [sha256(a.read_bytes()).hexdigest() for a in archives] == [
    '478ed7d354847b3df2004a638966e6288adf25dae2a38504f5a16ac82dc2a35c',
    '31f4f2669e8edf89ce5905eb0726e701cc0890ef9d55ec8156a51a58f5b1c1b7',
], 'reference or near archive identity mismatch'

with TemporaryDirectory(prefix='.zlib-candidate.', dir=ROOT) as tmp:
    work = Path(tmp)
    run('gcc', '-x', 'c', '-c', '-', '-o', 'driver.o', cwd=work, source='int main(void) { return 0; }\n')
    oracles = {}
    for case, archive in zip(('reference', 'near'), archives):
        run('gcc', '-no-pie', 'driver.o', '-Wl,--whole-archive', str(archive),
            '-Wl,--no-whole-archive', '-o', case, cwd=work)
        oracles[case] = sites(work, case, EXPORTS)
    commands = '; '.join(f'af @ {addr:#x}; zaf sym.{name} {name}' for name, addr in oracles['reference'].items())
    candidate = work / 'candidate.sdb'
    records = json.loads(r2(work, 'reference', commands + '; zj'))
    patterns = {entry['name']: (entry['bytes'], entry['mask']) for entry in records}
    assert patterns.keys() == EXPORTS
    # Keep only the observed byte patterns and masks, not inferred zaf prototypes.
    commands = '; '.join(f'za {name} b {pattern}:{mask}' for name, (pattern, mask) in patterns.items())
    r2(work, '-', commands + '; zos candidate.sdb')
    reloaded = json.loads(r2(work, '-', 'zo candidate.sdb; zj'))
    assert {entry['name']: (entry['bytes'], entry['mask']) for entry in reloaded} == patterns
    assert all(not entry.get('types') for entry in reloaded)
    pack = reload_pack(candidate)
    assert (pack['expected'], pack['actual'], pack['exit_code'], pack['stderr']) == (5, 5, 0, ''), pack
    run('gcc', '-O2', '-no-pie', '-x', 'c', '-', '-o', 'unrelated', cwd=work, source=CONTROL)
    oracles['unrelated'] = sites(work, 'unrelated', {'rotate_marker', 'scale_marker'})
    report = {'radare2': run('r2', '-v', cwd=work).splitlines()[0], 'pack_sha256': pack['sha256'],
              'compiler': run('gcc', '--version', cwd=work).splitlines()[0],
              'linker': run('ld', '--version', cwd=work).splitlines()[0],
              'reference_archive_sha256': sha256(archives[0].read_bytes()).hexdigest(),
              'address_kind': 'image-va', 'artifacts': {}}
    for case, oracle in oracles.items():
        binary = case + '.strip'
        run('strip', '--strip-all', '-o', binary, case, cwd=work)
        assert not (EXPORTS & {s['name'].removeprefix('sym.') for s in json.loads(r2(work, binary, 'isj'))}), case
        result = measure(work, binary, oracle, 'candidate.sdb', 5, unrelated=(case == 'unrelated'))
        assert not result['wrong_unique'] and not result['ambiguous'], result
        if case == 'reference':
            assert result['correct'] == 5, result
        if case == 'unrelated':
            assert result['no_exact_candidate'] == len(oracle), result
        report['artifacts'][case] = dict(sha256=sha256((work / binary).read_bytes()).hexdigest(),
                                         sites_va={k: hex(v) for k, v in oracle.items()}, **result)
    reference = work / 'reference.strip'
    segments = load_segments(reference)
    manifest = dict(schema=1, status='verified', kind='session-signatures', address_kind='image-va',
                    evidence='Scope: five sites only; see docs/zlib-candidate-check.md for archive, tools and nm oracle',
                    artifact_sha256=report['artifacts']['reference']['sha256'], asset_sha256=pack['sha256'],
                    arch='x86', bits=64, endian='little', elf_abi=dict(osabi=0, abi_version=0, e_machine=62, e_flags=0),
                    image_base=segments[0]['vaddr'], load_segments=segments)
    sidecar = work / 'candidate.provenance.json'
    sidecar.write_text(json.dumps(manifest, indent=2) + '\n')
    verifier = [sys.executable, str(ROOT / 'tool/verify-artifact-provenance.py'), str(sidecar)]
    run(*verifier, str(reference), str(candidate), cwd=work)
    near = subprocess.run([*verifier, str(work / 'near.strip'), str(candidate)],
                          capture_output=True, text=True, timeout=15)
    assert near.returncode == 1 and 'artifact_sha256 mismatch' in near.stderr, near
    if os.environ.get('ZLIB_PUBLISH_PILOT') == '1':
        destination = ROOT / 'zigns/debian/amd64/zlib-jammy-2ubuntu9.2-pilot.sdb'
        companion = destination.with_suffix('.provenance.json')
        assert not destination.exists() and not companion.exists(), 'existing pilot: review drift, do not overwrite'
        publish_pack(candidate, destination, expected_count=5)
        sidecar.replace(companion)
    print(json.dumps(report, indent=2))
PY
```

`nm` on the unstripped ELFs supplies the function names and image VAs. Scores
are read on stripped copies; the benchmark verifies that the reference names
are not present in their symbol tables. Exact-score means `1.00000` in the
Radare2 byte ranking, not an independent proof of identity. It does not test
prototype recovery or every function in `libz.a`.

On Radare2 6.2.7 the candidate pack reloaded **5/5**. The five reference sites
and the five near-build sites each returned their expected name, with no
wrong unique hits, ties, or misses. Neither unrelated site returned an exact
candidate. The near build therefore demonstrates that these five signatures
do **not** discriminate between the two package releases. The
[exact-artifact verifier](../tool/verify-artifact-provenance.py) accepted the
reference ELF and rejected the near ELF by hash despite both scoring 5/5.

Published locally as [`zlib-jammy-2ubuntu9.2-pilot.sdb`](../zigns/debian/amd64/zlib-jammy-2ubuntu9.2-pilot.sdb),
with a [provenance sidecar](../zigns/debian/amd64/zlib-jammy-2ubuntu9.2-pilot.provenance.json)
and a [benchmark report](evidence/zlib-jammy-pilot.json). Only byte patterns
and masks are shipped; the temporary analysis records' inferred prototypes
are not present. The pilot covers exactly five functions in the linked fixture,
not the full `libz.a`, arbitrary zlib binaries, or the legacy pack's coverage.
Do not preload it or treat byte scores alone as permission to assign labels.
