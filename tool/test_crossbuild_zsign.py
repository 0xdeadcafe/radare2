"""Cross-build zignature precision on a compiler-backed, benign static library."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from test_artifact_provenance import load_segments

ROOT = Path(__file__).resolve().parents[1]
SOURCE = '''
unsigned scale_reading(unsigned x) { return x * 3 + BIAS; }
int clamp_reading(int x, int limit) { return x < 0 ? 0 : x > limit ? limit : x; }
_Static_assert(__builtin_types_compatible_p(__typeof__(&scale_reading), unsigned (*)(unsigned)), "scale");
_Static_assert(__builtin_types_compatible_p(__typeof__(&clamp_reading), int (*)(int, int)), "clamp");
'''
PROTOTYPES = {'scale_reading': 'unsigned int scale_reading (unsigned int x);',
              'clamp_reading': 'int clamp_reading (int x, int limit);'}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def benchmark(work):
    def run(*args, **opts):
        return subprocess.run(args, cwd=work, text=True, capture_output=True, timeout=30, **opts)

    def checked(*args, **opts):
        result = run(*args, **opts)
        result.check_returncode()
        return result.stdout

    def r2(binary, commands):
        result = run('r2', '-NN', '-e', 'scr.color=0', '-qc', commands, binary)
        assert result.returncode == 0 and 'ERROR:' not in result.stderr, result.stderr
        return result.stdout

    builds = {}
    for case, optimization, bias in [('exact', '-O2', 17), ('rebuilt', '-O0', 17),
                                     ('near', '-O2', 19), ('unrelated', '-O2', 17)]:
        impl = SOURCE if case != 'unrelated' else SOURCE.replace('scale_reading', 'seat_number').replace('clamp_reading', 'limit_rows')
        functions = ('scale_reading', 'clamp_reading') if case != 'unrelated' else ('seat_number', 'limit_rows')
        driver = f'unsigned {functions[0]}(unsigned); int {functions[1]}(int,int); int main(int n, char **v) {{ return {functions[0]}(n) == (unsigned){functions[1]}(n,8); }}'
        checked('gcc', optimization, '-g', '-fno-pie', f'-DBIAS={bias}', '-x', 'c', '-c', '-', '-o', 'library.o', input=impl)
        archive = f'{case}.a'
        checked('ar', 'rcs', archive, 'library.o')
        checked('gcc', '-x', 'c', '-c', '-', '-o', 'driver.o', input=driver)
        checked('gcc', '-no-pie', 'driver.o', archive, '-o', case + '.elf')
        checked('strip', '--strip-all', '-o', case + '.strip', case + '.elf')
        symbols = map(str.split, checked('nm', '-S', case + '.elf').splitlines())
        oracle = {int(row[0], 16): (row[3], int(row[1], 16)) for row in symbols
                  if len(row) == 4 and row[3] in functions}
        assert len(oracle) == 2
        builds[case] = oracle

    r2('exact.elf', 'aa; e zign.minsz=4; zaf sym.scale_reading scale_reading; '
                    'zaf sym.clamp_reading clamp_reading; zos fixture.sdb')
    metadata = json.loads(r2('exact.elf', 'zo fixture.sdb; zj'))
    assert {entry['name'] for entry in metadata} == set(PROTOTYPES)
    assert all(entry['types'] == PROTOTYPES[entry['name']].replace(entry['name'], 'sym.' + entry['name']).rstrip(';')
               for entry in metadata), metadata

    artifact = work / 'exact.strip'
    segments = load_segments(artifact)
    manifest = dict(schema=1, status='verified', kind='session-signatures', address_kind='image-va',
                    evidence='Synthetic library source, C type assertions, nm and readelf',
                    artifact_sha256=sha(artifact), asset_sha256=sha(work / 'fixture.sdb'),
                    arch='x86', bits=64, endian='little', elf_abi=dict(osabi=0, abi_version=0, e_machine=62, e_flags=0),
                    image_base=segments[0]['vaddr'], load_segments=segments)
    (work / 'exact.json').write_text(json.dumps(manifest))

    for case, oracle in builds.items():
        binary = case + '.strip'
        gate = run(sys.executable, str(ROOT / 'tool/verify-artifact-provenance.py'), 'exact.json', binary, 'fixture.sdb')
        if case == 'exact':
            assert gate.returncode == 0, gate.stderr
        else:
            assert gate.returncode == 1 and 'artifact_sha256 mismatch' in gate.stderr, gate.stderr
        setup = '; '.join(f'af @ {addr:#x}' for addr in oracle) + '; '
        baseline = json.loads(r2(binary, setup + 'aflj'))
        assert not any(f['name'] in PROTOTYPES for f in baseline), baseline
        # Evaluation only: deliberately bypass the gate in a disposable session to measure false labels.
        search = ('zo fixture.sdb; e zign.minsz=4; e zign.bytes=true; e zign.graph=false; '
                  'e zign.hash=false; e zign.offset=false; e zign.refs=false; e zign.types=false; e search.in=io.maps; ')
        for addr, (_, size) in oracle.items():
            search += f'e search.from={addr:#x}; e search.to={addr + size:#x}; z/; '
        queries = '; '.join(f'afs @ {addr:#x}' for addr in oracle)
        functions, prototypes = r2(binary, setup + search + 'aflj; ?e PROTOTYPES; ' + queries).split('PROTOTYPES\n')
        names = {f['addr']: f['name'] for f in json.loads(functions)}
        correct = sum(names.get(a) == n for a, (n, _) in oracle.items())
        false = sum(names.get(a) in PROTOTYPES and names[a] != n for a, (n, _) in oracle.items())
        misses = sum(n in PROTOTYPES and names.get(a) != n for a, (n, _) in oracle.items())
        correct_types = sum(p in prototypes.splitlines() for n, p in PROTOTYPES.items() if n in (v[0] for v in oracle.values()))
        print(json.dumps(dict(case=case, sha256=sha(work / binary), gate='accept' if case == 'exact' else 'reject',
                              correct_labels=correct, misses=misses, false_labels=false, correct_displayed_prototypes=correct_types)))
        if case == 'exact':
            assert (correct, misses, false) == (2, 0, 0), names
            explicit = setup
            for addr, (name, _) in oracle.items():
                explicit += f'afn {name} @ {addr:#x}; s {addr:#x}; afs {PROTOTYPES[name].rstrip(";")}; '
            applied = r2(binary, explicit + queries)
            assert set(applied.splitlines()) == set(PROTOTYPES.values()), applied
            print('exact, independent source prototypes applied: 2/2')
        elif case == 'unrelated':
            assert false >= 1, names  # Deliberate byte collision demonstrates what the provenance gate stops.


if __name__ == '__main__':
    with TemporaryDirectory(prefix='.crossbuild.', dir=ROOT) as temp:
        benchmark(Path(temp))
