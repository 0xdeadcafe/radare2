# Stripped ELF: zignature label precision

This benchmark builds a benign x86-64 Linux executable and strips a copy. The
pack contains one named function from the unstripped build; its control is a
same-size function with the same graph but different instruction bytes. `nm`
provides reference addresses, not names to the stripped Radare2 session. The
fixture is never executed or kept. The same build also tests whether a match
imports inferred prototypes or changes recovered argument metadata. Run from
the corpus root with GCC, binutils, Python 3, and Radare2. Verified with GCC
16.2.1 and Radare2 6.2.7 (`2796651a59`).

<!-- corpus-check: elf-precision -->
```sh
python3 - <<'PY'
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

source = '''
__attribute__((noipa)) unsigned scale_reading(unsigned x) { return x * 3 + 17; }
__attribute__((noipa)) unsigned scale_preview(unsigned x) { return x * 3 + 19; }
int main(int argc, char **argv) { return scale_reading(argc) + scale_preview(argc) == 0; }
'''
with TemporaryDirectory(prefix='.zsig-smoke.', dir=Path.cwd()) as work:
    def cmd(*args, **kwargs):
        return subprocess.run(args, cwd=work, check=True, text=True,
                              capture_output=True, timeout=20, **kwargs).stdout

    def r2(binary, commands):
        result = subprocess.run(['r2', '-NN', '-e', 'scr.color=0', '-qc', commands, binary],
                                cwd=work, check=True, text=True, capture_output=True, timeout=20)
        assert 'ERROR:' not in result.stderr, result.stderr
        return result.stdout

    cmd('gcc', '-O2', '-g', '-fno-pie', '-no-pie', '-x', 'c', '-', '-o', 'oracle', input=source)
    cmd('objcopy', '--strip-debug', 'oracle', 'no-dwarf')
    cmd('strip', '--strip-all', '-o', 'fixture', 'oracle')
    oracle = {row[3]: (int(row[0], 16), int(row[1], 16))
              for row in map(str.split, cmd('nm', '-S', 'oracle').splitlines())
              if len(row) == 4 and row[3] in ('scale_reading', 'scale_preview')}
    exact, exact_size = oracle['scale_reading']
    control, control_size = oracle['scale_preview']
    assert exact_size == control_size and exact_size >= 4, oracle
    packs = {}
    for binary in ('no-dwarf', 'oracle'):
        packs[binary] = str(Path(work) / f'{binary}.sdb')
        assert r2(binary, 'aa; e zign.types=false; e zign.mincc=1; e zign.minsz=4; '
                  f'zaf sym.scale_reading scale_reading; zk~?; zos {packs[binary]}').strip() == '1'
    pack = packs['no-dwarf']
    stock = json.loads(r2('fixture', f'zo {pack}; zj'))[0]
    sourced = json.loads(r2('fixture', f"zo {packs['oracle']}; zj"))[0]
    assert (stock['bytes'], stock['mask']) == (sourced['bytes'], sourced['mask'])
    assert stock['types'].startswith('void ') and sourced['types'].startswith('unsigned int ')
    assert [v['type'] for v in stock['vars']] == ['int64_t']
    assert [v['type'] for v in sourced['vars']] == ['unsigned int']
    counts = r2('fixture', f'zo {pack}; z~?; zk~?').splitlines()
    assert len(counts) == 2 and int(counts[0]) > 1 and counts[1] == '1', counts

    analyze = f'af @ {exact:#x}; af @ {control:#x}; '
    disabled = 'e zign.hash=false; e zign.refs=false; e zign.offset=false; e zign.types=false; '
    single_bb = 'e zign.mincc=1; e zign.minsz=4; '
    graph_only = 'e zign.bytes=false; e zign.graph=true; '
    bytes_only = 'e zign.bytes=true; e zign.graph=false; '
    load = f'zo {pack}; '
    bounded = (f'e search.in=io.maps; e search.from={min(exact, control):#x}; '
               f'e search.to={max(exact+exact_size, control+control_size):#x}; ')

    def measure(commands):
        flags, functions = r2('fixture', commands + 'f~sign.; ?e LABELS; aflj').split('LABELS\n', 1)
        hits = {int(line.split()[0], 16) for line in flags.splitlines() if 'sign.' in line}
        labels = {f['addr'] for f in json.loads(functions) if f['name'] == 'scale_reading'}
        return hits, labels

    assert measure(analyze) == (set(), set())
    hits, labels = measure(analyze + disabled + single_bb + graph_only + load + 'z/f; ')
    assert hits == {exact, control}, (hits, labels)
    # A session analyzing only the lookalike can actually rename it incorrectly.
    assert measure(f'af @ {control:#x}; ' + disabled + single_bb + graph_only + load + 'z/f; ') == ({control}, {control})
    assert measure(analyze + disabled + single_bb + bytes_only + load + 'z/f; ') == (set(), set())
    assert measure(analyze + disabled + single_bb + bytes_only + bounded + load + 'z/; ') == ({exact}, {exact})
    print(f'One signature: z~? counts {counts[0]} display lines, zk~? counts one record')
    print('Graph-only: one true hit and one false hit. Bounded bytes-only: one true label, no false hit.')

    # Use the DWARF-backed pack so a switch from inferred to sourced metadata
    # is observable. Search still mutates variables with zign.types=false.
    scoped = analyze + f's {exact:#x}; ' + disabled + single_bb + bytes_only + bounded
    sourced_load = f"zo {packs['oracle']}; "
    snapshot = 'afs; afvj'
    initial = r2('fixture', scoped + snapshot)
    for search in ('z/', 'z/*'):
        changed = r2('fixture', scoped + sourced_load + search + '; ?e STATE; ' + snapshot)
        prototype, variables = changed.split('STATE\n', 1)[1].splitlines()
        assert json.loads(variables)['reg'][0]['type'] == 'unsigned int', changed
        # On this build, neither search imported the correct return declaration.
        assert prototype.startswith('void '), changed
    reviewed = r2('fixture', scoped + sourced_load + 'zb 1; ?e REVIEW; ' + snapshot)
    assert 'scale_reading' in reviewed.split('REVIEW\n', 1)[0]
    assert reviewed.split('REVIEW\n', 1)[1] == initial

    applied = r2('fixture', scoped + sourced_load + 'zb 1; afn scale_reading; '
                 'afs unsigned int scale_reading(unsigned int x); afvt arg1 unsigned int; '
                 'afvn x arg1; ?e VERIFIED; ' + snapshot)
    prototype, variables = applied.split('VERIFIED\n', 1)[1].splitlines()
    assert prototype == 'unsigned int scale_reading (unsigned int x);', applied
    arg = json.loads(variables)['reg'][0]
    assert (arg['name'], arg['type'], arg['ref']) == ('x', 'unsigned int', 'rdi'), applied
    print('zb preserved the analysis; explicit naming and source types restored the C prototype.')
PY
```

`z/f` searches analyzed functions using metric matches; it did not apply a
byte-only signature on this build. A bounded `z/` with only bytes enabled
recovered the correct name and rejected the control. The lowered `mincc` and
`minsz` in this example are for an intentionally tiny fixture, not suggested
production defaults. Even byte matches are candidates: masks, identical
short routines, and compiler differences can make identity ambiguous. The
reference and target here are the same build; cross-build accuracy and Rust
packs were not tested.

## Keep prototypes separate from matches

On 6.2.7, `zaf` records the current prototype (`types` in `zj`) and recovered
variables (`vars`). The two packs above have identical bytes and masks, but
without DWARF the pack stored `void (int64_t)` instead of the source's
`unsigned int (unsigned int)`. `zign.types=false` controls matching, not what
`zaf` saves or what matching applies. Both `z/` and `z/*` changed register
variable metadata with this setting off. `z/*` printed a rename command without
executing it, but was not a read-only preview. The DWARF-backed pack corrected
the variable type but still left `afs` showing a `void` return on this build.

For name and prototype review, load a scoped pack and use `zb` on an already
analyzed function. Treat its result as a candidate, verify identity against
instructions and callers, then apply the reviewed name with `afn`. Apply a
prototype with `afs` **only** from source, matching debug information, or a
verified ABI declaration. Check `afvj` separately: `afs` alone need not correct
recovered local or register variable types. Use `afvt` or `afvn` only after
checking the actual register or stack slot. If the source prototype is unknown,
leave it unverified rather than importing it from a signature hit.
