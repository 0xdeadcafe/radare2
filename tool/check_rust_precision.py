#!/usr/bin/env python3
"""Measure Rust pack candidates on stripped fixtures; never apply or execute them."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from zsig_integrity import reload_pack

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / 'zigns/rust/amd64/rustc-1.95.0.zsig'
RUSTC_COMMIT = '59807616e1fa2540724bfbac14d7976d7e4a3860'
RUST_SOURCE = '''
use std::{env, hint::black_box, io::Cursor, io::Read};
fn main() {
    let value = env::var("CORPUS_RUST_BENCH").unwrap_or_else(|_| String::from("fixture"));
    let mut out = Vec::new();
    Cursor::new(value.as_bytes()).read_to_end(&mut out).unwrap();
    black_box(out);
}
'''
C_SOURCE = '''
__attribute__((noipa)) unsigned bench_reading(unsigned x) { return (x * 5 + 1234) ^ (x >> 5); }
__attribute__((noipa)) unsigned bench_window(unsigned x) { return (x << 7) + ((x & 1234) * 3); }
int main(int argc, char **argv) { return bench_reading(argc) == bench_window(argc); }
'''


def run(*args, cwd, source=None):
    result = subprocess.run(args, cwd=cwd, input=source, text=True, capture_output=True, timeout=60)
    if result.returncode or 'ERROR:' in result.stderr:
        raise ValueError(f'{args[0]} failed: {result.stderr.strip()}')
    return result.stdout


def r2(work, binary, commands):
    return run('r2', '-NN', '-e', 'scr.color=0', '-qc', commands, binary, cwd=work)


def oracle(work, binary):
    return [(int(row[0], 16), int(row[1], 16), row[3])
            for row in map(str.split, run('nm', '-S', '--defined-only', binary, cwd=work).splitlines())
            if len(row) == 4 and row[2].lower() == 't' and int(row[1], 16) >= 8]


def measure(work, binary, rows, *, compatible):
    run('strip', '--strip-all', '-o', binary + '.strip', binary, cwd=work)
    modes = ('e zign.graph=false; e zign.bytes=true; e zign.refs=false; '
             'e zign.offset=false; e zign.types=false; e zign.hash=false; e zign.minsz=8; ')
    queries = '; '.join(f'af @ {a:#x}; ?e SITE; zb 3 @ {a:#x}' for a, _, _ in rows)
    output = r2(work, binary + '.strip', modes + 'zo rust-fixture.zsig; ' + queries)
    blocks = output.split('SITE\n')[1:]
    if len(blocks) != len(rows):
        raise ValueError('ranking output lost a fixture boundary')
    report = dict(correct=0, false=0, missed=0, ambiguous=0, no_exact_score=0)
    for (_, _, expected), block in zip(rows, blocks):
        exact = set(re.findall(r'^\s*1\.00000\s+B\s+(\S+)\s*$', block, re.M))
        if len(exact) > 1:
            report['ambiguous'] += 1
        elif not exact:
            report['no_exact_score'] += 1
            report['missed'] += int(compatible)
        elif compatible and exact == {expected}:
            report['correct'] += 1
        else:
            report['false'] += 1
    return dict(sites=len(rows), sha256=hashlib.sha256((work / (binary + '.strip')).read_bytes()).hexdigest(), **report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rustc', type=Path, help='Explicit path to an approved Rust 1.95.0 compiler')
    args = parser.parse_args()
    try:
        info = reload_pack(PACK)
        if (info['actual'], info['expected'], info['stderr'], info['exit_code']) != (3188, 3188, '', 0):
            raise ValueError(f'Rust pack reload: {info}')
        result = {'r2': run('r2', '-v', cwd=ROOT).splitlines()[0], 'pack': info}
        with TemporaryDirectory(prefix='.rust-precision.', dir=ROOT) as tmp:
            work = Path(tmp)
            (work / 'rust-fixture.zsig').symlink_to(PACK)
            run('gcc', '-O2', '-fno-pie', '-no-pie', '-x', 'c', '-', '-o', 'control', cwd=work, source=C_SOURCE)
            control = [r for r in oracle(work, 'control') if r[2].startswith('bench_')]
            if len(control) != 2:
                raise ValueError('expected two bounded C control functions')
            result['incompatible_c_control'] = measure(work, 'control', control, compatible=False)
            if args.rustc is None:
                result['matching_rust'] = {'status': 'skip', 'reason': 'supply the matching local compiler with --rustc PATH'}
            else:
                compiler = str(args.rustc.resolve())
                verbose = run(compiler, '-Vv', cwd=work)
                required = {'release: 1.95.0', 'host: x86_64-unknown-linux-gnu', f'commit-hash: {RUSTC_COMMIT}'}
                if not required <= set(verbose.splitlines()):
                    raise ValueError('compiler release, commit, or host does not match the Rust pack')
                (work / 'fixture.rs').write_text(RUST_SOURCE, encoding='utf-8')
                run(compiler, '--edition=2021', '-C', 'opt-level=2', '-C', 'symbol-mangling-version=v0',
                    '-C', 'lto=off', '-C', 'strip=none', 'fixture.rs', '-o', 'rust-reference', cwd=work)
                covered = {z['name'] for z in json.loads(r2(work, '-', 'zo rust-fixture.zsig; zj'))}
                reference = oracle(work, 'rust-reference')
                rows = [r for r in reference if r[2] in covered]
                if not rows:
                    raise ValueError('no oracle symbol intersects the Rust pack; matching-build coverage unverified')
                # Skip aliased addresses: strength of a byte candidate cannot break a symbol tie.
                addresses = [r[0] for r in reference]
                sample = [r for r in sorted(rows) if addresses.count(r[0]) == 1][:12]
                if not sample:
                    raise ValueError('matching symbols are all aliased')
                result['matching_rust'] = {'status': 'measured', 'compiler': verbose.strip(),
                                           'eligible_symbols': len(rows),
                                           **measure(work, 'rust-reference', sample, compatible=True)}
        print(json.dumps(result, indent=2))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'{exc}\n')


if __name__ == '__main__':
    main()
