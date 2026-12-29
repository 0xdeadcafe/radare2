#!/usr/bin/env python3
"""Rank scoped byte candidates on an approved x86-64 zlib ELF and a C control."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / 'zigns/debian/amd64/zlib.zsig'
EXPORTS = {'compress2', 'deflateInit_', 'inflateInit_', 'deflateEnd', 'inflateEnd'}
CONTROL = '''
__attribute__((noinline)) unsigned rotate_marker(unsigned x) { return (x << 9) | (x >> 23); }
__attribute__((noinline)) unsigned scale_marker(unsigned x) { return x * 59 + 1023; }
int main(int argc, char **argv) { return rotate_marker(argc) == scale_marker(argc); }
'''


def run(*args, cwd, source=None):
    result = subprocess.run(args, cwd=cwd, input=source, text=True, capture_output=True, timeout=30)
    if result.returncode or 'ERROR:' in result.stderr:
        raise ValueError(f'{args[0]}: {result.stderr.strip()}')
    return result.stdout


def r2(work, binary, command):
    return run('r2', '-NN', '-e', 'scr.color=0', '-qc', command, binary, cwd=work)


def sites(work, binary, names, *, dynamic=False):
    opts = ['-D'] if dynamic else []
    rows = {}
    for line in run('nm', *opts, '-S', '--defined-only', binary, cwd=work).splitlines():
        fields = line.split()
        if len(fields) == 4 and fields[2].lower() == 't':
            name = fields[3].split('@')[0]
            if name in names:
                if name in rows:
                    raise ValueError(f'ambiguous symbol oracle: {name}')
                rows[name] = int(fields[0], 16)
    if set(rows) != names or len(set(rows.values())) != len(rows):
        raise ValueError(f'missing or aliased oracle sites: {rows}')
    return rows


def measure(work, binary, rows, pack, count, *, unrelated=False):
    setup = (f'zo {pack}; e zign.bytes=true; e zign.graph=false; e zign.refs=false; '
             'e zign.offset=false; e zign.types=false; e zign.hash=false; ')
    commands = '; '.join(f'af @ {addr:#x}; ?e SITE; zb {count} @ {addr:#x}' for addr in rows.values())
    blocks = r2(work, binary, setup + commands).split('SITE\n')[1:]
    if len(blocks) != len(rows):
        raise ValueError('missing ranking result boundary')
    report = dict(correct=0, wrong_unique=0, ambiguous=0, misses=0, no_exact_candidate=0)
    for (name, _), block in zip(rows.items(), blocks):
        exact = {n.removeprefix('sym.') for n in re.findall(r'^\s*1\.00000\s+B\s+(\S+)\s*$', block, re.M)}
        if len(exact) > 1:
            report['ambiguous'] += 1
        elif exact:
            report['correct' if not unrelated and exact == {name} else 'wrong_unique'] += 1
        else:
            report['no_exact_candidate'] += 1
            report['misses'] += int(not unrelated)
    return dict(sites=len(rows), **report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('library', type=Path, help='Approved local regular x86-64 zlib shared ELF (not executed)')
    args = parser.parse_args()
    try:
        library = args.library.resolve(strict=True)
        if not library.is_file():
            raise ValueError('expected a local regular file')
        with TemporaryDirectory(prefix='.zlib-precision.', dir=ROOT) as tmp:
            work = Path(tmp)
            info = json.loads(r2(work, library, 'iIj'))
            if tuple(info.get(k) for k in ('bintype', 'arch', 'bits', 'endian')) != ('elf', 'x86', 64, 'little'):
                raise ValueError('expected a little-endian x86-64 ELF')
            entries = sites(work, library, EXPORTS, dynamic=True)
            commands = '; '.join(f'af @ {addr:#x}; zaf sym.{name} {name}' for name, addr in entries.items())
            r2(work, library, commands + '; zos calibrated.sdb')
            calibration = measure(work, library, entries, 'calibrated.sdb', len(entries))
            if calibration['correct'] != len(entries):
                raise ValueError(f'same-artifact score calibration failed: {calibration}')
            (work / 'shipped.zsig').symlink_to(PACK)
            pack_count = len(json.loads(r2(work, library, 'zo shipped.zsig; zj')))
            if pack_count != 125:
                raise ValueError(f'expected 125 signatures, loaded {pack_count}')
            run('gcc', '-O2', '-no-pie', '-x', 'c', '-', '-o', 'control', source=CONTROL, cwd=work)
            control = sites(work, 'control', {'rotate_marker', 'scale_marker'})
            run('strip', '--strip-all', '-o', 'control.strip', 'control', cwd=work)
            print(json.dumps({
                'radare2': run('r2', '-v', cwd=work).splitlines()[0],
                'address_kind': 'image-va', 'sites': entries, 'library_sha256': sha256(library.read_bytes()).hexdigest(),
                'pack_sha256': sha256(PACK.read_bytes()).hexdigest(), 'pack_records': pack_count,
                'same_artifact_calibration': calibration,
                'shipped_on_library': measure(work, library, entries, 'shipped.zsig', pack_count),
                'shipped_on_unrelated': measure(work, 'control.strip', control, 'shipped.zsig', pack_count, unrelated=True),
                'unrelated_sha256': sha256((work / 'control.strip').read_bytes()).hexdigest(),
            }, indent=2))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'{exc}\n')


if __name__ == '__main__':
    main()
