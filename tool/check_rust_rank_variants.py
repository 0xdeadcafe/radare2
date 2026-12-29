#!/usr/bin/env python3
"""Compare Rust alignment, stored masks, and byte ranking on controlled ELF builds."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from check_rust_precision import C_SOURCE, PACK, ROOT, RUSTC_COMMIT, RUST_SOURCE, oracle, r2, run
from test_artifact_provenance import load_segments

MODES = ('e zign.graph=false; e zign.refs=false; e zign.offset=false; e zign.types=false; '
         'e zign.hash=false; e zign.bytes=true; e zign.minsz=8; ')
RANK = re.compile(r'^\s*(\d+\.\d+)\s+B\s+(\S+)\s*$', re.M)


def unaliased(work, path):
    rows = oracle(work, path)
    counts = Counter(addr for addr, _, _ in rows)
    return {name: (addr, size) for addr, size, name in rows if counts[addr] == 1}


def file_span(segments, data, va, length):
    offsets = [m['paddr'] + va-m['vaddr'] for m in segments
               if 'x' in m['perm'] and 0 <= va-m['vaddr'] <= m['size']-length]
    if len(offsets) != 1 or not 0 <= offsets[0] <= len(data)-length:
        raise ValueError(f'no unique file-backed executable span: {va:#x}+{length}')
    offset, = offsets
    return offset, data[offset:offset+length]


def ranking(expected, pairs):
    exact = {name for score, name in pairs if score == '1.00000'}
    return ('ambiguous' if len(exact) > 1 else 'missed' if not exact else
            'correct' if exact == {expected} else 'wrong_unique')


def examine(work, binary, chosen, symbols, entries):
    path = work / (binary + '.strip')
    run('strip', '--strip-all', '-o', str(path), binary, cwd=work)
    segments = load_segments(path)
    data = path.read_bytes()
    queries = '; '.join(f'af @ {symbols[name][0]:#x}; ?e SITE; afij @ {symbols[name][0]:#x}; '
                        f'zb 3 @ {symbols[name][0]:#x}' for _, name in chosen)
    blocks = r2(work, path, 'zo rust-fixture.zsig; ' + MODES + queries).split('SITE\n')[1:]
    details = []
    for (component, name), block in zip(chosen, blocks, strict=True):
        start, size = symbols[name]
        stored = bytes.fromhex(entries[name]['bytes'])
        mask = bytes.fromhex(entries[name]['mask'])
        file_offset, observed = file_span(segments, data, start, len(stored))
        diffs = sum(bool((old ^ new) & m) for old, new, m in zip(stored, observed, mask, strict=True))
        fn, _, scores = block.partition('\n')
        functions = json.loads(fn)
        inferred = functions[0] if functions else {}
        ranked = RANK.findall(scores)
        inferred_va = inferred.get('addr', inferred.get('offset'))
        site = dict(component=component, symbol=name, image_va=hex(start), file_offset=hex(file_offset),
                    oracle_size=size, inferred_va=hex(inferred_va) if inferred_va is not None else None,
                    inferred_start_matches_oracle=inferred_va == start,
                    inferred_size=inferred.get('size'), pattern_size=len(stored),
                    pattern_inside_symbol=len(stored) <= size, masked_differing_bytes=diffs,
                    top_score=ranked[0][0] if ranked else None, top_name=ranked[0][1] if ranked else None,
                    result=ranking(name, ranked))
        if inferred_va != start:
            fresh = r2(work, path, 'zo rust-fixture.zsig; ' + MODES +
                       f'af @ {start:#x}; afij @ {start:#x}; zb 3 @ {start:#x}')
            fn, _, scores = fresh.partition('\n')
            fresh_fn = next(iter(json.loads(fn)), {})
            fresh_va = fresh_fn.get('addr', fresh_fn.get('offset'))
            site['isolated'] = dict(inferred_va=hex(fresh_va) if fresh_va is not None else None,
                                    inferred_size=fresh_fn.get('size'), result=ranking(name, RANK.findall(scores)))
        details.append(site)
    return dict(sha256=sha256(data).hexdigest(), counts=dict(Counter(site['result'] for site in details)), sites=details)


def controls(work):
    run('gcc', '-O2', '-fno-pie', '-no-pie', '-x', 'c', '-', '-o', 'control', cwd=work, source=C_SOURCE)
    start, size = unaliased(work, 'control')['bench_reading']
    run('strip', '--strip-all', '-o', 'control.strip', 'control', cwd=work)
    path = work / 'control.strip'
    _, content = file_span(load_segments(path), path.read_bytes(), start, size)
    query = f'af @ {start:#x}; zb 3 @ {start:#x}'
    output = r2(work, path, 'zo rust-fixture.zsig; ' + MODES + query)
    negative = ranking('bench_reading', RANK.findall(output))
    # Deliberately put identical bytes under different names; no names are applied.
    wrong = r2(work, path, MODES + f'za not_bench_reading b {content.hex()}; ' + query)
    tie = r2(work, path, MODES + f'za bench_reading b {content.hex()}; '
             f'za not_bench_reading b {content.hex()}; ' + query)
    results = {'unrelated': negative, 'wrong_name': ranking('bench_reading', RANK.findall(wrong)),
               'ambiguous_names': ranking('bench_reading', RANK.findall(tie))}
    expected = {'unrelated': 'missed', 'wrong_name': 'wrong_unique', 'ambiguous_names': 'ambiguous'}
    if results != expected:
        raise ValueError(f'ranking controls disagree: {results}; expected {expected}')
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rustc', required=True, type=Path, help='Approved Rust 1.95.0 compiler')
    args = parser.parse_args()
    try:
        compiler = str(args.rustc.resolve(strict=True))
        version = run(compiler, '-Vv', cwd=ROOT)
        required = {f'commit-hash: {RUSTC_COMMIT}', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0'}
        if not required <= set(version.splitlines()):
            raise ValueError('expected matching x86-64 Linux rustc 1.95.0')
        with TemporaryDirectory(prefix='.rust-rank-variants.', dir=ROOT) as tmp:
            work = Path(tmp)
            (work / 'rust-fixture.zsig').symlink_to(PACK)
            (work / 'fixture.rs').write_text(RUST_SOURCE)
            cases = {'relax-o2': ('opt-level=2', 'link-arg=-Wl,--relax'),
                     'no-relax-o2': ('opt-level=2', 'link-arg=-Wl,--no-relax'),
                     'relax-o0': ('opt-level=0', 'link-arg=-Wl,--relax')}
            symbols = {}
            for case, opts in cases.items():
                flags = [flag for opt in opts for flag in ('-C', opt)]
                run(compiler, '--edition=2021', '-C', 'symbol-mangling-version=v0', '-C', 'lto=off',
                    '-C', 'strip=none', '-C', 'linker=gcc', '-C', 'link-arg=-fuse-ld=bfd',
                    *flags, 'fixture.rs', '-o', case, cwd=work)
                symbols[case] = unaliased(work, case)
            entries = {e['name']:e for e in json.loads(r2(work, '-', 'zo rust-fixture.zsig; zj')) if e.get('bytes') and e.get('mask')}
            shared = sorted(set(entries).intersection(*(set(s) for s in symbols.values())))
            demangled = run('llvm-cxxfilt', cwd=work, source='\n'.join(shared)+'\n').splitlines()
            groups = defaultdict(list)
            for name, pretty in zip(shared, demangled, strict=True):
                component, sep, _ = pretty.partition('::')
                if sep and component in {'std', 'core', 'alloc', 'gimli', 'addr2line'}:
                    groups[component].append(name)
            chosen = [(component, name) for component, names in sorted(groups.items()) for name in names[:3]]
            if len(groups) < 3:
                raise ValueError(f'insufficient shared std component coverage: {sorted(groups)}')
            report = dict(compiler=version.strip(), radare2=run('r2','-v',cwd=work).splitlines()[0],
                          pack_sha256=sha256(PACK.read_bytes()).hexdigest(), address_kind='image-va',
                          shared_unaliased=len(shared), controls=controls(work),
                          variants={case: examine(work, case, chosen, symbols[case], entries) for case in cases})
        print(json.dumps(report, indent=2))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'{exc}\n')


if __name__ == '__main__':
    main()
