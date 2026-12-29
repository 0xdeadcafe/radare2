#!/usr/bin/env python3
"""Audit zignature reloads; no target binaries are analyzed."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from zsig_integrity import reload_pack

ROOT = Path(__file__).resolve().parents[1] / 'zigns'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--all', action='store_true', help='Also check unpinned shared packs; skip local sessions')
    args = parser.parse_args()
    version = subprocess.check_output(['r2', '-v'], text=True).splitlines()[0]
    baseline = json.loads((ROOT / 'reload-baseline.json').read_text())
    packs = baseline['packs']
    inventory = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob('*')
                 if p.is_file() and p.suffix in ('.sdb', '.zsig')}
    sessions = {name for name in inventory if name.startswith('sessions/')}
    names = set(packs)
    if args.all:
        names |= inventory - sessions
    rows = {}
    for name in sorted(names):
        pinned = packs.get(name)
        path = ROOT / name
        if not path.is_file():
            rows[name] = {'status': 'missing', 'pinned': pinned}
            continue
        try:
            observed = reload_pack(path)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            try:
                sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                sha256 = None
            reason = ('timeout' if isinstance(exc, subprocess.TimeoutExpired) else
                      'pack_format' if isinstance(exc, ValueError) else 'io_error')
            rows[name] = {'status': 'fail', 'reason': reason, 'error': str(exc),
                          'sha256': sha256, 'pinned': pinned}
            continue
        same = pinned is None or all(observed[k] == pinned[k] for k in ('sha256', 'expected'))
        reasons = [name for name, failed in {
            'pin_drift': not same, 'exit_code': bool(observed['exit_code']),
            'record_count': observed['actual'] != observed['expected'],
            'diagnostics': bool(observed['stderr']),
        }.items() if failed]
        status = 'fail' if reasons else 'pass'
        if pinned and same and pinned.get('known_failure') == {k: observed[k] for k in ('actual', 'stderr', 'exit_code')}:
            status = 'known-fail'
        rows[name] = {'status': status, **observed, 'pinned': pinned, 'reasons': reasons}
    skips = {name: 'manual-review session pack' for name in sorted(sessions - names)}
    print(json.dumps({'radare2': version, 'pinned_version': baseline['radare2'], 'packs': rows,
                      'untested': sorted(inventory - names), 'skipped': skips}, indent=2))
    return int(any(r['status'] in ('fail', 'missing') for r in rows.values()))


if __name__ == '__main__':
    raise SystemExit(main())
