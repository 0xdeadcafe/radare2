"""Read-only CDB record counts and checked publication of native signature packs."""

import hashlib
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory


def disk_count(data):
    # SDB/CDB has a 1024-byte table followed by length-prefixed records.
    end = int.from_bytes(data[:4], 'little')
    if not 1024 < end <= len(data):
        raise ValueError('invalid or empty CDB record area')
    count, at = 0, 1024
    while at < end:
        if at + 4 > end:
            raise ValueError('truncated CDB length')
        lengths = int.from_bytes(data[at:at + 4], 'little')
        klen, vlen = lengths & 255, lengths >> 8
        key_start = at + 4
        value_start = key_start + klen
        at = value_start + vlen
        if (not klen or not vlen or at > end or data[value_start - 1] or data[at - 1]
                or not data.startswith(b'zign|', key_start, value_start)):
            raise ValueError('invalid CDB signature record')
        count += 1
    return count


def reload_pack(path):
    path = Path(path).absolute()
    if not re.fullmatch(r'[\w.+-]+\.(sdb|zsig)', path.name, flags=re.ASCII):
        raise ValueError('pack must have a command-safe .sdb or .zsig filename')
    data = path.read_bytes()
    report = {'sha256': hashlib.sha256(data).hexdigest(), 'expected': disk_count(data)}
    run = subprocess.run(['r2', '-NN', '-e', 'scr.color=0', '-qc', f'zo ./{path.name}; zk~?', '-'],
                         cwd=path.parent, check=False, capture_output=True, text=True, timeout=60)
    count = run.stdout.strip()
    report.update(actual=int(count) if count.isascii() and count.isdecimal() else None,
                  exit_code=run.returncode, stderr=run.stderr.strip())
    return report


def publish_pack(candidate, destination, expected_count=None):
    report = reload_pack(candidate)
    if (report['exit_code'] or report['stderr'] or report['actual'] != report['expected']
            or (expected_count is not None and report['actual'] != expected_count)):
        raise ValueError(f'pack reload failed: {report}')
    Path(candidate).replace(destination)
    return report['actual']


def merge_packs(sources, destination):
    destination = Path(destination).absolute()
    if not sources or destination.suffix not in ('.zsig', '.sdb'):
        raise ValueError('merge requires input packs and a .zsig or .sdb destination')
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as tmp:
        work = Path(tmp)
        candidate = work / ('candidate' + destination.suffix)
        if len(sources) == 1:
            shutil.copyfile(sources[0], candidate)
            return publish_pack(candidate, destination)

        commands = []
        for i, source in enumerate(sources):
            source = Path(source).resolve()
            disk_count(source.read_bytes())
            name = f'input-{i}.sdb'
            (work / name).symlink_to(source)
            commands.append(f'zo ./{name}')
        commands += ['zk~?', f'zos ./{candidate.name}']
        (work / 'merge.r2').write_text('\n'.join(commands) + '\n', encoding='utf-8')
        result = subprocess.run(['r2', '-NN', '-e', 'scr.color=0', '-qc', '. merge.r2', '-'],
                                cwd=work, check=False, text=True, capture_output=True, timeout=120)
        count = result.stdout.strip()
        if result.returncode or result.stderr.strip() or not count.isascii() or not count.isdecimal() or int(count) == 0:
            raise ValueError(f'pack merge failed: {result.stderr.strip() or count}')
        return publish_pack(candidate, destination, expected_count=int(count))
