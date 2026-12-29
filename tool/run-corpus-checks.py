#!/usr/bin/env python3
"""Run the standalone corpus baseline. No firmware is executed or downloaded."""

import argparse
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]

# Only these explicitly marked shell blocks in these repository docs are executable.
CORE = (
    ('firmware', 'firmware-smoke-test.md', ('r2',)),
    ('profile-keys-thumb', 'profile-smoke-test.md', ('r2',)),
)
OPTIONAL = (
    ('firmware-cpio', 'cpio-initramfs-check.md', ('r2', 'cpio')),
    ('firmware-tar-recognition', 'firmware-recognition-check.md', ('r2', 'tar')),
    ('firmware-ubi-layout', 'ubi-volume-validation.md', ('r2',)),
    ('firmware-initramfs-transitions', 'initramfs-transitions-check.md', ('r2', 'cpio', 'gzip')),
    ('firmware-fit-external', 'fit-external-data-check.md', ('r2', 'mkimage', 'dumpimage', 'dtc', 'fdtget')),
    ('profiles-x86', 'profile-smoke-test.md', ('r2', 'cc')),
    ('profile-android', 'profile-smoke-test.md', ('r2', 'clang')),
    ('profiles-mips-pe', 'mips-pe-profile-check.md',
     ('r2', 'clang', 'ld', 'llvm-dlltool', 'llvm-readelf', 'llvm-readobj', 'llvm-objdump')),
    ('debian-reload', 'debian-zsig-repair.md', ('r2',)),
    ('elf-prototypes', 'stripped-elf-smoke-test.md', ('r2', 'cc', 'nm', 'strip', 'objdump', 'pkg-config')),
    ('elf-precision', 'stripped-elf-zignature-precision.md', ('r2', 'gcc', 'nm', 'strip', 'objcopy')),
    ('zlib-abi', 'zlib-abi-smoke-test.md', ('r2', 'cc', 'objcopy', 'pkg-config')),
    ('zlib-ng-abi', 'zlib-ng-abi-check.md', ('r2', 'cc', 'objcopy', 'pkg-config')),
    ('libc-iovec-abi', 'libc-iovec-abi.md', ('r2', 'cc', 'objcopy')),
    ('libc-function-abi', 'libc-function-abi-check.md', ('r2', 'cc')),
)
DEBIAN = ('i386/libprotobuf.sdb', 'armhf/libprotobuf.sdb', 'arm64/libprotobuf.sdb', 'arm64/libcrypto-static.sdb')
X86_LINUX = {'profiles-x86', 'profiles-mips-pe', 'elf-prototypes', 'elf-precision', 'zlib-abi', 'zlib-ng-abi', 'libc-iovec-abi',
             'elf-provenance', 'elf-crossbuild', 'rust-pack-control', 'libc-function-abi', 'posix-prototypes'}


def execute(name, command):
    try:
        run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=120)
        return {'name': name, 'status': 'pass' if run.returncode == 0 else 'fail',
                'exit_code': run.returncode, 'stdout': run.stdout, 'stderr': run.stderr}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'name': name, 'status': 'fail', 'reason': str(exc)}


def document_check(name, doc):
    try:
        text = (ROOT / 'docs' / doc).read_text(encoding='utf-8')
        marker = f'<!-- corpus-check: {name} -->'
        blocks = re.findall(rf'^{re.escape(marker)}\n```sh\n(.*?)^```$', text, re.M | re.S)
        if len(blocks) != 1 or not blocks[0].strip():
            raise ValueError(f'{doc}: expected one non-empty {marker} shell block')
    except (OSError, ValueError) as exc:
        return {'name': name, 'status': 'fail', 'reason': str(exc)}
    return execute(name, ['bash', '-eu', '-o', 'pipefail', '-c', blocks[0]])


def skip_reason(name, tools, core_only):
    if core_only:
        return 'optional check disabled by --core-only'
    if name in X86_LINUX and (platform.system(), platform.machine()) != ('Linux', 'x86_64'):
        return 'fixture requires a Linux x86-64 host'
    missing = [tool for tool in tools if not shutil.which(tool)]
    if missing:
        return 'missing ' + ', '.join(missing)
    if name in ('elf-prototypes', 'zlib-abi'):
        if subprocess.run(['pkg-config', '--exists', 'zlib'], timeout=10).returncode:
            return 'pkg-config cannot find zlib development files'
    if name == 'zlib-ng-abi' and subprocess.run(['pkg-config', '--exists', 'zlib', 'zlib-ng'], timeout=10).returncode:
        return 'pkg-config cannot find both zlib and zlib-ng development files'
    if name == 'rust-pack-control' and not (ROOT / 'zigns/rust/amd64/rustc-1.95.0.zsig').is_file():
        return 'optional Rust pack missing'
    if name == 'debian-reload':
        missing = [p for p in DEBIAN if not (ROOT / 'zigns' / 'debian' / p).is_file()]
        if missing:
            return 'optional pack(s) missing: ' + ', '.join(missing)
    return None


def version(tool, flag):
    if not shutil.which(tool):
        return None
    result = execute(tool, [tool, flag])
    lines = result.get('stdout', '').splitlines()
    return lines[0] if result['status'] == 'pass' and lines else 'version unavailable'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-only', action='store_true', help='Skip compiler and optional pack checks')
    parser.add_argument('--json', action='store_true', help='Report versions, check statuses, and diagnostics as JSON')
    args = parser.parse_args()
    versions = {tool: version(tool, '-v' if tool == 'r2' else '--version')
                for tool in ('r2', 'cc', 'gcc', 'clang')}
    results = [execute('static', [sys.executable, 'tool/validate-corpus.py', '--json']),
               execute('static-regression', [sys.executable, 'tool/test_validate_corpus.py']),
               execute('runner-negative-control', [sys.executable, 'tool/test_run_corpus_checks.py'])]
    for name, doc, tools in CORE:
        missing = [tool for tool in tools if not shutil.which(tool)]
        results.append({'name': name, 'status': 'fail', 'reason': 'missing required ' + ', '.join(missing)}
                       if missing else document_check(name, doc))
    if shutil.which('r2'):
        results.append(execute('pack-publication', [sys.executable, 'tool/test_zsig_integrity.py']))
    else:
        results.append({'name': 'pack-publication', 'status': 'fail', 'reason': 'missing required r2'})
    optional_scripts = {
        'elf-provenance': 'test_artifact_provenance.py',
        'elf-crossbuild': 'test_crossbuild_zsign.py',
        'rust-pack-control': 'check_rust_precision.py',
        'posix-prototypes': 'test_posix_prototypes.py',
    }
    for name, doc, tools in (*OPTIONAL, ('elf-provenance', None, ('r2', 'cc', 'nm', 'readelf', 'objcopy')),
                             ('elf-crossbuild', None, ('r2', 'gcc', 'ar', 'strip', 'nm', 'readelf')),
                             ('rust-pack-control', None, ('r2', 'gcc', 'nm', 'strip')),
                             ('posix-prototypes', None, ('r2', 'cc'))):
        try:
            reason = skip_reason(name, tools, args.core_only)
        except (OSError, subprocess.SubprocessError) as exc:
            results.append({'name': name, 'status': 'fail', 'reason': str(exc)})
            continue
        if reason:
            results.append({'name': name, 'status': 'skip', 'reason': reason})
        elif doc:
            results.append(document_check(name, doc))
        else:
            results.append(execute(name, [sys.executable, f'tool/{optional_scripts[name]}']))
    if args.json:
        print(json.dumps({'versions': versions, 'checks': results}, indent=2))
    else:
        for tool, value in versions.items():
            print(f'{tool}: {value or "not installed"}')
        for result in results:
            print(f"{result['status'].upper():4} {result['name']}: {result.get('reason', '')}".rstrip(': '))
            if result['status'] == 'fail':
                print((result.get('stdout', '') + result.get('stderr', '')).rstrip())
    return int(any(result['status'] == 'fail' for result in results))


if __name__ == '__main__':
    sys.exit(main())
