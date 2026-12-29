#!/usr/bin/env python3
"""Check corpus declarations against glibc and opt-in OpenWrt musl headers."""

import argparse
import json
from pathlib import Path
import re
import subprocess

BASE = Path('types/libc')
COMMON = ('open openat fcntl read write bind accept connect send recv sendto recvfrom setsockopt getsockopt '
          'munmap mprotect printf sprintf snprintf scanf sscanf dprintf').split()
LP64 = 'mmap lseek ioctl pread pwrite'.split()
includes = ''.join(f'#include <{h}>\n' for h in ('fcntl.h','unistd.h','stdio.h','stdint.h','sys/socket.h','sys/mman.h','sys/ioctl.h'))
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--musl-headers', type=Path, nargs=2, metavar=('MIPS_O32_INCLUDE','AARCH64_INCLUDE'))
args = parser.parse_args()


def decls(file, names):
    text = file.read_text()
    return '\n'.join(re.search(rf'^[^\n;]+\b{name}\([^\n;]+\);$',text,re.M)[0] for name in names)


def compile_header(body, cc=('cc','-m64')):
    return subprocess.run([*cc,'-std=c11','-D_POSIX_C_SOURCE=200809L','-Werror','-fno-builtin',
                           '-x','c','-fsyntax-only','-'], input=includes+body, text=True,
                          capture_output=True, timeout=15)


common = decls(BASE/'functions.h',COMMON)
tail = decls(BASE/'glibc-lp64-io.h',LP64)
result = compile_header('\n'.join((common,tail)))
assert not result.returncode, result.stderr
fcntl = (BASE/'fcntl.h').read_text()
assert not re.search(r'^\s*(struct|typedef|int|long)\b',fcntl,re.M)
assert 'SEEK_END = 2' in fcntl and 'S_IFREG = 32768' in fcntl
assert 'MAP_ANONYMOUS' not in fcntl and 'O_DIRECTORY' not in fcntl
constants = subprocess.run(['r2','-NN','-nq','-c',f'to {BASE}/fcntl.h;te linux_seek 2;te linux_mode 32768','-'],
                           text=True,capture_output=True,check=True,timeout=15)
assert not constants.stderr and constants.stdout.splitlines()==['SEEK_END','S_IFREG']

for original, bad, name in (
    ('int open(const char *pathname, int flags, ...);','int open(const char *pathname, int flags);','open'),
    ('off_t offset','int offset','mmap'),
    ('unsigned long request','int request','ioctl'),
    ('unsigned int *addrlen','unsigned long *addrlen','accept'),
):
    declarations = common if original in common else tail
    assert original in declarations
    result = compile_header(declarations.replace(original,bad))
    assert result.returncode and name in result.stderr, result.stderr


def views(bits, files, names, arch='x86'):
    cmds = [f'to {file}' for file in files] + [f'tfj {name}' for name in names]
    a = subprocess.run(['r2','-NN','-nq','-e','scr.color=0','-e',f'asm.arch={arch}','-e',f'asm.bits={bits}',
                        '-c','; '.join(cmds),'-'], text=True,capture_output=True,check=True,timeout=15)
    assert not a.stderr, a.stderr
    return {r['name']:r for r in map(json.loads,a.stdout.splitlines())}


for bits in (64,32):
    scanned = 'open openat fcntl read send recv accept snprintf'.split()
    records = views(bits,[BASE/'functions.h',BASE/'fcntl.h'],scanned)
    assert set(records) == set(scanned)
    for name in ('open','openat','fcntl','snprintf'):
        assert records[name]['args'][-1]['type'] == '...'
    for name in ('read','send','recv'):
        r = records[name]
        assert r['ret'] == 'ssize_t' and r['args'][2]['type'] == 'size_t' and r['args'][2]['size'] == bits//8
    assert records['accept']['args'][2]['type'] == 'unsigned int *'
    assert records['snprintf']['args'][1]['size'] == bits//8
lp64 = views(64,[BASE/'glibc-lp64-io.h'],LP64)
assert lp64['mmap']['args'][-1]['type'] == 'off_t' and lp64['mmap']['args'][-1]['size'] == 8
assert lp64['ioctl']['args'][1]['type'] == 'unsigned long' and lp64['ioctl']['args'][-1]['type'] == '...'
print('27 POSIX declarations match LP64 glibc headers; four wrong declarations rejected; r2 verified shared width/varargs on x86-64 and x86-32')

if args.musl_headers:
    path = Path('types/musl/posix-io.h')
    musl = decls(path, LP64)
    common = decls(BASE/'functions.h', COMMON)
    for include, (triple, arch, ptr) in zip(args.musl_headers, (
            ('mips-linux-musl','mips',4), ('aarch64-linux-musl','arm',8)), strict=True):
        cc = ('clang',f'--target={triple}','-nostdlibinc','-isystem',str(include.resolve(strict=True)))
        claims = (f'_Static_assert(sizeof(void *) == {ptr} && sizeof(long) == {ptr}, "wrong ABI");\n'
                  '_Static_assert(sizeof(off_t) == 8 && (off_t)-1 < 0, "off_t");\n'
                  f'_Static_assert(sizeof(size_t) == {ptr} && sizeof(ssize_t) == {ptr}, "size types");\n'
                  '_Static_assert(sizeof(socklen_t) == 4, "socklen_t");\n')
        result = compile_header(common+'\n'+musl+'\n'+claims, cc)
        assert not result.returncode, result.stderr
        for old, wrong, name in (('int request','unsigned long request','ioctl'),
                                 ('int64_t offset','int offset','mmap')):
            assert old in musl
            result = compile_header(musl.replace(old,wrong),cc)
            assert result.returncode and name in result.stderr, result.stderr
        records = views(ptr*8,[BASE/'functions.h',path],['mmap','ioctl'],arch)
        assert [a['size'] for a in (records['mmap']['args'][1],records['mmap']['args'][5])] == [ptr,8]
        assert records['ioctl']['args'][1]['size'] == 4 and records['ioctl']['args'][-1]['type'] == '...'
        print(f'{triple}: 27 declarations accepted, both controls rejected, r2 size_t={ptr}, mmap offset=8, ioctl request=4')
