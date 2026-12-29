#!/usr/bin/env python3
"""Static checks for the pinned local Go executable and approved OpenWrt releases."""

import argparse
from collections import Counter
from hashlib import sha256
import json
import lzma
from pathlib import Path
import re
import struct
import subprocess

ROOT = Path('/home/corpus/.local/share/radare2')
BYTE_ONLY = '; '.join(f'e zign.{k}={v}' for k, v in dict(bytes='true', graph='false', refs='false',
                  offset='false', types='false', hash='false').items())
SCORE = re.compile(r'^\s*1\.00000\s+B\s+(\S+)\s*$', re.M)
POSIX = set('open openat fcntl read write lseek pread pwrite ioctl mmap munmap mprotect '
            'bind accept connect send recv sendto recvfrom setsockopt getsockopt '
            'printf sprintf snprintf scanf sscanf dprintf'.split())


def run(*args, data=None):
    p = subprocess.run(args, input=data, capture_output=True, check=True, timeout=35)
    return p.stdout


def pinned(path, size_cap, digest):
    assert Path(path).stat().st_size <= size_cap
    data = Path(path).read_bytes()
    assert sha256(data).hexdigest() == digest, path
    return data


def r2(path, cmd):
    return run('r2', '-NN', '-q', '-e', 'scr.color=0', '-e', f'dir.zigns={ROOT}/zigns', '-c', cmd, path).decode()


def cpio_member(data, member, digest):
    out = run('bsdtar', '-xOf', '-', member, data=data)
    assert len(out) < 2**20 and sha256(out).hexdigest() == digest
    p = Path('/tmp') / ('mips-busybox' if member == 'bin/busybox' else digest[:12] + '.so')
    p.write_bytes(out)
    return p


def unpack(data, mode):
    dec = lzma.LZMADecompressor(format=mode, memlimit=128 << 20)
    out = dec.decompress(data, max_length=64 << 20)
    assert dec.eof and not dec.unused_data and len(out) < 64 << 20
    return out


def exports(path, wanted=POSIX, symbol_types=('FUNC',)):
    rows = {}
    for line in run('readelf', '-sWD', path).decode().splitlines():
        p = line.split()
        if len(p) >= 8 and p[3] in symbol_types and p[6] != 'UND' and p[7].split('@')[0] in wanted:
            rows[p[7].split('@')[0]] = int(p[1], 16)
    return rows


def code_at(path, va):
    offsets = []
    for line in run('readelf','-lW',path).decode().splitlines():
        row = line.split()
        if row and row[0] == 'LOAD' and 'E' in row[6:-1]:
            offset, base, _, size = (int(x,16) for x in row[1:5])
            if 0 <= va-base <= size-16:
                offsets.append(offset+va-base)
    offset, = offsets
    with path.open('rb') as stream:
        stream.seek(offset)
        data = stream.read(16)
    assert len(data) == 16
    return data


def rank(path, profile, names, sites):
    counts = Counter()
    for name, va in sites.items():
        out = r2(path, f'. {ROOT}/profiles/{profile}; {BYTE_ONLY}; af @ {va:#x}; '
                       f'?e BEGIN; afij @ {va:#x}; zb 5 @ {va:#x}').split('BEGIN\n')[1]
        fn, _, scores = out.partition('\n')
        fns = json.loads(fn)
        if len(fns) != 1 or fns[0].get('addr', fns[0].get('offset')) != va:
            counts['invalid_start'] += 1
            continue
        matches = set(x.removeprefix('sym.') for x in SCORE.findall(scores))
        verdict = 'no_exact' if not matches else 'ambiguous' if len(matches) > 1 else (
            'correct' if name in names and matches == {name} else 'wrong_unique')
        counts[verdict] += 1
    return dict(counts)


def elf_info(path):
    return json.loads(r2(path, 'iIj'))


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--toolchain-libc', nargs=2, type=Path, metavar=('MIPS_LIBC','AARCH64_LIBC'))
parser.add_argument('--abi-headers', '--socket-headers', nargs=2, type=Path,
                    metavar=('MIPS_INCLUDE','AARCH64_INCLUDE'))
args = parser.parse_args()
runc = Path('/runc')
runc_bytes = pinned(runc, 32 << 20, 'cafd4ebcc13a2efc27004673e688f9caa8aabeed724244f0cb0a6be7b748eb0d')
rg = Path('/rg')
pinned(rg, 32 << 20, 'd5176268d4015a67063d00c3b4844c2daf9a775550565c05115945d514680822')
# Pinned Go .gopclntab (little-endian, Go 1.20+ layout); readelf supplies the section bounds.
sections = run('readelf', '-SW', runc).decode()
pc = re.search(r'\.gopclntab\s+PROGBITS\s+[0-9a-f]+\s+([0-9a-f]+)\s+([0-9a-f]+)', sections)
start, size = (int(x, 16) for x in pc.groups())
tab = runc_bytes[start:start+size]
assert tab[:8] == b'\xf1\xff\xff\xff\0\0\x01\x08'
nfunc, _, header_text, names_off, _, _, _, table = struct.unpack_from('<8Q', tab, 8)
text = int(re.search(r'\.text\s+PROGBITS\s+([0-9a-f]+)', sections)[1], 16)
assert header_text in (0, text)
assert 0 < nfunc < 100_000 and 72 <= names_off < table < len(tab)
assert table + nfunc*8 <= len(tab)
go_wanted = {'runtime.main', 'runtime.gopanic', 'runtime.newproc', 'bytes.Index', 'fmt.Sprintf', 'os.Getenv'}
build = int(re.search(r'\.go\.buildinfo\s+PROGBITS\s+[0-9a-f]+\s+([0-9a-f]+)', sections)[1], 16)
assert runc_bytes[build:build+32].startswith(b'\xff Go buildinf:')
assert runc_bytes[build+32:build+52] == b'\x13go1.27.4-X:nodwarf5'
go_sites = {}
for off, fun in struct.iter_unpack('<2I', tab[table:table+nfunc*8]):
    entry, name = struct.unpack_from('<2I', tab, table+fun)
    assert entry == off and names_off+name < table
    name = tab[names_off+name:tab.index(b'\0', names_off+name)].decode()
    if name in go_wanted:
        go_sites[name] = text+off
assert set(go_sites) == go_wanted, go_sites
assert elf_info(runc)['lang'] == 'go' and elf_info(rg).get('lang') != 'go'
symbols = json.loads(r2(runc, 'isj'))
r2_sites = {s['name']:s['vaddr'] for s in symbols if s['name'] in go_wanted}
assert r2_sites == go_sites, (r2_sites, go_sites)
profile = 'linux-go-amd64.r2'
out = r2(runc, f'. {ROOT}/profiles/{profile}; zk~?; e asm.bits; tss go_g')
assert list(map(int,out.splitlines()))[:2] == [3450,64]
go_out = rank(runc, profile, go_wanted, go_sites)
glibc = Path('/libc.so.6')
pinned(glibc, 8 << 20, '5884f2c5fdfcfca450fe536c1fba8c36d89d84fb0f851522078343b402bbccd9')
assert set(exports(glibc)) == POSIX
c_names = {'malloc','read'}
c_sites = exports(glibc, c_names)
assert set(c_sites) == c_names
c_out = rank(glibc, profile, set(), c_sites)

m = pinned('/mips.img', 8 << 20, '10c4ec58433df5402de95ec64463ec1fbf83840e427665525595df7fbadbbeda')
x = unpack(m[64:], lzma.FORMAT_ALONE)
archive = x[8722092:25472316]
assert archive.startswith(b'070701') and b'TRAILER!!!\0' in archive[-128:]
mips = cpio_member(archive, 'lib/libc.so', 'ef143152643796cebb1826de3a1ebaf70e0b8050d0b958a827077a8b6f8e813b')
busybox = cpio_member(archive, 'bin/busybox', '555d592a3406144cb32df095e364d4df61960fb329c9e67cdb8543156cfd1fcc')
interp = run('readelf','-lW',busybox).decode()
assert re.search(r'Requesting program interpreter: /lib/ld-musl-mips(?:-sf)?\.so\.1\]', interp), interp
a = pinned('/arm.itb', 12 << 20, 'eca557afdeb3fce102d743191617f5d4bbaec817ba9cf9a0c7b4d2e63f5ad946')
arm = cpio_member(unpack(a[4136636:4136636+5182304], lzma.FORMAT_XZ), 'lib/libc.so',
                  '0b969c17c907ade793c1c78027ebbde89147f11ca1b72c237cbc11280d1f2ecb')
for image, spec in ((mips, ('mips', 32, 'big')), (arm, ('arm', 64, 'little'))):
    observed = elf_info(image)
    assert tuple(observed[k] for k in ('arch','bits','endian')) == spec
    assert set(exports(image)) == POSIX, exports(image).keys()
    elf = run('readelf','-hW',image).decode()
    assert f'ELF{spec[1]}' in elf and f'{spec[2]} endian' in elf
    machine = re.search(r'^\s*Machine:\s+(.*)$', elf, re.M)[1]
    assert machine.startswith('MIPS' if spec[0] == 'mips' else 'AArch64'), machine
mips_abi = {}
if args.abi_headers:
    from check_mips_abi import check_mips
    mips_sdk = args.toolchain_libc[0] if args.toolchain_libc else None
    if mips_sdk:
        pinned(mips_sdk,16<<20,'85f2cc7619506766eb23608719f34a24d6e50361fd48b764d29823b5adf31f12')
    mips_abi = check_mips(ROOT,busybox,mips,mips_sdk,arm)
profile = 'openwrt-mips_24kc.r2'
settings = r2(mips, f'. {ROOT}/profiles/{profile}; e asm.arch; e asm.bits; e cfg.bigendian; zk~?').splitlines()
assert settings[:3] == ['mips','32','true'] and int(settings[3]) > 0
comparison = {}
if args.toolchain_libc:
    specs = ((mips, '85f2cc7619506766eb23608719f34a24d6e50361fd48b764d29823b5adf31f12', profile, 4),
             (arm, 'b0721dc35cb7b507f1b86d7bd9e96d63d54d6e45ccf481cb3c2e1e84a5561621', 'linux-musl-arm64.r2', 8))
    for sdk, (release, digest, script, ptr) in zip(args.toolchain_libc, specs, strict=True):
        pinned(sdk, 16 << 20, digest)
        field_exports = exports(release)
        assert exports(sdk) == field_exports
        assert all(code_at(sdk, addr) == code_at(release, addr) for addr in field_exports.values())
        mmap, ioctl = map(json.loads, r2(release, f'. {ROOT}/profiles/{script}; tfj mmap; tfj ioctl').splitlines())
        assert mmap['args'][1]['size'] == ptr and mmap['args'][5]['size'] == 8
        assert ioctl['args'][1]['type'] == 'int' and ioctl['args'][-1]['type'] == '...'
        comparison[script] = len(field_exports)
mips_exports = exports(mips)
mips_sites = {name: mips_exports[name] for name in ('open','read','mmap','accept','send','snprintf')}
sockets, stdio, files, threads, tls, readiness, resolver, transfer, descriptors = {}, {}, {}, {}, {}, {}, {}, {}, {}
if args.abi_headers:
    from check_file_abi import check_file_abi
    from check_socket_layouts import check_sockets
    from check_stdio_abi import check_stdio
    from check_thread_abi import check_threads
    from check_readiness_abi import check_readiness
    from check_resolver_abi import check_resolver
    from check_transfer_abi import check_linux_transfer
    from check_descriptor_abi import check_descriptors
    from check_tls_coordinates import inspect_tls, tls_fixture
    tls['fixture'] = tls_fixture(r2)
    mips_sdk, arm_sdk = args.toolchain_libc or (None,None)
    for image, profile_name, abi, includes, sdk in (
        (glibc, 'linux-glibc-x64.r2', 'glibc_lp64', None, None),
        (mips, 'openwrt-mips_24kc.r2', 'musl_o32', args.abi_headers[0], mips_sdk),
        (arm, 'linux-musl-arm64.r2', 'musl_arm64', args.abi_headers[1], arm_sdk),
    ):
        sockets[abi] = check_sockets(ROOT,image,profile_name,abi,includes,r2,exports)
        stdio[abi] = check_stdio(ROOT,image,profile_name,abi,includes,r2,exports)
        files[abi] = check_file_abi(ROOT,image,profile_name,abi,includes,r2,exports,code_at,sdk)
        threads[abi] = check_threads(ROOT,image,profile_name,abi,includes,r2,exports,code_at,sdk)
        tls[abi] = inspect_tls(image,r2)
        readiness[abi] = check_readiness(ROOT,image,profile_name,abi,includes,r2,exports,code_at,sdk)
        resolver[abi] = check_resolver(ROOT,image,profile_name,abi,includes,r2,exports,code_at,sdk)
        transfer[abi] = check_linux_transfer(ROOT,image,profile_name,abi,includes,r2,exports,code_at,sdk)
        descriptors[abi] = check_descriptors(ROOT,image,profile_name,abi,includes,r2,exports,code_at,sdk)
print(json.dumps(dict(socket_layouts=sockets, stdio=stdio, file_abi=files, thread_abi=threads, tls=tls, readiness=readiness,
                      mips_abi=mips_abi, resolver=resolver, transfer=transfer, descriptors=descriptors, go_sites=go_sites, go_candidates=go_out, non_go_rank_control=c_out,
                      glibc_exports=len(POSIX), rg_profile_control='rejected before load (not Go)',
                      mips_sites=mips_sites, mips_candidates=rank(mips, profile, POSIX, mips_sites),
                      mips_profile_settings=settings, aarch64_profile_control='rejected before load (ELF64 LE ARM)',
                      musl_exports_each=len(POSIX), toolchain_and_release_export_entries=comparison),indent=2))
