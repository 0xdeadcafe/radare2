#!/usr/bin/env python3
"""Static relocation destinations and export aliases on pinned glibc and OpenWrt musl."""

from collections import Counter
from hashlib import sha256
import json
import lzma
from pathlib import Path
import re
import subprocess


def run(*args, data=None):
    return subprocess.run(args, input=data, check=True, capture_output=True, timeout=20).stdout


def blob(path, digest, cap):
    assert path.stat().st_size <= cap
    data = path.read_bytes()
    assert sha256(data).hexdigest() == digest
    return data


def relocs(text, gnu=False):
    out = Counter()
    relr = False
    for line in text.decode().splitlines():
        if 'relocation section' in line or 'Relocation section' in line:
            relr = 'RELR' in line or '.relr.' in line
        m = re.match(r'^([0-9a-f]{16})\s+([0-9a-f]{16})\s+R_\S+',line)
        if m:
            va, info = (int(x,16) for x in m.groups())
            out[va,info & 0xffffffff,relr] += 1
        elif gnu and relr:
            m = re.match(r'^(?:[0-9a-f]+:\s+[0-9a-f]{16}\s+|\s+)([0-9a-f]{16})(?:\s|$)',line)
            if m:
                out[int(m[1],16),8,True] += 1
    return out


def loads(path):
    gnu = []
    for row in map(str.split,run('readelf','-lW',path).decode().splitlines()):
        if row and row[0] == 'LOAD':
            gnu.append(tuple(int(row[i],16) for i in (1,2,4,5)))
    llvm = json.loads(run('llvm-readobj','--elf-output-style=JSON','--program-headers',path))[0]
    check = [tuple(m['ProgramHeader'][k] for k in ('Offset','VirtualAddress','FileSize','MemSize'))
             for m in llvm['ProgramHeaders'] if m['ProgramHeader']['Type']['Name'] == 'PT_LOAD']
    assert gnu == check
    return gnu


def map_word(segments, va):
    backing = [offset + va-base for offset,base,n,_ in segments if 0 <= va-base <= n-8]
    if len(backing) == 1:
        return backing[0]
    assert not backing and any(0 <= va-base <= mem-8 for _,base,_,mem in segments)
    return None


def r2(path, view):
    return json.loads(run('r2','-NN','-q','-e','scr.color=0','-e','bin.relocs.apply=false','-c',view,path))


def symbols(text,names):
    out = set()
    for row in map(str.split,text.decode().splitlines()):
        if len(row) >= 8 and row[3] in ('FUNC','IFUNC') and row[6] != 'UND' and row[7].split('@')[0] in names:
            out.add((row[7],int(row[1],16),int(row[2]),row[3],row[4]))
    return out


def check(path, symbol_oracle, names):
    g_text = run('readelf','-rWD',path)
    l_text = run('llvm-readelf','--dyn-relocations',path)
    gnu = relocs(g_text, gnu=True)
    llvm = relocs(l_text)
    assert gnu and gnu == llvm, (list((gnu-llvm).items())[:3],list((llvm-gnu).items())[:3])
    native = r2(path,'irj')
    expected = Counter()
    for (va,kind,_),n in gnu.items():
        expected[va,kind] += n
    got = Counter((r['vaddr'],r['ntype']) for r in native)
    assert got == expected, (list((expected-got).items())[:3],list((got-expected).items())[:3])
    segments = loads(path)
    file_mismatches = []
    unbacked = []
    ifunc = []
    for r in native:
        va = r['vaddr']
        pos = map_word(segments,va)
        if pos is None:
            unbacked.append(dict(va=hex(va),r2_paddr=hex(r['paddr'])))
        elif r['paddr'] != pos:
            file_mismatches.append(dict(va=hex(va),r2_paddr=hex(r['paddr']),expected=hex(pos)))
        if r['is_ifunc']:
            assert r['ntype'] == 37 and any(0 <= r['addend']-base < size for _,base,size,_ in segments)
            ifunc.append(r)
    if path.name == 'glibc.so':
        def resolvers(text):
            return {(int(va,16),int(addend,16)) for va,addend in re.findall(
                rb'^([0-9a-f]+)\s+[0-9a-f]+\s+R_X86_64_IRELATIVE\s+([0-9a-f]+)\s*$',text,re.M)}
        assert {(r['vaddr'],r['addend']) for r in ifunc} == resolvers(g_text) == resolvers(l_text)
        text_seg = [row for row in map(str.split,run('readelf','-lW',path).decode().splitlines())
                    if row and row[0] == 'LOAD' and 'E' in row[6:-1]]
        assert all(any(0 <= r['addend']-int(row[2],16) < int(row[4],16) for row in text_seg) for r in ifunc)
    assert not file_mismatches and not unbacked, (file_mismatches,unbacked)
    # This is a file-backed word in these fixtures: using a displaced LOAD must not agree.
    backed = next(r for r in native if map_word(segments,r['vaddr']) is not None)
    assert map_word([(p+1,v,f,m) for p,v,f,m in segments],backed['vaddr']) != map_word(segments,backed['vaddr'])
    syms = symbols(run('readelf','-sWD',path),names)
    llvm_syms = symbols(run('llvm-readelf','--dyn-syms','-W',symbol_oracle),names)
    assert syms and syms == llvm_syms,(syms,llvm_syms)
    native_syms = {(r['name'],r['vaddr'],r['size'],r['type'],r['bind']) for r in r2(path,'isj') if r['name'] in names}
    normalized = {(name.split('@')[0],va,size,('LOOS' if kind=='IFUNC' else kind),bind)
                  for name,va,size,kind,bind in syms}
    assert normalized <= native_syms, normalized-native_syms
    exports = {(r['name'],r['vaddr']) for r in r2(path,'iEj')}
    return dict(relocations=len(native),relr=sum(n for (*_,packed),n in gnu.items() if packed),
                file_backed=len(native)-len(unbacked),file_offset_mismatch=file_mismatches,
                non_file_backed=unbacked,irelative=len(ifunc),symbols=sorted(syms),
                missing_from_isj=sorted(normalized-native_syms),
                absent_from_iej=sorted((name,hex(va)) for name,va,*_ in normalized if (name,va) not in exports))


glibc = Path('/glibc.so')
blob(glibc,'5884f2c5fdfcfca450fe536c1fba8c36d89d84fb0f851522078343b402bbccd9',8<<20)
fit = blob(Path('/recovery.itb'),'eca557afdeb3fce102d743191617f5d4bbaec817ba9cf9a0c7b4d2e63f5ad946',12<<20)
dec = lzma.LZMADecompressor(format=lzma.FORMAT_XZ,memlimit=128<<20)
archive = dec.decompress(fit[4136636:4136636+5182304],max_length=64<<20)
assert dec.eof and not dec.unused_data
arm = Path('/tmp/musl.so')
arm.write_bytes(run('bsdtar','-xOf','-','lib/libc.so',data=archive))
blob(arm,'0b969c17c907ade793c1c78027ebbde89147f11ca1b72c237cbc11280d1f2ecb',2<<20)
sdk = Path('/sdk-libc.so')
blob(sdk,'b0721dc35cb7b507f1b86d7bd9e96d63d54d6e45ccf481cb3c2e1e84a5561621',8<<20)
print(json.dumps(dict(glibc=check(glibc,glibc,{'memcpy','memmove','strlen','calloc','__libc_calloc','write','__write'}),
                      musl=check(arm,sdk,{'memcpy','memmove','strlen','calloc','write'})),indent=2))
