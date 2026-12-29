#!/usr/bin/env python3
"""Replay schema-2 checks against the pinned kernel32 pair and host libc."""

from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory


TOOL = Path(__file__).with_name('verify-artifact-provenance.py')


def run(*args):
    return subprocess.run(args,check=True,text=True,capture_output=True,timeout=30).stdout


def pin(path,expected):
    assert path.stat().st_size<=8<<20 and sha256(path.read_bytes()).hexdigest()==expected


def invoke(path,digest,fmt,machine,base,flags,evidence,other=None,reason=None):
    with TemporaryDirectory() as scratch:
        asset,record = (Path(scratch)/name for name in ('scope.r2','scope.json'))
        asset.write_text(flags,encoding='ascii')
        record.write_text(json.dumps(dict(schema=2,status='verified',kind='address-labels',address_kind='image-va',
                                          format=fmt,machine=machine,image_base=base,evidence=evidence,
                                          artifact_sha256=digest,asset_sha256=sha256(asset.read_bytes()).hexdigest())))
        cmd = [sys.executable,str(TOOL),record,other or path,asset]
        if reason:
            result = subprocess.run(cmd,text=True,capture_output=True,timeout=30)
            assert result.returncode==1 and reason in result.stderr,result
        else:
            verdict = json.loads(run(*cmd))
            assert verdict['asset_loaded'] is False
            return verdict['spans']


def item(text,key):
    return re.search(r'^\s*'+key+r': (\S+)',text,re.M)[1]


def pe(arch,machine,digest,other):
    path = Path(f'/inputs/kernel32-{arch}.dll')
    pin(path,digest)
    data = path.read_bytes()
    llvm = run('llvm-readobj','--file-headers','--sections','--coff-exports',path)
    base = int(item(llvm,'ImageBase'),16)
    lower = int(item(llvm,'ExportTableRVA'),16)
    upper = lower+int(item(llvm,'ExportTableSize'),16)
    code,forward = 'VirtualAlloc','AcquireSRWLockExclusive'
    exports = {item(b,'Name'):b for b in re.findall(r'^Export \{(.*?)^\}',llvm,re.M|re.S)}
    code_rva = int(item(exports[code],'RVA'),16)
    target = item(exports[forward],'ForwardedTo').encode()+b'\0'
    sections = []
    for b in re.findall(r'^  Section \{(.*?)^  \}',llvm,re.M|re.S):
        va,size,off = (int(item(b,k),16) for k in ('VirtualAddress','VirtualSize','PointerToRawData'))
        sections.append((va,size,off,int(item(b,'RawDataSize')),'IMAGE_SCN_MEM_EXECUTE' in b))

    def raw(rva,width):
        (match,) = [(off+rva-va,x) for va,size,off,n,x in sections if 0<=rva-va<=min(size,n)-width]
        return match

    start,x = raw(lower,upper-lower)
    assert not x
    # LLVM reports the target string, not its RVA; locate it independently inside the directory.
    blob = data[start:start+upper-lower]
    assert blob.count(target)==1
    fwd_rva = lower+blob.index(target)
    code_off,x = raw(code_rva,1)
    assert x and not lower<=code_rva<upper
    fwd_off,x = raw(fwd_rva,len(target))
    assert not x
    observed = {s['name']:s for s in json.loads(run('r2','-NN','-q','-e','scr.color=0','-c','iEj',path))}
    for name,rva,off in ((code,code_rva,code_off),(forward,fwd_rva,fwd_off)):
        assert (observed[name]['vaddr'],observed[name]['paddr'])==(base+rva,off)
    flags = f'f code.{code} 1 @ {base+code_rva:#x}\nf data.{forward} {len(target)} @ {base+fwd_rva:#x}\n'

    def check(text,**kwargs):
        return invoke(path,digest,'pe',machine,base,text,'Pinned Microsoft DLL; LLVM exports and raw section spans',**kwargs)

    spans = check(flags)
    assert spans=={f'code.{code}':dict(image_va=base+code_rva,file_offset=code_off,size=1),
                   f'data.{forward}':dict(image_va=base+fwd_rva,file_offset=fwd_off,size=len(target))}
    check(flags,other=other,reason='artifact_sha256 mismatch')
    check(flags.replace(f'{base+code_rva:#x}',f'{code_rva:#x}'),reason='unmapped')
    check(flags.replace(f'data.{forward}',f'code.{forward}'),reason='code overlaps the PE export directory')
    va,vsize,_,n,_ = next(s for s in sections if s[-1] and s[0]<=code_rva<s[0]+s[1])
    check(f'f code.cross 2 @ {base+va+min(vsize,n)-1:#x}\n',reason='not wholly file-backed')
    return dict(sha256=digest,image_base=base,code_rva=code_rva,forwarder_rva=fwd_rva,
                forwarder=target[:-1].decode(),spans=spans,negative_controls=4)


def elf():
    path = Path('/usr/lib/libc.so.6')
    digest = '5884f2c5fdfcfca450fe536c1fba8c36d89d84fb0f851522078343b402bbccd9'
    pin(path,digest)
    syms = {v[7].split('@')[0]:(int(v[1],16),int(v[2])) for v in map(str.split,run('readelf','-sWD',path).splitlines())
            if len(v)>=8 and v[7].split('@')[0] in ('getpid','environ') and v[6]!='UND'}
    segments = [(tuple(int(n,16) for n in v[1:6]),v[6:-1]) for v in map(str.split,run('readelf','-lW',path).splitlines())
                if v and v[0]=='LOAD']
    va,size = syms['getpid']
    ((raw,start,_,n,_),perms), = [(s,p) for s,p in segments if s[1]<=va and va+size<=s[1]+s[3]]
    assert 'E' in perms
    expected = dict(image_va=va,file_offset=raw+va-start,size=size)
    bss,width = syms['environ']
    assert any(s[1]+s[3]<=bss and bss+width<=s[1]+s[4] for s,_ in segments)

    def check(flags,**kwargs):
        return invoke(path,digest,'elf','x86_64',0,flags,'Pinned x86-64 libc and readelf PT_LOAD/dynsym',**kwargs)

    assert check(f'f code.getpid {size} @ {va:#x}\n')=={'code.getpid':expected}
    check(f'f data.environ {width} @ {bss:#x}\n',reason='not wholly file-backed')
    check(f'f data.unmapped 1 @ {max(s[1]+s[4] for s,_ in segments):#x}\n',reason='unmapped')
    return dict(sha256=digest,code_getpid=expected,bss_environ=dict(image_va=bss,size=width),negative_controls=2)


if __name__=='__main__':
    print(json.dumps(dict(amd64=pe('x64','x86_64','0ef1d5fbf26da8daa38abc232340bb8c63f370896e8b910f4eb2e6b1c9e07d4a',
                                 '/inputs/kernel32-x86.dll'),
                          i386=pe('x86','i386','02947a75d9a1bc642bff61e48e6cc3dd081bf687ee7971036e0eecdb3fe7202b',
                                 '/inputs/kernel32-x64.dll'),elf=elf()),indent=2))
