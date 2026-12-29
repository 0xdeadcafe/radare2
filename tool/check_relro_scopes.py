#!/usr/bin/env python3
"""File-backed ELF RELRO spans and declared eager binding, not runtime state."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory


def run(*argv,source=None):
    return subprocess.run(argv,input=source,check=True,capture_output=True,text=True,timeout=25).stdout


def raw(data):
    if not (len(data)>=64 and data[:7]==b'\x7fELF\x02\x01\x01' and struct.unpack_from('<H',data,18)[0]==62):
        raise ValueError('expected x86-64 little-endian ELF64')
    ph,=struct.unpack_from('<Q',data,32)
    stride,count=struct.unpack_from('<HH',data,54)
    if not (stride==56 and 0<count<=128 and ph+count*stride<=len(data)):
        raise ValueError('invalid program headers')
    rows=list(struct.iter_unpack('<II6Q',data[ph:ph+count*stride]))
    rel,=[x for x in rows if x[0]==0x6474e552]
    _,_,off,va,_,n,m,_=rel
    if not (0<n<=m and off+n<=len(data) and m<1<<26):
        raise ValueError('RELRO span outside readable file or memory extent')
    tags={}
    for kind,_,start,_,_,length,_,_ in rows:
        if kind!=2:
            continue
        if start+length>len(data) or length>1<<20 or length%16:
            raise ValueError('dynamic tags outside readable file')
        for key,value in struct.iter_unpack('<qQ',data[start:start+length]):
            if key==0:
                break
            tags.setdefault(key,[]).append(value)
    if not tags:
        raise ValueError('no bounded dynamic tags')
    now=bool(24 in tags or any(v&8 for v in tags.get(30,[])) or any(v&1 for v in tags.get(0x6ffffffb,[])))
    return (off,va,n,m),now,ph,rows.index(rel)


def compare(path,sections=True):
    assert path.stat().st_size<=16<<20
    data=path.read_bytes()
    span,now,_,_=raw(data)
    segments=json.loads(run('r2','-NN','-q','-e','scr.color=0','-c','iSSj',str(path)))
    (view,)= [x for x in segments if x['name']=='GNU_RELRO']
    assert (view['paddr'],view['vaddr'],view['size'],view['vsize'])==span
    info=json.loads(run('r2','-NN','-q','-e','scr.color=0','-c','iIj',str(path)))
    expected='full' if now else 'partial'
    assert info['relro']==expected,(info['relro'],expected)
    for tool in ('readelf','llvm-readelf'):
        listing=run(tool,'-lW',str(path))
        (line,)=[line for line in listing.splitlines() if re.match(r'^\s*GNU_RELRO\s',line)]
        fields=line.split()
        assert tuple(int(x,16) for x in (fields[1],fields[2],fields[4],fields[5]))==span
        if sections:
            dynamic=run(tool,'-dW',str(path))
            assert ('BIND_NOW' in dynamic or 'NOW' in dynamic)==now
    return dict(sha256=sha256(data).hexdigest(),file_span=[span[0],span[0]+span[2]],
                linked_memory_span=[span[1],span[1]+span[3]],file_bytes=span[2],memory_bytes=span[3],
                declared_now=now,r2_static_relro=expected,
                dynamic_section_oracle='passed' if sections else 'skipped: section headers absent')


def reject(data,part):
    try:
        raw(data)
    except ValueError as exc:
        assert part in str(exc),exc
    else:
        raise AssertionError('invalid ELF span accepted')


if __name__=='__main__':
    live={}
    for key,name,pin in (('glibc','/usr/lib/libc.so.6','5884f2c5fdfcfca450fe536c1fba8c36d89d84fb0f851522078343b402bbccd9'),
                         ('rg','/usr/bin/rg','d5176268d4015a67063d00c3b4844c2daf9a775550565c05115945d514680822')):
        path=Path(name)
        assert path.stat().st_size<=16<<20 and sha256(path.read_bytes()).hexdigest()==pin
        live[key]=compare(path)
    assert (live['rg']['file_bytes'],live['rg']['memory_bytes'])==(0x35370,0x356b0)
    with TemporaryDirectory() as dirname:
        root=Path(dirname)
        source='int scoped_relro(void){return 17;}\n'
        for policy in ('now','lazy'):
            path=root/policy
            run('cc','-nostdlib','-shared','-Wl,-z,relro','-Wl,-z,'+policy,'-x','c','-','-o',str(path),source=source)
            live[policy]=compare(path)
            assert live[policy]['declared_now']==(policy=='now')
        plain=root/'sectionless'
        run('objcopy','--strip-section-headers',str(root/'lazy'),str(plain))
        b=plain.read_bytes()
        assert b[40:48]==bytes(8) and b[60:62]==bytes(2)
        live['sectionless']=compare(plain,False)
        assert all(live['sectionless'][k]==live['lazy'][k] for k in ('file_span','linked_memory_span','declared_now','r2_static_relro'))
        b=bytearray((root/'now').read_bytes())
        _,_,ph,index=raw(b)
        bad=bytearray(b)
        struct.pack_into('<Q',bad,ph+index*56+32,len(b)+1)
        reject(bad,'outside readable')
        bad=bytearray(b)
        struct.pack_into('<Q',bad,ph+index*56+40,0)
        reject(bad,'outside readable')
        reject(b[:ph+56],'invalid program headers')
    print(json.dumps(live|{'negative_controls':3},indent=2))
