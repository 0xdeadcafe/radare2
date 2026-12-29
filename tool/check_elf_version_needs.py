#!/usr/bin/env python3
"""Join static ELF import version requirements without resolving a runtime provider."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess


def need(ok,why):
    if not ok:
        raise ValueError(why)


def string(table,off):
    need(0<=off<len(table),'dynamic string offset outside table')
    end = table.find(b'\0',off)
    need(end>=off,'unterminated dynamic string')
    return table[off:end].decode('ascii')


def requirements(read,va,count,strings):
    need(0<count<=64,'invalid VERNEED group count')
    result,occupied = {},set()

    def item(at,fmt):
        span = set(range(at,at+16))
        need(occupied.isdisjoint(span),'overlapping version records')
        occupied.update(span)
        return struct.unpack(fmt,read(at,16))

    for i in range(count):
        version,n,filename,aux,nxt = item(va,'<HHIII')
        need(version==1 and 0<n<=128 and aux>=16,'invalid Verneed record')
        provider = string(strings,filename)
        at = va+aux
        for j in range(n):
            _,flags,other,name,step = item(at,'<IHHII')
            index = other&0x7fff
            need(index>=2 and index not in result,'invalid or duplicate version index')
            need((step>=16 if j+1<n else step==0),'inconsistent Vernaux chain')
            result[index] = (provider,string(strings,name),flags)
            at += step
        need((nxt>=16 if i+1<count else nxt==0),'inconsistent Verneed chain')
        va += nxt
    return result


def joined(read,tags,strings,req,index):
    at = tags[6]+index*24
    name,_,_,shndx,_,_ = struct.unpack('<IBBHQQ',read(at,24))
    need(shndx==0,'selected symbol is not undefined')
    raw, = struct.unpack('<H',read(tags[0x6ffffff0]+index*2,2))
    ver = raw&0x7fff
    need(ver in req,'symbol version index missing from VERNEED')
    return string(strings,name),ver,*req[ver]


def run(*args):
    return subprocess.run(args,check=True,text=True,capture_output=True,timeout=25).stdout


def check(path):
    assert path.stat().st_size<=16<<20
    b = path.read_bytes()
    digest = sha256(b).hexdigest()
    assert digest=='d5176268d4015a67063d00c3b4844c2daf9a775550565c05115945d514680822'
    assert b[:7]==b'\x7fELF\x02\x01\x01'
    off, = struct.unpack_from('<Q',b,32)
    width,n = struct.unpack_from('<HH',b,54)
    assert width==56 and 0<n<=128 and off+width*n<=len(b)
    ph = list(struct.iter_unpack('<II6Q',b[off:off+width*n]))

    def read(va,n):
        places = [p+va-v for t,_,p,v,_,fs,_,_ in ph if t==1 and 0<=va-v<=fs-n and p+va-v+n<=len(b)]
        need(len(places)==1,'dynamic span not uniquely file-backed')
        at, = places
        return b[at:at+n]

    (_,_,dp,dv,_,ds,_,_), = [x for x in ph if x[0]==2]
    assert ds%16==0 and 16<=ds<=8192 and dp+ds<=len(b)
    assert read(dv,ds)==b[dp:dp+ds]
    tags,needed = {},[]
    for k,v in struct.iter_unpack('<QQ',b[dp:dp+ds]):
        if not k:
            break
        if k==1:
            needed.append(v)
        elif k in (5,6,10,11,0x6ffffffe,0x6fffffff,0x6ffffff0):
            assert k not in tags
            tags[k] = v
    assert tags[11]==24 and 0<tags[10]<=1<<20
    strings = read(tags[5],tags[10])
    req = requirements(read,tags[0x6ffffffe],tags[0x6fffffff],strings)
    libs = [string(strings,i) for i in needed]
    assert len(req)==21 and {x[0] for x in req.values()}==set(libs)
    independent = []
    for exe in ('readelf','llvm-readelf'):
        text = run(exe,'-VW',path).split('Version needs section')[1]
        provider = None
        oracle = {}
        for line in text.splitlines():
            f = re.search(r'File: (\S+)',line)
            v = re.search(r'Name: (\S+).*Version: (\d+)',line)
            if f:
                provider = f[1]
            if v:
                oracle[int(v[2])] = (provider,v[1])
        assert oracle=={i:row[:2] for i,row in req.items()}
        dyn = run(exe,'-sDW' if exe=='readelf' else '--dyn-syms',path)
        indices = {}
        for row in map(str.split,dyn.splitlines()):
            if len(row)>=8 and row[6]=='UND' and '@' in row[7]:
                indices[int(row[0][:-1])] = tuple(row[7].split('@',1))
        independent.append(indices)
    assert independent[0]==independent[1] and len(independent[0])==147
    fields = {i:joined(read,tags,strings,req,i) for i in independent[0]}
    assert {i:(n,v) for i,(n,_,_,v,_) in fields.items()}==independent[0]
    imports,libview,[versions] = map(json.loads,run('r2','-NN','-q','-e','scr.color=0','-c','iij;ilj;ivj',path).splitlines())
    assert libview==libs
    r2_requirements = {a['version']:(row['file_name'],a['name']) for v in versions['verneed']
                       for row in v['entries'] for a in row['vernaux']}
    assert r2_requirements=={i:row[:2] for i,row in req.items()}
    indexed = {}
    for row in versions['versym'][0]['entries']:
        # r2 6.2.7 renders the version number here in hexadecimal without 0x.
        match = re.fullmatch(r'([0-9a-fA-F]+) \(([^)]+)\)',row['value'])
        if match:
            indexed[row['idx']] = (int(match[1],16),match[2])
    present = fields.keys()&indexed.keys()
    mismatches = {i:dict(name=fields[i][0],expected=[fields[i][1],fields[i][3]],observed=indexed[i])
                  for i in sorted(present) if indexed[i]!=(fields[i][1],fields[i][3])}
    sample = {'pthread_create','_Unwind_Resume','memcpy','pcre2_compile_8','__libc_start_main','__cxa_thread_atexit_impl'}
    result = {}
    for i,(name,index,provider,ver,flags) in fields.items():
        if name in sample:
            hit, = [row for row in imports if row['name']==name]
            assert not hit.get('libname')
            result[name] = dict(symbol_index=i,version_index=index,needed_file=provider,version=ver,flags=flags,
                                r2_versym_row=indexed.get(i))
    assert set(result)==sample
    return dict(sha256=digest,needed=libs,version_requirements=req,versioned_undef=len(fields),
                r2_versym_present=len(present),r2_versym_missing=len(fields)-len(present),
                r2_versym_mismatches=mismatches,sample=result)


def controls():
    strings = b'\0libfixture.so\0V1\0symbol\0'
    group = struct.pack('<HHIII',1,1,1,16,0)
    aux = struct.pack('<IHHII',0,0,2,15,0)
    sym = struct.pack('<IBBHQQ',18,0,0,0,0,0)
    good = group+aux+sym+struct.pack('<H',2)
    tags = {6:32,0x6ffffff0:56}

    def reader(data):
        def bounds(at,n):
            need(0<=at<=len(data)-n,'fixture read out of bounds')
            return data[at:at+n]
        return bounds
    req = requirements(reader(good),0,1,strings)
    assert joined(reader(good),tags,strings,req,0)==('symbol',2,'libfixture.so','V1',0)
    for fn,args,why in (
        (requirements,(reader(good[:31]),0,1,strings),'out of bounds'),
        (requirements,(reader(good),0,1,strings[:14]),'unterminated'),
        (requirements,(reader(good[:4]+struct.pack('<I',len(strings))+good[8:]),0,1,strings),'offset outside table'),
        (joined,(reader(good[:-2]+b'\x03\x00'),tags,strings,req,0),'index missing'),
    ):
        try:
            fn(*args)
        except ValueError as exc:
            assert why in str(exc),exc
        else:
            raise AssertionError('invalid version metadata accepted')
    return 4


if __name__=='__main__':
    print(json.dumps(check(Path('/usr/bin/rg')) | dict(negative_controls=controls()),indent=2))
