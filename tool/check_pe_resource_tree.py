#!/usr/bin/env python3
"""Check resource coordinates and fixed version data on the pinned kernel32 pair."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess

from label_spans import pe, region

PINS = {'x64':'0ef1d5fbf26da8daa38abc232340bb8c63f370896e8b910f4eb2e6b1c9e07d4a',
        'x86':'02947a75d9a1bc642bff61e48e6cc3dd081bf687ee7971036e0eecdb3fe7202b'}


def need(ok,reason):
    if not ok:
        raise ValueError(reason)


def run(*args):
    return subprocess.run(args,check=True,capture_output=True,text=True,timeout=25).stdout


def tree(blob):
    out,dirs = {},set()

    def read(pos,n):
        need(0<=pos<=len(blob)-n,'resource structure outside directory')
        return blob[pos:pos+n]

    def visit(pos,path):
        need(len(path)<3 and pos not in dirs and len(dirs)<32,'ambiguous resource directory')
        dirs.add(pos)
        named,ids = struct.unpack_from('<HH',read(pos,16),12)
        need(0<named+ids<=32,'invalid resource entry count')
        for j,(key,val) in enumerate(struct.iter_unpack('<II',read(pos+16,8*(named+ids)))):
            need(bool(key&0x80000000)==(j<named),'name/ID split disagrees')
            if key&0x80000000:
                at = key&0x7fffffff
                n, = struct.unpack('<H',read(at,2))
                need(0<n<=128,'resource name outside scope')
                key = read(at+2,2*n).decode('utf-16le')
            else:
                need(key<=0xffff,'invalid numeric resource ID')
            route = path+(key,)
            if val&0x80000000:
                visit(val&0x7fffffff,route)
            else:
                need(len(route)==3 and route not in out,'ambiguous resource path')
                payload,n,page,reserved = struct.unpack('<4I',read(val,16))
                need(n>0 and not reserved,'invalid resource data entry')
                out[route] = (val,payload,n,page)
    visit(0,())
    return out


def version(blob):
    need(len(blob)>=92,'short VERSIONINFO')
    total,n,kind = struct.unpack_from('<3H',blob)
    key = 'VS_VERSION_INFO\0'.encode('utf-16le')
    at = (6+len(key)+3)&~3
    need(at+n<=total<=len(blob) and len(blob)-total<=4 and not any(blob[total:]) and
         n==52 and kind==0 and blob[6:6+len(key)]==key,'invalid VERSIONINFO root')
    sig,layout,a,b,c,d,mask,flags,os,kind,sub,_,_ = struct.unpack_from('<13I',blob,at)
    need(sig==0xfeef04bd and layout==0x10000,'invalid fixed version signature')

    def dotted(x,y):
        return '.'.join(str(z) for z in (x>>16,x&0xffff,y>>16,y&0xffff))
    return dict(Signature=sig,StrucVersion=layout,FileVersion=dotted(a,b),ProductVersion=dotted(c,d),
                FileFlagsMask=mask,FileFlags=flags,FileOS=os,FileType=kind,FileSubType=sub)


def reject(fn,arg,reason):
    try:
        fn(arg)
    except ValueError as e:
        assert reason in str(e),e
    else:
        raise AssertionError('negative control accepted')


def compare(arch,pin):
    p = Path(f'/inputs/kernel32-{arch}.dll')
    assert p.stat().st_size<=1<<20
    data = p.read_bytes()
    assert sha256(data).hexdigest()==pin

    def read(at,n):
        need(0<=at<=len(data)-n,'outside PE file')
        return data[at:at+n]

    _,base,sections,_ = pe(read(0,64),read)
    nt, = struct.unpack_from('<I',data,60)
    magic, = struct.unpack('<H',read(nt+24,2))
    root,n = struct.unpack('<II',read(nt+24+(112 if magic==0x20b else 96)+16,8))
    at,x = region(sections,base+root,n)
    assert not x and n<=4096
    blob = read(at,n)
    leaves = tree(blob)
    oracle = run('llvm-readobj','--file-headers','--coff-resources',p)
    field = lambda k: int(re.search(r'^\s*'+k+r': (0x[\da-fA-F]+|\d+)',oracle,re.M)[1],0)
    assert (field('ImageBase'),field('ResourceTableRVA'),field('ResourceTableSize'))==(base,root,n)
    lrows = [(int(r,16),int(s),int(p)) for r,s,p in re.findall(r'DataRVA: (0x[\da-fA-F]+)\s+DataSize: (\d+)\s+Codepage: (\d+)',oracle)]
    assert lrows==[(r,s,p) for _,r,s,p in leaves.values()]
    assert leaves.keys()=={('MUI',1,1033),(16,1,1033)} and 'Type: MUI [' in oracle and 'Type: VERSIONINFO (ID 16) [' in oracle
    r2 = run('r2','-NN','-q','-e','scr.color=0','-c','iuj;iVj',p).splitlines()
    resources,[view] = map(json.loads,r2)
    out = {}
    fixed = None
    for (kind,rid,lang),(rel,rva,width,page) in leaves.items():
        def payload(offset):
            # Both scoped payloads lie inside the declared directory, unlike a generic PE requirement.
            need(root<=offset and offset+width<=root+n,'payload not in scoped RVA range')
            off,x = region(sections,base+offset,width)
            need(not x,'resource points to executable bytes')
            return off
        off = payload(rva)
        raw = read(off,width)
        label = 'VERSION' if kind==16 else kind
        row, = [x for x in resources if x['type']==label and x['id']==rid and x['language_id']==lang]
        assert (row['vaddr'],row['paddr'],row['size'],row['codepage'],row['type_id'])==(
            base+rva,off,width,page,16 if kind==16 else None)
        reject(payload,rel,'scoped RVA range')
        reject(payload,base+rva,'scoped RVA range')
        if kind==16:
            fixed = version(raw)
            assert fixed==view['VS_FIXEDFILEINFO'] and fixed['FileVersion']=='10.0.26100.1882'
            reject(version,raw[:struct.unpack_from('<H',raw)[0]-1],'invalid VERSIONINFO root')
        out[label] = dict(relative_entry=rel,rva=rva,image_va=base+rva,file_offset=off,bytes=width,sha256=sha256(raw).hexdigest())
        if kind==16:
            out[label]['version_root_bytes'] = struct.unpack_from('<H',raw)[0]
    reject(tree,blob[:max(r[0] for r in leaves.values())+15],'outside directory')
    # The local walker gets a synthetic duplicate child pointer, never r2 or LLVM.
    control = bytearray(blob)
    control[28:32] = control[20:24]
    reject(tree,control,'ambiguous resource directory')
    return dict(sha256=pin,directory_rva=root,directory_file_offset=at,resources=out,fixed_version=fixed,negative_controls=7)


if __name__=='__main__':
    result = {n:compare(n,digest) for n,digest in PINS.items()}
    assert {k:v['sha256'] for k,v in result['x64']['resources'].items()}=={
        k:v['sha256'] for k,v in result['x86']['resources'].items()}
    print(json.dumps(result,indent=2))
