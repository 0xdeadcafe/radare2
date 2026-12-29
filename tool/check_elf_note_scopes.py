#!/usr/bin/env python3
"""Verify bounded ELF notes by file span, not by enumeration count."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory


def need(ok,reason):
    if not ok:
        raise ValueError(reason)


def run(*args,source=None):
    return subprocess.run(args,input=source,check=True,capture_output=True,text=True,timeout=25).stdout


def align(at,n):
    return (at+n-1)&-n


def notes(data,alignment):
    pos = 0
    need(alignment in (4,8),'unsupported note alignment')
    while pos<len(data):
        need(pos+12<=len(data),'short note header')
        n,d,t = struct.unpack_from('<III',data,pos)
        end = pos+12+n
        value = align(end,alignment)
        stop = align(value+d,alignment)
        need(n>0 and stop<=len(data),'note payload outside segment')
        owner = data[pos+12:end]
        need(owner.endswith(b'\0'),'unterminated note owner')
        yield pos,stop,owner,t,data[value:value+d]
        pos = stop


def properties(desc):
    out,pos = {},0
    while pos<len(desc):
        need(pos+8<=len(desc),'short property header')
        kind,size = struct.unpack_from('<II',desc,pos)
        end = pos+8+size
        need(size==4 and kind not in out and end<=len(desc),'unsupported property layout')
        out[kind] = struct.unpack_from('<I',desc,pos+8)[0]
        pos = align(end,8)
        need(pos<=len(desc),'short property padding')
    return out


def inspect(data):
    need(len(data)>=64 and data[:7]==b'\x7fELF\x02\x01\x01','expected ELF64 LE')
    need(struct.unpack_from('<H',data,18)[0]==62,'expected x86-64 ELF')
    ph, = struct.unpack_from('<Q',data,32)
    width,count = struct.unpack_from('<HH',data,54)
    need(width==56 and 0<count<=128 and ph+width*count<=len(data),'invalid program headers')
    rows = list(struct.iter_unpack('<II6Q',data[ph:ph+width*count]))
    views = [r for r in rows if r[0] in (4,0x6474e553)]
    found,segments = {},[]
    for typ,_,off,va,_,n,m,a in views:
        need(0<n==m<=1<<20 and off+n<=len(data),'note segment outside file')
        key = 'NOTE' if typ==4 else 'GNU_PROPERTY'
        segments.append((key,off,va,n))
        for start,stop,owner,kind,descriptor in notes(data[off:off+n],a):
            if key=='GNU_PROPERTY':
                need(owner==b'GNU\0' and kind==5,'not a GNU property note')
            k = (off+start,off+stop)
            note = found.setdefault(k,dict(owner=owner,kind=kind,desc=descriptor,sources=[]))
            need((note['owner'],note['kind'],note['desc'])==(owner,kind,descriptor),'aliased note disagreement')
            note['sources'].append(key)
    return found,segments


def compare(path,sections=True):
    assert path.stat().st_size<16<<20
    data = path.read_bytes()
    found,segments = inspect(data)
    (build_span,build), = [(span,n) for span,n in found.items() if (n['owner'],n['kind'])==(b'GNU\0',3)]
    assert len(build['desc'])==20
    build_id = build['desc'].hex()
    props = [(span,n) for span,n in found.items() if (n['owner'],n['kind'])==(b'GNU\0',5)]
    assert len(props)<=1
    view = json.loads(run('r2','-NN','-q','-e','scr.color=0','-c','iSSj',path))
    assert sorted((r['name'].rstrip('_0123456789'),r['paddr'],r['vaddr'],r['size']) for r in view
                  if r['name'].rstrip('_0123456789') in ('NOTE','GNU_PROPERTY'))==sorted(segments)
    result = dict(sha256=sha256(data).hexdigest(),build_id=build_id,build_id_note_span=build_span,
                  unique_notes=len(found),segment_views=segments)
    if props:
        (span,n), = props
        result['property'] = dict(file_span=span,views=n['sources'],words={hex(k):v for k,v in properties(n['desc']).items()})
    else:
        result['property'] = None
    if sections:
        g,l = (run(tool,'-nW',path) for tool in ('readelf','llvm-readelf'))
        assert all(re.search(r'Build ID: ([\da-f]+)',x)[1]==build_id for x in (g,l))
        assert all(('NT_GNU_PROPERTY_TYPE_0' in x)==bool(props) for x in (g,l))
        if props and '0xc0000002' in result['property']['words']:
            assert all('IBT' in x and 'SHSTK' in x for x in (g,l))
    else:
        result['section_note_oracles']='skipped by scope; raw PHDR/r2 segments checked'
    return result


def controls():
    fixture = struct.pack('<III4sIII4x',4,16,5,b'GNU\0',0xc0000002,4,3)
    (item,) = notes(fixture,8)
    assert properties(item[-1])=={0xc0000002:3}
    for fun,args,reason in ((notes,(fixture[:-1],8),'outside segment'),(notes,(fixture[1:],8),'outside segment'),
                            (notes,(fixture[:15]+b'X'+fixture[16:],8),'unterminated'),
                            (properties,(item[-1][:-1],),'short property padding')):
        try:
            list(fun(*args))
        except ValueError as e:
            assert reason in str(e),e
        else:
            raise AssertionError('invalid note accepted')
    return 4


if __name__=='__main__':
    live = {}
    for key,name,pin in (('glibc','/usr/lib/libc.so.6','5884f2c5fdfcfca450fe536c1fba8c36d89d84fb0f851522078343b402bbccd9'),
                         ('rg','/usr/bin/rg','d5176268d4015a67063d00c3b4844c2daf9a775550565c05115945d514680822')):
        path = Path(name)
        assert path.stat().st_size<16<<20 and sha256(path.read_bytes()).hexdigest()==pin
        live[key] = compare(path)
    assert live['glibc']['property']['views']==['NOTE','GNU_PROPERTY']
    assert live['glibc']['property']['words']=={'0xc0000002':3,'0xc0008002':1,'0xc0010001':0x83b,'0xc0010002':0xf}
    assert live['rg']['property'] is None
    with TemporaryDirectory() as w:
        f,s = Path(w)/'with.so',Path(w)/'without.so'
        run('cc','-nostdlib','-shared','-fcf-protection=full','-Wl,--build-id=sha1','-x','c','-','-o',f,
            source='int note_fixture(void){return 9;}\n')
        live['fixture'] = compare(f)
        run('objcopy','--strip-section-headers',f,s)
        assert s.read_bytes()[40:48]==bytes(8) and s.read_bytes()[60:62]==bytes(2)
        live['sectionless'] = compare(s,False)
        for key in ('build_id','property','segment_views','unique_notes'):
            assert live['fixture'][key]==live['sectionless'][key]
        assert live['fixture']['property'] is not None
    print(json.dumps(live | {'negative_controls':controls()},indent=2))
