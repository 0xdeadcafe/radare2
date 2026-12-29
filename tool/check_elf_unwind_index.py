#!/usr/bin/env python3
"""Verify the scoped GNU EH-frame-header encoding without running unwind code."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory


def run(*args,source=None):
    return subprocess.run(args,input=source,check=True,capture_output=True,text=True,timeout=25).stdout


def need(ok,why):
    if not ok:
        raise ValueError(why)


def decode(h,va):
    need(len(h)>=12 and h[:4]==bytes.fromhex('011b033b'),'unsupported EH header encoding')
    delta,count = struct.unpack_from('<iI',h,4)
    need(0<count<=100000 and len(h)==12+8*count,'invalid table length')
    return va+4+delta,[(va+code,va+fde) for code,fde in struct.iter_unpack('<ii',h[12:])]


def check(p,sectionful=True):
    need(p.stat().st_size<8<<20,'ELF too large')
    b = p.read_bytes()
    need(b[:7]==b'\x7fELF\x02\x01\x01','expected ELF64 LE')
    off, = struct.unpack_from('<Q',b,32)
    size,n = struct.unpack_from('<HH',b,54)
    need(size==56 and 0<n<=128 and off+size*n<=len(b),'program headers out of scope')
    headers = list(struct.iter_unpack('<II6Q',b[off:off+size*n]))
    (_,_,raw,va,_,filesz,memsz,_), = [x for x in headers if x[0]==0x6474e550]
    need(0<filesz==memsz and raw+filesz<=len(b),'EH header not file-backed')
    loads = [x for x in headers if x[0]==1]

    def mapped(addr,width,exec=False):
        hits = [p0+addr-v for _,flag,p0,v,_,fs,_,_ in loads if (not exec or flag&1)
                and 0<=addr-v<=fs-width and 0<=p0+addr-v<=len(b)-width]
        need(len(hits)==1,'span not uniquely file-backed')
        return hits[0]

    need(mapped(va,filesz)==raw,'EH header disagrees with PT_LOAD')
    h = b[raw:raw+filesz]
    eh,table = decode(h,va)
    need(table==sorted(table) and len(set(table))==len(table),'unsorted or repeated table pair')
    mapped(eh,4)
    for start,fde in table:
        need(fde>=eh,'FDE before EH frame data')
        mapped(start,1,True)
        p0 = mapped(fde,8)
        length,cie_delta = struct.unpack_from('<II',b,p0)
        need(4<length<65536 and 0<cie_delta<=fde+4-eh,'invalid scoped FDE record')
        mapped(fde,length+4)
        cie = mapped(fde+4-cie_delta,8)
        need(struct.unpack_from('<I',b,cie+4)[0]==0,'FDE CIE reference is not a CIE')
    line, = [r.split() for r in run('readelf','-lW',p).splitlines() if r.lstrip().startswith('GNU_EH_FRAME ')]
    assert tuple(int(line[i],16) for i in (1,2,4,5))==(raw,va,filesz,memsz)
    segs = json.loads(run('r2','-NN','-q','-e','scr.color=0','-c','iSSj',p))
    assert [(x['paddr'],x['vaddr'],x['size'],x['vsize']) for x in segs if x['name']=='GNU_EH_FRAME']==[(raw,va,filesz,memsz)]
    records = None
    if sectionful:
        words = re.search(r'\.eh_frame\s+PROGBITS\s+([\da-f]+)\s+([\da-f]+)\s+([\da-f]+)',run('readelf','-SW',p))
        start,_,length = (int(x,16) for x in words.groups())
        assert start==eh
        for args in (('readelf','-wf'),('llvm-dwarfdump','--eh-frame')):
            rows = re.findall(r'^([\da-f]+).* FDE .*pc=([\da-f]+)\.{2,3}([\da-f]+)',run(*args,p),re.M)
            oracle = sorted((int(pc,16),eh+int(at,16),int(end,16)) for at,pc,end in rows)
            assert len(oracle)==len(table) and [x[:2] for x in oracle]==table,args
            assert all(eh<=fde<eh+length and end>pc for pc,fde,end in oracle)
            if records is None:
                records=oracle
            else:
                assert records==oracle
        for pc,_,end in records[:6]+records[-6:]:
            mapped(pc,end-pc,True)
        # Offsets decoded against the wrong base must not validate against the independent FDEs.
        assert set(decode(h,va+1)[1]).isdisjoint(table)
    try:
        decode(h[:-1],va)
    except ValueError as exc:
        assert 'table length' in str(exc)
    else:
        raise AssertionError('short EH table accepted')
    return dict(sha256=sha256(b).hexdigest(),header_file_offset=raw,header_image_va=va,header_bytes=filesz,
                eh_frame_va=eh,count=len(table),first_pairs=table[:3],sample_ranges=(records or [])[:6],
                section_oracles='GNU/LLVM' if sectionful else 'skipped on sectionless fixture')


if __name__=='__main__':
    libc = Path('/usr/lib/libc.so.6')
    assert libc.stat().st_size<8<<20 and sha256(libc.read_bytes()).hexdigest()== '5884f2c5fdfcfca450fe536c1fba8c36d89d84fb0f851522078343b402bbccd9'
    with TemporaryDirectory() as w:
        binary,strip = (Path(w)/n for n in ('unwind.so','sectionless.so'))
        run('cc','-shared','-fPIC','-nostdlib','-fasynchronous-unwind-tables','-Wl,--eh-frame-hdr',
            '-x','c','-','-o',binary,source='int first(int x){return x+7;}\nint second(int x){return x-4;}\n')
        live,fixture = check(libc),check(binary)
        run('objcopy','--strip-section-headers',binary,strip)
        assert strip.read_bytes()[40:48]==bytes(8) and strip.read_bytes()[60:62]==bytes(2)
        sectionless = check(strip,False)
        for k in ('count','first_pairs','header_file_offset','eh_frame_va'):
            assert fixture[k]==sectionless[k]
    print(json.dumps(dict(glibc=live,fixture=fixture,sectionless=sectionless),indent=2))
