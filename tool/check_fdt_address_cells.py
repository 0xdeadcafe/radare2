#!/usr/bin/env python3
"""Bounded device-tree cell and simple-bus translation checks on pinned slices."""
import ctypes
from hashlib import file_digest, sha256
import json
from pathlib import Path
import struct
import subprocess

CASES = (
    ('openwrt','recovery.itb',9371648,'eca557afdeb3fce102d743191617f5d4bbaec817ba9cf9a0c7b4d2e63f5ad946',
     9319212,29582,'5c0eba6d7c63ea420c112294758af278f6fbc575b6ee18565734ab3699c19db4','ramoops@42ff0000'),
    ('bluejay','vendor_boot.img',67108864,'86593bc8ca7dbab034bdb5b244da705d5831c571e808796f8daed516c8913a3b',
     29022208,268095,'457dd9bc5a286b8d7948318c594a6d08d9ed7e8db6cab1f60444ea663dc1c3a4','tpu_fw@93000000'),
)


def need(ok,why):
    if not ok:
        raise ValueError(why)


def run(*args):
    return subprocess.run(args,check=True,capture_output=True,text=True,timeout=15).stdout


def properties(blob):
    need(len(blob)>=40,'short FDT header')
    magic,n,pos,strings,_,version,_,_,strsz,structsz = struct.unpack_from('>10I',blob)
    end = pos+structsz
    need(magic==0xd00dfeed and version==17 and n==len(blob) and 40<=pos<=end<=strings<=strings+strsz<=n,'FDT bounds')
    nodes,props = [],{}
    while pos+4<=end:
        tok, = struct.unpack_from('>I',blob,pos)
        pos+=4
        if tok==1:
            stop = blob.index(b'\0',pos,end)
            nodes.append(blob[pos:stop].decode('ascii'))
            pos = (stop+4)&~3
        elif tok==2:
            need(nodes,'unmatched end node')
            nodes.pop()
        elif tok==3:
            need(nodes and pos+8<=end,'property header bounds')
            size,idx = struct.unpack_from('>II',blob,pos)
            pos+=8
            need(pos+size<=end and idx<strsz,'property data bounds')
            name = blob[strings+idx:blob.index(b'\0',strings+idx,strings+strsz)].decode('ascii')
            key = ('/'.join(nodes) or '/',name)
            need(key not in props,'duplicate scoped property')
            props[key] = (pos,blob[pos:pos+size])
            pos = (pos+size+3)&~3
        elif tok==9:
            need(not nodes and pos==end,'FDT structure end')
            return props
        else:
            need(tok==4,'unexpected token')
    raise ValueError('missing FDT end token')


def decode(raw,*widths):
    need(all(1<=n<=2 for n in widths),'unsupported cell width')
    step = 4*sum(widths)
    need(len(raw)%step==0,'property not an integral tuple')
    out = []
    for start in range(0,len(raw),step):
        vals = []
        for n in widths:
            stop = start+4*n
            vals.append(int.from_bytes(raw[start:stop],'big'))
            start = stop
        out.append(vals)
    return out


def translate(reg,ranges):
    need(ranges is not None,'absent ranges is not identity')
    a,n = reg
    need(n>0,'nonpositive span')
    if not ranges:
        return a,n
    hits = [p+a-c for c,p,span in ranges if c<=a and a+n<=c+span]
    need(len(hits)==1,'no unique containing bus window')
    return hits[0],n

if __name__=='__main__':
    lib = ctypes.CDLL('/libfdt.so.1')
    lib.fdt_check_full.argtypes = [ctypes.c_void_p,ctypes.c_size_t]
    report = {}
    for label,filename,size,want,base,n,digest,node in CASES:
        source = Path('/inputs')/filename
        need(source.stat().st_size==size and 0<n<=1<<20 and base+n<=size,'input size or slice bounds')
        with source.open('rb') as f:
            need(file_digest(f,'sha256').hexdigest()==want,'wrapper identity')
            f.seek(base)
            blob = f.read(n)
        need(sha256(blob).hexdigest()==digest and lib.fdt_check_full(blob,len(blob))==0,'DTB identity or bounds')
        file = Path(label+'.dtb')
        file.write_bytes(blob)
        props = properties(blob)
        checks = {}

        def prop(path,key):
            rel,raw = props[path,key]
            oracle = run('/fdtget','-tx',file,path,key).split()
            need(raw==b''.join(int(word,16).to_bytes(4,'big') for word in oracle),'fdtget property disagreement')
            for f,seek in ((file,rel),(source,base+rel)):
                if raw:
                    hexview = run('r2','-NN','-nq','-e','scr.color=0','-c',f'p8 {len(raw)} @ {seek}',f)
                    need(bytes.fromhex(hexview)==raw,'r2 property bytes disagree')
            checks[path+':'+key] = dict(blob_offset=rel,outer_file_offset=base+rel,bytes=len(raw))
            return raw

        def cells(path):
            return tuple(int.from_bytes(prop(path,k),'big') for k in ('#address-cells','#size-cells'))

        reserve = '/reserved-memory'
        ac,sc = cells(reserve)
        reg = prop(reserve+'/'+node,'reg')
        (region,) = decode(reg,ac,sc)
        empty = prop(reserve,'ranges')
        need(not empty,'reserved-memory ranges not empty')
        need(tuple(region)==translate(region,decode(empty,ac,ac,sc)),'empty ranges behavior')
        for invalid,w in ((reg,(ac,3-sc)),(reg[:-1],(ac,sc))):
            try:
                decode(invalid,*w)
            except ValueError:
                pass
            else:
                raise AssertionError('invalid reg tuple accepted')
        need(lib.fdt_check_full(blob[1:],len(blob)-1)!=0 and lib.fdt_check_full(blob[:-1],len(blob)-1)!=0,
             'shifted or truncated DTB accepted')
        report[label] = dict(sha256=digest,reservation=dict(path=reserve+'/'+node,cells=[ac,sc],address=region[0],size=region[1]),
                             properties=checks,negative_controls=4)
        if label=='openwrt':
            parent = '/soc'
            bus = parent+'/t-phy@11e10000'
            dev = bus+'/usb-phy@700'
            ba,bs = cells(bus)
            pa,_ = cells(parent)
            (device,) = decode(prop(dev,'reg'),ba,bs)
            windows = decode(prop(bus,'ranges'),ba,pa,bs)
            need(not prop(parent,'ranges'),'expected identity range at /soc')
            translated = translate(device,windows)
            need(translated==(0x11e10700,0x900),'wrong scoped usb PHY translation')
            for child,table in ((device,None),((0x1600,0x200),windows)):
                try:
                    translate(child,table)
                except ValueError:
                    pass
                else:
                    raise AssertionError('invalid translation accepted')
            report[label].update(bus=dict(path=dev,cells=[ba,pa,bs],reg=device,ranges=windows,translated=translated),negative_controls=6)
    print(json.dumps(report,indent=2))
