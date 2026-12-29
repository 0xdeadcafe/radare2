#!/usr/bin/env python3
"""Offline comparison of raw PEBs and UBI Reader on one pinned factory image."""

from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
from zlib import crc32


path = Path('/inputs/factory.bin')
assert path.stat().st_size==15990784
image = path.read_bytes()
assert sha256(image).hexdigest()=='8f59787cf15cb0aff0bfe9a5b8bb7a8114392dc5c4c1a4a61f65ff7cd3a93caf'
wheel = Path('/inputs/ubi_reader.whl')
assert wheel.stat().st_size==73290
assert sha256(wheel.read_bytes()).hexdigest()=='0eeee4d49de81b36011b13e0ae34cf2d0789151747858663046f73c214f3fe17'
sys.path.insert(0,str(wheel))
from ubireader.ubi import ubi
from ubireader.ubi_io import ubi_file


def run(*args):
    return subprocess.run(args,check=True,capture_output=True,timeout=30).stdout


def crc(data):
    return crc32(data)^0xffffffff


def valid_header(data,magic):
    return len(data)==64 and data.startswith(magic+b'\x01') and crc(data[:60])==int.from_bytes(data[60:],'big')


candidates = [i for i in range(0,len(image)-63,512) if image.startswith(b'UBI#',i)
              and valid_header(image[i:i+64],b'UBI#')]
(geometry,count), = Counter(b-a for a,b in zip(candidates,candidates[1:])).items()
base = candidates[0]
assert (base,geometry,count)==(2097152,131072,105)


def scan(data,start,peb):
    if not (0 <= start < len(data) and 128 <= peb <= len(data)-start and (len(data)-start)%peb==0):
        raise ValueError('PEB bounds')
    rows = {}
    for physical in range(start,len(data),peb):
        ec = data[physical:physical+64]
        if not valid_header(ec,b'UBI#'):
            raise ValueError('EC header')
        vid,offset,seq = struct.unpack_from('>III',ec,16)
        if not (64 <= vid <= offset-64 and offset < peb):
            raise ValueError('EC offsets')
        vh = data[physical+vid:physical+vid+64]
        if not valid_header(vh,b'UBI!'):
            raise ValueError('VID header')
        _,_,typ,copy,_,vol,leb,n,used,pad,data_crc,_,_ = struct.unpack('>4sBBBBII4xIIII4xQ12xI',vh)
        if copy or not 0 <= pad < peb-offset or (vol,leb) in rows:
            raise ValueError('unsupported out-of-scope mapping')
        length = peb-offset-pad
        if typ==2:
            if not (0<n<=length and leb<used) or crc(data[physical+offset:physical+offset+n])!=data_crc:
                raise ValueError('static payload size or CRC')
            length = n
        elif typ!=1 or n or used:
            raise ValueError('unexpected dynamic VID semantics')
        rows[vol,leb] = (physical,vid,offset,length,typ,seq)
    return rows


rows = scan(image,base,geometry)
assert len(rows)==106 and {r[1:3] for r in rows.values()}=={(2048,4096)}
for data,start,size in ((image,base+1,geometry),(image,base,geometry//2),(image[:-1],base,geometry)):
    try:
        scan(data,start,size)
    except ValueError:
        pass
    else:
        raise AssertionError('invalid PEB coordinates accepted')

layout = 0x7fffefff
vtables = []
for i in range(2):
    p,_,offset,length,_,_ = rows[layout,i]
    table = image[p+offset:p+offset+128*172]
    assert len(table)==128*172 and len(table)<=length
    for row in struct.iter_unpack('>168sI',table):
        assert crc(row[0])==row[1]
    vtables.append(table)
assert vtables[0]==vtables[1]
vol = 4
record = vtables[0][vol*172:(vol+1)*172]
reserved,align,pad,typ,upd,name_len = struct.unpack_from('>IIIBBH',record)
assert (reserved,align,pad,typ,upd,record[16:16+name_len])==(93,1,0,1,0,b'fit')

with ubi_file(str(path),geometry,base,len(image)) as media:
    other = ubi(media)
    assert (other.block_count,other.peb_size,other.leb_size)==(106,131072,126976)
    independent, = other.images
    assert independent.vid_hdr_offset==2048 and {r[5] for r in rows.values()}=={independent.image_seq}
    fit = independent.volumes['fit']
    assert (fit.vol_id,fit.block_count,fit.vol_rec.vol_type)==(vol,reserved,1)
    blocks = fit.get_blocks(other.blocks)
    assert {x.vid_hdr.lnum:x.file_offset for x in blocks.values()}=={i:rows[vol,i][0] for i in range(reserved)}
    rebuilt = b''.join(fit.reader(other))
raw = b''.join(image[p+offset:p+offset+n] for p,_,offset,n,_,_ in (rows[vol,i] for i in range(reserved)))
assert raw==rebuilt and len(raw)==11808768

# This exact prefix matches the publisher digest; no generic erased-byte trimming.
release_size = 11796798
release,tail = raw[:release_size],raw[release_size:]
assert len(tail)==11970 and tail==b'\xff'*len(tail)
digest = sha256(release).hexdigest()
assert digest=='baf01b44788b0668c26319603fb31982732c9c011d5032ce0ae612267cc4eff7'
Path('fit.itb').write_bytes(release)
assert run('/fdtget','-l','fit.itb','/images').split()==[b'kernel-1',b'fdt-1',b'rootfs-1']
pos,size = (int(run('/fdtget','-tx','fit.itb','/images/rootfs-1',key),16) for key in ('data-position','data-size'))
assert pos>=4096 and size>0 and pos+size<=len(release)
run('/dumpimage','-T','flat_dt','-p','2','-o','rootfs','fit.itb')
fs = Path('rootfs').read_bytes()
assert fs==release[pos:pos+size]
first,within = divmod(pos,other.leb_size)
last = (pos+size-1)//other.leb_size
p,_,o,_,_,_ = rows[vol,first]
fs_start = p+o+within
assert image[fs_start:fs_start+96]==fs[:96]
words = struct.unpack_from('<5I6H8Q',fs)
assert words[0]==0x73717368 and 96<=words[12]<=size


def r2(format_name,seek,file):
    cmd = f'. /corpus/format/firmware.pf;pfj.{format_name} @ {seek} @e:cfg.bigendian=false'
    fields = json.loads(run('r2','-NN','-nq','-e','scr.color=0','-c',cmd,file))
    assert fields[0]['offset']==seek
    return fields


for i in (0,reserved-1):
    p,v,o,n,t,seq = rows[vol,i]
    ec = {f['name']:f['value'] for f in r2('ubi_ec_header',p,path) if 'value' in f}
    vid = {f['name']:f['value'] for f in r2('ubi_vid_header',p+v,path) if 'value' in f}
    assert (ec['vid_hdr_offset'],ec['data_offset'],ec['image_seq'])==(v,o,seq)
    assert (vid['vol_id'],vid['lnum'],vid['vol_type'],vid['data_size'])==(vol,i,t,0)
p,_,offset,_,_,_ = rows[vol,0]
expected = struct.unpack_from('>10I',release)
for fn,seek in ((path,p+offset),('fit.itb',0)):
    assert tuple(x['value'] for x in r2('fit_header',seek,fn))==expected
assert tuple(x['value'] & ((1<<64)-1) for x in r2('squashfs_super',0,'rootfs'))==words
print(json.dumps(dict(ubi_base=base,peb_size=geometry,pebs=len(rows),vid_offset=2048,data_offset=4096,
                      volume=dict(id=vol,lebs=reserved,first_peb=rows[vol,0][0],last_peb=rows[vol,reserved-1][0],
                                  leb_size=126976,bytes=len(raw),sha256=sha256(raw).hexdigest()),
                      fit=dict(size=release_size,sha256=digest,erased_tail=len(tail)),
                      rootfs=dict(fit_offset=pos,first_leb=first,last_leb=last,first_file_offset=fs_start,
                                  size=size,bytes_used=words[12],sha256=sha256(fs).hexdigest())),indent=2))
