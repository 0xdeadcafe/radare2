#!/usr/bin/env python3
"""Check the pinned Bluejay vendor_boot v4 DTB sequence in offline scratch."""

import ctypes
from hashlib import sha1, sha256
import json
from pathlib import Path
import struct
import subprocess


def run(*args):
    return subprocess.run(args,check=True,capture_output=True,timeout=25).stdout


def region(data,offset,size,end):
    if not (0 <= offset <= end <= len(data) and 0 < size <= end-offset):
        raise ValueError('invalid containing range')
    return data[offset:offset+size]


path = Path('/vendor_boot.img')
assert path.stat().st_size==67108864
image = path.read_bytes()
assert sha256(image).hexdigest()=='86593bc8ca7dbab034bdb5b244da705d5831c571e808796f8daed516c8913a3b'
source = Path('/unpack_bootimg.py').read_bytes()
assert sha1(f'blob {len(source)}\0'.encode()+source).hexdigest()=='a3f1a508796b5af54216397b05637f1f5e692a3d'
run('python3','/unpack_bootimg.py','--boot_img',path,'--out','aosp')
magic,version,page,_,_,ramdisk = struct.unpack_from('<8s5I',image)
header,dtb_size,_,table_size,num,entry_size,bc_size = struct.unpack_from('<IIQIIII',image,2096)
assert (magic,version,page,header)==(b'VNDRBOOT',4,2048,2128)
assert table_size==num*entry_size
align = lambda n: (n+page-1)//page*page
dtb_base = align(header)+align(ramdisk)
bc_base = dtb_base+align(dtb_size)+align(table_size)
span = region(image,dtb_base,dtb_size,len(image))
bc = region(image,bc_base,bc_size,len(image))
assert span==Path('aosp/dtb').read_bytes() and bc==Path('aosp/bootconfig').read_bytes()
assert sha256(span).hexdigest()=='3c7ded98045a87db61ad2a17b4f9185e58d29f1fecf2c01754eea00974136a0e'
assert sha256(bc).hexdigest()=='3eb26344acf84de358460ffc481c7438f93f750a3acbbedcb1ecb4cdf146cba8'
assert not bc.endswith(b'#BOOTCONFIG\n')  # Observation about stored bytes only.
try:
    region(image,bc_base,bc_size,bc_base+bc_size-1)
except ValueError:
    pass
else:
    raise AssertionError('short bootconfig bound accepted')

fdt = ctypes.CDLL('/libfdt.so.1')
fdt.fdt_check_full.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
rows = []
offset = 0
while offset < len(span):
    assert len(rows)<2 and offset+40<=len(span)
    words = struct.unpack_from('>10I',span,offset)
    assert words[0]==0xd00dfeed and words[1]>=40
    data = region(span,offset,words[1],len(span))
    assert fdt.fdt_check_full(data,len(data))==0
    assert fdt.fdt_check_full(data,len(data)-1)!=0
    shifted = image[dtb_base+offset+1:dtb_base+offset+1+len(data)]
    assert fdt.fdt_check_full(shifted,len(shifted))!=0
    copy = Path('standalone.dtb')
    copy.write_bytes(data)
    for file,seek in ((path,dtb_base+offset),(copy,0)):
        for mode in ('true','false'):
            cmd = (f'. /firmware.pf;e cfg.bigendian={mode};'
                   f'pfj.fit_header @ {seek} @e:cfg.bigendian=false;e cfg.bigendian')
            out,restored = run('r2','-NN','-nq','-e','scr.color=0','-c',cmd,file).splitlines()
            fields = json.loads(out)
            assert restored.decode()==mode
            assert tuple(f['value'] for f in fields)==words
            assert [f['offset'] for f in fields]==list(range(seek,seek+40,4))
    rows.append(dict(span_offset=offset,file_offset=dtb_base+offset,size=len(data),sha256=sha256(data).hexdigest()))
    offset += len(data)  # No implicit padding inside this DTB span.
assert offset==dtb_size and [r['size'] for r in rows]==[268095,268081]
print(json.dumps(dict(dtbs=rows,bootconfig=dict(file_offset=bc_base,size=bc_size,stored_trailer=False)),indent=2))
