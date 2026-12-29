#!/usr/bin/env python3
"""Cross-check the pinned Acer Predator W6 release tar in offline scratch."""

import ctypes
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import tarfile


def run(*args):
    return subprocess.run(args, capture_output=True, check=True, timeout=20).stdout


path = Path('/inputs/w6.bin')
assert path.stat().st_size == 10690866
outer = path.read_bytes()
assert sha256(outer).hexdigest() == 'cf365160b41813e2252f53812555ab3eded48ed0ebbc4c8ffb2d8b316df17bbb'
board = 'acer_predator-w6'
base = 'sysupgrade-'+board
names = [base + '/' + name for name in ('CONTROL','kernel','root')]
listing = run('tar','--block-number','-tvf',path).decode()
blocks = {name:int(re.search(r'^block (\d+): .* '+re.escape(name)+r'$',listing,re.M)[1])*512 for name in names}
assert run('bsdtar','-tf',path).decode().splitlines() == [base+'/']+names
ranges = {}
with tarfile.open(path,'r:') as archive:
    assert [m.name for m in archive] == [base]+names
    for name in names:
        member = archive.getmember(name)
        assert member.isfile() and member.offset == blocks[name]
        start, end = member.offset_data, member.offset_data+member.size
        assert start == blocks[name]+512 and start < end <= len(outer)
        data = outer[start:end]
        assert data == archive.extractfile(member).read() == run('bsdtar','-xOf',path,name)
        ranges[name] = (start,end,sha256(data).hexdigest())
        Path(name.split('/')[-1]).write_bytes(data)
assert Path('CONTROL').read_bytes() == ('BOARD='+board+'\n').encode()
root_start, root_end, _ = ranges[names[2]]
assert outer[root_end:root_end+1024] == bytes(1024)  # Two tar end blocks, before trailer.
try:
    with tarfile.open(fileobj=io.BytesIO(outer[:root_end-1]),mode='r:') as short:
        short.extractfile(names[2]).read()
except tarfile.ReadError:
    pass
else:
    raise AssertionError('short tar member was accepted')


def r2(file, command):
    return run('r2','-NN','-nq','-e','scr.color=0','-c',command,file).decode()


def header(file, fmt, start, layout):
    raw = Path(file).read_bytes()
    vals = struct.unpack_from(layout,raw,start)
    fields = json.loads(r2(file,f'. /corpus/format/firmware.pf;pfj.{fmt} @ {start} @e:cfg.bigendian=false'))
    assert tuple(f['value'] & ((1<<64)-1) for f in fields)==vals
    assert fields[0]['offset']==start
    return vals


kernel_start,kernel_end,_ = ranges[names[1]]
fit = header(path,'fit_header',kernel_start,'>10I')
assert fit == header('kernel','fit_header',0,'>10I') and fit[:2]==(0xd00dfeed,kernel_end-kernel_start)
run('/dumpimage','-T','flat_dt','-p','1','-o','fdt','kernel')
dtb = Path('fdt').read_bytes()
kernel = Path('kernel').read_bytes()
dtb_rel = kernel.index(dtb)
assert kernel.find(dtb,dtb_rel+1)==-1
assert struct.unpack_from('>II',dtb)==(0xd00dfeed,len(dtb))
fdt = ctypes.CDLL('/libfdt.so.1')
fdt.fdt_check_full.argtypes = [ctypes.c_void_p,ctypes.c_size_t]
assert fdt.fdt_check_full(dtb,len(dtb))==0 and fdt.fdt_check_full(dtb,len(dtb)-1)!=0
assert run('/fdtget','-ts','fdt','/','compatible').split()==[b'acer,predator-w6',b'mediatek,mt7986a']
assert header(path,'fit_header',kernel_start+dtb_rel,'>10I') == header('fdt','fit_header',0,'>10I')

root = header(path,'squashfs_super',root_start,'<5I6H8Q')
assert root == header('root','squashfs_super',0,'<5I6H8Q')
assert root[0]==0x73717368 and root[3]==262144 and root[12]==6520980
def fits_superblock(data):
    return len(data) >= 96 and 96 <= struct.unpack_from('<Q',data,40)[0] <= len(data)


assert fits_superblock(outer[root_start:root_end])
assert not fits_superblock(outer[root_start:root_start+root[12]-1])
assert b'6520980 bytes' in run('file','-b','root')
for db in ('', ' /corpus/magic/firmware.magic'):
    assert 'POSIX tar archive (GNU)' in r2(path,'b 512;pm'+db+' @ 0')
    text = r2(path,'b 512;pm'+db+f' @ {root_start};pm{db} @ {root_start+1}').splitlines()
    assert ('Squashfs filesystem' in text[0]) == (not db) and 'Squashfs filesystem' not in text[1]
print(json.dumps(dict(members=ranges,tar_end_blocks_start=root_end,trailing_bytes=len(outer)-root_end,
                      dtb=dict(fit_offset=dtb_rel,outer_offset=kernel_start+dtb_rel,size=len(dtb)),
                      squashfs_bytes_used=root[12]),indent=2))
