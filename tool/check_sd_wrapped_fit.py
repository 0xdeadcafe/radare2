#!/usr/bin/env python3
"""Validate the pinned BPI-R3 production FIT in its published SD-card image."""

import gzip
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
from zlib import crc32


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=25).stdout


archive = Path('/inputs/sdcard.img.gz')
fit = Path('/inputs/squashfs-sysupgrade.itb')
for path, digest in (
    (archive, 'e0cd3d3497a112cbc6fbddce756d35e8a726bfb3db9e64e471accad8a1c67c42'),
    (fit, 'e4960b641a812f03596cf8adfae3be4a4576e823feaa73158a39d73b415c3f3d'),
):
    assert path.stat().st_size <= 32 << 20 and sha256(path.read_bytes()).hexdigest() == digest
with gzip.open(archive) as stream:
    disk = stream.read((128 << 20)+1)
assert len(disk) == 78905348
sector = 512
assert disk[sector:sector+8] == b'EFI PART'
header_size, header_crc = struct.unpack_from('<II',disk,sector+12)
assert 92 <= header_size <= sector
head = disk[sector:sector+header_size]
assert crc32(head[:16]+bytes(4)+head[20:]) == header_crc
lba, count, width, entry_crc = struct.unpack_from('<QIII',head,72)
assert 0 < count <= 128 and width == 128 and 2 <= lba <= 16
entries = disk[sector*lba:sector*lba+count*width]
assert len(entries) == count*width and crc32(entries) == entry_crc
parts = [entry for entry in struct.iter_unpack('<16s16sQQQ72s',entries)
         if any(entry[0]) and entry[-1].decode('utf-16-le').rstrip('\0') == 'production']
(part,) = parts
base, part_end = part[2]*sector,(part[3]+1)*sector
assert 0 < base < len(disk) <= part_end

Path('/tmp/disk.img').write_bytes(disk)
inside = Path('/tmp/production.itb')
inside.write_bytes(disk[base:])
header = struct.unpack_from('>10I',disk,base)
assert header[:2] == (0xd00dfeed,4096)
for file, start in (('/tmp/disk.img',base),(inside,0)):
    fields = json.loads(run('r2','-NN','-nq','-e','scr.color=0','-c',
                       f'. /firmware.pf; pfj.fit_header @ {start} @e:cfg.bigendian=false',file))
    assert [f['offset'] for f in fields] == [start+i*4 for i in range(10)]
    assert tuple(f['value'] for f in fields) == header


def span(start, size, image_base, limit):
    if not (header[1] <= start and 0 < size <= limit-image_base-start):
        raise ValueError('payload outside bounded FIT')
    return image_base+start, image_base+start+size


nodes = run('/fdtget','-l',inside,'/images').decode().splitlines()
assert nodes == run('/fdtget','-l',fit,'/images').decode().splitlines() and len(nodes) == 8
results = []
for index, name in enumerate(nodes):
    values = []
    for file in (fit,inside):
        def prop(key):
            return run('/fdtget','-t','x','-d','absent',file,'/images/'+name,key).strip()
        assert prop('data-offset') == prop('data') == b'absent'
        values.append(tuple(int(prop(key),16) for key in ('data-position','data-size')))
    (pos, size), other = values
    assert (pos,size) == other
    start, end = span(pos,size,base,min(len(disk),part_end))
    data = disk[start:end]
    for file in (fit,inside):
        output = f'/tmp/payload-{index}'
        run('/dumpimage','-T','flat_dt','-p',str(index),'-o',output,file)
        assert Path(output).read_bytes() == data
        Path(output).unlink()
    assert disk[start+1:end+1] != data  # Deliberately wrong container base.
    try:
        span(pos,size,base,end-1)
    except ValueError:
        pass
    else:
        raise AssertionError('out-of-range payload accepted')
    results.append(dict(node=name,fit_offset=pos,disk_offset=start,size=size,sha256=sha256(data).hexdigest()))
print(json.dumps(dict(fit_base=base, declared_partition_end=part_end, image_end=len(disk), payloads=results),indent=2))
