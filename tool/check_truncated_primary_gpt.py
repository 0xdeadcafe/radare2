#!/usr/bin/env python3
"""Bounded primary GPT and reader fallback on the approved partial BPI-R3 SD image."""
import gzip
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
from zlib import crc32

SECTOR=512
PIN='e0cd3d3497a112cbc6fbddce756d35e8a726bfb3db9e64e471accad8a1c67c42'


def need(value,message):
    if not value:
        raise ValueError(message)


def bounded(b,at,n):
    need(n>0 and 0<=at<=at+n<=len(b),'span beyond actual bytes')
    return b[at:at+n]


def parse(b):
    need(len(b)>=3*SECTOR and b[510:512]==b'\x55\xaa','no protective MBR')
    pmbr=[]
    for i in range(4):
        pmbr.append(struct.unpack_from('<B3xB3xII',b,446+16*i))
    need(pmbr[0][1]==0xee and pmbr[0][2]==1,'no first protective entry')
    header=bounded(b,SECTOR,SECTOR)
    need(header[:8]==b'EFI PART','no primary GPT header')
    revision,size,expected=struct.unpack_from('<III',header,8)
    need(revision==0x10000 and 92<=size<=SECTOR,'invalid GPT header size')
    calculated=crc32(header[:16]+bytes(4)+header[20:size])
    need(calculated==expected,'header CRC mismatch')
    here,backup,first,last=struct.unpack_from('<4Q',header,24)
    need(here==1 and 2<=first<=last<backup,'invalid primary GPT coordinates')
    table,n,width,checksum=struct.unpack_from('<QIII',header,72)
    need(2<=table<=16 and 0<n<=128 and width==128,'entry table outside scope')
    entries=bounded(b,table*SECTOR,n*width)
    need(crc32(entries)==checksum,'entry array CRC mismatch')
    parts=[]
    for row in struct.iter_unpack('<16s16sQQQ72s',entries):
        kind,uid,start,end,flags,name=row
        if not any(kind):
            continue
        need(first<=start<=end<=last,'partition outside declared usable LBAs')
        parts.append(dict(name=name.decode('utf-16-le').rstrip('\0'),start_lba=start,end_lba=end,
                          declared_end=(end+1)*SECTOR,stored_bytes=max(0,min(len(b),(end+1)*SECTOR)-start*SECTOR)))
    production,=[r for r in parts if r['name']=='production']
    need(production['start_lba']==131072 and production['declared_end']==536870912,'production metadata changed')
    start=production['start_lba']*SECTOR
    fit=bounded(b,start,40)
    magic,total=struct.unpack_from('>II',fit)
    need(magic==0xd00dfeed and 40<=total<=len(b)-start,'production FIT not in stored bytes')
    return dict(actual_bytes=len(b),complete_sectors=len(b)//SECTOR,trailing_bytes=len(b)%SECTOR,
                primary_header_crc=hex(expected),entry_array_crc=hex(checksum),
                backup_lba=backup,backup_header_present=backup*SECTOR+SECTOR<=len(b),
                protective=dict(start_lba=pmbr[0][2],sectors=pmbr[0][3],legacy_second_type=hex(pmbr[1][1])),
                partitions=parts,fit=dict(disk_offset=start,declared_totalsize=total))


def reject(b,text):
    try:
        parse(b)
    except ValueError as exc:
        assert text in str(exc),exc
    else:
        raise AssertionError('corrupted primary GPT accepted')


if __name__=='__main__':
    archive=Path('/inputs/sdcard.img.gz')
    need(archive.stat().st_size<=32<<20 and sha256(archive.read_bytes()).hexdigest()==PIN,'archive pin mismatch')
    with gzip.open(archive,'rb') as stream:
        disk=stream.read((128<<20)+1)
    need(len(disk)==78905348,'decoded size mismatch')
    report=parse(disk)
    assert report['trailing_bytes']==4 and not report['backup_header_present']
    path=Path('/tmp/partial-disk.img')
    path.write_bytes(disk)
    fdisk=subprocess.run(['fdisk','-l',str(path)],capture_output=True,text=True,timeout=15)
    sfdisk=subprocess.run(['sfdisk','--json',str(path)],capture_output=True,text=True,timeout=15)
    parted=subprocess.run(['parted','-s',str(path),'unit','s','print'],capture_output=True,text=True,timeout=15)
    assert fdisk.returncode==sfdisk.returncode==0 and parted.returncode!=0
    assert 'Disklabel type: dos' in fdisk.stdout and 'GPT' in fdisk.stdout
    table=json.loads(sfdisk.stdout)['partitiontable']
    assert table['label']=='dos' and [(v['start'],v['type']) for v in table['partitions']]==[(1,'ee'),(34,'83')]
    assert 'Partition Table: unknown' in parted.stdout and 'end of file' in parted.stderr
    report['reader_observations']=dict(fdisk='DOS/PMBR fallback',sfdisk='DOS/PMBR fallback',parted='unknown; end-of-file error')
    h=512
    bad=bytearray(disk); bad[h+32]^=1; reject(bad,'header CRC')
    bad=bytearray(disk); bad[2*SECTOR]^=1; reject(bad,'entry array CRC')
    reject(disk[:3*SECTOR],'span beyond actual bytes')
    reject(disk[:67108864],'span beyond actual bytes')
    bad=bytearray(disk); bad[h+72:h+80]=(9999999).to_bytes(8,'little'); reject(bad,'header CRC')
    bad=bytearray(disk); bad[510]=0; reject(bad,'no protective MBR')
    report['negative_controls']=6
    print(json.dumps(report,indent=2))
