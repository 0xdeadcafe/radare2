#!/usr/bin/env python3
"""Bound PE certificate file offsets and relocation RVAs; do not verify signatures."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import pefile

PINS = {'x64':('0ef1d5fbf26da8daa38abc232340bb8c63f370896e8b910f4eb2e6b1c9e07d4a',
               0xc6000,0xc5000,0x4218,0x3fc),
        'x86':('02947a75d9a1bc642bff61e48e6cc3dd081bf687ee7971036e0eecdb3fe7202b',
               0xa2000,0x9d000,0x3ce8,0x4ae8)}


def need(ok,reason):
    if not ok:
        raise ValueError(reason)


def run(*args):
    return subprocess.run(args,check=True,capture_output=True,text=True,timeout=30).stdout


def inspect(data):
    need(len(data)>512 and data[:2]==b'MZ','short DOS header')
    pe, = struct.unpack_from('<I',data,0x3c)
    need(0<pe<=len(data)-256 and data[pe:pe+4]==b'PE\0\0','invalid PE offset')
    machine,count,_,_,_,osize,_ = struct.unpack_from('<HHIIIHH',data,pe+4)
    need(machine in (0x8664,0x14c) and 0<count<40 and osize>=120 and pe+24+osize+count*40<=len(data),'invalid PE layout')
    opt=pe+24
    magic,=struct.unpack_from('<H',data,opt)
    need(magic==(0x20b if machine==0x8664 else 0x10b),'wrong PE width')
    dirs=opt+(112 if magic==0x20b else 96)
    need(dirs+11*8<=opt+osize,'short data directories')
    cert,size=struct.unpack_from('<II',data,dirs+4*8)
    reloc,rsize=struct.unpack_from('<II',data,dirs+5*8)
    need(cert>0 and size>=8 and cert%8==0 and size%8==0 and cert+size<=len(data),'missing or unbounded certificate')
    need(reloc>0 and rsize>=8,'missing base relocation table')
    sections=[]
    for i in range(count):
        name,vsize,rva,rawsize,off=struct.unpack_from('<8s4I',data,opt+osize+i*40)
        need(off+rawsize<=len(data),'section outside file')
        sections.append((name.rstrip(b'\0').decode('ascii'),rva,vsize,off,rawsize))
    def mapped(rva,size):
        hits=[(name,off+rva-start) for name,start,vsize,off,rawsize in sections
              if start<=rva and rva+size<=start+rawsize and rva+size<=start+max(vsize,rawsize)]
        need(len(hits)==1,'RVA not uniquely backed')
        return hits[0]
    name,roff=mapped(reloc,rsize)
    need(name=='.reloc','relocation not in .reloc')
    need(all(cert+size<=off or off+rawsize<=cert for _,_,_,off,rawsize in sections),'certificate overlaps mapped section')
    records=[]
    at=cert
    while at<cert+size:
        need(at+8<=cert+size,'short WIN_CERTIFICATE')
        length,revision,kind=struct.unpack_from('<IHH',data,at)
        need(length>=8 and at+length<=cert+size,'invalid WIN_CERTIFICATE length')
        records.append((at,length,revision,kind))
        need(len(records)<=32,'too many certificate records')
        at+=(length+7)&~7
    need(at==cert+size,'certificate padding beyond table')
    return dict(machine=hex(machine),security_file_offset=cert,security_size=size,
                reloc_rva=reloc,reloc_file_offset=roff,reloc_size=rsize,
                records=[dict(file_offset=pos,length=n,revision=hex(rev),type=hex(kind)) for pos,n,rev,kind in records],
                directory_field_file_offset=dirs+4*8)


def negative(original,reason,patch):
    blob=bytearray(original)
    patch(blob)
    try:
        inspect(blob)
    except ValueError as error:
        assert reason in str(error),error
    else:
        raise AssertionError('invalid PE certificate accepted')


def verify(path,label):
    pin,cert,roff,size,rsize=PINS[label]
    assert path.stat().st_size<2<<20
    data=path.read_bytes()
    assert sha256(data).hexdigest()==pin
    row=inspect(data)
    assert (row['security_file_offset'],row['reloc_file_offset'],row['security_size'],row['reloc_size'])==(cert,roff,size,rsize)
    assert len(row['records'])==1 and row['records'][0]['length']==size
    assert row['records'][0]['revision']=='0x200' and row['records'][0]['type']=='0x2'
    third=pefile.PE(data=data,fast_load=True)
    sec,rel=third.OPTIONAL_HEADER.DATA_DIRECTORY[4:6]
    assert (sec.VirtualAddress,sec.Size,rel.VirtualAddress,rel.Size)==(cert,size,row['reloc_rva'],rsize)
    assert third.get_offset_from_rva(row['reloc_rva'])==roff
    llvm=run('llvm-readobj','--file-headers',str(path))
    for field,value in (('CertificateTableRVA',cert),('CertificateTableSize',size),
                        ('BaseRelocationTableRVA',row['reloc_rva']),('BaseRelocationTableSize',rsize)):
        assert re.search(r'\b'+field+r': 0x([0-9A-Fa-f]+)',llvm)[1] == f'{value:X}'
    relocations=run('llvm-readobj','--coff-basereloc',str(path))
    assert ('Type: DIR64' if label=='x64' else 'Type: HIGHLOW') in relocations
    obj=run('objdump','-p',str(path))
    for index,at,n in ((4,cert,size),(5,row['reloc_rva'],rsize)):
        fields = re.search(r'^Entry '+str(index)+r' ([0-9a-f]+) ([0-9a-f]+)',obj,re.M)
        assert fields and tuple(int(v,16) for v in fields.groups())==(at,n)
    sections=json.loads(run('r2','-NN','-q','-e','scr.color=0','-c','iSj',str(path)))
    (section,)=[x for x in sections if x['name']=='.reloc']
    assert section['paddr']==roff and section['vaddr']==third.OPTIONAL_HEADER.ImageBase+row['reloc_rva']
    # File offset == RVA numerically in AMD64, but maps to different bytes.
    if label=='x64':
        assert row['reloc_rva']==cert and roff!=cert
    d=row['directory_field_file_offset']
    negative(data,'missing or unbounded',lambda b:struct.pack_into('<II',b,d,0,0))
    negative(data,'missing or unbounded',lambda b:struct.pack_into('<II',b,d,len(data)-8,size))
    negative(data,'certificate overlaps',lambda b:struct.pack_into('<II',b,d,roff,8))
    negative(data,'invalid WIN_CERTIFICATE',lambda b:struct.pack_into('<I',b,cert,7))
    negative(data,'invalid WIN_CERTIFICATE',lambda b:struct.pack_into('<I',b,cert,size+1))
    return row | dict(sha256=pin,negative_controls=5)


if __name__=='__main__':
    print(json.dumps({label:verify(Path('/inputs/kernel32-'+label+'.dll'),label) for label in PINS},indent=2))
