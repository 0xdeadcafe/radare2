"""Raw file backing for the deliberately narrow schema-2 flag-only gate."""

import re
import struct


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def elf64(header, read):
    require(header[:7]==b'\x7fELF\x02\x01\x01','expected ELF64 LE')
    kind,machine,version,_,phoff,_,_,ehsize,entrysize,count,_,_,_ = struct.unpack_from('<HHIQQQI6H',header,16)
    require(kind in (2,3) and machine==62 and version==1 and ehsize==64 and entrysize==56 and
            phoff>=64 and 0<count<=128,'unsupported ELF program-header layout or machine')
    segments = []
    for typ,flags,off,va,_,filesz,memsz,_ in struct.iter_unpack('<II6Q',read(phoff,count*56)):
        if typ==1:
            require(filesz<=memsz and va+memsz<=1<<64,'invalid ELF LOAD extent')
            if not memsz:
                continue
            if filesz:
                read(off+filesz-1,1)
            segments.append((va,memsz,off,filesz,bool(flags&1)))
    require(segments,'no ELF LOAD segments')
    return 'x86_64',min(s[0] for s in segments),segments,None


def pe(header, read):
    require(header[:2]==b'MZ','expected PE DOS header')
    at, = struct.unpack_from('<I',header,60)
    require(64<=at<=1<<20,'PE header offset outside scope')
    nt = read(at,24)
    require(nt[:4]==b'PE\0\0','expected PE signature')
    cpu,n,_,_,_,optsize,_ = struct.unpack_from('<HHIIIHH',nt,4)
    require(cpu in (0x8664,0x14c) and 0<n<=96 and 96<=optsize<=512,'unsupported PE machine or header extent')
    opt = read(at+24,optsize)
    x64 = cpu==0x8664
    magic,base_at,dir_at = (0x20b,24,112) if x64 else (0x10b,28,96)
    require(len(opt)>=dir_at and struct.unpack_from('<H',opt)[0]==magic,'PE optional header mismatch')
    base, = struct.unpack_from('<Q' if x64 else '<I',opt,base_at)
    image_size,headers_size = struct.unpack_from('<II',opt,56)
    require(base+image_size<=1<<(64 if x64 else 32) and headers_size<=image_size,'invalid PE image extent')
    directories, = struct.unpack_from('<I',opt,dir_at-4)
    require(directories<=(optsize-dir_at)//8,'truncated PE data directories')
    export = None
    if directories:
        rva,size = struct.unpack_from('<II',opt,dir_at)
        require((rva==size==0) or (0<rva<rva+size<=image_size),'invalid PE export directory range')
        if size:
            export = base+rva,base+rva+size
    table_at = at+24+optsize
    require(table_at+40*n<=headers_size,'PE section table outside headers')
    sections = []
    for _,vsize,rva,raw_size,raw_off,_,_,_,_,flags in struct.iter_unpack('<8s6I2HI',read(table_at,40*n)):
        require(rva+vsize<=image_size,'PE section outside image')
        if raw_size:
            require(raw_off>=headers_size,'PE raw section overlaps headers')
            read(raw_off+raw_size-1,1)
        if vsize:
            sections.append((base+rva,vsize,raw_off,min(vsize,raw_size),bool(flags&0x20000000)))
    require(sections,'no PE sections')
    if export:
        offset,stop = export
        region(sections,offset,stop-offset)
    return 'x86_64' if x64 else 'i386',base,sections,export


def region(regions,va,size):
    require(0<=va<va+size<=1<<64,'invalid label span')
    matches = [r for r in regions if va<r[0]+r[1] and r[0]<va+size]
    require(len(matches)==1,'image VA unmapped or ambiguous')
    start,_,offset,backed,executable = matches[0]
    delta = va-start
    require(0<=delta and delta+size<=backed,'label span is not wholly file-backed')
    return offset+delta,executable


def verify_spans(record, artifact, asset):
    file_size = artifact.stat().st_size
    with artifact.open('rb') as f:
        def read(at,size):
            require(0<=at<=file_size-size,'coordinate structure outside file')
            f.seek(at)
            b = f.read(size)
            require(len(b)==size,'short coordinate structure')
            return b

        fmt = record.get('format')
        require(fmt in ('elf','pe'),'expected elf or pe format')
        machine,base,regions,export = (elf64 if fmt=='elf' else pe)(read(0,64),read)
    require(machine==record.get('machine'),'machine mismatch')
    require(type(record.get('image_base')) is int and base==record['image_base'],'image_base mismatch')
    require(asset.stat().st_size<=1<<20,'label asset out of scope')
    result = {}
    for line in asset.read_bytes().decode('ascii').split('\n'):
        if not line:
            continue
        match = re.fullmatch(r'f ((code|data)\.[a-zA-Z0-9_.]{1,100}) ([1-9][0-9]{0,9}) @ (0x[0-9a-fA-F]{1,16})',line)
        require(match,'expected only literal flag lines with a size and image VA')
        name,kind,size,va = match.groups()
        require(name not in result,'duplicate flag name')
        va,size = int(va,16),int(size)
        offset,executable = region(regions,va,size)
        if kind=='code' and export:
            require(va+size<=export[0] or va>=export[1],'code overlaps the PE export directory')
        require(executable==(kind=='code'),'label role disagrees with executable mapping')
        result[name] = dict(image_va=va,file_offset=offset,size=size)
    require(result,'expected at least one label span')
    return result
