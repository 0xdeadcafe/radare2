#!/usr/bin/env python3
"""Bounded SquashFS root metadata check after the three pinned wrapper replays."""

from hashlib import sha256
import json
import lzma
from pathlib import Path
import re
import stat
import struct
import subprocess

PAGE = 8192
ABSENT = (1 << 64)-1
READER = '/tmp/unsquashfs'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=20).stdout


def superblock(data):
    require(len(data)>=96 and data[:4]==b'hsqs','not SquashFS v4 LE')
    q = struct.unpack_from('<5I6H8Q',data)
    require(q[9:11]==(4,0) and q[5]==4 and 96<=q[12]<=len(data),'invalid superblock or bytes_used')
    require(96<=q[15]<q[16]<q[17]<q[18]<q[13]<q[12] and q[14]==ABSENT,'invalid selected table positions')
    return q


def scan(data):
    q = superblock(data)
    _,inodes,_,block_size,fragments,_,_,_,ids,_,_,root,used,id_at,_,ino_at,dir_at,frag_at,exp_at = q
    blocks = {}

    def metadata(name,pos,limit):
        require(96<=pos<=limit-2<=used-2,'metadata header outside table bounds')
        word, = struct.unpack_from('<H',data,pos)
        length = word & 0x7fff
        end = pos+2+length
        require(0<length<=PAGE and end<=limit,'invalid metadata record span')
        raw = data[pos+2:end]
        if not word & 0x8000:
            decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ,memlimit=16<<20)
            raw = decoder.decompress(raw,max_length=PAGE+1)
            require(decoder.eof and not decoder.unused_data,'invalid bounded XZ stream')
        require(0<len(raw)<=PAGE,'invalid decoded metadata length')
        blocks[name] = dict(header=pos,end=end,header_word=word,stored=length,decoded=len(raw))
        return raw

    def index(name,at,count,width,item,floor):
        total = count*width
        pages = (total+PAGE-1)//PAGE
        end = at+8*pages
        require(0<=item<count and end<=used,'index outside bytes_used')
        pointers = struct.unpack_from(f'<{pages}Q',data,at)
        require(all(floor<=p<at for p in pointers) and tuple(sorted(set(pointers)))==pointers,
                'index target outside its metadata region')
        page,off = divmod(item*width,PAGE)
        limit = pointers[page+1] if page+1<pages else at
        raw = metadata(name,pointers[page],limit)
        require(len(raw)==min(PAGE,total-page*PAGE),'wrong index payload length')
        return raw[off:off+width],dict(index_start=at,index_end=end,pointers=list(pointers))

    inode_block,off = divmod(root,1<<16)
    inode = metadata('root_inode',ino_at+inode_block,dir_at)
    require(off+32<=len(inode),'root inode crosses scoped metadata block')
    kind,mode,uid_idx,gid_idx,mtime,inode_no = struct.unpack_from('<4H2I',inode,off)
    require(kind==1,'not a basic root directory inode')
    start,links,size,dir_off,parent = struct.unpack_from('<IIHHI',inode,off+16)
    require(3<=size<=PAGE and links>=2,'invalid scoped directory size')
    frag_raw,frag_index = index('fragment',frag_at,fragments,16,0,dir_at)
    directory = metadata('root_directory',dir_at+start,frag_index['pointers'][0])
    end = dir_off+size-3  # SquashFS stores directory byte length plus three.
    require(dir_off<=end<=len(directory),'root directory crosses scoped metadata block')
    names = []
    while dir_off<end:
        require(dir_off+12<=end,'short directory header')
        count,_,_ = struct.unpack_from('<3I',directory,dir_off)
        dir_off += 12
        require(count<256,'invalid directory count')
        for _ in range(count+1):
            require(dir_off+8<=end,'short directory entry')
            _,_,_,length = struct.unpack_from('<HhHH',directory,dir_off)
            dir_off += 8
            require(length<256 and dir_off+length+1<=end,'short directory name')
            names.append(directory[dir_off:dir_off+length+1].decode('ascii'))
            dir_off += length+1

    uid_raw,id_index = index('id',id_at,ids,4,uid_idx,exp_at)
    gid_raw = uid_raw if gid_idx==uid_idx else index('gid',id_at,ids,4,gid_idx,exp_at)[0]
    uid,gid = (int.from_bytes(raw,'little') for raw in (uid_raw,gid_raw))
    exp_raw,exp_index = index('export',exp_at,inodes,8,inode_no-1,frag_at)
    require(int.from_bytes(exp_raw,'little')==root,'root export index does not resolve to root inode')
    start,stored,_ = struct.unpack('<QII',frag_raw)
    require(96<=start<ino_at and 0<(stored & 0xffffff)<=min(block_size,ino_at-start),
            'fragment data extends past file data area')
    return dict(bytes_used=used,blocks=blocks,indices=dict(id=id_index,export=exp_index,fragment=frag_index),
                root=dict(reference=root,inode=inode_no,parent=parent,mode=stat.filemode(stat.S_IFDIR|mode),uid=uid,gid=gid,
                          directory_size=size,entries=names))


def compare(path,outer_start,expected_sha):
    require(path.stat().st_size<=8<<20,'root slice too large')
    data = path.read_bytes()
    require(sha256(data).hexdigest()==expected_sha,'root slice identity mismatch')
    q = superblock(data)
    result = scan(data)
    result.update(wrapper_first_file_offset=outer_start,payload_size=len(data),sha256=expected_sha)
    # Give the independent implementation only bytes inside the filesystem, not wrapper padding.
    view = path.with_suffix('.bounded')
    view.write_bytes(data[:q[12]])
    summary = run(READER,'-s',view)
    for label,n in (('Filesystem size',q[12]),('Block size',q[3]),('Number of inodes',q[1]),
                    ('Number of fragments',q[4]),('Number of ids',q[8])):
        require(re.search(rf'^{label} {n}(?:\s|$)',summary,re.M),'unsquashfs superblock disagreement')
    require('SQUASHFS 4:0' in summary and 'Compression xz' in summary,'unsquashfs version/compression disagreement')
    listing = run(READER,'-processors','1','-UTC','-lln','-max-depth','1',view).splitlines()
    m = re.fullmatch(r'(\S+)\s+(\d+)/(\d+)\s+(\d+)\s+\S+\s+\S+\s+squashfs-root',listing[0])
    root = result['root']
    require(m and m.groups()==tuple(str(root[k]) for k in ('mode','uid','gid','directory_size')),
            'unsquashfs root inode disagreement')
    names = [re.search(r'\s+squashfs-root/([^ /]+)(?: -> .*|\s*)$',line)[1] for line in listing[1:]]
    require(names==root['entries'],'unsquashfs root directory disagreement')
    for ambient in ('false','true'):
        queries = [f'pfj.squashfs_meta @ {b["header"]} @e:cfg.bigendian=false' for b in result['blocks'].values()]
        cmd = ';'.join(['. /corpus/format/firmware.pf',f'e cfg.bigendian={ambient}',*queries,'e cfg.bigendian'])
        *rows,restored = run('r2','-NN','-nq','-e','scr.color=0','-c',cmd,view).splitlines()
        require(restored==ambient,'r2 leaked scoped endian')
        for line,b in zip(rows,result['blocks'].values(),strict=True):
            field, = json.loads(line)
            require((field['offset'],field['value'])==(b['header'],b['header_word']),'r2 metadata header disagreement')
    return result


if __name__=='__main__':
    require(sha256(Path(READER).read_bytes()).hexdigest()==
            '461e1fd9eac39c12e673042807459985636030d5557319343fc3a6ed4ba1677c','unsquashfs executable pin')
    sd = next(p for p in json.loads(Path('sd/layout.json').read_text())['payloads'] if p['node']=='rootfs-1')
    with Path('disk.img').open('rb') as stream:
        stream.seek(sd['disk_offset'])
        require(sd['size']<=8<<20,'SD root slice too large')
        Path('sd/root').write_bytes(stream.read(sd['size']))
    nand = json.loads(Path('nand/layout.json').read_text())['rootfs']
    w6_start,_,w6_sha = json.loads(Path('w6/layout.json').read_text())['members']['sysupgrade-acer_predator-w6/root']
    results = {name:compare(Path(path),offset,digest) for name,path,offset,digest in (
        ('bpi-r3-sd','sd/root',sd['disk_offset'],sd['sha256']),
        ('bpi-r3-mini-nand','nand/rootfs',nand['first_file_offset'],nand['sha256']),
        ('acer-w6','w6/root',w6_start,w6_sha),
    )}
    # Synthetic header-only bounds controls, never passed to the independent reader or r2.
    q = (0x73717368,1,0,262144,1,4,18,0,1,4,0,0,128,120,ABSENT,96,100,104,112)
    fixture = struct.pack('<5I6H8Q',*q)+bytes(32)
    superblock(fixture)
    invalid = bytearray(fixture)
    struct.pack_into('<Q',invalid,72,128)  # Directory table at exclusive bytes_used.
    for data,reason in ((fixture[1:],'not SquashFS'),(fixture[:-1],'invalid superblock'),(invalid,'invalid selected table')):
        try:
            superblock(data)
        except ValueError as exc:
            require(str(exc).startswith(reason),str(exc))
        else:
            raise AssertionError('invalid synthetic bounds accepted')
    print(json.dumps(dict(roots=results,negative_controls=3),indent=2))
