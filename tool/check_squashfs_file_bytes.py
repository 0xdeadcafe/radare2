#!/usr/bin/env python3
"""Reconstruct two scoped regular files on each pinned OpenWrt SquashFS."""
from hashlib import sha256
import json
import lzma
from pathlib import Path
import struct
import subprocess

from check_squashfs_metadata import superblock


def need(ok,why):
    if not ok:
        raise ValueError(why)


def take(blob,at,size,limit):
    need(0<=at<=at+size<=min(len(blob),limit) and size>0,'bytes outside scoped span')
    return blob[at:at+size]


def xz(raw,limit):
    d = lzma.LZMADecompressor(format=lzma.FORMAT_XZ,memlimit=16<<20)
    data = d.decompress(raw,max_length=limit+1)
    need(d.eof and not d.unused_data and 0<len(data)<=limit,'invalid bounded XZ extent')
    return data


class View:
    def __init__(self,blob):
        self.blob = blob
        q = superblock(blob)
        self.block_size,self.fragments = q[3:5]
        self.root,self.used,_,_,self.it,self.dt,self.ft,_ = q[11:]
        need(self.block_size==262144,'unexpected filesystem block size')

    def metadata(self,at,stop):
        need(at>=self.it,'metadata before inode table')
        word, = struct.unpack('<H',take(self.blob,at,2,stop))
        size = word&0x7fff
        need(0<size<=8192,'metadata block size out of scope')
        raw = take(self.blob,at+2,size,stop)
        return (raw if word&0x8000 else xz(raw,8192)),at+2+size

    def window(self,at,offset,n,stop):
        need(0<=offset<8192 and 0<n<=8192,'invalid metadata window')
        data,at = self.metadata(at,stop)
        need(offset<len(data),'metadata offset outside initial block')
        while len(data)<offset+n:
            block,at = self.metadata(at,stop)
            data += block
        return take(data,offset,n,len(data))

    def inode(self,block,off,n):
        return self.window(self.it+block,off,n,self.dt)

    def child(self,block,off,name):
        h = self.inode(block,off,32)
        typ, = struct.unpack_from('<H',h)
        if typ==1:
            start,_,n,pos,_ = struct.unpack_from('<IIHHI',h,16)
        elif typ==8:
            h = self.inode(block,off,40)
            _,n,start,_,_,pos,_ = struct.unpack_from('<4I2HI',h,16)
        else:
            raise ValueError('not a directory inode')
        data = self.window(self.dt+start,pos,n-3,self.ft)
        at = 0
        while at<len(data):
            count,ibase,_ = struct.unpack('<3I',take(data,at,12,len(data)))
            at += 12
            need(count<256,'directory entry count out of scope')
            for _ in range(count+1):
                child,_,kind,length = struct.unpack('<HhHH',take(data,at,8,len(data)))
                at += 8
                need(length<256,'directory name too long')
                raw = take(data,at,length+1,len(data))
                if raw==name.encode('ascii'):
                    return ibase,child
                at += length+1
        raise ValueError('scoped file not found')

    def stored(self,at,encoded):
        n = encoded&0xffffff
        need(encoded>>25==0 and 96<=at and 0<n<=self.block_size,'invalid stored data extent size or base')
        raw = take(self.blob,at,n,self.it)
        data = raw if encoded&(1<<24) else xz(raw,self.block_size)
        return data,dict(file_offset=at,stored_bytes=n,decoded_bytes=len(data),uncompressed=bool(encoded&(1<<24)))

    def fragment(self,index,inside,length):
        need(0<=index<self.fragments,'invalid fragment index')
        page,offset = divmod(index*16,8192)
        ptr, = struct.unpack('<Q',take(self.blob,self.ft+page*8,8,self.used))
        at,encoded,_ = struct.unpack('<QII',self.window(ptr,offset,16,self.ft))
        raw,info = self.stored(at,encoded)
        return take(raw,inside,length,len(raw)),info | dict(index=index,decoded_offset=inside,metadata_file_offset=ptr)

    def file(self,path):
        block,off = divmod(self.root,1<<16)
        for name in path.split('/'):
            block,off = self.child(block,off,name)
        head = self.inode(block,off,32)
        kind, = struct.unpack_from('<H',head)
        if kind==2:
            first,frag,inside,size = struct.unpack_from('<4I',head,16)
            hsize = 32
        elif kind==9:
            head = self.inode(block,off,56)
            first,size,sparse,_,frag,inside,_ = struct.unpack_from('<3Q4I',head,16)
            need(sparse==0,'sparse regular file outside scoped evidence')
            hsize = 56
        else:
            raise ValueError('not a regular file')
        need(0<size<=2<<20,'file size outside scope')
        blocks,tail = divmod(size,self.block_size)
        n = blocks+(1 if tail and frag==0xffffffff else 0)
        data,spans = bytearray(),[]
        if n:
            raw = self.inode(block,off,hsize+4*n)[hsize:]
            for i,(word,) in enumerate(struct.iter_unpack('<I',raw)):
                part,info = self.stored(first,word)
                need(len(part)==min(self.block_size,size-i*self.block_size),'incorrect decoded regular block size')
                spans.append(info)
                data.extend(part)
                first += info['stored_bytes']
        fragment = None
        if tail and frag!=0xffffffff:
            part,fragment = self.fragment(frag,inside,tail)
            data.extend(part)
        need(len(data)==size,'file size disagreement')
        return bytes(data),dict(inode_block=block,inode_offset=off,file_bytes=size,extents=spans,fragment=fragment)


def reject(func,args,reason):
    try:
        func(*args)
    except ValueError as exc:
        assert reason in str(exc),exc
    else:
        raise AssertionError('invalid file coordinates accepted')


def compare(path,expected_hash):
    assert path.stat().st_size<=8<<20
    raw = path.read_bytes()
    assert sha256(raw).hexdigest()==expected_hash
    view = View(raw)
    # Do not let the oracle consume bytes outside the filesystem declaration.
    bounded = path.with_suffix('.fs')
    bounded.write_bytes(raw[:view.used])
    result = {}
    for name in ('etc/openwrt_release','bin/busybox'):
        data,details = view.file(name)
        oracle = subprocess.run(['/tmp/unsquashfs','-processors','1','-cat',bounded,name],
                                check=True,capture_output=True,timeout=20).stdout
        assert oracle==data
        result[name] = details | {'sha256':sha256(data).hexdigest()}
    release = result['etc/openwrt_release']['fragment']
    assert release and result['bin/busybox']['extents']
    assert result['etc/openwrt_release']['sha256']=='9621e6dcb24c4476fb54335277133bcaf143233496155d78b7176a459b43faf8'
    reject(view.fragment,(view.fragments,0,1),'invalid fragment index')
    reject(view.fragment,(release['index'],release['decoded_bytes'],1),'outside scoped span')
    reject(view.stored,(view.it-1,2),'outside scoped span')
    reject(view.stored,(0,2),'invalid stored data extent')
    return dict(files=result,bytes_used=view.used,negative_controls=4)


if __name__=='__main__':
    oracle = Path('/tmp/unsquashfs')
    assert oracle.stat().st_size<1<<20 and sha256(oracle.read_bytes()).hexdigest()== '461e1fd9eac39c12e673042807459985636030d5557319343fc3a6ed4ba1677c'
    sd = next(x for x in json.loads(Path('sd/layout.json').read_text())['payloads'] if x['node']=='rootfs-1')
    assert sd['size']<=8<<20
    with Path('disk.img').open('rb') as stream:
        stream.seek(sd['disk_offset'])
        Path('sd/root').write_bytes(stream.read(sd['size']))
    nand = json.loads(Path('nand/layout.json').read_text())['rootfs']['sha256']
    w6 = json.loads(Path('w6/layout.json').read_text())['members']['sysupgrade-acer_predator-w6/root'][2]
    print(json.dumps({name:compare(Path(path),pin) for name,path,pin in (
        ('bpi-r3-sd','sd/root',sd['sha256']),('bpi-r3-mini-nand','nand/rootfs',nand),('acer-w6','w6/root',w6))},indent=2))
