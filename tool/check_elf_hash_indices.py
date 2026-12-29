#!/usr/bin/env python3
"""Bound ELF SysV/GNU/MIPS-XHASH lookup indices on pinned libc releases."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory

PINS = {'glibc':('/libc.so.6','5884f2c5fdfcfca450fe536c1fba8c36d89d84fb0f851522078343b402bbccd9'),
        'rg':('/rg','d5176268d4015a67063d00c3b4844c2daf9a775550565c05115945d514680822'),
        'arm_sdk':('/sdk/arm/lib/libc.so','b0721dc35cb7b507f1b86d7bd9e96d63d54d6e45ccf481cb3c2e1e84a5561621'),
        'mips_sdk':('/sdk/mips/lib/libc.so','85f2cc7619506766eb23608719f34a24d6e50361fd48b764d29823b5adf31f12'),
        'arm_release':('/tmp/0b969c17c907.so','0b969c17c907ade793c1c78027ebbde89147f11ca1b72c237cbc11280d1f2ecb'),
        'mips_release':('/tmp/ef1431526437.so','ef143152643796cebb1826de3a1ebaf70e0b8050d0b958a827077a8b6f8e813b')}
GN=0x6ffffef5; MX=0x70000036


def need(ok,reason):
    if not ok: raise ValueError(reason)


def run(*args,source=None):
    return subprocess.run(args,input=source,text=True,check=True,capture_output=True,timeout=30).stdout


def gnuhash(name):
    value=5381
    for c in name.encode(): value=(value*33+c)&0xffffffff
    return value


def elfhash(name):
    value=0
    for c in name.encode():
        value=(value<<4)+c
        high=value&0xf0000000
        if high: value^=high>>24
        value&=~high
    return value


class Index:
    def __init__(self,b):
        self.b=b
        need(len(b)>=64 and b[:4]==b'\x7fELF' and b[4] in (1,2) and b[5] in (1,2),'wrong ELF class or endian')
        self.bits=32 if b[4]==1 else 64
        self.endian='<' if b[5]==1 else '>'
        u=self.endian
        machine,=struct.unpack_from(u+'H',b,18)
        need((self.bits,machine) in ((64,62),(64,183),(32,8)),'unexpected ELF machine')
        if self.bits==64:
            ph,=struct.unpack_from(u+'Q',b,32)
            stride,count=struct.unpack_from(u+'HH',b,54)
            fmt=u+'II6Q'
        else:
            ph,=struct.unpack_from(u+'I',b,28)
            stride,count=struct.unpack_from(u+'HH',b,42)
            fmt=u+'8I'
        need(stride==struct.calcsize(fmt) and 0<count<=128 and ph+count*stride<=len(b),'invalid PHDRs')
        rows=list(struct.iter_unpack(fmt,b[ph:ph+count*stride]))
        self.loads=[]; dynamic=[]
        for row in rows:
            kind=row[0]
            if self.bits==64: _,_,off,va,_,size,_,_=row
            else: _,off,va,_,size,_,_,_=row
            if kind==1: self.loads.append((va,off,size))
            if kind==2: dynamic.append((off,size))
        need(len(dynamic)==1 and dynamic[0][1]<=1<<20,'invalid dynamic table')
        start,size=dynamic[0]
        need(start+size<=len(b),'dynamic table outside file')
        tagfmt=u+('qQ' if self.bits==64 else 'iI')
        need(size%struct.calcsize(tagfmt)==0,'dynamic table stride')
        self.tags={}
        for key,value in struct.iter_unpack(tagfmt,b[start:start+size]):
            if key==0:break
            if key in (4,GN,MX,5,6,10,11):
                need(key not in self.tags,'duplicate scoped dynamic tag')
            self.tags.setdefault(key,value)
        need(5 in self.tags and 6 in self.tags and 10 in self.tags and 11 in self.tags,'missing symbol/string table')
        self.st=self.offset(self.tags[5],self.tags[10]); self.sym=self.offset(self.tags[6],self.tags[11])
        need(self.tags[11]==(24 if self.bits==64 else 16),'symbol stride')
        self.nchain=None
        if 4 in self.tags:
            pos=self.offset(self.tags[4],8)
            nb,nc=struct.unpack_from(u+'II',b,pos)
            need(0<nb<10000 and 0<nc<100000 and pos+8+4*(nb+nc)<=len(b),'SysV table bounds')
            self.offset(self.tags[4],8+4*(nb+nc))
            self.sysv=(pos,nb,nc)
            self.nchain=nc
        self.gnu={}
        for kind in (GN,MX):
            if kind not in self.tags:continue
            need(kind!=MX or (self.bits,machine,self.endian)==(32,8,'>'),'MIPS XHASH scope')
            pos=self.offset(self.tags[kind],16)
            nb,so,bs,shift=struct.unpack_from(u+'4I',b,pos)
            word=self.bits//8
            beg=pos+16+bs*word
            chains=beg+nb*4
            need(0<nb<=10000 and 0<bs<10000 and so<100000 and shift<64,'GNU-style header bounds')
            need(chains<=len(b) and self.offset(self.tags[kind],chains-pos)==pos,'GNU-style bucket bounds')
            # GNU tables precede dynsym on the pinned shared libraries. rg has empty buckets.
            boundary=self.sym if self.sym>chains else self.st
            limit=(boundary-chains)//4
            if kind==MX:
                need(self.nchain is not None,'MIPS XHASH without SysV symbol count')
                limit=self.nchain-so
                self.offset(self.tags[kind],chains-pos+limit*8)
            else:
                need(0<=limit<=100000,'GNU chain outside next table')
                last=so
                for bucket in struct.iter_unpack(u+'I',b[beg:beg+nb*4]):
                    i=bucket[0]
                    if not i:continue
                    need(so<=i<so+limit,'GNU bucket outside chain')
                    while i<so+limit:
                        v,=struct.unpack_from(u+'I',b,chains+4*(i-so))
                        i+=1
                        if v&1:break
                    else:raise ValueError('unterminated GNU chain')
                    last=max(last,i)
                limit=last-so
            need(chains+limit*4<=len(b),'GNU chain bounds')
            self.gnu[kind]=(pos,nb,so,bs,shift,beg,chains,limit)

    def offset(self,va,n):
        matches=[off+va-start for start,off,size in self.loads if start<=va and n<=size-(va-start) and off+va-start+n<=len(self.b)]
        need(len(matches)==1,'table not uniquely file-backed')
        return matches[0]

    def name(self,index):
        need(0<=index<(self.nchain or 100000),'symbol index outside scope')
        pos=self.sym+index*self.tags[11]
        need(pos+self.tags[11]<=len(self.b),'symbol outside file')
        off,=struct.unpack_from(self.endian+'I',self.b,pos)
        need(off<self.tags[10],'symbol name outside string table')
        first=self.st+off
        end=self.b.find(b'\0',first,self.st+self.tags[10])
        need(end>=first,'unterminated symbol')
        return self.b[first:end].decode('utf-8')

    def lookup(self,name,kind):
        u=self.endian; b=self.b
        if kind==4:
            pos,nb,nc=self.sysv
            buckets=pos+8; links=buckets+4*nb
            idx,=struct.unpack_from(u+'I',b,buckets+4*(elfhash(name)%nb))
            for _ in range(nc):
                need(idx<nc,'SysV bucket/chain outside symbol table')
                if idx==0:return None
                if self.name(idx)==name:return idx
                idx,=struct.unpack_from(u+'I',b,links+4*idx)
            raise ValueError('cyclic SysV chain')
        pos,nb,so,bs,shift,beg,chains,limit=self.gnu[kind]
        h=gnuhash(name); word=self.bits//8; mask=word*8
        bloom,=struct.unpack_from(u+('Q' if word==8 else 'I'),b,pos+16+word*((h//mask)%bs))
        if bloom & ((1<<(h%mask)) | (1<<((h>>shift)%mask))) != (1<<(h%mask)) | (1<<((h>>shift)%mask)):
            return None
        i,=struct.unpack_from(u+'I',b,beg+4*(h%nb))
        if i==0:return None
        need(so<=i<so+limit,'GNU bucket outside chain')
        for _ in range(limit):
            need(so<=i<so+limit,'GNU chain outside table')
            v,=struct.unpack_from(u+'I',b,chains+4*(i-so))
            idx=i
            if kind==MX:
                idx,=struct.unpack_from(u+'I',b,chains+4*limit+4*(i-so))
            if (v|1)==(h|1) and self.name(idx)==name:return idx
            if v&1:return None
            i+=1
        raise ValueError('unterminated GNU chain')


def compare(path,pin,names,sections=True):
    need(path.stat().st_size<=16<<20,'input too large')
    b=path.read_bytes()
    need(sha256(b).hexdigest()==pin,'wrong pinned ELF')
    idx=Index(b)
    tags={4:'HASH',GN:'GNU_HASH',MX:'MIPS_XHASH'}
    for tool in ('readelf','llvm-readelf'):
        dynamic=run(tool,'-dW',path)
        for key,label in tags.items():
            need((f'({label})' in dynamic)==(key in idx.tags),f'{tool} {label} disagreement')
            if key in idx.tags:
                need(hex(idx.tags[key]).removeprefix('0x') in dynamic.lower(),f'{tool} {label} address absent')
    views=json.loads(run('r2','-NN','-q','-e','scr.color=0','-c','iSj',path))
    sizes={4:(8+4*(idx.sysv[1]+idx.sysv[2])) if 4 in idx.tags else 0}
    sizes.update({k:chain-pos+limit*(8 if k==MX else 4)
                  for k,(pos,_,_,_,_,_,chain,limit) in idx.gnu.items()})
    section_names={4:'.hash',GN:'.gnu.hash',MX:'.MIPS.xhash'}
    for key,label in section_names.items():
        if key in idx.tags and sections:
            matches=[x for x in views if x['name']==label]
            need(len(matches)==1 and (matches[0]['paddr'],matches[0]['size'])==
                     (idx.offset(idx.tags[key],8),sizes[key]),f'r2 hash section mismatch: {path} {label} {matches}')
    oracle={}
    for line in run('readelf','-DsW',path).splitlines():
        row=re.match(r'^\s*(\d+):\s+[0-9a-f]+\s+\d+\s+\w+\s+\w+\s+\w+\s+\S+\s+(\S+)',line)
        if row:oracle.setdefault(row[2].split('@')[0],int(row[1]))
    found={}
    for name in names:
        need(name in oracle,f'no {name} export in GNU symbol listing')
        found[name]={}
        for key in tags:
            if key in idx.tags:
                result=idx.lookup(name,key)
                need(result==oracle[name],f'{name} index mismatch for {tags[key]}: {result} != {oracle[name]}')
                found[name][tags[key]]=result
    if not names and GN in idx.tags:
        need(all(idx.lookup(name,GN) is None for name in ('malloc','read')),'unexpected ripgrep named export')
    return dict(sha256=pin,class_bits=idx.bits,endian='little' if idx.endian=='<' else 'big',
                tables={tags[k]:dict(va=hex(idx.tags[k]),file_offset=idx.offset(idx.tags[k],8),bytes=sizes[k])
                        for k in tags if k in idx.tags},sampled_exports=found,
                section_oracle='passed' if sections else 'skipped: no section headers')


def reject(blob,why):
    try:Index(blob)
    except ValueError as error:need(why in str(error),str(error))
    else:raise AssertionError('invalid ELF accepted')


if __name__=='__main__':
    result={}
    for label,(file,pin) in PINS.items():
        names=[] if label=='rg' else ['malloc','read','eventfd']
        result[label]=compare(Path(file),pin,names,sections=not label.endswith('_release'))
    for prefix in ('arm','mips'):
        for field in ('tables','sampled_exports'):
            need(result[prefix+'_sdk'][field]==result[prefix+'_release'][field],'SDK/release hash index disagreement')
    with TemporaryDirectory() as tmp:
        a=Path(tmp)/'fixture.so'; s=Path(tmp)/'sectionless.so'
        run('cc','-nostdlib','-shared','-Wl,--hash-style=both','-x','c','-','-o',a,source='int hash_fixture(void){return 7;}\n')
        digest=sha256(a.read_bytes()).hexdigest()
        result['fixture']=compare(a,digest,['hash_fixture'])
        run('objcopy','--strip-section-headers',a,s)
        b=s.read_bytes()
        need(b[40:48]==bytes(8) and b[60:62]==bytes(2),'fixture still sectioned')
        result['sectionless']=compare(s,sha256(b).hexdigest(),['hash_fixture'],False)
        for field in ('tables','sampled_exports'):
            need(result['fixture'][field]==result['sectionless'][field],'sectionless lookup disagreement')
        broken=bytearray(a.read_bytes());broken[4]=3;reject(broken,'wrong ELF class or endian')
        broken=bytearray(a.read_bytes());broken[5]=3;reject(broken,'wrong ELF class or endian')
        index=Index(a.read_bytes())
        k=index.gnu[GN]; broken=bytearray(a.read_bytes());struct.pack_into('<I',broken,k[5]+4*(gnuhash('hash_fixture')%k[1]),0xffffffff)
        try:Index(broken).lookup('hash_fixture',GN)
        except ValueError as error:need('bucket outside' in str(error),'bad GNU bucket not rejected')
        else:raise AssertionError('bad GNU bucket accepted')
        pos,nb,nc=index.sysv; broken=bytearray(a.read_bytes());struct.pack_into('<I',broken,pos+8+4*(elfhash('hash_fixture')%nb),nc)
        try:Index(broken).lookup('hash_fixture',4)
        except ValueError as error:need('outside symbol' in str(error),'bad SysV bucket not rejected')
        else:raise AssertionError('bad SysV bucket accepted')
        broken=bytearray(a.read_bytes());struct.pack_into('<Q',broken,k[0]+16+8*((gnuhash('hash_fixture')//64)%k[3]),0)
        need(Index(broken).lookup('hash_fixture',GN) is None,'bad GNU bloom filter accepted')
        broken=bytearray(a.read_bytes());struct.pack_into('<I',broken,k[6]+4*(index.lookup('hash_fixture',GN)-k[2]),0)
        try: Index(broken).lookup('hash_fixture',GN)
        except ValueError as error: need('unterminated GNU chain' in str(error),'bad GNU chain not rejected')
        else: raise AssertionError('bad GNU chain accepted')
    result['negative_controls']=6
    print(json.dumps(result,indent=2))
