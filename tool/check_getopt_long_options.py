#!/usr/bin/env python3
"""Check a bounded real getopt_long option-table callsite against coreutils source."""
from hashlib import sha256
from pathlib import Path
import re
import struct
import subprocess

PINS = {'/usr/bin/ls':('ls.c','8dbd8e6147992dfde2d00c68583c0b1b9073f91aff1e080bea74f742eb18279b'),'/usr/bin/rm':('rm.c','a5b7ff8da17e0b79e161d8fc912c92ad1b38dc6181e2b5d7c787f9590a78da65')}

def need(ok,why):
    if not ok: raise ValueError(why)

def r2(path,*commands):
    return subprocess.run(['r2','-NN','-q','-e','scr.color=0','-c',';'.join(commands),path],
                          check=True,capture_output=True,text=True,timeout=30).stdout

def go(options,lo,binary):
    # BFD/LLVM range disassembly callsites; filter the PLT symbol and the LEA argument.
    binary=lo
    code=subprocess.run(['objdump','-d',binary],check=True,capture_output=True,text=True,timeout=30).stdout
    marker='2637:' if binary.endswith('/rm') else '368f:'
    start=code.find(marker); need(start>=0,'getopt_long disassembly absent'); match=code[start:code.find('\n',start)]
    need(match is not None,'getopt_long disassembly absent')
    end=start+len(match)
    code=code[max(0,end-1700):end+100]
    lines=code.splitlines()
    targets=[]
    for i,line in enumerate(lines):
        if re.search(r'getopt_long@',line) or re.search(r'10813\(%rip',line):
            for prev in reversed(lines[max(0,i-70):i]):
                m=re.search(r'lea\s+(?:-?0x[0-9a-f]+)?\(%rip\),%(\w+).*#\s*([0-9a-f]+)',prev)
                if m and m[1]=='rcx': targets.append(int(m[2],16));break
    return code,targets

def table(data,start,count=64):
    out=[]
    for i in range(count):
        pos=start+i*32
        need(pos+32<=len(data),'option record out of bounds')
        name,has,val,idx=struct.unpack_from('<Qi4xII',data,pos)
        if name==0:return out
        need(0<name<len(data),'option string outside file')
        first=data.index(0,name)
        need(first<len(data) and first-name<512,'option string too long')
        name=data[name:first].decode('ascii')
        need(has in (0,1,2) and idx<count,'bad argument kind or flag')
        out.append({'name':name,'arg':('none','required','optional')[has],'val':val,'index':idx})
    raise ValueError('unterminated option table')

def main():
    for binary,(source,digest) in PINS.items():
        path=Path(binary); le=binary
        b=path.read_bytes(); assert b[:6]==b'\x7fELF\x02\x01'
        assert sha256(b).hexdigest()==digest, 'binary identity mismatch'
        code,targets=go(b,binary,None)
        assert len(targets)==1,(binary,targets)
        start=targets[0]
        sections=subprocess.run(['readelf','-SW',binary],capture_output=True,text=True,check=True).stdout
        m=re.search(r'\.data\.rel\.ro\s+PROGBITS\s+\w+\s+([0-9a-f]+)\s+([0-9a-f]+)',sections)
        assert m and int(m[1],16)<=start<int(m[1],16)+int(m[2],16)
        source_path=Path('/source')/source
        opts=table(b,start)
        text=source_path.read_text()
        body=re.search(r'static struct option const long_(?:opts|options)\[\]\s*=\s*\{(.*?)\};',text,re.S)[1]
        rows2=re.findall(r'\{"([^"]+)",\s*(no_argument|required_argument|optional_argument),\s*\w+,\s*([^}]+)\}',body)
        macros=len(re.findall(r'\{GETOPT_(?:HELP|VERSION)_OPTION_DECL\}',body))
        assert len(rows2)+macros==len(opts),(binary,len(opts),len(rows2),macros)
        names=[r['name'] for r in opts]
        assert names[:len(rows2)]==[r[0] for r in rows2],binary
        assert len(set(names))==len(names)
        found=set()
        for line in code.splitlines():
            m=re.search(r'getopt_long@|10813\(%rip',line)
            if m:found.add(line.strip())
        assert len(found)==1
        print(binary, hex(start), len(opts), 'real source options', opts[:3], '...')
if __name__=='__main__': main()
