#!/usr/bin/env python3
"""Compare PE x64 unwind directory ranges with fresh Radare2 analysis."""

from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess


def run(*args):
    return subprocess.run(args,check=True,capture_output=True,text=True,timeout=30).stdout


def directory(path):
    data = path.read_bytes()
    view = run('llvm-readobj','--file-headers','--sections','--coff-exports',path)
    assert 'IMAGE_FILE_MACHINE_AMD64' in view
    base = int(re.search(r'ImageBase: (0x\w+)',view)[1],16)
    rva,size = (int(x,16) for x in re.search(r'ExceptionTableRVA: (0x\w+)\s+ExceptionTableSize: (0x\w+)',view).groups())
    sections = []
    for row in re.findall(r'  Section \{(.*?)\n  \}',view,re.S):
        values = [int(re.search(k+r': (\S+)',row)[1],0) for k in ('VirtualAddress','VirtualSize','PointerToRawData','RawDataSize')]
        sections.append((*values,'IMAGE_SCN_MEM_EXECUTE' in row))

    def raw(start,n,execute):
        (off,) = [p+start-va for va,size,p,raw_size,x in sections
                  if x==execute and 0<=start-va<=min(size,raw_size)-n]
        assert 0<=off<=len(data)-n
        return off

    assert size>0 and size%12==0
    off = raw(rva,size,False)
    entries = list(struct.iter_unpack('<III',data[off:off+size]))
    text = run('llvm-readobj','--unwind',path)
    addr = r'[^\n(]*\((0x\w+)\)'
    common = r'StartAddress: '+addr+r'\n\s+EndAddress: '+addr+r'\n\s+UnwindInfoAddress: '+addr
    refs = [tuple(int(x,16)-base for x in t) for t in re.findall(r'^    '+common,text,re.M)]
    assert refs==entries
    nested = len(re.findall(common,text))-len(refs)
    for start,end,uw in entries:
        assert end>start
        raw(start,end-start,True)
        raw(uw,4,False)
    exports = {n:int(a,16) for n,a in re.findall(r'Name: (\S+)\s+RVA: (0x\w+)',view)}
    return base,rva,off,entries,nested,exports


def inferred(path,base,rva):
    va = base+rva
    rows = json.loads(run('r2','-NN','-q','-e','scr.color=0','-e','bin.relocs.apply=false',
                          '-c',f'af @ {va:#x};afij @ {va:#x}',path))
    row, = rows
    assert row.get('addr',row.get('offset'))==va
    return {k:row[k] for k in ('size','realsz')}


path = Path('/kernel32.dll')
assert path.stat().st_size==827928
assert sha256(path.read_bytes()).hexdigest()=='0ef1d5fbf26da8daa38abc232340bb8c63f370896e8b910f4eb2e6b1c9e07d4a'
base,rva,off,entries,nested,exports = directory(path)
assert (len(entries),nested)==(1519,43)
starts = {a for a,_,_ in entries}
api = ('VirtualAlloc','VirtualFree','VirtualProtect','VirtualQuery','ReadProcessMemory','WriteProcessMemory')
assert not {exports[n] for n in api}&starts
sizes = [dict(rva=hex(a),unwind_range=e-a,**inferred(path,base,a)) for a,e,_ in entries[:12]]
assert sum(row['size']!=row['unwind_range'] for row in sizes)==9

fixture = Path('control.dll')
run('clang','--target=x86_64-w64-windows-gnu','-c','/control.s','-o','control.o')
Path('control.def').write_text('LIBRARY control\nEXPORTS\n    leaf\n    nonleaf\n')
run('ld','-mi386pep','--dll','--no-insert-timestamp','-e','nonleaf','-o',fixture,'control.o','control.def')
c_base,_,_,c_entries,_,c_exports = directory(fixture)
(a,e,_), = c_entries
assert a==c_exports['nonleaf'] and not a<=c_exports['leaf']<e
assert inferred(fixture,c_base,c_exports['leaf'])['size']==1
print(json.dumps(dict(live=dict(directory_rva=hex(rva),directory_offset=hex(off),entries=len(entries),
                               nested=nested,samples=sizes,exports_without_exact_unwind_start=list(api)),
                      fixture=dict(sha256=sha256(fixture.read_bytes()).hexdigest(),leaf_rva=hex(c_exports['leaf']),
                                   nonleaf_rva=hex(a),unwind_range=e-a)),indent=2))
