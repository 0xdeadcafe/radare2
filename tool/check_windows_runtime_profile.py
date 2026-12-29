#!/usr/bin/env python3
"""Compare scoped PE structures on the pinned kernel32 pair, in offline scratch."""

from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess


def run(*args):
    return subprocess.run(args,check=True,capture_output=True,text=True,timeout=30).stdout


def item(text,key):
    return re.search(r'^\s*'+re.escape(key)+r': (\S+)',text,re.M)[1]


root = Path.home()/'.local/share/radare2'
profiles = {
    64: ('x64',827928,'0ef1d5fbf26da8daa38abc232340bb8c63f370896e8b910f4eb2e6b1c9e07d4a','AMD64'),
    32: ('x86',679144,'02947a75d9a1bc642bff61e48e6cc3dd081bf687ee7971036e0eecdb3fe7202b','I386'),
}
# Pointer-sized arguments are written as P rather than guessed from the DLL.
widths = {'VirtualAlloc':'PP44','VirtualFree':'PP4','VirtualProtect':'PP4P','VirtualQuery':'PPP',
          'VirtualAllocEx':'PPP44','VirtualFreeEx':'PPP4','VirtualProtectEx':'PPP4P',
          'ReadProcessMemory':'PPPPP','WriteProcessMemory':'PPPPP'}


def inspect(bits):
    arch,size,digest,machine = profiles[bits]
    path = Path(f'/inputs/kernel32-{arch}.dll')
    assert path.stat().st_size==size
    data = path.read_bytes()
    assert sha256(data).hexdigest()==digest
    oracle = run('llvm-readobj','--file-headers','--sections','--coff-imports','--coff-exports','--coff-debug-directory',path)
    assert item(oracle,'Machine')=='IMAGE_FILE_MACHINE_'+machine
    ptr = bits//8
    base = int(item(oracle,'ImageBase'),16)
    start = int(item(oracle,'ExportTableRVA'),16)
    end = start+int(item(oracle,'ExportTableSize'),16)
    sections = []
    for b in re.findall(r'  Section \{(.*?)\n  \}',oracle,re.S):
        rva,off = (int(item(b,k),16) for k in ('VirtualAddress','PointerToRawData'))
        sections.append((rva,off,int(item(b,'RawDataSize')),'IMAGE_SCN_MEM_EXECUTE' in b))

    def raw(rva,n):
        (match,) = [(off+rva-va,x) for va,off,size,x in sections if 0 <= rva-va <= size-n]
        assert 0 <= match[0] <= len(data)-n
        return match

    def r2(cmd):
        return run('r2','-NN','-q','-e','scr.color=0','-e','bin.relocs.apply=false',
                   '-e',f'dir.zigns={root}/zigns','-c',cmd,path)

    info = json.loads(r2('iIj'))
    assert [info[k] for k in ('bintype','os','arch','bits','endian','baddr')]==['pe','windows','x86',bits,'little',base]
    assert (info['bits']==64) == (machine=='AMD64')  # x86 fails the x64 preflight.
    cmd = ';'.join((f'. {root}/profiles/windows-{arch}.r2','e asm.bits','iij','irj','iEj',
                    *(f'tfj {name}' for name in widths)))
    out = r2(cmd).splitlines()
    assert out[0]==str(bits)
    pdb = {k:item(oracle,k) for k in ('PDBFileName','PDBGUID','PDBAge')}
    assert info['guid']==pdb['PDBGUID'].strip('{}').replace('-','')+format(int(pdb['PDBAge']),'X')
    iij,irj,iej = map(json.loads,out[1:4])
    imports = {(i['libname'].lower(),i['name']):i['plt'] for i in iij}
    relocs = {(i['name'],i['paddr']) for i in irj}
    exports = {i['name']:i for i in iej}
    scoped = []
    # First two named descriptors include different DLLs and adjacent slots.
    for b in re.findall(r'^Import \{(.*?)^\}',oracle,re.M|re.S)[:2]:
        module = item(b,'Name').lower()
        iat,ilt = (int(item(b,k),16) for k in ('ImportAddressTableRVA','ImportLookupTableRVA'))
        for j,symbol in enumerate(re.findall(r'^  Symbol: (\S+) \(',b,re.M)):
            slot = iat+j*ptr
            off,_ = raw(slot,ptr)
            lookup,_ = raw(ilt+j*ptr,ptr)
            nrva = int.from_bytes(data[lookup:lookup+ptr],'little')
            n_off,_ = raw(nrva,len(symbol)+3)
            assert data[n_off+2:].startswith(symbol.encode()+b'\0')
            assert data[off:off+ptr]==data[lookup:lookup+ptr]
            assert imports[module,symbol]==base+slot and (symbol,off) in relocs
            scoped.append(dict(module=module,name=symbol,iat_rva=hex(slot),paddr=hex(off)))
    assert len(scoped)==(13 if bits==64 else 4)

    code = {'VirtualAlloc','VirtualFree','VirtualProtect','VirtualQuery','ReadProcessMemory','WriteProcessMemory'}
    forwards = {'AcquireSRWLockExclusive','AddVectoredExceptionHandler'}
    observed = {}
    for b in re.findall(r'^Export \{(.*?)^\}',oracle,re.M|re.S):
        name = item(b,'Name')
        if name not in code|forwards:
            continue
        info = exports[name]
        rva = info['vaddr']-base
        if name in code:
            assert rva==int(item(b,'RVA'),16) and not start <= rva < end
            off,x = raw(rva,1)
            assert x
            target = None
        else:
            target = item(b,'ForwardedTo')
            s = target.encode()+b'\0'
            assert start <= rva and rva+len(s) <= end
            off,x = raw(rva,len(s))
            assert not x and data[off:off+len(s)]==s and info['type']=='FUNC'
        assert off==info['paddr'] and info['ordinal']==int(item(b,'Ordinal'))
        observed[name]=dict(rva=hex(rva),paddr=hex(off),forwarded_to=target)
    assert observed.keys()==code|forwards
    if bits==32:
        assert any(row['iat_rva']!=row['paddr'] for row in scoped)
    for row,(name,w) in zip(map(json.loads,out[4:]),widths.items(),strict=True):
        assert row['name']==name and [a['size'] for a in row['args']]==[ptr if n=='P' else int(n) for n in w]
        if name=='VirtualQuery':
            assert row['ret']=='size_t'
    return dict(machine=machine,sha256=digest,pdb=pdb,imports=scoped,exports=observed,memory_prototypes=len(widths))


print(json.dumps({bits:inspect(bits) for bits in profiles},indent=2))
