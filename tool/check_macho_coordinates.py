#!/usr/bin/env python3
"""Read-only Mach-O coordinate check for pinned ripgrep slices and a fat control."""

from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess

CAP = 16 << 20
X64, ARM64 = 0x01000007, 0x0100000c


def run(*args, data=None):
    return subprocess.run(args,input=data,check=True,capture_output=True,timeout=25).stdout


def check(ok, why):
    if not ok:
        raise ValueError(why)


def entry_va(entry, text):
    fo,va,fs,_,prot = text
    check(fo==0 and prot&4 and 0<=entry<fs,'entrypoint outside file-backed __TEXT')
    return va+entry


def macho(data, expected_cpu):
    check(len(data)>=32 and data[:4]==b'\xcf\xfa\xed\xfe','not thin Mach-O 64 LE')
    cpu,_,kind,count,size = struct.unpack_from('<5I',data,4)
    check(cpu==expected_cpu and 0<count<=128 and 32+size<=len(data),'CPU or command bounds')
    offset,end = 32,32+size
    plat,entry,trie = [],[],[]
    segs = {}
    for _ in range(count):
        check(offset+8<=end,'command header bounds')
        cmd,n = struct.unpack_from('<2I',data,offset)
        check(8<=n<=end-offset and n%8==0,'command bounds')
        block = data[offset:offset+n]
        if cmd==0x19:
            check(n>=72,'segment command size')
            name,va,vs,fo,fs,_,prot,ns,_ = struct.unpack_from('<16s4Q4I',block,8)
            name = name.rstrip(b'\0').decode()
            check(n==72+80*ns and fo+fs<=len(data) and fs<=vs and name not in segs,'segment bounds')
            segs[name] = (fo,va,fs,vs,prot)
        elif cmd==0x80000028:
            check(n==24,'entry command size')
            entry.append(struct.unpack_from('<Q',block,8)[0])
        elif cmd in (0x22,0x80000022):
            check(n==48,'dyld info size')
            trie.append(struct.unpack_from('<2I',block,40))
        elif cmd==0x80000033:
            check(n==16,'exports-trie command size')
            trie.append(struct.unpack_from('<2I',block,8))
        elif cmd==0x32:
            check(n>=24,'build-version size')
            plat.append(struct.unpack_from('<I',block,8)[0])
        elif cmd in (0x24,0x25,0x2f,0x30):
            plat.append(1 if cmd==0x24 else 0)
        offset += n
    check(offset==end and plat==[1],'not an unambiguous macOS build')
    check(kind==2 and len(entry)==1 and '__TEXT' in segs,'not an LC_MAIN executable')
    va = entry_va(entry[0],segs['__TEXT'])
    link,_,link_size,_,_ = segs['__LINKEDIT']
    check(len(trie)==1,'unsupported export command combination')
    at,n = trie[0]
    check(0<n<=65536 and link<=at and at+n<=link+link_size,'export trie out of bounds')
    return segs,(entry[0],va),(at,n)


def exports(trie):
    # This canary publishes only regular (flag zero) exports. Do not decode reexports or resolver pairs as VAs.
    result, visited = {},set()

    def uleb(at):
        value = 0
        for i in range(8):
            check(at<len(trie),'truncated ULEB128')
            b = trie[at]
            value |= (b&127) << (7*i)
            at += 1
            if not b&128:
                return value,at
        raise ValueError('oversized ULEB128')

    def walk(at,name):
        check(at not in visited and len(visited)<4096 and len(name)<=256,'cyclic or oversized trie')
        visited.add(at)
        size,at = uleb(at)
        end = at+size
        check(end<len(trie),'terminal bounds')
        if size:
            flags,p = uleb(at)
            addr,p = uleb(p)
            check(flags==0 and p==end and name and name not in result,'not a regular export')
            result[name] = addr
        at = end+1
        for _ in range(trie[end]):
            stop = trie.find(b'\0',at,min(at+257,len(trie)))
            check(stop>at,'invalid edge label')
            child,nxt = uleb(stop+1)
            walk(child,name+trie[at:stop].decode('ascii'))
            at = nxt

    walk(0,'')
    return result


def fat_slice(blob,cpu):
    check(blob[:8]==b'\xca\xfe\xba\xbe\x00\x00\x00\x02','not the two-slice control')
    rows = [(a,off,size,align) for a,_,off,size,align in struct.iter_unpack('>5I',blob[8:48])]
    check(len({a for a,_,_,_ in rows})==2,'duplicate slice CPU')
    last = 48
    for _,off,size,align in sorted(rows,key=lambda r:r[1]):
        check(align<=20 and off%(1<<align)==0 and last<=off and 0<size<=len(blob)-off,'fat slice bounds')
        last = off+size
    off,size = next((off,size) for a,off,size,_ in rows if a==cpu)
    return off,blob[off:off+size]


def compare(path,blob,base,cpu):
    segs,entry,(at,n) = macho(blob,cpu)
    llvm_arch,r2_arch = {X64:('x86_64','x86'),ARM64:('arm64','arm')}[cpu]
    flags = ('llvm-objdump','--macho',f'--arch={llvm_arch}')
    private = run(*flags,'--private-headers',path).decode()
    check(re.search(r'^\s*entryoff\s+(\d+)',private,re.M)[1]==str(entry[0]),'LLVM LC_MAIN disagrees')
    check(re.search(r'^\s*export_off\s+(\d+)\s+export_size\s+(\d+)',private,re.M).groups()==(str(at),str(n)),
          'LLVM export trie range disagrees')
    llvm_segments = {name:(int(fo),int(va,16),int(fs),int(vs,16)) for name,va,vs,fo,fs in re.findall(
        r'segname\s+(\w+)\s+vmaddr\s+(0x[\da-f]+)\s+vmsize\s+(0x[\da-f]+)\s+fileoff\s+(\d+)\s+filesize\s+(\d+)',private)}
    check(llvm_segments=={k:v[:4] for k,v in segs.items()},'LLVM segment disagreement')
    start_va = segs['__TEXT'][1]
    entries = [(name,start_va+rva) for name,rva in exports(blob[at:at+n]).items()]
    check(entries==[('__mh_execute_header',start_va)],'canary export set changed')
    llvm = run(*flags,'--exports-trie',path).decode()
    check({(name,int(va,16)) for va,name in re.findall(r'^(0x[\da-f]+)\s+(\S+)',llvm,re.M)}==set(entries),
          'LLVM export disagreement')
    raw = run('r2','-NN','-a',r2_arch,'-b','64','-e','scr.color=0','-qc','iIj;iej;iSSj;iEj',path)
    rinfo,rentry,rsegments,rexport = [json.loads(line) for line in raw.splitlines()]
    check(tuple(rinfo[x] for x in ('bintype','arch','bits','endian','os'))==('mach0',r2_arch,64,'little','macos'),
          'r2 selected the wrong format or slice')
    check([(x['paddr'],x['vaddr']) for x in rentry]==[(entry[0]+base,entry[1])],'r2 entry disagreement')
    check({x['name']:(x['paddr'],x['vaddr'],x['size'],x['vsize']) for x in rsegments}==
          {k:(fo+base,va,fs,vs) for k,(fo,va,fs,vs,_) in segs.items() if fs},'r2 segment disagreement')
    check([(x['name'],x['vaddr'],x['paddr']) for x in rexport]==[(entries[0][0],start_va,base)],'r2 export disagreement')
    return dict(slice_base=base,entry_slice_offset=entry[0],entry_file=entry[0]+base,entry_va=entry[1],
                export_name=entries[0][0],export_file=base,export_va=start_va,trie_slice_offset=at,trie_size=n,
                segment_count=len(segs),file_backed_segment_count=sum(bool(s[2]) for s in segs.values()))


def unpack(archive,arch,archive_sha,member_sha):
    file = Path(archive)
    check(file.stat().st_size<=2<<20 and sha256(file.read_bytes()).hexdigest()==archive_sha,'not pinned ripgrep archive')
    b = run('bash','-euo','pipefail','-c','bsdtar -xOf "$1" "$2" | head -c "$3"','extract',
            archive,f'ripgrep-15.1.0-{arch}-apple-darwin/rg',str(CAP))
    check(len(b)<CAP and sha256(b).hexdigest()==member_sha,'not pinned binary')
    return b


if __name__=='__main__':
    b = unpack('/rg.tar.gz','x86_64','64811cb24e77cac3057d6c40b63ac9becf9082eedd54ca411b475b755d334882',
               '3bafa7e6ee51ba3ac4ed065883484a309be09b26ea6dad561ae4049bfe049c50')
    arm = unpack('/rg-arm64.tar.gz','aarch64','378e973289176ca0c6054054ee7f631a065874a352bf43f0fa60ef079b6ba715',
                 '4fdf1d8365af224bc70e3c1490d8461d859c37cc70e739a11e987af0215f3e94')
    Path('rg-x64').write_bytes(b)
    Path('rg-arm64').write_bytes(arm)
    run('llvm-lipo','-create','rg-x64','rg-arm64','-output','fat')
    check(Path('fat').stat().st_size<CAP,'fat control too large')
    whole = Path('fat').read_bytes()
    results = {}
    for cpu,arch,thin in ((X64,'x64',b),(ARM64,'arm64',arm)):
        base,slice_bytes = fat_slice(whole,cpu)
        check(base>0 and slice_bytes==thin,'fat payload differs from release')
        results[arch] = dict(thin=compare('rg-'+arch,thin,0,cpu),fat=compare('fat',slice_bytes,base,cpu))
    run('clang','--target=arm64-apple-ios16','-x','c','-c','-o','ios16.o','-',
        data=b'int synthetic(void) { return 7; }\n')
    negatives = (
        (macho,(b[1:],X64),'not thin Mach-O'),
        (macho,(b[:31+struct.unpack_from('<I',b,20)[0]],X64),'CPU or command bounds'),
        (macho,(arm,X64),'CPU or command bounds'),
        (macho,(Path('ios16.o').read_bytes(),ARM64),'not an unambiguous macOS build'),
        (fat_slice,(whole[:-1],ARM64),'fat slice bounds'),
        (entry_va,(4096,(0,0x100000000,4096,8192,5)),'entrypoint outside file-backed __TEXT'),
    )
    for fn,args,reason in negatives:
        try:
            fn(*args)
        except ValueError as exc:
            check(str(exc).startswith(reason),str(exc))
        else:
            raise AssertionError('bad input accepted')
    print(json.dumps(dict(**results,negative_controls=len(negatives)),indent=2))
