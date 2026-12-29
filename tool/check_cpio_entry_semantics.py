#!/usr/bin/env python3
"""Read-only CPIO entry checks on pinned OpenWrt and in-memory hard-link fixtures."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
import lzma
from pathlib import Path
import re
import stat
import subprocess


def need(ok,reason):
    if not ok:
        raise ValueError(reason)


def walk(b):
    out = {}
    at = 0
    while at+110<=len(b):
        need(b[at:at+6]==b'070701','not a newc header')
        text = b[at+6:at+110]
        need(re.fullmatch(b'[0-9a-fA-F]{104}',text),'invalid newc fields')
        row = tuple(int(text[i:i+8],16) for i in range(0,104,8))
        ino,mode,uid,gid,nlink,_,size,dev1,dev2,rd1,rd2,namesize,check = row
        end = at+110+namesize
        offset = (end+3)&~3
        stop = (offset+size+3)&~3
        need(1<=namesize and end<=len(b) and stop<=len(b),'short name or payload')
        name = b[at+110:end]
        need(name.endswith(b'\0') and b'\0' not in name[:-1] and check==0,'invalid name or newc check field')
        name = name[:-1].decode('ascii')
        if name=='TRAILER!!!':
            need(size==0,'trailer has payload')
            return out
        typ = stat.S_IFMT(mode)
        need(typ in (stat.S_IFREG,stat.S_IFDIR,stat.S_IFLNK,stat.S_IFCHR,stat.S_IFBLK,stat.S_IFIFO,stat.S_IFSOCK),'unsupported entry type')
        need(typ in (stat.S_IFREG,stat.S_IFLNK) or size==0,'non-file entry stores payload')
        need(name not in out,'duplicate entry in scoped archive')
        out[name] = dict(header=at,payload=offset,size=size,mode=mode,nlink=nlink,uid=uid,gid=gid,
                         key=(dev1,dev2,ino),rdev=(rd1,rd2),row=row)
        at = stop
    raise ValueError('short archive or missing trailer')


def groups(entries):
    linked = defaultdict(list)
    for name,e in entries.items():
        if stat.S_ISREG(e['mode']) and e['nlink']>1:
            linked[e['key']].append((name,e['size']))
    return dict(linked)


def run(*args):
    return subprocess.run(args,check=True,capture_output=True,text=True,timeout=25).stdout


def listing(file):
    a = run('bsdtar','-tvf',file).splitlines()
    b = run('cpio','--quiet','--numeric-uid-gid','-itv','-F',file).splitlines()
    return a,b


def compare(root,name,archive):
    entries = walk(archive)
    path = Path(name+'.cpio')
    path.write_bytes(archive)
    lists = listing(path)
    assert all(len(v)==len(entries) for v in lists)
    metadata = {}
    selected = ['bin/sh']+(['dev/console'] if 'dev/console' in entries else [])
    for target in selected:
        e = entries[target]
        raw = archive[e['payload']:e['payload']+e['size']]
        view = json.loads(run('r2','-NN','-nq','-e','scr.color=0','-c',
                             f'. {root}/format/firmware.pf;pfj.cpio_newc @ {e["header"]}',path))
        assert tuple(int(f['value'],16) for f in view if f['name']!='magic')==e['row']
        for rows in lists:
            if target=='bin/sh':
                assert any(l.startswith('l') and l.endswith(' bin/sh -> busybox') for l in rows),rows[:3]
            else:
                # Both tools print zero ownership and char device numbers; spacing differs.
                line, = [l for l in rows if l.endswith(' dev/console')]
                assert line.startswith('crw-------') and re.search(r'\b5,\s*1\b',line),line
        if target=='bin/sh':
            assert stat.S_ISLNK(e['mode']) and raw==(b'busybox\0' if name=='mips' else b'busybox')
        else:
            assert stat.S_ISCHR(e['mode']) and e['rdev']==(5,1) and not raw
        metadata[target] = {k:e[k] for k in ('header','payload','size','mode','uid','gid','rdev')} | {'payload_hex':raw.hex()}
    assert not groups(entries)  # No live regular hard-link class on these pins.
    counts = Counter(stat.filemode(e['mode'])[0] for e in entries.values())
    for negative in (archive[1:],archive[:entries['bin/sh']['payload']+entries['bin/sh']['size']-1]):
        try:
            walk(negative)
        except ValueError:
            pass
        else:
            raise AssertionError('invalid archive view accepted')
    return dict(archive_sha256=sha256(archive).hexdigest(),entry_count=len(entries),counts=counts,
                selected=metadata,regular_hardlinks='skipped: no candidates',negative_controls=2)


def synthetic():
    def entry(path,mode,ino,dev,count,data=b''):
        name = path.encode()+b'\0'
        fields = (ino,mode,0,0,count,0,len(data),*dev,0,0,len(name),0)
        h = b'070701'+b''.join(f'{x:08x}'.encode() for x in fields)+name
        return h+bytes(-len(h)%4)+data+bytes(-len(data)%4)
    # Same inode number on two devices must not merge. Only one name per key carries data.
    file = stat.S_IFREG|0o644
    a = entry('a',file,17,(1,2),2)+entry('b',file,17,(1,2),2,b'first')
    c = entry('c',file,17,(1,3),2)+entry('d',file,17,(1,3),2,b'second')
    trailer = entry('TRAILER!!!',0,0,(0,0),1)
    blob = a+c+trailer
    selected = groups(walk(blob))
    assert selected=={(1,2,17):[('a',0),('b',5)],(1,3,17):[('c',0),('d',6)]}
    assert len({key[-1] for key in selected})==1
    path = Path('hardlinks.cpio')
    path.write_bytes(blob)
    rows = listing(path)
    assert all(len(v)==4 for v in rows)
    assert any(' b link to a' in line for line in rows[0]) and any(' d link to c' in line for line in rows[0]),rows[0]
    for name,want in (('b','first'),('d','second')):
        assert run('cpio','--quiet','-i','--to-stdout','-F',path,name)==want
        assert run('bsdtar','-xOf',path,name)==want
    try:
        walk(entry('not-data',stat.S_IFCHR,1,(1,2),1,b'not-empty')+trailer)
    except ValueError as exc:
        assert 'non-file entry stores payload' in str(exc)
    else:
        raise AssertionError('wrong entry type accepted')
    return dict(groups=[dict(key=k,entries=v) for k,v in selected.items()],wrong_type_rejected=True)


def unpack(path,size,pin,start,end,format):
    assert path.stat().st_size==size
    b = path.read_bytes()
    assert sha256(b).hexdigest()==pin and 0<=start<end<=len(b)
    dec = lzma.LZMADecompressor(format=format,memlimit=128<<20)
    out = dec.decompress(b[start:end],max_length=(64<<20)+1)
    assert dec.eof and not dec.unused_data and len(out)<=64<<20
    return out


if __name__=='__main__':
    mips = unpack(Path('/mips.img'),6620256,'10c4ec58433df5402de95ec64463ec1fbf83840e427665525595df7fbadbbeda',
                  64,6620256,lzma.FORMAT_ALONE)
    assert len(mips)==25482125
    arm = unpack(Path('/arm.itb'),9371648,'eca557afdeb3fce102d743191617f5d4bbaec817ba9cf9a0c7b4d2e63f5ad946',
                 4136636,9318940,lzma.FORMAT_XZ)
    print(json.dumps(dict(mips=compare('/corpus','mips',mips[8722092:25472316]),
                          arm=compare('/corpus','arm',arm),synthetic=synthetic()),indent=2))
