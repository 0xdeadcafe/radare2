"""Check header prototypes, release exports, and scoped r2 resolver types."""
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory


def check_resolver(root,image,profile,abi,includes,r2,exports,code_at,sdk):
    mips = abi=='musl_o32'
    width = 4 if mips else 8
    size,offsets = (32,(20,24,28)) if mips else (48,(24,32,40))
    cc = ['clang','-D_GNU_SOURCE','-Werror','-fsyntax-only','-x','c','-']
    if includes:
        cc[1:1] = ['--target='+('mips-linux-musl' if mips else 'aarch64-linux-musl'),'-nostdinc','-isystem',str(includes)]
    if mips:
        cc[1:1] = ['-mabi=o32']

    def compile(src):
        return subprocess.run(cc,input='#include <netdb.h>\n'+src,text=True,capture_output=True,timeout=15)

    decls = (root/'types/libc/resolver.h').read_text()
    claims = f'_Static_assert(sizeof(struct addrinfo)=={size} && sizeof(socklen_t)==4, "resolver sizes");\n'
    for field,off in zip(('ai_addr','ai_canonname','ai_next'),offsets,strict=True):
        claims += f'_Static_assert(__builtin_offsetof(struct addrinfo,{field})=={off}, "{field}");\n'
    result = compile(decls+claims)
    assert not result.returncode,result.stderr
    for bad in ('int getaddrinfo(char *, char *, void *, void *);',
                'int getaddrinfo(const char *, const char *, const struct addrinfo *, struct addrinfo *);',
                'int getnameinfo(const struct sockaddr *, unsigned long long, char *, unsigned int, char *, unsigned int, int);'):
        result = compile(bad)
        assert result.returncode and 'conflicting types' in result.stderr,result.stderr
    names = ['getaddrinfo','freeaddrinfo','getnameinfo','gai_strerror']
    anchors = exports(image,set(names))
    assert set(anchors)==set(names)
    assert all(len(code_at(image,v))==16 for v in anchors.values())
    if sdk:
        assert exports(sdk,set(names))==anchors
        assert all(code_at(sdk,v)==code_at(image,v) for v in anchors.values())
    query = f'. {root}/profiles/{profile};?e RESOLVER;isj;'+ ';'.join(f'tfj {n}' for n in names)
    listing,*lines = r2(image,query).split('RESOLVER\n')[1].splitlines()
    assert set(anchors.items())<={(x['name'],x['vaddr']) for x in json.loads(listing)}
    expected = [('int',['const char *','const char *','const struct addrinfo *','struct addrinfo **']),
                ('void',['struct addrinfo *']),('int',['const struct sockaddr *','unsigned int','char *','unsigned int','char *','unsigned int','int']),
                ('const char *',['int'])]
    for name,line,(ret,args) in zip(names,lines,expected,strict=True):
        row = json.loads(line)
        actual = [re.sub(r'(?<=\*)\s+(?=\*)','',v['type']) for v in row['args']]
        widths = [width if '*' in a else 4 for a in args]
        assert (row['name'],row['ret'],actual,[v['size'] for v in row['args']])==(name,ret,args,widths),row
    byte_order = 'big' if mips else 'little'
    raw = bytearray(size)
    for i,off in enumerate(offsets,1):
        raw[off:off+width] = (0x01020304+i).to_bytes(width,byte_order)
    with TemporaryDirectory() as work:
        p = Path(work)/'addrinfo'
        p.write_bytes(raw)
        fmt = 'addrinfo_o32' if mips else 'addrinfo_lp64'
        for ambient in ('true','false'):
            cmd = f'. {root}/format/linux-socket.pf;e cfg.bigendian={ambient};pfj.{fmt} @ 0 @e:cfg.bigendian={str(mips).lower()};e cfg.bigendian'
            result = subprocess.run(['r2','-NN','-nq','-e','scr.color=0','-c',cmd,p],check=True,text=True,capture_output=True,timeout=15)
            fields,restored = result.stdout.splitlines()
            assert not result.stderr and restored==ambient
            assert [(z['name'],z['offset'],z['value']) for z in json.loads(fields)[-3:]]==[
                (n,at,0x01020304+i) for i,(n,at) in enumerate(zip(('addr','canonname','next'),offsets),1)]
    return dict(exports=anchors,addrinfo_size=size,pointer_offsets=offsets,pointer_bytes=width,rejected_declarations=3)
