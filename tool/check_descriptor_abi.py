"""Scoped Linux event, signal and timer FD declarations and time64 selection."""
import json
from pathlib import Path
import re
import subprocess


def check_descriptors(root,image,profile,abi,includes,r2,exports,code_at,sdk):
    mips = abi == 'musl_o32'
    ptr = 4 if mips else 8
    cc = ['clang','-D_GNU_SOURCE']
    if includes:
        cc += ['--target='+('mips-linux-musl' if mips else 'aarch64-linux-musl'),
               '-nostdinc','-isystem',str(includes)]
    if mips:
        cc += ['-mabi=o32']
    headers = '#include <sys/eventfd.h>\n#include <sys/signalfd.h>\n#include <sys/timerfd.h>\n'
    shared = (root/'types/libc/descriptor.h').read_text()
    lines = '\n'.join(line for line in shared.splitlines() if line.startswith('int '))
    if mips:
        lines += '\n'+(root/'types/musl/descriptor-time64-o32.h').read_text()
    names = ['eventfd','signalfd','timerfd_create','timerfd_settime','timerfd_gettime']
    link = names[:3]+(['__timerfd_settime64','__timerfd_gettime64'] if mips else names[3:])
    def compile(body,*flags):
        return subprocess.run([*cc,*flags,'-Werror','-S','-emit-llvm','-x','c','-o','-','-'],
                              input=headers+body,text=True,capture_output=True,timeout=20)
    body = lines+f'''
_Static_assert(sizeof(eventfd_t)==8 && sizeof(sigset_t)==128 &&
 sizeof(struct signalfd_siginfo)==128 && sizeof(struct itimerspec)==32,"scoped sizes");
'''+''.join(f'__typeof__(&{n}) a{i}=&{n};\n' for i,n in enumerate(names))
    for flags in ((),('-D_FILE_OFFSET_BITS=64','-D_TIME_BITS=64')):
        out = compile(body,*flags)
        assert not out.returncode,out.stderr
        assert re.findall(r'global ptr @(\w+),',out.stdout)==link,out.stdout
    anchors = exports(image,set(link))
    assert set(anchors)==set(link),anchors
    assert all(len(code_at(image,addr))==16 for addr in anchors.values())
    if sdk:
        assert exports(sdk,set(link))==anchors
        assert all(code_at(sdk,addr)==code_at(image,addr) for addr in anchors.values())
    bad = ('int eventfd(int,int);','int signalfd(int, sigset_t *, int);',
           'int signalfd(int, void *, int);',
           'int timerfd_settime(int,int,struct itimerspec *,struct itimerspec *);',
           'int timerfd_gettime(int,const struct itimerspec *);')
    for declaration in bad:
        out = compile(declaration)
        assert out.returncode and 'conflicting types' in out.stderr,out.stderr
    queried = names+(link[3:] if mips else [])
    query = f'. {root}/profiles/{profile};?e DESC;'+ ';'.join(f'tfj {n}' for n in queried)
    rows = [json.loads(line) for line in r2(image,query).split('DESC\n')[1].splitlines()]
    want = [['unsigned int','int'],['int','const sigset_t *','int'],['int','int'],
            ['int','int','const struct itimerspec *','struct itimerspec *'],
            ['int','struct itimerspec *']]
    if mips:
        want += want[3:]
    types = {'unsigned int':4,'int':4}
    for name,row,args in zip(queried,rows,want,strict=True):
        assert (row['name'],row['ret'],[(x['type'],x['size']) for x in row['args']]) == (name,'int',
                [(arg,types.get(arg,ptr)) for arg in args]),row
    return dict(exports=anchors,selected_time64=mips,pointer_bytes=ptr,negative_declarations=len(bad))
