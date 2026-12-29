"""Compiler, release exports and r2 views for scoped poll/epoll APIs."""
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory


def check_readiness(root,image,profile,abi,includes,r2,exports,code_at,sdk):
    host,mips = abi=='glibc_lp64',abi=='musl_o32'
    ptr = 4 if mips else 8
    stride,data_off = (12,4) if host else (16,8)
    cc = ['clang']
    if includes:
        cc += ['--target='+('mips-linux-musl' if mips else 'aarch64-linux-musl'),'-nostdinc','-isystem',str(includes)]
    if mips:
        cc += ['-mabi=o32']
    def compile(body,*flags):
        return subprocess.run([*cc,'-D_GNU_SOURCE',*flags,'-Werror','-S','-emit-llvm','-x','c','-o','-','-'],
                              input='#include <poll.h>\n#include <sys/epoll.h>\n'+body,
                              text=True,capture_output=True,timeout=15)
    names = ['poll','ppoll','epoll_ctl','epoll_wait']
    decls = '\n'.join(l for l in (root/'types/libc/readiness.h').read_text().splitlines() if l.startswith(('typedef unsigned','int ')))
    if mips:
        decls += '\n'+(root/'types/musl/readiness-time64-o32.h').read_text().splitlines()[-1]
        decls += '\n_Static_assert(__builtin_types_compatible_p(__typeof__(&ppoll),__typeof__(&__ppoll_time64)), "redirect");'
    program = decls+f'''
_Static_assert(sizeof(nfds_t)=={ptr} && ((nfds_t)-1)>0,"nfds_t");
_Static_assert(sizeof(struct pollfd)==8 && __builtin_offsetof(struct pollfd,fd)==0 &&
 __builtin_offsetof(struct pollfd,events)==4 && __builtin_offsetof(struct pollfd,revents)==6,"pollfd");
_Static_assert(sizeof(struct epoll_event)=={stride} && __builtin_offsetof(struct epoll_event,data)=={data_off}
 && __builtin_offsetof(struct epoll_event,events)==0 && sizeof(epoll_data_t)==8,"epoll_event");
'''+''.join(f'__typeof__(&{n}) p{i}=&{n};\n' for i,n in enumerate(names))
    link = ['poll','__ppoll_time64' if mips else 'ppoll','epoll_ctl','epoll_wait']
    for flags in ((),('-D_FILE_OFFSET_BITS=64','-D_TIME_BITS=64')):
        out = compile(program,*flags)
        assert not out.returncode,out.stderr
        assert re.findall(r'global ptr @(\w+),',out.stdout)==link,out.stdout
    anchors = exports(image,set(link))
    assert set(anchors)==set(link),anchors
    assert all(len(code_at(image,va))==16 for va in anchors.values())
    if sdk:
        assert exports(sdk,set(link))==anchors
        assert all(code_at(sdk,va)==code_at(image,va) for va in anchors.values())
    for bad in ('int poll(struct pollfd *, int, int);',
                f'_Static_assert(sizeof(nfds_t)=={12-ptr},"wrong count width");',
                f'_Static_assert(__builtin_offsetof(struct epoll_event,data)=={12-data_off},"wrong packing");'):
        out = compile(bad)
        assert out.returncode and ('conflicting types' in out.stderr or 'static assertion failed' in out.stderr),out.stderr
    queries = names+(['__ppoll_time64'] if mips else [])
    text = r2(image,f'. {root}/profiles/{profile};?e READY;'+ ';'.join(f'tfj {n}' for n in queries)).split('READY\n')[1]
    want = [['struct pollfd *','nfds_t','int'],['struct pollfd *','nfds_t','const struct timespec *','const sigset_t *'],
            ['int','int','int','struct epoll_event *'],['int','struct epoll_event *','int','int']]
    if mips:
        want += [want[1]]
    widths = {'int':4,'nfds_t':ptr}
    for name,line,args in zip(queries,text.splitlines(),want,strict=True):
        row = json.loads(line)
        assert (row['name'],row['ret'],[(a['type'],a['size']) for a in row['args']])==(
            name,'int',[(arg,widths.get(arg,ptr)) for arg in args]),row
    endian = 'big' if mips else 'little'
    fmt = 'linux_epoll_event_x64' if host else 'linux_epoll_event_musl_aligned'
    with TemporaryDirectory() as w:
        path = Path(w)/'events'
        for width,layout,name in ((8,[(0,4),(4,2),(6,2)],'linux_pollfd'),(stride,[(0,4),(data_off,8)],fmt)):
            b = bytearray(b'\xaa'*(2*width))
            expected = []
            for base in (0,width):
                fields = []
                for off,n in layout:
                    value = int.from_bytes(bytes([1+base+i for i in range(n)]),endian)
                    b[base+off:base+off+n] = value.to_bytes(n,endian)
                    fields.append((base+off,value))
                expected.append(fields)
            path.write_bytes(b)
            for ambient in ('false','true'):
                cmd = f'. {root}/format/linux-readiness.pf;e cfg.bigendian={ambient};'
                cmd += ';'.join(f'pfj.{name} @ {i} @e:cfg.bigendian={str(mips).lower()}' for i in (0,width))+';e cfg.bigendian'
                out = subprocess.run(['r2','-NN','-nq','-e','scr.color=0','-c',cmd,path],text=True,capture_output=True,check=True,timeout=15)
                *rows,restored = out.stdout.splitlines()
                assert not out.stderr and restored==ambient
                assert [[(f['offset'],f['value']) for f in json.loads(row)] for row in rows]==expected
    return dict(exports=anchors,count_bytes=ptr,epoll_stride=stride,epoll_data_offset=data_off,negatives=3)
