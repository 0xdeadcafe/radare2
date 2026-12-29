"""Compiler and release ELF checks for scoped Linux and FreeBSD file transfers."""
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess


LINUX = '#include <sys/sendfile.h>\n#include <fcntl.h>\n#include <stdint.h>\n'


def compile(cc,headers,body,*flags):
    return subprocess.run([*cc,*flags,'-Werror','-S','-emit-llvm','-x','c','-o','-','-'],
                          input=headers+body,text=True,capture_output=True,timeout=20)


def check_linux_transfer(root,image,profile,abi,includes,r2,exports,code_at,sdk):
    host,mips = abi=='glibc_lp64',abi=='musl_o32'
    ptr = 4 if mips else 8
    cc = ['clang','-D_GNU_SOURCE']
    if not host:
        cc += ['--target='+('mips-linux-musl' if mips else 'aarch64-linux-musl'),'-nostdinc','-isystem',str(includes)]
    if mips:
        cc += ['-mabi=o32']
    overlay = root / ('types/libc/glibc-lp64-io.h' if host else 'types/musl/posix-io.h')
    decls = '\n'.join(re.findall(r'^ssize_t (?:sendfile64?|sendfile|splice)\(.*\);$',overlay.read_text(),re.M))
    body = decls+f'''
_Static_assert(sizeof(off_t)==8 && sizeof(size_t)=={ptr}, "file offsets and counts");
__typeof__(&sendfile) a=&sendfile;
__typeof__(&splice) b=&splice;
'''
    aliases = {}
    for label,flags in (('default',()),('largefile',('-D_FILE_OFFSET_BITS=64','-D_LARGEFILE64_SOURCE'))):
        out = compile(cc,LINUX,body,*flags)
        assert not out.returncode,out.stderr
        names = re.findall(r'global ptr @(\w+),',out.stdout)
        assert names==['sendfile64' if host and flags else 'sendfile','splice'],names
        rows = exports(image,set(names))
        assert set(rows)==set(names)
        assert all(len(code_at(image,v))==16 for v in rows.values())
        if sdk:
            assert exports(sdk,set(names))==rows
            assert all(code_at(sdk,v)==code_at(image,v) for v in rows.values())
        aliases[label] = rows
    bad = ('int sendfile(int,int,void *,int);',
           'ssize_t sendfile(int,int,off_t,size_t);',
           'ssize_t splice(int,off_t *,int,off_t *,size_t,int);')
    for decl in bad:
        out = compile(cc,LINUX,decl)
        assert out.returncode and 'conflicting types' in out.stderr,out.stderr
    names = ['sendfile','splice']+(['sendfile64'] if host else [])
    query = f'. {root}/profiles/{profile};?e XFER;'+ ';'.join(f'tfj {n}' for n in names)
    got = [json.loads(x) for x in r2(image,query).split('XFER\n')[1].splitlines()]
    off = 'off_t *' if host else 'int64_t *'
    for row,name in zip(got,names,strict=True):
        args = ['int',off,'int',off,'size_t','unsigned int'] if name=='splice' else ['int','int',off,'size_t']
        assert (row['name'],row['ret'],[(x['type'],x['size']) for x in row['args']])==(name,'ssize_t',
            [(t,4 if t in ('int','unsigned int') else ptr) for t in args]),row
    return dict(aliases=aliases,size_t_bytes=ptr,off_t_bytes=8,rejected_declarations=len(bad))


def check_freebsd(root,sdk,image):
    signature = re.search(r'^int sendfile\(.*\);$',(root/'types/freebsd/freebsd.h').read_text(),re.M)[0]
    for path,limit,expected in ((image,4<<20,'acfb3a68c1b499e081e13928f441b52554fb2334f240506e10464944ca95fca8'),
                                (sdk/'sys/socket.h',128<<10,'7ab243feda1c278515d663c855e7cf4b99dc1424690d190e6cc41ce353acb435')):
        assert path.stat().st_size<limit and sha256(path.read_bytes()).hexdigest()==expected
    cc = ['clang','--target=x86_64-unknown-freebsd14.4','-nostdinc','-isystem',str(sdk)]
    headers = '#include <sys/types.h>\n#include <sys/socket.h>\n'
    ok = compile(cc,headers,signature+'\n_Static_assert(sizeof(off_t)==8 && sizeof(size_t)==8,"LP64 transfer");\n')
    assert not ok.returncode,ok.stderr
    for wrong in (signature.replace('size_t nbytes','int nbytes'),'ssize_t sendfile(int,int,off_t *,size_t);'):
        out = compile(cc,headers,wrong)
        assert out.returncode and 'conflicting types' in out.stderr,out.stderr
    rows = subprocess.check_output(['readelf','-sWD',image],text=True,timeout=20)
    va = int(re.search(r'^\s*\d+:\s+([a-f0-9]+).* sendfile@@FBSD_1\.0$',rows,re.M)[1],16)
    cmd = f'. {root}/profiles/freebsd-x64.r2;?e XFER;iIj;isj;tfj sendfile'
    out = subprocess.check_output(['r2','-NN','-q','-e','scr.color=0','-c',cmd,image],text=True,timeout=20)
    info,symbols,proto = map(json.loads,out.split('XFER\n')[1].splitlines())
    assert (info['os'],info['arch'],info['bits'])==('freebsd','x86',64)
    assert ('sendfile',va) in {(r['name'],r['vaddr']) for r in symbols}
    assert proto['ret']=='int' and [(x['type'],x['size']) for x in proto['args']]==[
        ('int',4),('int',4),('off_t',8),('size_t',8),('struct sf_hdtr *',8),('off_t *',8),('int',4)]
    return dict(export='sendfile@@FBSD_1.0',image_va=va,off_t_bytes=8,size_t_bytes=8,rejected_declarations=2)


if __name__=='__main__':
    print(json.dumps(check_freebsd(Path.home()/'.local/share/radare2',Path('/tmp/sdk/usr/include'),
                                  Path('/tmp/libc-freebsd.so')),indent=2))
