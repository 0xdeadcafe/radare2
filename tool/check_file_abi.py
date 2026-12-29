"""Compiler/header and real ELF checks for the selected libc file byte views."""

import json
from pathlib import Path
import re
import subprocess

HEADERS = ''.join(f'#include <{h}>\n' for h in (
    'sys/stat.h','dirent.h','sys/time.h','time.h','fcntl.h','unistd.h','sys/mman.h'))
NAMES = 'stat lstat fstat readdir opendir closedir gettimeofday clock_gettime'.split()
LAYOUTS = {
    'glibc_lp64': ('stat_glibc_x64', 144, (24,4,16,8,48,8,88,8,96,8)),
    'musl_arm64': ('stat_musl_aarch64', 128, (16,4,20,4,48,8,88,8,96,8)),
    'musl_o32': ('stat_musl_o32_time64', 160, (24,4,28,4,56,8,120,8,132,4)),
}


def check_file_abi(root, image, profile, abi, includes, r2, exports, code_at, sdk=None):
    mips = abi=='musl_o32'
    compiler = ['clang']
    if includes:
        compiler += [f'--target={"mips-linux-musl" if mips else "aarch64-linux-musl"}',
                     '-nostdinc','-isystem',str(includes)]
        if mips:
            compiler += ['-mabi=o32']

    def emit(code, *defs):
        return subprocess.run([*compiler,'-D_GNU_SOURCE',*defs,'-Werror','-S','-emit-llvm',
                               '-x','c','-o','-','-'],input=HEADERS+code,text=True,
                              capture_output=True,timeout=20)

    declarations = (root/'types/libc/functions.h').read_text()
    defs = 'typedef struct dirent corpus_dirent;\n'+'\n'.join(re.search(rf'^[^\n;]+\b{name}\([^\n;]+\);$',declarations,re.M)[0]
                     for name in NAMES[:6])
    constants = (root/'types/libc/fcntl.h').read_text()
    pairs_constants = re.findall(r'^    (\w+) = (\d+)',constants,re.M)
    checks = '\n'.join(f'_Static_assert({key} == {value}, "{key}");' for key,value in pairs_constants)
    fmt,size,stat = LAYOUTS[abi]
    specs = [
        ('stat',fmt,size, 'st_mode st_nlink st_size st_mtim.tv_sec st_mtim.tv_nsec',stat),
        ('dirent','libc_dirent_prefix',280,'d_ino d_off d_reclen d_type d_name',(0,8,8,8,16,2,18,1,19,256)),
        ('timeval','libc_timeval_64',16,'tv_sec tv_usec',(0,8,8,8)),
        ('timespec','libc_timespec_musl_o32_be' if mips else 'libc_timespec_lp64',16,'tv_sec tv_nsec',
         (0,8,12,4) if mips else (0,8,8,8)),
    ]
    for ty,_,length,fields,layout in specs:
        expected = [f'sizeof(struct {ty}) == {length}']
        for f,o,n in zip(fields.split(),layout[::2],layout[1::2],strict=True):
            expected += [f'__builtin_offsetof(struct {ty},{f}) == {o}',f'sizeof(((struct {ty}*)0)->{f}) == {n}']
        checks += f'\n_Static_assert({" && ".join(expected)}, "{ty} layout");'

    claims = defs+'\n'+checks+'\n'+''.join(f'__typeof__(&{name}) p{i}=&{name};\n' for i,name in enumerate(NAMES))
    bits64 = '-D_FILE_OFFSET_BITS=64'
    time64 = '-D_TIME_BITS=64'
    modes = {'default': [],'file64':[bits64],'time64':[time64],'file64_time64':[bits64,time64]}
    elf = {}
    for mode,flags in modes.items():
        result = emit(claims,*flags)
        if abi=='glibc_lp64' and mode=='time64':
            assert result.returncode and 'allowed only with _FILE_OFFSET_BITS=64' in result.stderr
            elf[mode] = 'rejected by glibc headers'
            continue
        assert not result.returncode,result.stderr
        names = re.findall(r'global ptr @(\w+),',result.stdout)
        expected = NAMES.copy()
        if abi=='glibc_lp64' and flags:
            expected[:4] = [x+'64' for x in expected[:4]]
        if mips:
            expected[:3] = ['__'+x+'_time64' for x in expected[:3]]
            expected[-2:] = ['__gettimeofday_time64','__clock_gettime64']
        assert names==expected,(names,expected)
        anchors = exports(image,set(names),('FUNC','IFUNC'))
        # glibc gettimeofday is an IFUNC: only its on-disk resolver VA is checked.
        assert set(anchors)==set(names),anchors
        assert all(len(code_at(image,va))==16 for va in anchors.values())
        if sdk:
            assert exports(sdk,set(names))==anchors
            assert all(code_at(sdk,va)==code_at(image,va) for va in anchors.values())
        elf[mode] = anchors

    wrong = emit('int stat(char *, void *);')
    assert wrong.returncode and 'conflicting types for' in wrong.stderr
    wrong = emit('_Static_assert(sizeof(struct stat)==0,"wrong layout");')
    assert wrong.returncode and 'wrong layout' in wrong.stderr
    if mips:
        wrong = emit('_Static_assert(MAP_ANONYMOUS==32,"foreign mmap flag");')
        assert wrong.returncode and 'foreign mmap flag' in wrong.stderr

    out = r2(image,f'. {root}/profiles/{profile}; ?e FILEABI; tfj stat; tfj readdir').split('FILEABI\n')[1]
    stat_view,dir_view = map(json.loads,out.splitlines())
    assert [x['type'] for x in stat_view['args']]==['const char *','struct stat *']
    assert dir_view['ret']=='corpus_dirent *' and dir_view['args'][0]['type']=='DIR *'

    path = Path('/tmp/file-abi.bytes')
    order = 'big' if mips else 'little'
    results = {}
    for ty,view,length,_,layout in specs:
        pairs = list(zip(layout[::2],layout[1::2]))
        if ty=='dirent':
            pairs.pop()  # d_name offset tested by the compiler, not blindly read by r2.
        if ty=='stat':
            pairs.sort()
        data = bytearray(b'\xaa'*length)
        expected = []
        for i,(off,width) in enumerate(pairs,1):
            value = int.from_bytes(bytes([i])*max(0,width-1)+bytes([i+16]),order)
            data[off:off+width] = value.to_bytes(width,order)
            expected.append((off,value))
        path.write_bytes(data)
        for ambient in ('true','false'):
            scoped = 'true' if mips else 'false'
            cmds = f'. {root}/format/linux-file.pf; e cfg.bigendian={ambient}; pfj.{view} @ 0 @e:cfg.bigendian={scoped}; e cfg.bigendian'
            out = subprocess.run(['r2','-NN','-nq','-e','scr.color=0','-c',cmds,path],
                                 check=True,capture_output=True,text=True,timeout=15)
            line,restored = out.stdout.splitlines()
            assert not out.stderr and restored==ambient
            fields = json.loads(line)
            assert [(f['offset'],f['value']) for f in fields]==expected,(view,fields,expected)
        results[view] = dict(size=length,field_offsets=layout[::2],field_widths=layout[1::2])
    return dict(layouts=results,feature_exports=elf,common_constants=len(pairs_constants))
