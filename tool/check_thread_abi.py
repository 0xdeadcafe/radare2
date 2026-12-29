"""Verify explicit pthread overlays against paired SDK and release libcs."""
import json
import re
import subprocess


NAMES = 'pthread_create pthread_join pthread_cancel pthread_self pthread_getspecific pthread_cond_timedwait sem_init'.split()


def check_threads(root,image,profile,abi,includes,r2,exports,code_at,sdk):
    mips = abi=='musl_o32'
    host = abi=='glibc_lp64'
    ptr = 4 if mips else 8
    cc = ['clang','-D_GNU_SOURCE','-Werror','-S','-emit-llvm','-x','c','-o','-','-']
    if includes:
        cc = cc[:1]+['--target='+('mips-linux-musl' if mips else 'aarch64-linux-musl'),
                     '-nostdinc','-isystem',str(includes)]+(['-mabi=o32'] if mips else [])+cc[1:]
    header = '#include <pthread.h>\n#include <semaphore.h>\n'
    public = (root/'types/libc/threads.h').read_text().splitlines()
    # Use the SDK's opaque typedefs rather than redeclaring their objects.
    declarations = '\n'.join(x for x in public if x.startswith(('typedef void','int ','void *','pthread_t ')))
    handle = root / ('types/libc/thread-handle-glibc-x64.h' if host else 'types/musl/thread-handle.h')
    named = re.search(r'^typedef (.+?)\s*pthread_t;$',handle.read_text(),re.M)[1]

    def emit(src,*flags):
        return subprocess.run(cc+list(flags),input=header+src,text=True,capture_output=True,timeout=15)

    claim = f'_Static_assert(__builtin_types_compatible_p(pthread_t,{named}), "handle kind");\n'
    claim += f'_Static_assert(sizeof(pthread_t)=={ptr}, "handle width");\n'
    program = claim+declarations+'\n'+''.join(f'__typeof__(&{n}) p{i}=&{n};\n' for i,n in enumerate(NAMES))
    if mips:
        alias = (root/'types/musl/thread-time64-o32.h').read_text().splitlines()[-1]
        program += alias+'\n_Static_assert(__builtin_types_compatible_p(__typeof__(&pthread_cond_timedwait),__typeof__(&__pthread_cond_timedwait_time64)), "time64 alias");\n'
    expected = NAMES.copy()
    if mips:
        expected[-2] = '__pthread_cond_timedwait_time64'
    anchors = None
    for flags in ((),('-D_FILE_OFFSET_BITS=64','-D_TIME_BITS=64')):
        result = emit(program,*flags)
        assert not result.returncode,result.stderr
        observed = re.findall(r'global ptr @(\w+),',result.stdout)
        assert observed==expected,(observed,expected)
        anchors = exports(image,set(observed))
        assert set(anchors)==set(observed),anchors
        assert all(len(code_at(image,va))==16 for va in anchors.values())
        if sdk:
            assert exports(sdk,set(observed))==anchors
            assert all(code_at(sdk,va)==code_at(image,va) for va in anchors.values())
    wrong_handle = '_Static_assert(__builtin_classify_type((pthread_t)0)==%d,"foreign handle");' % (5 if host else 1)
    bad = ('int pthread_getspecific(int);','int pthread_create(void *, void *, void *, void *);',
           'int sem_init(sem_t *, int, int);',wrong_handle)
    for src in bad:
        result = emit(src)
        assert result.returncode and ('conflicting types' in result.stderr or 'foreign handle' in result.stderr),result.stderr

    names = NAMES+([expected[-2]] if mips else [])
    cmd = f'. {root}/profiles/{profile};?e THREADS;'+ ';'.join(f'tfj {n}' for n in names)
    text = r2(image,cmd).split('THREADS\n')[1]
    want = [
        ('int',['pthread_t *','const pthread_attr_t *','corpus_thread_start','void *'],[ptr]*4),
        ('int',['pthread_t','void **'],[ptr]*2),('int',['pthread_t'],[ptr]),('pthread_t',[],[]),
        ('void *',['pthread_key_t'],[4]),('int',['pthread_cond_t *','pthread_mutex_t *','const struct timespec *'],[ptr]*3),
        ('int',['sem_t *','int','unsigned int'],[ptr,4,4]),
    ]
    if mips:
        want.append(want[-2])
    for name,line,(ret,args,widths) in zip(names,text.splitlines(),want,strict=True):
        obj = json.loads(line)
        actual = [re.sub(r'(?<=\*)\s+(?=\*)','',a['type']) for a in obj['args']]
        assert (obj['name'],obj['ret'],actual,[a['size'] for a in obj['args']])==(name,ret,args,widths),obj
    versions = {}
    if host:
        rows = subprocess.check_output(['readelf','-sWD',image],text=True,timeout=20).splitlines()
        versions = {p[7]:int(p[1],16) for p in map(str.split,rows) if len(p)>=8 and p[6]!='UND'
                    and p[7].split('@')[0] in anchors and '@' in p[7]}
        assert {k.split('@')[0]:v for k,v in versions.items() if '@@' in k}==anchors
        assert versions['pthread_cond_timedwait@GLIBC_2.2.5']!=versions['pthread_cond_timedwait@@GLIBC_2.3.2']
    return dict(exports=anchors,glibc_versions=versions,handle_bytes=ptr,handle_kind='integer' if host else 'pointer',
                both_feature_modes=True,wrong_types_rejected=len(bad),r2_prototypes=len(names))
