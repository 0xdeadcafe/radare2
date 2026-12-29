"""Compiler declarations and loaded stdio types for the pinned POSIX profiles."""

import json
import re
import subprocess


def check_stdio(root, image, profile, abi, includes, r2, exports):
    compiler = ['clang','-fsyntax-only','-Werror','-x','c','-']
    ptr = 4 if abi=='musl_o32' else 8
    if includes:
        target = 'mips-linux-musl' if ptr==4 else 'aarch64-linux-musl'
        compiler += ['--target='+target,'-nostdinc','-isystem',str(includes)]
    cases = {
        'fopen':('FILE *',['const char *','const char *'],[ptr,ptr]),
        'fclose':('int',['FILE *'],[ptr]),
        'fread':('size_t',['void *','size_t','size_t','FILE *'],[ptr]*4),
        'fwrite':('size_t',['const void *','size_t','size_t','FILE *'],[ptr]*4),
        'snprintf':('int',['char *','size_t','const char *','...'],[ptr]*3),
        'asprintf':('int',['char **','const char *','...'],[ptr]*2),
        'strtol':('long',['const char *','char **','int'],[ptr,ptr,4]),
        'strtoul':('unsigned long',['const char *','char **','int'],[ptr,ptr,4]),
    }
    header = (root/'types/libc/functions.h').read_text()
    scope = [line for line in header.splitlines() if re.search(r'\b(?:'+ '|'.join(cases)+r')\(',line)]
    assert len(scope)==len(cases)
    system = b'#define _GNU_SOURCE\n#include <stdio.h>\n#include <stdlib.h>\n'
    subprocess.run(compiler,input=system+'\n'.join(scope).encode()+b'\n',check=True,timeout=15)
    wrong = [b'int fread(void *, int, int, FILE *);',b'int asprintf(void *, char *);',
             b'long strtoul(const char *, char **, int);']
    for declaration in wrong:
        negative = subprocess.run(compiler,input=system+declaration+b'\n',capture_output=True,timeout=15)
        assert negative.returncode and b'conflicting types' in negative.stderr, negative.stderr

    withheld = ('vprintf','vfprintf','vsprintf','vsnprintf','vasprintf')
    profile_cmd = f'. {root}/profiles/{profile};'
    cmd = profile_cmd+'isj;'+ ';'.join(f'tfj {name}' for name in cases)
    sym,*rows = r2(image,cmd).splitlines()
    assert len(rows)==len(cases), rows
    # Built-in types may exist; the corpus must not override these va_list declarations.
    query = ';'.join(f'tfj {name}' for name in withheld)
    assert r2(image,profile_cmd+query)==r2(image,query)
    for (name,(ret,types,sizes)), line in zip(cases.items(),rows,strict=True):
        got = json.loads(line)
        assert (got['name'],got['ret'])==(name,ret),got
        assert [a['type'] for a in got['args']]==types,got
        assert [a['size'] for a in got['args'] if a['type']!='...']==sizes,got
    elf = exports(image,set(cases))
    assert set(elf)==set(cases)
    assert set(elf.items()) <= {(row['name'],row['vaddr']) for row in json.loads(sym)}
    return dict(prototypes=len(cases),wrong_declarations_rejected=len(wrong),withheld=list(withheld),exports=elf)
