# glibc function declarations: sizes, signedness, and symbol versions

`types/libc/functions.h` is loaded by Linux profiles. Eight declarations
used signed `int` for byte counts or results that require `size_t` or
`ssize_t`. Corrected `malloc`, `calloc`, `realloc`, `strlen`, `memcpy`,
`memmove`, `read`, and `write`, including read-only pointer arguments.
Other declarations in this shared header have not been certified.

<!-- corpus-check: libc-function-abi -->
```sh
set -eu
python3 - <<'PY'
from pathlib import Path
import re
import subprocess

names = 'malloc calloc realloc strlen memcpy memmove read write'.split()
header = Path('types/libc/functions.h').read_text()
selected = [re.findall(rf'^([^\n;]+\b{name}\([^\n;]+\);)$', header, re.M) for name in names]
assert all(len(matches) == 1 for matches in selected)
decls = '\n'.join(matches[0] for matches in selected)
includes = '#include <stdlib.h>\n#include <string.h>\n#include <unistd.h>\n'

def compiler(declarations):
    return subprocess.run(['cc', '-m64', '-std=c11', '-Werror', '-fno-builtin', '-x', 'c', '-fsyntax-only', '-'],
                          input=includes+declarations, text=True, capture_output=True, timeout=15)

ok = compiler(decls)
assert ok.returncode == 0, ok.stderr
wrong = decls.replace('void *malloc(size_t size);', 'void *malloc(int size);')
negative = compiler(wrong)
assert wrong != decls and negative.returncode != 0 and 'malloc' in negative.stderr
cmd = 'to types/libc/functions.h; ' + '; '.join('tfc '+name for name in names) + '; tss size_t; tss ssize_t'
a = subprocess.run(['r2','-NN','-nq','-e','scr.color=0','-e','asm.arch=x86','-e','asm.bits=64','-c',cmd,'-'],
                   text=True, capture_output=True, check=True, timeout=15)
assert not a.stderr, a.stderr
*printed, size, signed_size = a.stdout.splitlines()
normalize = lambda s: re.sub(r'\s+', '', s)
assert list(map(normalize,printed)) == list(map(normalize,decls.splitlines())), a.stdout
assert (size, signed_size) == ('8', '8'), (size, signed_size)
print('8 glibc LP64 prototypes agree with the compiler and r2; signed int control rejected')
PY
```

## Installed ELF cross-check

On Radare2 6.2.7 (`2796651a59`), used `/usr/lib/libc.so.6` (SHA-256
`5884f2c5fdfcfca450fe536c1fba8c36d89d84fb0f851522078343b402bbccd9`, build ID
`6961407ef2e7877eabf5ed8c5a39aea9de7194c1`). `readelf --dyn-syms -W` supplies
versioned names and kinds; `readelf -lW` supplies executable `PT_LOAD` file
mappings. `isj` matched all nine `(name, image VA, file offset, size)` tuples;
`iEj` returned only seven under the original names, omitting weak aliases
`calloc` and `write`, which are present in `isj`. GNU `IFUNC` appears as
`LOOS` in the Radare2 views on this build. Cross-check both views instead
of treating `iEj` as the full dynamic symbol table. In particular `memcpy@GLIBC_2.2.5` is a `FUNC` at `0xb3df0` and
`memcpy@@GLIBC_2.14` is an `IFUNC` resolver at `0xac5c0`. Both display as
`memcpy` under `iEj` with different generated flags. Use the versioned ELF
oracle and do not treat the resolver as the selected implementation or
assume a plain name identifies a unique address. Headers, not symbol names
or bytes, are the independent prototype oracle. No libc code was executed
as a test target and no prototype was inferred from an ELF export.

The [live ELF loader-view check](live-elf-views.md) adds LLVM and verifies
relocation destinations and resolver entries on glibc and sectionless musl.

To rederive on the current installed build:

```sh
readelf -lW --dyn-syms /usr/lib/libc.so.6
for view in isj iEj; do
    r2 -NN -q -e scr.color=0 -c "$view" /usr/lib/libc.so.6 |
        jq '.[] | select(.name | test("^(malloc|calloc|realloc|strlen|memcpy|memmove|read|write)$")) | {name,vaddr,paddr,size,type,bind}'
done
```
