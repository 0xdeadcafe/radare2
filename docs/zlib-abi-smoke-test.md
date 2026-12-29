# zlib memory layouts: compiler oracle

The corpus C declarations are for prototypes and type names. On radare2
6.2.7, the old declarations produced a `tp z_stream` format that omitted ABI
padding and treated the `msg` pointer as inline text. Correcting the C fields
from fixed 64-bit integers to `unsigned long` fixes the zlib declarations, but
radare2's type database still recorded `total_in` at offset 12 on x86-64, and
`tp` did not render the corrected struct. Use `format/zlib.pf` for verified
field offsets; do not trust the inferred struct offsets for ABI analysis.

| Linux x86 ABI | `sizeof(z_stream)` | `offsetof(z_stream, total_in)` | `sizeof(gz_header)` |
| --- | ---: | ---: | ---: |
| x86-64 SysV LP64 | 112 | 16 | 80 |
| i386 SysV ILP32 | 56 | 8 | 52 |

These are little-endian memory layouts, not the gzip wire format. They are
not tested for Windows LLP64 or other platforms. The following check reads
sizes and offsets from compiler-emitted ELF objects and compares every field
against Radare2's format output on a synthetic byte pattern. It does not run
any ELF. Use GCC with x86 `-m64` and `-m32` support, binutils, the public zlib
headers, Python 3, and Radare2. `Z_SOLO` avoids a dependency on 32-bit libc
headers or libraries; it does not alter these two structures in zlib 1.4.

<!-- corpus-check: zlib-abi -->
```sh
set -eu
work=$(mktemp -d "$PWD/.zlib-abi.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
for bits in 64 32; do
    cc -m"$bits" -DZ_SOLO -x c -c -o "$work/oracle.o" - <<'C'
#include <stddef.h>
#include <zlib.h>
#define MEMBER(T, f) offsetof(T, f), sizeof(((T *)0)->f)
#define S(f) MEMBER(z_stream, f)
#define H(f) MEMBER(gz_header, f)
_Static_assert(sizeof(uLong) == sizeof(unsigned long), "unexpected uLong ABI");
_Static_assert(__builtin_types_compatible_p(__typeof__(&zlibVersion), const char *(*)(void)),
               "unexpected upstream zlibVersion declaration");
__attribute__((section(".zabi"), used)) const unsigned int oracle[] = {
    sizeof(z_stream), S(next_in), S(avail_in), S(total_in), S(next_out), S(avail_out),
    S(total_out), S(msg), S(state), S(zalloc), S(zfree), S(opaque), S(data_type),
    S(adler), S(reserved),
    sizeof(gz_header), H(text), H(time), H(xflags), H(os), H(extra), H(extra_len),
    H(extra_max), H(name), H(name_max), H(comment), H(comm_max), H(hcrc), H(done),
};
C
    objcopy -O binary -j .zabi "$work/oracle.o" "$work/$bits.bin"
done
python3 - "$work" <<'PY'
import json
from pathlib import Path
import struct
import subprocess
import sys

work = Path(sys.argv[1])
ret = subprocess.run(['r2', '-NN', '-nq', '-e', 'scr.color=0', '-c',
                      'to types/zlib/zlib.h; tk func.zlibVersion.ret', '-'],
                     check=True, capture_output=True, text=True, timeout=10)
assert not ret.stderr and ret.stdout.strip() == 'const char *', ret
sample = bytes(range(128))
fixture = work / 'sample.bin'
fixture.write_bytes(sample)
fields = {
    'z_stream': 'next_in avail_in total_in next_out avail_out total_out msg state zalloc zfree opaque data_type adler reserved',
    'gz_header': 'text time xflags os extra extra_len extra_max name name_max comment comm_max hcrc done',
}
for bits, abi in ((64, 'lp64'), (32, 'ilp32')):
    compiler = iter(v for v, in struct.iter_unpack('<I', (work / f'{bits}.bin').read_bytes()))
    for name, names in fields.items():
        expected_size = next(compiler)
        expected = {}
        for field in names.split():
            offset, width = next(compiler), next(compiler)
            expected[field] = (offset, int.from_bytes(sample[offset:offset+width], 'little'))
        fmt = f'{name}_{abi}'
        proc = subprocess.run(['r2', '-NN', '-nq', '-e', 'scr.color=0', '-c',
                               f'e cfg.bigendian=false; . format/zlib.pf; pfs.{fmt}; pfj.{fmt} @ 0', str(fixture)],
                              check=True, capture_output=True, text=True, timeout=10)
        assert not proc.stderr, proc.stderr
        size, data = proc.stdout.splitlines()
        actual = {f['name']: (f['offset'], f['value']) for f in json.loads(data)}
        assert int(size) == expected_size and actual == expected, (fmt, size, actual, expected)
        print(f'{fmt}: {size} bytes, all {len(actual)} fields match compiler offsets and widths')
    assert next(compiler, None) is None
PY
```
