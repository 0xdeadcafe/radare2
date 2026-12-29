# libc `iovec` ABI check

`iov_len` is `size_t`, not `int`. In the old declaration Radare2 6.2.7
reported a 12-byte `iovec` on x86-64 and printed only the low four bytes of
its length. With the corrected declaration, its `tss` and `tp` agree with the
compiler on both tested configurations. No duplicate print format is needed.

| Header and target | Aggregate size | Pointer offset/width | Length offset/width |
| --- | ---: | ---: | ---: |
| glibc `<sys/uio.h>`, Linux x86-64 SysV | 16 | 0 / 8 | 8 / 8 |
| Linux UAPI `<linux/uio.h>`, i386 | 8 | 0 / 4 | 4 / 4 |

The i386 control uses the kernel UAPI header without needing multilib libc;
it does not certify the rest of an i386 libc. These tests cover in-memory
little-endian values, not `msghdr` or socket call prototypes. Run from the
corpus root with GCC (`-m64` and `-m32` object support), binutils, the indicated
headers, Python 3, and Radare2. No compiled ELF is executed.

<!-- corpus-check: libc-iovec-abi -->
```sh
set -eu
work=$(mktemp -d "$PWD/.iovec-abi.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
for bits in 64 32; do
    cc -m"$bits" -x c -c -o "$work/layout.o" - <<'C'
#include <stddef.h>
#if __SIZEOF_POINTER__ == 8
#include <sys/uio.h>
#else
#include <linux/uio.h>
#endif
#define MEMBER(f) offsetof(struct iovec, f), sizeof(((struct iovec *)0)->f)
_Static_assert(__builtin_types_compatible_p(__typeof__(((struct iovec *)0)->iov_len), size_t),
               "iovec length differs from size_t");
__attribute__((section(".layout"), used)) const unsigned int layout[] = {
    sizeof(struct iovec), MEMBER(iov_base), MEMBER(iov_len),
};
C
    objcopy -O binary -j .layout "$work/layout.o" "$work/layout-$bits.bin"
done
python3 - "$work" <<'PY'
from pathlib import Path
import re
import struct
import subprocess
import sys

work = Path(sys.argv[1])
sample = bytes(range(0xa0, 0xc0))
fixture = work / 'memory.bin'
fixture.write_bytes(sample)

def decode(bits):
    commands = (f'e asm.arch=x86; e asm.bits={bits}; e cfg.bigendian=false; '
                'to types/libc/socket-layout.h; tss iovec; tp iovec @ 0')
    run = subprocess.run(['r2', '-NN', '-nq', '-e', 'scr.color=0', '-c', commands, str(fixture)],
                         check=True, capture_output=True, text=True, timeout=10)
    assert not run.stderr, run.stderr
    size = int(run.stdout.splitlines()[0])
    fields = {key: (int(offset, 16), int(value, 16)) for key, offset, value in re.findall(
        r'^\s*(iov_\w+)\s*:\s*(0x[0-9a-f]+)\s*=\s*(?:\([^)]*\)\s*)?(0x[0-9a-f]+)',
        run.stdout, re.M)}
    return size, fields

expected = {}
for bits in (64, 32):
    size, base, base_width, length, length_width = struct.unpack('<5I', (work / f'layout-{bits}.bin').read_bytes())
    expected[bits] = (size, {
        'iov_base': (base, int.from_bytes(sample[base:base+base_width], 'little')),
        'iov_len': (length, int.from_bytes(sample[length:length+length_width], 'little')),
    })
    assert decode(bits) == expected[bits], (bits, decode(bits), expected[bits])
    print(f'x86-{bits}: iovec {size} bytes; pointer and length match compiler offsets and widths')
assert decode(32) != expected[64]
assert decode(64) != expected[32]
print('Wrong-ABI controls rejected')
PY
```
