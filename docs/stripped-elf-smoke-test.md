# Stripped ELF: zlib prototype recovery

This test builds a harmless x86-64 Linux ELF against the host zlib, strips a
copy, and inspects it without executing it. The unstripped build supplies only
a ground-truth function address, not symbol names or types to Radare2. Run
from the corpus root with `cc`, binutils, zlib development headers, Python 3,
and Radare2. Verified on Radare2 6.2.7 (`2796651a59`), GCC 16.2.1, zlib 1.4.

<!-- corpus-check: elf-prototypes -->
```sh
set -eu
root=$PWD
work=$(mktemp -d "$root/.elf-smoke.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
cc -O2 -g -fno-pie -no-pie -x c - -lz -o "$work/oracle" <<'C'
#include <zlib.h>
__attribute__((noinline)) static unsigned long demo_bound(z_streamp s, unsigned long n) {
    return deflateBound(s, n);
}
__attribute__((noinline)) static int demo_setup(z_streamp out, z_streamp in, int level) {
    int rc = deflateInit(out, level);
    return rc == Z_OK ? inflateInit(in) : rc;
}
int main(int argc, char **argv) {
    z_stream out = {0}, in = {0};
    if (demo_setup(&out, &in, argc) != Z_OK) return 1;
    unsigned long n = demo_bound(&out, (unsigned long)argc);
    inflateEnd(&in);
    deflateEnd(&out);
    return n == 0;
}
C
strip --strip-all -o "$work/fixture" "$work/oracle"
addr=$(nm -S "$work/oracle" | awk '$4 == "demo_setup" {print "0x" $1}')
size=$(nm -S "$work/oracle" | awk '$4 == "demo_setup" {print "0x" $2}')
test -n "$addr"
test -n "$size"
objdump -d -Mintel --start-address="$addr" --stop-address="$((addr + size))" \
    "$work/fixture" > "$work/objdump"
queries='afs @ sym.imp.deflateInit_; afs @ sym.imp.inflateInit_; afs @ sym.imp.deflateBound'
r2 -NN -q -e scr.color=0 -c "aa; af @ $addr; ?e BEFORE; $queries; pdc @ $addr; ?e AFTER; to $root/types/zlib/zlib.h; aaft; $queries; pdc @ $addr; ?e END" \
    "$work/fixture" > "$work/output" 2> "$work/diagnostics"
python3 - "$work" <<'PY'
from pathlib import Path
import re
import sys

work = Path(sys.argv[1])
assert 'ERROR:' not in (work / 'diagnostics').read_text()
out = (work / 'output').read_text()
baseline, repaired = out.split('BEFORE\n', 1)[1].split('AFTER\n', 1)
expected = [
    'int sym.imp.deflateInit_ (struct z_stream *strm, int level, const char *version, int stream_size);',
    'int sym.imp.inflateInit_ (struct z_stream *strm, const char *version, int stream_size);',
    'unsigned long sym.imp.deflateBound (struct z_stream *strm, unsigned long sourceLen);',
]
assert all(p not in baseline for p in expected), baseline
assert all(p in repaired for p in expected), repaired
assert 'deflateInit_ ()' in baseline and 'deflateInit_ (rdi,' in repaired, out
print('zlib import prototypes: 0/3 correct before, 3/3 after')

# SysV AMD64 passes demo_setup's third argument in EDX, and deflateInit_'s
# second argument in ESI. The independent disassembler sees the transfer.
assembly = (work / 'objdump').read_text()
transfer = re.search(r'\bmov\s+esi,\s*edx\b', assembly)
call = re.search(r'\bcall\b[^\n]*<deflateInit_@plt>', assembly)
assert transfer and call and transfer.start() < call.start(), assembly
if 'deflateInit_ (rdi, 0,' in repaired:
    print('Known pdc discrepancy: rendered level=0; objdump shows mov esi,edx before the call')
PY
```

The public zlib header declares `deflateInit_` and `inflateInit_`; the names
without trailing underscores are source macros. The previous corpus types
missed both imports and incorrectly described `deflateBound` as returning
`int` rather than zlib's `uLong` (`unsigned long`). With the repaired types,
`pdc` shows the version and stream-size arguments instead of an empty call.

Radare2 already knew the import names from ELF metadata. This is a prototype
recovery result, not a signature or internal function-name recovery result.
The test does not trust the pseudocode as C: on the tested build `pdc` still
printed a zero for `level` where the disassembly forwarded the caller's value.
The `objdump` check disassembles the stripped copy, using only the function
address and size from `nm`. A correct prototype does not validate register
value recovery; the test reports the discrepancy if present without
requiring the renderer to retain its bug. For structure memory display, use
[the ABI-scoped zlib formats](zlib-abi-smoke-test.md) rather than `tp`.
