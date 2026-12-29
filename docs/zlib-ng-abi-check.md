# Native zlib-ng vs. classic zlib on Linux x86-64

`libarchive.so.13.8.11` has `DT_NEEDED libz.so.1` and imports `deflateInit2_`
and `inflateEnd`. The installed Git has `DT_NEEDED libz-ng.so.2` and imports
`zng_deflateInit2` and `zng_inflateEnd`. `readelf -dW`, `readelf -Ws`, and
Radare2 `ilj`/`iij` are the selection evidence; artifact hashes are in the
[real-binary review](artifact-validation-second-pass.md). A zlib-ng
compatibility build can deliberately expose the classic SONAME and symbols:
those alone cannot identify the implementation. No compatibility build was
installed or verified here. Use package provenance to distinguish it, not
aliases guessed from similar names.

Load `to types/zlib/zlib-ng.h` only for the native API. The selected native
`zng_deflateInit2` takes six arguments, not the eight in classic
`deflateInit2_`. On this ABI `zng_stream_s` is 104 bytes; classic `z_stream`
is 112. Native `adler` is 4 bytes at +92 instead of 8 at +96. Use
`pf.zng_stream_lp64` after sourcing `format/zlib.pf`; only Linux x86-64
little-endian was verified. Neither type loading nor format printing applies
an alias to the other API.

<!-- corpus-check: zlib-ng-abi -->
```sh
set -eu
work=$(mktemp -d "$PWD/.zlib-ng-abi.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
for api in classic native; do
    if [ "$api" = classic ]; then mode=''; else mode=-DNATIVE; fi
    cc -m64 $mode -x c -c -o "$work/oracle.o" - <<'C'
#include <stddef.h>
#include <stdint.h>
#ifdef NATIVE
#include <zlib-ng.h>
typedef zng_stream stream;
_Static_assert(__builtin_types_compatible_p(__typeof__(&zng_deflateInit2),
    int32_t (*)(stream *, int32_t, int32_t, int32_t, int32_t, int32_t)), "native init");
_Static_assert(__builtin_types_compatible_p(__typeof__(&zng_inflateEnd), int32_t (*)(stream *)), "native end");
#else
#include <zlib.h>
typedef z_stream stream;
_Static_assert(__builtin_types_compatible_p(__typeof__(&deflateInit2_),
    int (*)(stream *, int, int, int, int, int, const char *, int)), "classic init");
_Static_assert(__builtin_types_compatible_p(__typeof__(&inflateEnd), int (*)(stream *)), "classic end");
#endif
#define F(m) offsetof(stream, m), sizeof(((stream *)0)->m)
__attribute__((section(".layout"),used)) const unsigned values[]={sizeof(stream),
  F(next_in), F(avail_in), F(total_in), F(next_out), F(avail_out), F(total_out), F(msg),
  F(state), F(zalloc), F(zfree), F(opaque), F(data_type), F(adler), F(reserved)};
C
    objcopy -O binary -j .layout "$work/oracle.o" "$work/$api.bin"
done
python3 - "$work" <<'PY'
from pathlib import Path
import json, struct, subprocess, sys

work = Path(sys.argv[1]); memory = bytes(range(128))
(work/'memory').write_bytes(memory)
names = 'next_in avail_in total_in next_out avail_out total_out msg state zalloc zfree opaque data_type adler reserved'.split()
def inspect(commands):
    p = subprocess.run(['r2','-NN','-nq','-e','scr.color=0','-c',commands,str(work/'memory')],
                       check=True, text=True, capture_output=True, timeout=10)
    assert not p.stderr, p.stderr
    return p.stdout.splitlines()

expected = {}
actual = {}
for api, fmt, header, init, end, argc, wrong in (
    ('classic', 'z_stream_lp64', 'zlib.h', 'deflateInit2_', 'inflateEnd', 8, 'zng_deflateInit2'),
    ('native', 'zng_stream_lp64', 'zlib-ng.h', 'zng_deflateInit2', 'zng_inflateEnd', 6, 'deflateInit2_'),
):
    raw = (work/f'{api}.bin').read_bytes()
    size = struct.unpack_from('<I',raw)[0]
    oracle = {field: (offset,int.from_bytes(memory[offset:offset+width],'little'))
              for field,(offset,width) in zip(names,struct.iter_unpack('<II',raw[4:]),strict=True)}
    commands = (f'to types/zlib/{header}; tk func.{init}.args; tk func.{end}.args; '
                f'tk func.{wrong}.args; . format/zlib.pf; pfs.{fmt}; pfj.{fmt} @ 0')
    nargs, endargs, observed_size, fields = inspect(commands)
    assert (int(nargs),int(endargs)) == (argc,1), (api,nargs,endargs)
    expected[api] = (size,oracle)
    actual[api] = (int(observed_size),{f['name']:(f['offset'],f['value']) for f in json.loads(fields)})
    assert actual[api] == expected[api], (api,actual[api],expected[api])
    print(f'{api}: {size} bytes, 14 fields and selected argument counts verified')
assert all(actual[api] != expected[wrong] for api,wrong in [('classic','native'),('native','classic')])
print('Wrong-family layout and name controls rejected')
PY
```
