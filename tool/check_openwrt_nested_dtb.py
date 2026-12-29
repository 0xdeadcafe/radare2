#!/usr/bin/env python3
"""Check the pinned BPI-R3 Mini DTB inside its release FIT; run in a sandbox."""

import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess

# These paths refer to read-only Bubblewrap mounts; /tmp is private scratch.
image = Path('/input.itb')
assert image.stat().st_size == 9_371_648
blob = image.read_bytes()
assert sha256(blob).hexdigest() == 'eca557afdeb3fce102d743191617f5d4bbaec817ba9cf9a0c7b4d2e63f5ad946'
fdt = C.CDLL('/libfdt.so.1')
fdt.fdt_check_full.argtypes = [C.c_void_p, C.c_size_t]
fdt.fdt_path_offset.argtypes = [C.c_void_p, C.c_char_p]
fdt.fdt_getprop.argtypes = [C.c_void_p, C.c_int, C.c_char_p, C.POINTER(C.c_int)]
fdt.fdt_getprop.restype = C.c_void_p
outer_size, = struct.unpack_from('>I', blob, 4)
outer = C.create_string_buffer(blob)
assert 40 <= outer_size <= len(blob) and fdt.fdt_check_full(outer, outer_size) == 0
node = fdt.fdt_path_offset(outer, b'/images/fdt-1')
assert node >= 0
length = C.c_int()
pointer = fdt.fdt_getprop(outer, node, b'data', C.byref(length))
assert pointer
start = pointer - C.addressof(outer)
end = start + length.value
assert 0 <= start < end <= outer_size and length.value >= 40
raw = blob[start:end]
assert sha256(raw).hexdigest() == '5c0eba6d7c63ea420c112294758af278f6fbc575b6ee18565734ab3699c19db4'
header = struct.unpack_from('>10I', raw)
inner_size = header[1]
assert 40 <= inner_size == len(raw)
inner = C.create_string_buffer(raw)
assert fdt.fdt_check_full(inner, inner_size) == 0
assert fdt.fdt_check_full(inner, inner_size - 1) != 0

dtb = Path('/tmp/board.dtb')
dtb.write_bytes(raw)
compatible = subprocess.check_output(['/fdtget', str(dtb), '/', 'compatible'], text=True, timeout=15).split()
assert compatible == ['bananapi,bpi-r3-mini', 'mediatek,mt7986a']
for filename, offset in ((image, start), (dtb, 0)):
    for ambient in ('true', 'false'):
        cmd = (f'. /firmware.pf; e cfg.bigendian={ambient}; '
               f'pfj.fit_header @ {offset} @e:cfg.bigendian=false; e cfg.bigendian')
        a = subprocess.run(['r2', '-NN', '-nq', '-e', 'scr.color=0', '-c', cmd, str(filename)],
                           text=True, capture_output=True, check=True, timeout=15)
        assert not a.stderr, a.stderr
        fields, restored = a.stdout.splitlines()
        assert restored == ambient
        fields = json.loads(fields)
        assert [v['offset'] for v in fields] == [offset + 4*i for i in range(10)]
        assert tuple(v['value'] for v in fields) == header
print(json.dumps(dict(outer_fdt_size=outer_size, inner_file_span=[start, end], inner_header=header,
                      compatible=compatible, truncated_control='rejected'), indent=2))
