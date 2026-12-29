# Concatenated initramfs archive transitions

The [Linux initramfs buffer format](https://docs.kernel.org/driver-api/early-userspace/buffer-format.html)
allows NUL padding between compressed or uncompressed CPIO archives. The
archive's `TRAILER!!!` is not the end of the whole buffer. In these synthetic
fixtures each source archive has a trailer. The next *raw* CPIO header must
be 4-byte aligned; offsets in a gzip-decoded archive are relative to the
decoded member, not the outer buffer.

<!-- corpus-check: firmware-initramfs-transitions -->
```sh
set -eu
root=$PWD
work=$(mktemp -d "$root/.initramfs-transitions.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
printf 'first archive marker!' > alpha.txt
printf 'second archive has a larger marker.' > beta-marker.txt
for name in alpha.txt beta-marker.txt; do
    chmod 0644 "$name"
    touch -d @1000000000 "$name"
    printf '%s\n' "$name" | cpio --quiet -o -H newc --reproducible --owner=0:0 > "$name.cpio"
    cpio --quiet -i --to-stdout "$name" < "$name.cpio" > "$name.oracle"
    cmp "$name" "$name.oracle"
done
gzip -n -c beta-marker.txt.cpio > beta.gz
gzip -dc beta.gz | cmp - beta-marker.txt.cpio
python3 - "$root" <<'PY'
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import zlib

format_file = Path(sys.argv[1]) / 'format/firmware.pf'
a, b = (Path(f'{name}.cpio').read_bytes() for name in ('alpha.txt', 'beta-marker.txt'))
gz = Path('beta.gz').read_bytes()
inter = bytes(12)
tail = bytes(20)

def decode_newc(blob, start, expected_name):
    def header(at):
        assert 0 <= at <= len(blob)-110 and at % 4 == 0
        data = blob[at:at+110]
        assert data[:6] == b'070701' and int(data[102:110],16) == 0
        size, namesize = int(data[54:62],16),int(data[94:102],16)
        assert 1 <= namesize <= len(blob)-at-110
        end_name = at+110+namesize
        payload = (end_name+3)&~3
        assert payload <= len(blob) and size <= len(blob)-payload
        stop = (payload+size+3)&~3
        name = blob[at+110:end_name]
        assert name[-1:] == b'\0' and stop <= len(blob)
        assert not any(blob[end_name:payload]) and not any(blob[payload+size:stop])
        return name[:-1], size, namesize, payload, stop

    name, size, namesize, payload, trailer = header(start)
    assert name == expected_name.encode()
    content = blob[payload:payload+size]
    assert sha256(content).digest() == sha256(Path(expected_name+'.oracle').read_bytes()).digest()
    tr_name, tr_size, _, _, end = header(trailer)
    assert tr_name == b'TRAILER!!!' and tr_size == 0
    return trailer, end, (size, namesize)


def r2_headers(name, header, trailer):
    cmd = f'. {format_file}; pfj.cpio_newc @ {header}; pfj.cpio_newc @ {trailer}'
    result = subprocess.run(['r2','-NN','-nq','-e','scr.color=0','-c',cmd,name],
                            check=True, capture_output=True, text=True, timeout=15)
    assert not result.stderr, result.stderr
    return [{f['name']: (f['offset'], f['value']) for f in json.loads(row)} for row in result.stdout.splitlines()]


def check(name, blob, start, member):
    trailer, end, (size,namesize) = decode_newc(blob,start,member)
    Path(name).write_bytes(blob)
    first, last = r2_headers(name,start,trailer)
    assert first['magic'] == (start,'070701')
    assert int(first['filesize'][1],16) == size and first['filesize'][0] == start+54
    assert int(first['namesize'][1],16) == namesize and first['namesize'][0] == start+94
    assert last['magic'] == (trailer,'070701') and last['filesize'] == (trailer+54,'00000000')
    assert int(last['namesize'][1],16) == 11 and last['check'] == (trailer+102,'00000000')
    return end


def next_nonzero(blob, start):
    while start < len(blob) and blob[start] == 0:
        start += 1
    return start

control_end = check('single.img',a,0,'alpha.txt')
assert next_nonzero(a, control_end) == len(a)

raw = a + inter + b + tail
first_end = check('raw-pair.img',raw,0,'alpha.txt')
second = next_nonzero(raw,first_end)
assert second == len(a)+len(inter) == 524
second_end = check('raw-pair.img',raw,second,'beta-marker.txt')
assert next_nonzero(raw,second_end) == len(raw)

mixed = a + inter + gz + tail
first_end = check('mixed.img',mixed,0,'alpha.txt')
second = next_nonzero(mixed,first_end)
assert second == 524 and mixed[second:second+2] == b'\x1f\x8b'
cap = 4096
unzip = zlib.decompressobj(31)
unpacked = unzip.decompress(mixed[second:],cap+1)
assert unzip.eof and len(unpacked) <= cap and not unzip.unconsumed_tail
assert unpacked == b and unzip.unused_data == tail
assert len(mixed)-second-len(unzip.unused_data) == len(gz)
inner_end = check('decoded-gzip.cpio',unpacked,0,'beta-marker.txt')
assert next_nonzero(unpacked,inner_end) == len(unpacked)
print(f'single control: one archive; raw pair: second header at {second}; mixed: gzip starts there, consumes {len(gz)} bytes')
print('Both trailer transitions, member alignment, and payload hashes agree with GNU tools')
PY
```

On Radare2 6.2.7, the second raw CPIO header and the gzip member both start
at outer offset `524` in their respective fixtures. Gzip consumes `125`
bytes with GNU gzip on the tested host; the test derives the compressed
length from the producer rather than requiring that exact byte count. The
single-archive control contains only NUL padding after its trailer.

The test does not implement a general initramfs parser: it verifies two
single-file producer archives and explicit transitions. It does not test
trailerless archives, arbitrary codec mixtures, hard-link restoration, or
booting the resulting buffer.
