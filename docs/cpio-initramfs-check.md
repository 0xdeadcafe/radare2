# CPIO initramfs header and payload check

Run from the corpus root with GNU cpio, Radare2, and Python 3. GNU cpio is
an independent producer and extractor for a synthetic initramfs archive;
this is not a vendor image or a boot test. The old print format covered
102 bytes, omitting the last eight ASCII hex bytes. `pf.cpio_newc` now
covers the full 110-byte header for both `070701` and `070702`. The `check`
field is zero for `070701`; for `070702` it is the unsigned byte sum modulo
2^32, not a cryptographic check or CRC polynomial. `pf` displays it but does
not validate it. The [concatenation check](initramfs-transitions-check.md)
separately exercises raw-to-raw and raw-to-gzip transitions; a trailer does
not end the entire initramfs buffer.

<!-- corpus-check: firmware-cpio -->
```sh
set -eu
work=$(mktemp -d "$PWD/.cpio-check.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
printf 'fixture-payload!' > "$work/demo-marker"
chmod 0644 "$work/demo-marker"
touch -d @1000000000 "$work/demo-marker"
for kind in newc crc; do
    (cd "$work"; printf '%s\n' demo-marker | cpio --quiet -o -H "$kind" --reproducible --owner=0:0 > "$kind.img")
    cpio --quiet -i --to-stdout demo-marker < "$work/$kind.img" > "$work/$kind.payload"
    cmp "$work/demo-marker" "$work/$kind.payload"
done
python3 - "$work" <<'PY'
from pathlib import Path
import json
import subprocess
import sys

work = Path(sys.argv[1])
for kind, magic in (('newc', '070701'), ('crc', '070702')):
    archive = work / f'{kind}.img'
    payload = (work / f'{kind}.payload').read_bytes()
    data = archive.read_bytes()
    for big in ('true', 'false'):
        commands = (f'. format/firmware.pf; e cfg.bigendian={big}; pfj.cpio_newc @ 0; '
                    'pfs.cpio_newc; pfj.cpio_newc @ 140')
        run = subprocess.run(['r2', '-NN', '-nq', '-e', 'scr.color=0', '-c', commands, str(archive)],
                             check=True, capture_output=True, text=True, timeout=10)
        assert not run.stderr, run.stderr
        fields, size, trailer_json = run.stdout.splitlines()
        fields = {f['name']: (f['offset'], f['value']) for f in json.loads(fields)}
        assert int(size) == 110 and fields['magic'] == (0, magic), (size, fields)
        assert fields['filesize'][0] == 54 and int(fields['filesize'][1], 16) == len(payload), fields
        assert fields['namesize'] == (94, '0000000C'), fields
        expected_check = sum(payload) & 0xffffffff if kind == 'crc' else 0
        check_offset, check = fields['check']
        assert check_offset == 102 and int(check, 16) == expected_check, fields
        assert data[110:122] == b'demo-marker\0'
        start = (int(size) + int(fields['namesize'][1], 16) + 3) & ~3
        end = start + int(fields['filesize'][1], 16)
        assert (start, end) == (124, 140) and data[start:end] == payload
        trailer = {f['name']: (f['offset'], f['value']) for f in json.loads(trailer_json)}
        assert trailer['magic'] == (end, magic) and trailer['filesize'] == (end + 54, '00000000')
        assert trailer['namesize'][0] == end + 94 and int(trailer['namesize'][1], 16) == 11
        assert trailer['check'] == (end + 102, '00000000')
        assert data[end+110:end+121] == b'TRAILER!!!\0'
        logical_end = (end + 121 + 3) & ~3
        assert logical_end == 264 and len(data) >= logical_end and not any(data[logical_end:])
    print(f'{kind}: header, aligned payload, trailer and zero padding agree with GNU cpio')
PY
```
