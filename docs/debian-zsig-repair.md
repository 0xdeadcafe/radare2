# Debian signature database reload check

These repairs use the existing CDB/SDB assets from corpus commit `a27cf1f`,
not a different library build. The corpus documents generation from Ubuntu
22.04 `libprotobuf-dev` and `libssl-dev`; exact package versions for these
historical assets are not recorded.

| Pack under `zigns/debian/` | Records loaded before | Records loaded after | Keys renamed |
| --- | ---: | ---: | ---: |
| `i386/libprotobuf.sdb` | 5,797 | 17,408 | 2 |
| `armhf/libprotobuf.sdb` | 11,508 | 14,186 | 3 |
| `arm64/libprotobuf.sdb` | 243 | 48,821 | 3 |
| `arm64/libcrypto-static.sdb` | 0 | 63,912 | 0 |

Radare2 6.2.7 explicitly loads `.sdb` as a binary SDB. With `.zsig` it guesses
based on the header, and rejects the otherwise valid arm64 libcrypto database.
That file was renamed without changing any bytes. In the three Protobuf packs,
SDB 2.6.6's iterator fails to advance correctly for stored keys of 255 bytes
(including NUL), so it can lose all subsequent records. Those keys now use the
first 240 bytes of the old key, `_`, and 12 hex digits of its SHA-256 to avoid
key collisions.
The rebuilt databases were compared with the original raw records: all 144,327
values are byte-identical, and all other keys are unchanged.

Run the following from the corpus root on Radare2 6.2.7 (`2796651a59`). The
loader's exit code alone isn't sufficient: it may report errors and still
return zero. `zk~?` counts records; `z~?` counts lines of a human-readable
listing, which may be multiline per record.

<!-- corpus-check: debian-reload -->
```sh
python3 - <<'PY'
from pathlib import Path
import subprocess

root = Path('zigns/debian').resolve()
for name, count in {
    'i386/libprotobuf.sdb': 17408,
    'armhf/libprotobuf.sdb': 14186,
    'arm64/libprotobuf.sdb': 48821,
    'arm64/libcrypto-static.sdb': 63912,
}.items():
    r = subprocess.run(['r2', '-NN', '-e', 'scr.color=0', '-qc',
                        f'zo {root / name}; zk~?', '-'],
                       check=True, capture_output=True, text=True, timeout=60)
    assert not r.stderr and r.stdout.strip() == str(count), (name, r.stdout, r.stderr)
    print(f'{name}: {count} records')
PY
```

`tool/generate-debian-libs-zsig.py` preserves these explicit filenames and
reloads a generated candidate before replacing the installed pack. This check
measures loading and preservation, not signature precision on stripped code.
