# U-Boot FIT inline and external payload check

Run from the corpus root with U-Boot `mkimage` and `dumpimage`, Device Tree
Compiler `dtc` and `fdtget`, Radare2, and Python 3. The fixture consists of
inert markers, never booted. It checks a standalone FIT at file offset zero;
a FIT embedded in a larger file needs its own independently verified base.
The [OpenWrt SD-card release check](wrapped-fit-release-check.md) exercises
that nonzero base with eight real external payloads.

<!-- corpus-check: firmware-fit-external -->
```sh
set -eu
root=$PWD
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
cat > case.its <<'ITS'
/dts-v1/;
/ {
  description = "bounded corpus test";
  #address-cells = <1>;
  images {
    kernel-1 {
      description = "marker A";
      data = /incbin/("kernel.bin");
      type = "kernel";
      arch = "arm64";
      os = "linux";
      compression = "none";
      load = <0x80000000>;
      entry = <0x80000000>;
    };
    ramdisk-1 {
      description = "marker B";
      data = /incbin/("ramdisk.bin");
      type = "ramdisk";
      arch = "arm64";
      os = "linux";
      compression = "none";
    };
  };
  configurations {
    default = "test";
    test { description = "fixture"; kernel = "kernel-1"; ramdisk = "ramdisk-1"; };
  };
};
ITS
printf 'kernel-marker' > kernel.bin
python3 - <<'PY'
from pathlib import Path
Path('ramdisk.bin').write_bytes(b'R' * 4103)
PY
export SOURCE_DATE_EPOCH=1000000000
mkimage -f case.its inline.itb >/dev/null
mkimage -E -B 0x1000 -f case.its offset.itb >/dev/null
mkimage -E -B 0x1000 -p 0x3000 -f case.its position.itb >/dev/null
python3 - "$root" <<'PY'
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1])
def run(*args):
    p = subprocess.run(args, check=True, capture_output=True, text=True, timeout=15)
    assert 'ERROR:' not in p.stderr, p.stderr
    return p.stdout.strip()

for kind in ('inline','offset','position'):
    image = kind + '.itb'
    data = Path(image).read_bytes()
    fields = json.loads(run('r2','-NN','-nq','-e','scr.color=0','-c',
        f'. {root}/format/firmware.pf; pfj.fit_header @ 0 @e:cfg.bigendian=false',image))
    header = {field['name']: field['value'] for field in fields}
    total = int.from_bytes(data[4:8],'big')
    assert header['magic'] == 0xd00dfeed and header['totalsize'] == total <= len(data)
    for i, (node, original) in enumerate((('kernel-1','kernel.bin'),('ramdisk-1','ramdisk.bin'))):
        node = '/images/' + node
        def prop(name, fmt='x'):
            return run('fdtget','-t',fmt,'-d','missing',image,node,name)
        expected = Path(original).read_bytes()
        out = f'{i}.out'
        run('dumpimage','-T','flat_dt','-p',str(i),'-o',out,image)
        assert Path(out).read_bytes() == expected
        pos, off = prop('data-position'), prop('data-offset')
        if kind == 'inline':
            assert pos == off == prop('data-size') == 'missing'
            assert bytes(int(x,16) for x in prop('data','bx').split()) == expected
            continue
        assert prop('data') == 'missing'
        if kind == 'offset':
            assert pos == 'missing'
            start = total + int(off,16)
            assert int(off,16) == i*4096
        else:
            assert off == 'missing'
            start = int(pos,16)
            assert start == 0x3000 + i*4096
        n = int(prop('data-size'),16)
        assert total <= start and start % 4096 == 0 and n <= len(data)-start
        assert n == len(expected) and data[start:start+n] == expected
        print(kind, node, 'tree size', total, 'file offset', start, 'size', n, sha256(expected).hexdigest())
print('Inline, relative offset, and absolute position extraction agree')
PY
```

`data-offset` is relative to the end of the FIT tree, rounded up to four
bytes if necessary; `data-position` is absolute from the start of the FIT.
In this fixture `mkimage -B 0x1000` emits a tree size already aligned to 4096
bytes in the relative case. A load or entry address is neither kind of file
offset. Padding is not payload. On U-Boot tools 2026.10 and dtc 1.8.1,
`dumpimage` agreed with the raw slices: relative payload offsets `4096` and
`8192`, absolute positions `12288` and `16384`, and lengths `13` and `4103`.
The inline control matched both originals. This checks unsigned FIT with
32-bit offset properties; it does not interpret wrappers or trailers,
verify signatures, apply boot configurations, or authorize flashing.
