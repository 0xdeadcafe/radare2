"""Compare bounded PT_TLS template coordinates; never infer runtime TLS addresses."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory


def run(*args,input=None):
    return subprocess.run(args,input=input,text=True,check=True,capture_output=True,timeout=20).stdout


def inspect_tls(path,r2):
    pin = Path(path)
    assert pin.stat().st_size<8<<20
    data = pin.read_bytes()
    assert data[:4]==b'\x7fELF' and data[4] in (1,2) and data[5] in (1,2)
    wide = data[4]==2
    endian = '<' if data[5]==1 else '>'
    off, = struct.unpack_from(endian+('Q' if wide else 'I'),data,32 if wide else 28)
    width,count = struct.unpack_from(endian+'HH',data,54 if wide else 42)
    assert width==(56 if wide else 32) and 0<count<=128 and off+width*count<=len(data)
    headers = list(struct.iter_unpack(endian+('II6Q' if wide else '8I'),data[off:off+width*count]))
    raw = [tuple(h[i] for i in ((2,3,5,6) if wide else (1,2,4,5))) for h in headers if h[0]==7]
    parsed = []
    for reader in ('readelf','llvm-readelf'):
        rows = run(reader,'-lW',path).splitlines()
        oracle = [tuple(int(v,16) for v in (p[1],p[2],p[4],p[5])) for p in map(str.split,rows) if p and p[0]=='TLS']
        assert oracle==raw,(reader,oracle,raw)
        if raw:
            rows = run(reader,'-sWD' if reader=='readelf' else '--dyn-syms',path).splitlines()
            parsed.append({p[7].split('@')[0]:(int(p[1],16),int(p[2])) for p in map(str.split,rows)
                           if len(p)>=8 and p[3]=='TLS' and p[6]!='UND'})
    segs = json.loads(r2(path,'iSSj'))
    assert [tuple(x[k] for k in ('paddr','vaddr','size','vsize')) for x in segs if x['name']=='TLS']==raw
    digest = sha256(data).hexdigest()
    if not raw:
        return dict(sha256=digest,status='skipped: no PT_TLS in this release libc')
    (pos,va,filesz,memsz), = raw
    assert 0<filesz<memsz and pos+filesz<=len(data)
    assert parsed[0]==parsed[1] and parsed[0]

    def classify(module_off,n):
        if not 0<=module_off<module_off+n<=memsz:
            raise ValueError('TLS span outside module template')
        if module_off+n<=filesz:
            return pos+module_off
        if module_off>=filesz:
            return None
        raise ValueError('TLS span crosses initialized/zero-fill boundary')

    symbols = {(x['name'].split('@')[0],x['vaddr'],x['size']):x['paddr'] for x in json.loads(r2(path,'isj'))
               if x['type']=='TLS'}
    scoped = {}
    for name,(start,length) in parsed[0].items():
        phys = classify(start,length)
        r2_paddr = symbols[name,start,length]
        assert r2_paddr in ((1<<64)-1,phys),symbols
        scoped[name] = dict(module_offset=start,size=length,template_file_offset=phys,r2_paddr=r2_paddr)
    assert any(x['template_file_offset'] is None for x in scoped.values())
    assert any(x['template_file_offset'] is not None for x in scoped.values())
    assert pos+filesz<len(data)  # Ordinary file bounds do not imply TLS backing.
    for bad in ((filesz-1,2),(memsz,1)):
        try:
            classify(*bad)
        except ValueError:
            pass
        else:
            raise AssertionError('invalid TLS span accepted')
    if 'fixture_init' in scoped:
        at = scoped['fixture_init']['template_file_offset']
        assert data[at:at+4]==bytes.fromhex('04030201') and scoped['fixture_zero']['template_file_offset'] is None
    return dict(sha256=digest,template=dict(file_offset=pos,image_va=va,filesz=filesz,memsz=memsz),
                symbols=scoped,negative_controls=2)


def tls_fixture(r2):
    with TemporaryDirectory() as temp:
        path = Path(temp)/'tls.so'
        run('cc','-shared','-fPIC','-nostdlib','-Wl,--build-id=none','-x','c','-','-o',path,
            input='__thread unsigned fixture_init=0x01020304;\n__thread unsigned fixture_zero;\n')
        return inspect_tls(path,r2)
