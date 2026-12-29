#!/usr/bin/env python3
"""Validate approved bluejay recovery userspace; run in offline scratch."""

from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
from zipfile import ZipFile


def run(*args, data=None):
    return subprocess.run(args,input=data,capture_output=True,check=True,timeout=30).stdout


def pinned(path, size, digest):
    assert path.stat().st_size <= size
    data = path.read_bytes()
    assert sha256(data).hexdigest() == digest
    return data


image = pinned(Path('/vendor_boot.img'),64<<20,'86593bc8ca7dbab034bdb5b244da705d5831c571e808796f8daed516c8913a3b')
# This fragment's range and decoded cap are from the independently verified v4 table.
fragment = image[4096:22893373]
assert sha256(fragment).hexdigest() == 'c31c620a54339f1257ebe36f91f1f51bf657e5ebf091fc78a9c4263ab8f825fc'
with open('fragment.lz4','wb') as f:
    f.write(fragment)
with subprocess.Popen(['lz4','-dc','fragment.lz4'], stdout=subprocess.PIPE) as dec:
    archive = dec.stdout.read((64<<20)+1)
    if len(archive) > 64<<20:
        dec.kill()
    assert dec.wait(timeout=20)==0 and len(archive)==46846208
assert sha256(archive).hexdigest() == '30f4ddba9bd35ee1576f3a03508e781b0e637bf60e98d7ed5d88a98f7e88f44c'
props = run('bsdtar','-xOf','-','prop.default',data=archive).decode()
for key,val in (('ro.build.version.sdk','37'),('ro.build.version.release','17'),('ro.product.cpu.abi','arm64-v8a')):
    assert set(re.findall(r'^'+re.escape(key)+r'=(.+)$',props,re.M)) == {val}

for member,digest in (('system/lib64/libc.so','e2af256494297b0124368f4583a199fbd135eeea7968f3f58801868bc45ac314'),
                      ('system/bin/toybox','9cb6990494f6587e81e76678ed830b41dca922ac53013b3b3309ba7655bfcb5a')):
    path = Path(member).name
    data = run('bsdtar','-xOf','-',member,data=archive)
    assert len(data) < 4<<20 and sha256(data).hexdigest()==digest
    Path(path).write_bytes(data)
    note = run('readelf','-nW',path).decode()
    assert re.search(r'Android\s+0x00000004\s+NT_VERSION.*25 00 00 00',note)
assert b'/system/bin/linker64]' in run('readelf','-lW','toybox')
assert b'libc.so]' in run('readelf','-dW','toybox')
assert b'libc.so]' in run('readelf','-dW','libc.so')

root = Path.home()/'.local/share/radare2'
def r2(path,cmd):
    return run('r2','-NN','-q','-e','scr.color=0','-e',f'dir.zigns={root}/zigns','-c',cmd,path)

pinned(Path('/musl.so'),8<<20,'b0721dc35cb7b507f1b86d7bd9e96d63d54d6e45ccf481cb3c2e1e84a5561621')
for name in ('libc.so','toybox','/musl.so'):
    x = json.loads(r2(name,'iIj'))
    assert (x['arch'],x['bits'],x['endian'])==('arm',64,'little')
    assert (x['os']=='android') == (name!='/musl.so')
assert b'.note.android.ident' not in run('readelf','-nW','/musl.so')

names = dict(strlcpy=('LIBC',21),strlcat=('LIBC',21),getrandom=('LIBC_P',28),
             getentropy=('LIBC_P',28),android_get_device_api_level=('LIBC_Q',29),memfd_create=('LIBC_R',30))
exports = {}
for line in run('readelf','-sWD','libc.so').decode().splitlines():
    row = line.split()
    if len(row)>=8 and row[3]=='FUNC' and row[6]!='UND':
        name,sep,version = row[7].partition('@@')
        if name in names:
            assert sep and version == names[name][0]
            exports[name] = (int(row[1],16),int(row[2]))
assert len(exports) == len(names) and all(size>0 for _,size in exports.values())
result = r2('libc.so',f'. {root}/profiles/android-arm64.r2;isj;tfj strlcpy;tfj strlcat;zk~?').splitlines()
assert {(s['name'],s['vaddr'],s['size']) for s in json.loads(result[0]) if s['name'] in names} == {
    (n,a,b) for n,(a,b) in exports.items()}
for line in result[1:3]:
    proto=json.loads(line)
    assert proto['ret']=='size_t' and [a['type'] for a in proto['args']]==['char *','const char *','size_t']
    assert all(a['size']==8 for a in proto['args'])
assert int(result[3]) > 0
def sdk_stubs(path):
    assert path.stat().st_size == 663956036
    h = sha256()
    with path.open('rb') as stream:
        while block := stream.read(1<<20):
            h.update(block)
    assert h.hexdigest()=='601246087a682d1944e1e16dd85bc6e49560fe8b6d61255be2829178c8ed15d9'
    prefix = 'android-ndk-r27d/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/'
    sdk = Path('sdk')
    seen = set()
    total = 0
    with ZipFile(path) as z:
        assert b'Pkg.Revision = 27.3.13750724' in z.read('android-ndk-r27d/source.properties')
        for info in z.infolist():
            rel = info.filename.removeprefix(prefix)
            if not info.filename.startswith(prefix+'include/') or not rel.endswith('.h'):
                continue
            out = sdk/'usr'/rel
            assert '..' not in Path(rel).parts and rel not in seen and info.file_size <= 1<<20
            total += info.file_size
            assert total <= 64<<20
            seen.add(rel)
            out.parent.mkdir(parents=True,exist_ok=True)
            out.write_bytes(z.read(info))
        for api in (29,30):
            member = f'{prefix}lib/aarch64-linux-android/{api}/libc.so'
            assert z.getinfo(member).file_size < 1<<20
            Path(f'api{api}.so').write_bytes(z.read(member))
    info = {}
    source = b'#include <string.h>\n'+b'\n'.join(
        ln.encode() for ln in (root/'types/android/functions.h').read_text().splitlines()
        if ln.startswith(('size_t strlcpy(', 'size_t strlcat(')))+b'\n'
    for api in (29,30):
        path = Path(f'api{api}.so')
        assert b'AArch64' in run('readelf','-hW',path)
        assert b'libc.so]' in run('readelf','-dW',path)
        results = []
        for reader in ('readelf','llvm-readelf'):
            found = {}
            for line in run(reader,'-sWD' if reader=='readelf' else '--dyn-syms',path).decode().splitlines():
                row = line.split()
                if len(row)>=8 and row[3]=='FUNC' and row[6]!='UND':
                    name,sep,version = row[7].partition('@@')
                    if name in names:
                        assert sep and version==names[name][0]
                        found[name]=(int(row[1],16),int(row[2]))
            results.append(found)
        expected = {name for name,(_,floor) in names.items() if floor<=api}
        assert results[0]==results[1] and set(results[0])==expected
        assert all(n==8 and exports[name][1]>n for name,(_,n) in results[0].items())
        flags = ['clang',f'--target=aarch64-linux-android{api}','--sysroot='+str(sdk.resolve()),
                 '-fsyntax-only','-Werror','-x','c','-']
        run(*flags,data=source)
        probe = subprocess.run(flags,input=b'#define _GNU_SOURCE\n#include <sys/mman.h>\nint probe(void) { return memfd_create("fixture", 0); }\n',
                               capture_output=True,timeout=15)
        assert (probe.returncode==0)==(api==30)
        if api==29:
            assert b'memfd_create' in probe.stderr
        info[api]=dict(sha256=sha256(path.read_bytes()).hexdigest(),scoped_exports=sorted(expected),
                       export_sizes={name:n for name,(_,n) in results[0].items()},memfd_compile=not probe.returncode)
    return info


assert len(sys.argv)<=2
ndk = sdk_stubs(Path(sys.argv[1])) if len(sys.argv)==2 else None
print(json.dumps(dict(sdk_note=37,exports=exports,minimum_api_from_aosp={n:v[1] for n,v in names.items()},
                      configured_profile_records=int(result[3]),musl_control='rejected before load',ndk=ndk),indent=2))
