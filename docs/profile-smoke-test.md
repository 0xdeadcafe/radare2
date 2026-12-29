# Corpus profile smoke test

Run with Python 3, `cc`, and Radare2 on an x86-64 glibc host with the corpus at
`~/.local/share/radare2`. The test generates two tiny ELF fixtures, never runs
them, and loads profiles with startup scripts and external plugins disabled.
The freestanding object tests musl profile loading, not musl runtime recovery.

<!-- corpus-check: profiles-x86 -->
```sh
python3 - <<'PY'
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

profiles = Path.home() / '.local/share/radare2/profiles'
queries = ('e asm.arch; e asm.bits; e anal.jmptbl; '
           'tk~func.inflate.arg.0=; tk~func.avcodec_send_packet.args=; '
           'tk~func.__lctrans.args=; tk~func.__malloc_alloc_meta.args=')

def r2(fixture, commands):
    run = subprocess.run(['r2', '-NN', '-q', '-e', 'scr.color=0',
                          '-c', commands, fixture], cwd=work, check=True,
                         capture_output=True, text=True, timeout=45)
    assert 'ERROR:' not in run.stderr, run.stderr
    return run.stdout.splitlines()

with TemporaryDirectory() as work:
    subprocess.run(['cc', '-x', 'c', '-o', 'demo', '-'], cwd=work, check=True,
                   input='#include <stdio.h>\nint main(void) { return puts("demo") < 0; }', text=True)
    subprocess.run(['cc', '-ffreestanding', '-x', 'c', '-c', '-o', 'demo.o', '-'],
                   cwd=work, check=True, input='int fixture(void) { return 7; }', text=True)
    for family, fixture, types in (
        ('glibc', 'demo', ['func.inflate.arg.0=struct z_stream *,strm',
                          'func.avcodec_send_packet.args=2']),
        ('musl', 'demo.o', ['func.__lctrans.args=2', 'func.__malloc_alloc_meta.args=3']),
    ):
        setup = 'e anal.jmptbl=false; '
        assert r2(fixture, setup + queries) == ['x86', '64', 'false']
        for prefix, jmptbl in (('linux-', 'true'), ('libc/', 'false')):
            name = f'{prefix}{family}-x64.r2'
            actual = r2(fixture, setup + f'. {profiles / name}; ' + queries)
            assert actual == ['x86', '64', jmptbl, *types], (name, actual)
            print(f'{name}: config and newly loaded types OK')

    imports = json.loads('\n'.join(r2('demo', f'. {profiles}/linux-glibc-x64.r2; iij')))
    assert any(i['name'] == 'puts' and i.get('plt', 0) > 0 for i in imports), imports
    print('glibc demo: puts PLT address available without bin.plt.resolve')
PY
```

On 6.2.7 (`2796651a59`), `anal.jmp.tbl` is invalid; `anal.jmptbl` enables
switch jump-table analysis. `bin.plt.resolve` is invalid and is not needed for
ELF import PLT addresses on the x86-64 fixture. `anal.plt` is a separate setting
for naming local PLT stubs during analysis. No relocation flags are changed.

The i386, ARM32, and AArch64 glibc profiles also loaded the expected zlib
declaration on matching synthetic ELF objects. See the [Debian pack regression
check](debian-zsig-repair.md) for signature serialization.

## Cross-platform migration checks

This table records the original migration fixtures, not current profile
contents. In particular, the macOS profile no longer loads `linux_errno`.
See the [coverage index](coverage-evidence.md) for current scoped claims.

For the broader migration, the type and relevant config directives were replayed
before and after on Clang-generated fixtures, from a separate working directory.
`anal.jmptbl` was set to `false` before each load. All six variants then enabled
it and introduced the declared types below; the old directives did neither.
Only the tested commands were extracted from vendor scripts, so unrelated
includes, address labels, and analysis commands did not run.

| Profile | Clang target | Example new declaration |
| --- | --- | --- |
| `android-arm64.r2` | `aarch64-linux-android24` | `AAssetManager_fromJava` |
| `linux-musl-riscv64.r2` | `riscv64-linux-gnu` | `__malloc_alloc_meta` |
| `openwrt-mips_24kc.r2` | `mips-linux-gnu` | `lua_gettop` |
| `freebsd-x64.r2` | `x86_64-unknown-freebsd` | `cap_enter` |
| `windows-x64.r2` | `x86_64-pc-windows-msvc` | `SECURITY_ATTRIBUTES` |
| `macos-x64.r2` | `x86_64-apple-darwin` | `linux_errno` |

For example, to reproduce the Android check from the corpus root:

<!-- corpus-check: profile-android -->
```sh
root=$PWD
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
printf '%s\n' 'int fixture(void) { return 7; }' |
    clang --target=aarch64-linux-android24 -x c -c -o "$work/demo.o" -
{
    printf '%s\n' 'e anal.jmptbl=false'
    grep -E '^(to |e (asm\.(arch|bits)|cfg\.bigendian|anal\.jmptbl)=)' "$root/profiles/android-arm64.r2"
} > "$work/scoped.r2"
cd "$work"
r2 -NN -q -i scoped.r2 -c 'e anal.jmptbl; tk~func.AAssetManager_fromJava.args=; ?e END' demo.o
# true, func.AAssetManager_fromJava.args=2, END

# Cross-compile declarations only: the oracle signatures are from AOSP string.h.
for target in aarch64-linux-android24 armv7a-linux-androideabi24; do
    { printf '#include <stddef.h>\n'
      grep -E '^size_t strl(cpy|cat)\(' "$root/types/android/functions.h"
      printf '%s\n' 'size_t strlcpy(char *, const char *, size_t);' 'size_t strlcat(char *, const char *, size_t);'
    } | clang --target="$target" -ffreestanding -Werror -fsyntax-only -x c -
done
# Model the AOSP memfd_create API-30 header annotation, not an NDK stub.
cat > availability.c <<'C'
int memfd_create(const char *, unsigned int) __attribute__((availability(android,introduced=30)));
int probe(void) { return memfd_create("fixture", 0); }
C
clang --target=aarch64-linux-android30 -Werror=unguarded-availability -fsyntax-only availability.c
if clang --target=aarch64-linux-android29 -Werror=unguarded-availability -fsyntax-only availability.c 2> api29.err; then
    exit 1
fi
grep -q 'only available on Android 30' api29.err
```

The two legacy vendor headers rejected by the built-in C parser
(`dji/dji-fly-android-arm64.h` and `spacex/starlink.h`) remain archival and were
not reintroduced. These checks do not measure signature matching or validate C
layouts against real target ABI headers.

## Radare2 6.2.7 compatibility audit

| Old setting | Disposition |
| --- | --- |
| `anal.cpp.abi` | `anal.cxxabi` selects C++ RTTI ABI. |
| `anal.maxreflines` | `asm.lines.maxref` limits display reflines, not the analysis range. |
| `asm.thumb` | ARM uses `asm.bits=16` for Thumb and `32` for ARM disassembly. |
| `zign.min` | Renamed to `zign.minsz`; the profile already set `zign.minsz=4`, which was retained. |
| `bin.demanglecmd` | Removed; `bin.demangle=true` remains. Don't enable external demangler commands implicitly. |
| `zign.minscore` | Removed; `zign.threshold` applies to `zb` output, not to `z/`. |
| `anal.jmp.after`, `anal.cjmp.off`, `anal.fcn.maxref`, `asm.armfeatures`, `str.limit` | Removed. No equivalent was assumed; in particular, `bin.str.max` limits extraction, not display. |

Check all declared keys against the installed Radare2 and ensure retired or
opt-in packs are not preloaded, then disassemble a synthetic Thumb payload
through the Bosch profile:

<!-- corpus-check: profile-keys-thumb -->
```sh
set -eu
python3 - <<'PY'
from pathlib import Path
import re
import subprocess

help_text = subprocess.check_output(['r2', '-NN', '-e', 'scr.color=0', '-qc', 'e??', '-'], text=True)
keys = set(re.findall(r'^\s*([.\w]+):', help_text, re.M))
assert keys, 'Could not read Radare2 config inventory'
unknown = [(str(path), m[1]) for path in Path('profiles').rglob('*.r2')
           for m in re.finditer(r'^\s*e ([.\w]+)=', path.read_text(), re.M) if m[1] not in keys]
assert not unknown, unknown
not_preloaded = {'debian/amd64/zlib.zsig', 'debian/amd64/zlib-jammy-2ubuntu9.2-pilot.sdb',
                 'dji/libsdk_base-fly121.zsig'}
for path in Path('profiles').rglob('*.r2'):
    for part in re.findall(r'^\s*zo\s+(\S+)', path.read_text(), re.M):
        assert not any(part.endswith('/' + pack) or part == pack for pack in not_preloaded), (path, part)
PY
root=$PWD
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
printf '\007\040\160\107' > "$work/thumb.bin"
cd "$work"
r2 -NN -nq -e scr.color=0 -i "$root/profiles/bosch-cppenc.r2" \
    -c 'e asm.bits; pd 2 @ 0; ?e END' thumb.bin > stdout 2> stderr
! grep -q 'ERROR:' stderr
grep -Fx 16 stdout
grep -E 'movs r0, (0x0?7|7)|bx lr' stdout | grep -c . | grep -Fx 2
```

No vendor declarations or labels were added. The config check confirms keys
exist; the smoke tests confirm selected effective behavior, not support for
other Radare2 releases or real firmware builds.
