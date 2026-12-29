# MIPS32 and PE x64 profile checks

Run from the corpus root on Linux x86-64 with Clang/LLVM tools and GNU ld
with `i386pep` support. This checks selected output of whole profile loads,
not signature precision, raw firmware mappings, or every declared ABI.
On Windows, Microsoft documents [`GetTickCount`](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-gettickcount)
as `DWORD` and [`GetTickCount64`](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-gettickcount64)
as `ULONGLONG`. The old corpus used signed `int` and `long` respectively;
Windows `long` stays 32 bits on x64. The profile now loads unsigned 32- and
64-bit return types. The fixture imports both names, using only a local import
stub. A separate DLL fixture distinguishes a code export from an export
forwarder that Radare2 displays as `FUNC`. No generated object or executable
is run. The [Windows runtime review](windows-runtime-profile-check.md)
records the SDK declaration source and remaining live scope.

<!-- corpus-check: profiles-mips-pe -->
```sh
set -eu
work=$(mktemp -d "$PWD/.mips-pe.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
for target in mips mipsel; do
    clang -target "$target-linux-gnu" -march=mips32r2 -x assembler -c -o "$work/$target.o" - <<'ASM'
.text
.set noreorder
.globl probe
.type probe,@function
probe:
    addiu $2, $4, 0x1234
    jr $31
    nop
.size probe, .-probe
ASM
done
printf 'LIBRARY KERNEL32.dll\nEXPORTS\nGetTickCount\nGetTickCount64\n' > "$work/kernel32.def"
llvm-dlltool -m i386:x86-64 -d "$work/kernel32.def" -l "$work/ticks.lib"
for variant in 7 9; do
    clang -target x86_64-w64-windows-gnu -DADDEND="$variant" -x c -c -O2 -o "$work/pe.o" - <<'C'
__declspec(dllimport) unsigned long __stdcall GetTickCount(void);
__declspec(dllimport) unsigned long long __stdcall GetTickCount64(void);
_Static_assert(sizeof(unsigned long) == sizeof(unsigned int) && sizeof(unsigned int) == 4, "DWORD");
_Static_assert(sizeof(unsigned long long) == 8, "ULONGLONG");
unsigned long long entry(void) { return GetTickCount() + GetTickCount64() + ADDEND; }
C
    ld -mi386pep --image-base=0x140000000 --file-alignment=0x200 --section-alignment=0x1000 \
        --no-insert-timestamp -e entry -o "$work/pe-$variant.exe" "$work/pe.o" "$work/ticks.lib"
done
printf 'int Local(void) { return 3; }\n' | clang --target=x86_64-w64-windows-gnu -x c -c -o "$work/forward.o" -
printf 'LIBRARY fixture\nEXPORTS\nLocal\nForwarded=KERNELBASE.VirtualAlloc\n' > "$work/forward.def"
ld -mi386pep --dll --no-insert-timestamp -e Local -o "$work/forward.dll" "$work/forward.o" "$work/forward.def"
python3 - "$work" <<'PY'
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

work = Path(sys.argv[1])
root = Path.cwd()

def run(*args):
    proc = subprocess.run(args, check=True, capture_output=True, text=True, timeout=30)
    hints = [line for line in proc.stderr.splitlines() if not line.startswith('HINT: Relocs not applied,')]
    assert not hints, hints
    return proc.stdout

def inspect(artifact, profile, *commands):
    cmd = '; '.join([f'. profiles/{profile}.r2', 'e asm.arch', 'e asm.bits', 'e cfg.bigendian', *commands])
    return run('r2', '-NN', '-e', 'scr.color=0', '-e', f'dir.zigns={root / "zigns"}', '-qc', cmd, artifact).splitlines()

for target, endian, opposite in [('mips', 'big', 'mipsel'), ('mipsel', 'little', 'mips')]:
    path = work / (target + '.o')
    oracle = run('llvm-readelf', '-hSW', path)
    assert 'ELF32' in oracle and f'{endian} endian' in oracle and re.search(r'Machine:\s+MIPS', oracle)
    offset, size = (int(x, 16) for x in re.search(r'\.text\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)\s+\w+\s+AX', oracle).groups())
    llvm_code = run('llvm-objdump', '-d', path)
    assert re.search(r'addiu\s+\$2, \$4, 0x1234', llvm_code), llvm_code
    modes = inspect(path, f'openwrt-{target}_24kc', 'iSj', 'pdj 3 @ sym.probe',
                    'tk func.lua_gettop.args', 'tk func.lua_gettop.ret')
    assert modes[:3] == ['mips', '32', str(endian == 'big').lower()], modes
    text = next(s for s in json.loads(modes[3]) if s['name'] == '.text')
    assert (text['paddr'], text['size'], text['perm']) == (offset, size, '-r-x'), text
    ops = json.loads(modes[4])
    assert ops[0]['addr'] == text['vaddr'] and ops[0]['opcode'] == 'addiu v0, a0, 0x1234', ops
    assert [op['type'] for op in ops] == ['add', 'ret', 'nop']
    assert bytes.fromhex(''.join(op['bytes'] for op in ops)) == path.read_bytes()[offset:offset+size]
    wrong = inspect(path, f'openwrt-{opposite}_24kc', 'pdj 3 @ sym.probe')
    assert wrong[2] != modes[2] and json.loads(wrong[3])[0]['opcode'] != ops[0]['opcode'], wrong
    assert modes[5:] == (['1', 'int'] if target == 'mips' else []), modes[5:]
    print(f'{target}: executable file range and instructions verified; opposite profile disagreed')


def pe(path):
    oracle = run('llvm-readobj', '--file-headers', '--sections', '--coff-imports', path)
    assert 'IMAGE_FILE_MACHINE_AMD64' in oracle
    base = int(re.search(r'ImageBase: (0x\w+)', oracle)[1], 16)
    rva = int(re.search(r'AddressOfEntryPoint: (0x\w+)', oracle)[1], 16)
    section = oracle.split('Name: .text ', 1)[1].split('}', 1)[0]
    section_rva = int(re.search(r'VirtualAddress: (0x\w+)', section)[1], 16)
    offset = int(re.search(r'PointerToRawData: (0x\w+)', section)[1], 16)
    size = int(re.search(r'RawDataSize: (\d+)', section)[1])
    assert 'IMAGE_SCN_MEM_EXECUTE' in section and section_rva != offset
    entry_off = offset + rva - section_rva
    assert offset <= entry_off and entry_off + 8 <= offset + size
    modes = inspect(path, 'windows-x64', 'iSj', 'iej', 'iij', 'pxj 8 @ entry0',
                    'tk func.GetTickCount.ret', 'tk func.GetTickCount64.ret')
    assert modes[:3] == ['x86', '64', 'false'], modes
    text = next(s for s in json.loads(modes[3]) if s['name'] == '.text')
    assert (text['paddr'], text['size'], text['perm'], text['vaddr']) == (offset, size, '-r-x', base + section_rva)
    entry, = json.loads(modes[4])
    assert (entry['baddr'], entry['vaddr'], entry['paddr']) == (base, base+rva, entry_off), entry
    imported = {(i['libname'].lower(), i['name']) for i in json.loads(modes[5])}
    for symbol in ('GetTickCount', 'GetTickCount64'):
        assert re.search(rf'Symbol: {symbol} \(', oracle) and ('kernel32.dll', symbol) in imported
    assert bytes(json.loads(modes[6])) == path.read_bytes()[entry_off:entry_off+8]
    assert modes[7:] == ['unsigned int', 'unsigned long long'], modes[7:]
    return base, rva, entry_off

exact, near = (work / f'pe-{variant}.exe' for variant in (7, 9))
assert pe(exact) == pe(near) == (0x140000000, 0x1000, 0x400)
# Identical mapping is not build provenance. Reject a near build under the fixture's pin.
expected = sha256(exact.read_bytes()).digest()
assert sha256(near.read_bytes()).digest() != expected
print('PE x64: RVA 0x1000 maps to file offset 0x400; imports and return types agree; near build differs by digest')

forward = work / 'forward.dll'
llvm = run('llvm-readobj', '--coff-exports', forward)
assert 'Name: Forwarded\n  ForwardedTo: KERNELBASE.VirtualAlloc' in llvm
rva = int(re.search(r'Name: Local\s+RVA: (0x\w+)',llvm)[1],16)
widths = {'VirtualAlloc':(8,8,4,4),'VirtualFree':(8,8,4),'VirtualProtect':(8,8,4,8),
          'VirtualQuery':(8,8,8),'VirtualAllocEx':(8,8,8,4,4),'VirtualFreeEx':(8,8,8,4),
          'VirtualProtectEx':(8,8,8,4,8),'ReadProcessMemory':(8,8,8,8,8),'WriteProcessMemory':(8,8,8,8,8)}
views = inspect(forward,'windows-x64','iEj','iSj',*(f'tfj {name}' for name in widths))
exports = json.loads(views[3]); sections = {s['name']:s for s in json.loads(views[4])}
local = next(s for s in exports if s['name']=='Local')
fwd = next(s for s in exports if s['name']=='Forwarded')
assert local['vaddr']==0x180000000+rva and local['paddr']==sections['.text']['paddr']
edata = sections['.edata']
assert 'x' not in edata['perm'] and edata['paddr'] <= fwd['paddr'] < edata['paddr']+edata['size']
assert forward.read_bytes()[fwd['paddr']:].startswith(b'KERNELBASE.VirtualAlloc\0')
for row, (name, sizes) in zip(map(json.loads,views[5:]),widths.items(),strict=True):
    assert row['name']==name and tuple(a['size'] for a in row['args'])==sizes, row
    if name=='VirtualQuery':
        assert row['ret']=='size_t'
print('PE x64: nine memory ABI widths and independent code-versus-forwarder control passed')
PY
```

MIPS ELF objects are relocatable; r2's synthetic VAs in this test are not
firmware load addresses. The PE digest control is a test invariant, not an
extension of the existing ELF-only provenance verifier. Neither test applies
fixed address labels or uses packet/firmware blobs as input.
