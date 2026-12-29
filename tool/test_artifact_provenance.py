"""Exact-build positive and near-build negative controls; never run the fixtures."""

import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]


def run(*args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=30, **kwargs).stdout


def load_segments(path):
    # Independent compiler/linker metadata oracle (no r2 parsing to seed expected values).
    segments = []
    for line in run('readelf', '-Wl', str(path)).splitlines():
        words = line.split()
        if words and words[0] == 'LOAD':
            offset, va, _, size, vsize = (int(v, 16) for v in words[1:6])
            flags = ''.join(words[6:-1])
            perms = '-' + ''.join(c if f in flags else '-' for c, f in zip('rwx', 'RWE'))
            segments.append(dict(paddr=offset, vaddr=va, size=size, vsize=vsize, perm=perms))
    assert segments
    return segments


class ExactBuild(unittest.TestCase):
    def test_sectionless_dynamic_symbols_and_backing(self):
        with TemporaryDirectory(prefix='.sectionless-test.', dir=ROOT) as work:
            root = Path(work)
            exact, near = root / 'exact', root / 'near'
            for path, value in ((exact, 7), (near, 9)):
                run('cc', '-fno-pie', '-no-pie', '-rdynamic', '-Wl,--build-id=none',
                    '-x', 'c', '-', '-o', str(root / 'with-sections'), input=f'''
volatile unsigned reviewed_data = {value};
volatile unsigned reviewed_bss[16];
int reviewed_code(void) {{ return reviewed_data + reviewed_bss[0]; }}
int main(void) {{ return reviewed_code(); }}
''')
                run('objcopy', '--strip-section-headers', str(root / 'with-sections'), str(path))
            data = exact.read_bytes()
            self.assertEqual(data[40:48], bytes(8))  # ELF64 e_shoff
            self.assertEqual(data[60:62], bytes(2))  # ELF64 e_shnum
            mapping = load_segments(exact)
            self.assertEqual(mapping, load_segments(near))
            names = {'reviewed_code', 'reviewed_data', 'reviewed_bss'}
            syms = {row[7]: (int(row[1], 16), int(row[2]))
                    for row in map(str.split, run('readelf', '-sWD', str(exact)).splitlines())
                    if len(row) >= 8 and row[7] in names and row[6] != 'UND'}
            self.assertEqual(set(syms), names)

            def backing(va, size):
                for seg in mapping:
                    rel = va - seg['vaddr']
                    if 0 <= rel and rel + size <= seg['vsize']:
                        return ('file', seg['paddr'] + rel) if rel + size <= seg['size'] else ('virtual-only', None)
                return 'unmapped', None

            oracle = {name: backing(*entry) for name, entry in syms.items()}
            self.assertEqual(oracle['reviewed_bss'], ('virtual-only', None))
            for name in ('reviewed_code', 'reviewed_data'):
                status, offset = oracle[name]
                self.assertEqual(status, 'file')
                self.assertNotEqual(offset, syms[name][0])
            self.assertEqual(backing(0, 1), ('unmapped', None))
            offset = oracle['reviewed_data'][1]
            self.assertEqual(data[offset:offset+4], b'\x07\0\0\0')
            observed = {v['name']: (v['vaddr'], v['size'], v['paddr']) for v in
                        json.loads(run('r2', '-NN', '-qc', 'isj', str(exact))) if v['name'] in names}
            for name, (va, size) in syms.items():
                paddr = oracle[name][1]
                self.assertEqual(observed[name], (va, size, paddr if paddr is not None else (1 << 64) - 1))

            # The verifier compares the hash and program-header metadata; it never applies the asset.
            asset = root / 'fixture.r2'
            asset.write_text(f"f fixture_code @ {syms['reviewed_code'][0]:#x}\n?e SHOULD_NOT_LOAD\n")
            manifest = root / 'record.json'
            record = dict(schema=1, status='verified', kind='address-labels', address_kind='image-va',
                          evidence='Compiler-built sectionless fixture; readelf -lW and -sWD',
                          artifact_sha256=hashlib.sha256(data).hexdigest(),
                          asset_sha256=hashlib.sha256(asset.read_bytes()).hexdigest(),
                          arch='x86', bits=64, endian='little',
                          elf_abi=dict(osabi=0, abi_version=0, e_machine=62, e_flags=0),
                          image_base=mapping[0]['vaddr'], load_segments=mapping)
            manifest.write_text(json.dumps(record))
            verifier = [sys.executable, str(ROOT / 'tool/verify-artifact-provenance.py'), str(manifest)]
            ok = run(*verifier, str(exact), str(asset))
            self.assertNotIn('SHOULD_NOT_LOAD', ok)
            wrong = subprocess.run([*verifier, str(near), str(asset)], capture_output=True, text=True, timeout=30)
            self.assertEqual(wrong.returncode, 1, wrong.stdout)
            self.assertIn('artifact_sha256 mismatch', wrong.stderr)
            self.assertIn('label spans not checked', ok)

            # Schema 2 checks every literal flag's full span and cannot source a script.
            record.update(schema=2, format='elf', machine='x86_64')
            code_va, code_size = syms['reviewed_code']
            data_va, data_size = syms['reviewed_data']
            bss_va, bss_size = syms['reviewed_bss']
            code_flag = f'f code.reviewed {code_size} @ {code_va:#x}\n'
            data_flag = f'f data.reviewed {data_size} @ {data_va:#x}\n'

            def check_flags(text, artifact=exact, **override):
                asset.write_text(text)
                manifest.write_text(json.dumps(record | dict(asset_sha256=hashlib.sha256(asset.read_bytes()).hexdigest()) | override))
                return subprocess.run([*verifier, str(artifact), str(asset)], capture_output=True, text=True, timeout=30)

            result = check_flags(code_flag + data_flag)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), dict(asset_loaded=False, spans={
                'code.reviewed':dict(image_va=code_va,file_offset=oracle['reviewed_code'][1],size=code_size),
                'data.reviewed':dict(image_va=data_va,file_offset=oracle['reviewed_data'][1],size=data_size),
            }))
            tail = next(s['vaddr']+s['size']-1 for s in mapping if s['size']<s['vsize'])
            for result,reason in (
                (check_flags(code_flag,near),'artifact_sha256 mismatch'),
                (check_flags(code_flag,asset_sha256='0'*64),'asset_sha256 mismatch'),
                (check_flags(f'f data.bss {bss_size} @ {bss_va:#x}\n'),'not wholly file-backed'),
                (check_flags(f'f data.cross 2 @ {tail:#x}\n'),'not wholly file-backed'),
                (check_flags(f'f code.offset 1 @ {oracle["reviewed_code"][1]:#x}\n'),'unmapped'),
                (check_flags(code_flag.replace('code.','data.')),'executable mapping'),
                (check_flags(code_flag+code_flag),'duplicate flag'),
                (check_flags(code_flag+'?e SHOULD_NOT_LOAD\n'),'only literal flag lines'),
                (check_flags(code_flag,address_kind='file-offset'),'image VA'),
                (check_flags(code_flag,format='raw'),'expected elf or pe'),
            ):
                self.assertEqual(result.returncode,1,result.stdout)
                self.assertIn(reason,result.stderr)
                self.assertNotIn('SHOULD_NOT_LOAD',result.stdout)

    def test_pe_virtual_extent_and_export_role(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            artifact,asset,manifest = (root/name for name in ('control.dll','control.r2','record.json'))
            # Synthetic PE header/section mapping: 0x20 loaded bytes, 0x200 stored bytes.
            b = bytearray(0x400)
            b[:2] = b'MZ'
            struct.pack_into('<I',b,60,64)
            struct.pack_into('<4sHHIIIHH',b,64,b'PE\0\0',0x8664,1,0,0,0,240,0x2000)
            base = 0x180000000
            opt = 88
            struct.pack_into('<H',b,opt,0x20b)
            struct.pack_into('<Q',b,opt+24,base)
            struct.pack_into('<II',b,opt+56,0x2000,0x200)
            struct.pack_into('<III',b,opt+108,1,0x1010,0x10)  # Directory declared in executable section.
            struct.pack_into('<8s6I2HI',b,opt+240,b'.text',0x20,0x1000,0x200,0x200,0,0,0,0,0x60000020)
            artifact.write_bytes(b)
            record = dict(schema=2,status='verified',kind='address-labels',address_kind='image-va',
                          evidence='Synthetic PE metadata control',format='pe',machine='x86_64',image_base=base,
                          artifact_sha256=hashlib.sha256(b).hexdigest())

            def check(rva,size):
                asset.write_text(f'f code.synthetic {size} @ {base+rva:#x}\n')
                manifest.write_text(json.dumps(record | dict(asset_sha256=hashlib.sha256(asset.read_bytes()).hexdigest())))
                return subprocess.run([sys.executable,str(ROOT/'tool/verify-artifact-provenance.py'),manifest,artifact,asset],
                                      text=True,capture_output=True,timeout=30)

            ok = check(0x1000,1)
            self.assertEqual(ok.returncode,0,ok.stderr)
            self.assertEqual(json.loads(ok.stdout)['spans']['code.synthetic']['file_offset'],0x200)
            for result,reason in ((check(0x100f,2),'overlaps the PE export directory'),
                                  (check(0x101f,2),'not wholly file-backed'),
                                  (check(0x1020,1),'unmapped')):
                self.assertEqual(result.returncode,1,result.stdout)
                self.assertIn(reason,result.stderr)

    def test_identity_mapping_and_asset(self):
        with TemporaryDirectory(prefix='.provenance-test.', dir=ROOT) as work:
            root = Path(work)
            approved, near = root / 'approved', root / 'near'
            for path, value in ((approved, 7), (near, 9)):
                run('cc', '-fno-pie', '-no-pie', '-Wl,--build-id=none', '-x', 'c', '-', '-o', str(path),
                    input=f'int main(void) {{ return {value}; }}')
            mapping = load_segments(approved)
            self.assertEqual(mapping, load_segments(near))
            va = next(v.split()[0] for v in run('nm', str(approved)).splitlines() if v.endswith(' T main'))
            asset = root / 'fixture.r2'
            asset.write_text(f'f fixture_main @ 0x{va}\n?e SHOULD_NOT_LOAD\n')
            manifest = root / 'record.json'
            record = dict(schema=1, status='verified', kind='address-labels', address_kind='image-va',
                          evidence='Synthetic source and nm/readelf on the approved build',
                          artifact_sha256=hashlib.sha256(approved.read_bytes()).hexdigest(),
                          asset_sha256=hashlib.sha256(asset.read_bytes()).hexdigest(),
                          arch='x86', bits=64, endian='little',
                          elf_abi=dict(osabi=0, abi_version=0, e_machine=62, e_flags=0),
                          image_base=mapping[0]['vaddr'], load_segments=mapping)

            def verify(artifact=approved, **overrides):
                manifest.write_text(json.dumps(record | overrides))
                return subprocess.run(
                    [sys.executable, str(ROOT / 'tool/verify-artifact-provenance.py'),
                     str(manifest), str(artifact), str(asset)],
                    capture_output=True, text=True, timeout=30,
                )

            ok = verify()
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertNotIn('SHOULD_NOT_LOAD', ok.stdout)
            for result, reason in ((verify(near), 'artifact_sha256 mismatch'),
                                   (verify(load_segments=[]), 'load_segments mismatch'),
                                   (verify(elf_abi={}), 'elf_abi mismatch'),
                                   (verify(address_kind='file-offset'), 'image VA'),
                                   (verify(status='manual-review'), 'verified schema-1'),
                                   (verify(artifact_sha256=record['artifact_sha256'][:16]), 'full lowercase SHA-256')):
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(reason, result.stderr)

            asset = root / 'fixture.sdb'
            count = run('r2', '-NN', '-qc', f'aa; e zign.minsz=4; zaf main fixture_main; zk~?; zos {asset}', str(approved))
            self.assertEqual(count.strip(), '1')
            record.update(kind='session-signatures', asset_sha256=hashlib.sha256(asset.read_bytes()).hexdigest())
            ok = verify()
            self.assertEqual(ok.returncode, 0, ok.stderr)
            asset.write_bytes(b'not the reviewed asset')
            self.assertIn('asset_sha256 mismatch', verify().stderr)


if __name__ == '__main__':
    unittest.main()
