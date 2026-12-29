# Firmware corpus smoke test

Run from the corpus root with Python 3 and Radare2. Fixtures are generated in a
temporary directory, inspected statically, then removed. No vendor firmware or
compiler is required. Verified on Radare2 6.2.7 (`2796651a59`).

<!-- corpus-check: firmware -->
```sh
python3 - <<'PY'
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
import zlib

formats = 'e cfg.bigendian=false; . format/firmware.pf; '
native_mismatches = []

with TemporaryDirectory(prefix='.firmware-smoke.', dir=Path.cwd()) as tmp:
    def inspect(data, commands, *, raw=True):
        path = Path(tmp) / 'fixture.bin'
        path.write_bytes(data)
        result = subprocess.run(
            ['r2', '-NN', '-nq' if raw else '-q', '-e', 'scr.color=0', '-c', commands, str(path)],
            check=True, capture_output=True, text=True, timeout=10,
        )
        assert 'ERROR:' not in result.stderr, result.stderr
        return result.stdout

    def fields(data, name, offset=0):
        return {f['name']: (f['offset'], f.get('value', f.get('values')))
                for f in json.loads(inspect(data, formats + f'pfj.{name} @ {offset}'))}

    # Legacy uImage: BE header, LE AArch64 payload (mov w0, #7; ret).
    payload = bytes.fromhex('e0008052c0035fd6')
    header = struct.Struct('>7I4B32s')
    tail = (0x01020304, len(payload), 0x80004000, 0x80004000,
            zlib.crc32(payload), 5, 22, 1, 0, b'corpus-demo')
    magic = 0x27051956
    crc = zlib.crc32(header.pack(magic, 0, *tail))
    image = header.pack(magic, crc, *tail) + payload
    assert 'u-boot/PPCBoot image' in inspect(image, '/m')
    assert fields(image, 'uimage_header') == dict(zip(
        'magic hcrc time size load entry dcrc os arch type comp name'.split(),
        zip((0, 4, 8, 12, 16, 20, 24, 28, 29, 30, 31, 32),
            (magic, crc, *tail[:-1], 'corpus-demo')),
    ))
    listing = inspect(image, 'e asm.arch=arm; e asm.bits=64; e cfg.bigendian=false; pd 2 @ 0x40')
    assert 'mov w0, 7' in listing and 'ret' in listing, listing

    # SEAMA fixed prefix only. Distinct bytes expose swapped/split fields.
    seama = struct.pack('>IHHI', 0x5ea3a417, 0, 16, 0x010203)
    assert fields(seama, 'seama_header') == {
        'magic': (0, 0x5ea3a417), 'reserved': (4, 0),
        'metasize': (6, 16), 'imagesize': (8, 0x010203),
    }

    # Android legacy v0 header only, without aligned image sections.
    android = struct.pack('<8s10I16s512s8I1024s', b'ANDROID!',
                          *([0] * 7), 4096, 0, 0, b'board', b'console=ttyS0',
                          *range(8), b'extra=1')
    actual = fields(android, 'android_boot')
    assert len(android) == 1632
    expected = {'page_size': (36, 4096), 'header_version': (40, 0),
                'name': (48, 'board'), 'cmdline': (64, 'console=ttyS0'),
                'id': (576, list(range(8))), 'extra_cmdline': (608, 'extra=1')}
    assert {key: actual[key] for key in expected} == expected, actual

    # Android versioned headers: distinctive values expose width and offset errors.
    # These are layout fixtures, not bootable images or a payload validation test.
    for version, size in [(1, 1648), (2, 1660), (3, 1580), (4, 1584)]:
        if version < 3:
            prefix = android[:40] + struct.pack('<I', version) + android[44:]
            image = prefix + struct.pack('<IQI', 19, 0x102030405, size)
            expected = actual | {'header_version': (40, version), 'recovery_dtbo_size': (1632, 19),
                                 'recovery_dtbo_offset': (1636, 0x102030405), 'header_size': (1644, size)}
            if version == 2:
                image += struct.pack('<IQ', 23, 0x807060504)
                expected |= {'dtb_size': (1648, 23), 'dtb_addr': (1652, 0x807060504)}
        else:
            image = struct.pack('<8s9I1536s', b'ANDROID!', 7, 13, 0x12020304, size,
                                0, 0, 0, 0, version, b'fixture=android')
            expected = {'magic': (0, 'ANDROID!'), 'kernel_size': (8, 7), 'ramdisk_size': (12, 13),
                        'os_version': (16, 0x12020304), 'header_size': (20, size),
                        'reserved': (24, [0, 0, 0, 0]), 'header_version': (40, version),
                        'cmdline': (44, 'fixture=android')}
            if version == 4:
                image += struct.pack('<I', 256)
                expected['signature_size'] = (1580, 256)
        name = f'android_boot_v{version}'
        assert len(image) == size
        assert int(inspect(image, 'e cfg.bigendian=false; pv4 @ 0x28').strip(), 16) == version
        assert int(inspect(image, formats + f'pfs.{name}').strip()) == size
        decoded = fields(image, name)
        assert decoded == expected, (version, decoded, expected)
        if version >= 3:
            # Pad unsigned synthetic images, with a kernel spanning two pages.
            # Their payloads are inert byte markers, independent of the decoder.
            kernel, ramdisk = b'K' * 4103, b'ramdisk-demo!'
            page = 4096
            full = bytearray(image.ljust(page, b'\0'))
            struct.pack_into('<II', full, 8, len(kernel), len(ramdisk))
            if version == 4:
                struct.pack_into('<I', full, 1580, 0)
            full = bytes(full) + kernel.ljust(8192, b'\0') + ramdisk.ljust(page, b'\0')
            header_fields = fields(full, name)
            kernel_size = header_fields['kernel_size'][1]
            ramdisk_size = header_fields['ramdisk_size'][1]
            kernel_offset = page
            ramdisk_offset = kernel_offset + (kernel_size + page - 1) // page * page
            wanted = {'kernel': (4096, 4103), 'ramdisk': (12288, 13)}
            assert (kernel_offset, kernel_size) == wanted['kernel']
            assert (ramdisk_offset, ramdisk_size) == wanted['ramdisk']
            for label, content in [('kernel', kernel), ('ramdisk', ramdisk)]:
                offset, length = wanted[label]
                assert bytes(json.loads(inspect(full, f'pxj {length} @ {offset}'))) == content
            sections = json.loads(inspect(full, 'iSj', raw=False))
            observed = {label: [(s['paddr'], s['size']) for s in sections if s['name'] == label]
                        for label in wanted}
            native_expected = {label: [span] for label, span in wanted.items()}
            if observed != native_expected:
                native_mismatches.append(f'Android v{version} built-in section mapping differs: '
                                         f'{observed} (expected {native_expected}); use raw mode')

    # Vendor boot uses a different header and a header-specified page size.
    for version, size in ((3, 2112), (4, 2128)):
        page, ramdisk_size, dtb_size = 2048, 2056, 53
        image = struct.pack('<8s5I2048sI16sIIQ', b'VNDRBOOT', version, page,
                            0x80004000, 0x81000000, ramdisk_size, b'fixture=vendor',
                            0x80000100, b'demo-board', size, dtb_size, 0x123456789)
        expected = {
            'magic': (0, 'VNDRBOOT'), 'header_version': (8, version), 'page_size': (12, page),
            'kernel_addr': (16, 0x80004000), 'ramdisk_addr': (20, 0x81000000),
            'vendor_ramdisk_size': (24, ramdisk_size), 'cmdline': (28, 'fixture=vendor'),
            'tags_addr': (2076, 0x80000100), 'name': (2080, 'demo-board'), 'header_size': (2096, size),
            'dtb_size': (2100, dtb_size), 'dtb_addr': (2104, 0x123456789),
        }
        if version == 4:
            image += struct.pack('<4I', 216, 2, 108, 9)
            expected |= {'vendor_ramdisk_table_size': (2112, 216),
                         'vendor_ramdisk_table_entry_num': (2116, 2),
                         'vendor_ramdisk_table_entry_size': (2120, 108), 'bootconfig_size': (2124, 9)}
        name = f'android_vendor_boot_v{version}'
        assert len(image) == size
        assert int(inspect(image, 'e cfg.bigendian=false; pv4 @ 0x08').strip(), 16) == version
        assert int(inspect(image, formats + f'pfs.{name}').strip()) == size
        assert fields(image, name) == expected

    # Place two v4 entries after the padded header, ramdisk and dummy DTB.
    entry_fmt = struct.Struct('<3I32s16I')
    entries = [(2049, 0, 1, 'platform', list(range(16))),
               (7, 2049, 3, 'modules', list(range(16, 32)))]
    table = b''.join(entry_fmt.pack(n, relative, kind, label.encode(), *ids)
                     for n, relative, kind, label, ids in entries)
    entry_name = 'android_vendor_ramdisk_entry_v4'
    assert len(table) == 216
    assert int(inspect(table, formats + f'pfs.{entry_name}').strip()) == 108
    def pad(data):
        return data.ljust((len(data) + page - 1) // page * page, b'\0')
    header_pages = pad(image)
    ramdisk_base = len(header_pages)
    assert ramdisk_base == 0x1000
    full = header_pages + pad(b'R' * 2049 + b'M' * 7) + pad(b'D' * dtb_size)
    table_start = len(full)
    assert table_start == 0x2800
    full += pad(table) + pad(b'fixture=1')
    for i, (n, relative, kind, label, ids) in enumerate(entries):
        start = table_start + i * 108
        decoded = fields(full, entry_name, start)
        assert decoded == {
            'ramdisk_size': (start, n), 'ramdisk_offset': (start + 4, relative),
            'ramdisk_type': (start + 8, kind), 'ramdisk_name': (start + 12, label),
            'board_id': (start + 44, ids),
        }
        fragment = ramdisk_base + decoded['ramdisk_offset'][1]
        assert full[fragment:fragment + decoded['ramdisk_size'][1]] == (b'R', b'M')[i] * n

    # FDT v17: empty reservation map, an empty root node, and no strings.
    dtb = (struct.pack('>10I', 0xd00dfeed, 72, 56, 72, 40, 17, 16, 0, 0, 16)
           + bytes(16) + struct.pack('>4I', 1, 0, 2, 9))
    hit = inspect(dtb, '/m magic/firmware.magic')
    assert 'Flattened Device Tree blob (DTB or U-Boot FIT candidate)' in hit, hit
    assert fields(dtb, 'fit_header')['off_mem_rsvmap'] == (16, 40)

    # Bluejay's kernel uses legacy LZ4, not the modern frame format.
    for magic, expected, wrong in (('02214c18', 'legacy stream candidate', 'frame format'),
                                    ('04224d18', 'frame format', 'legacy stream candidate')):
        hit = inspect(bytes.fromhex(magic) + bytes(256), '/m magic/firmware.magic')
        assert f'LZ4 compressed data ({expected})' in hit and f'LZ4 compressed data ({wrong})' not in hit, hit

    # Scope the endian baseline at a nonzero file offset. Four formats start
    # with e (flip the baseline); native-order formats have no flip.
    cases = [
        ('uimage_header', 'false', struct.pack('>7I4B32s', 0x27051956, 0, 0,
         0x10203, 0x80004000, 0x80123400, 0, 5, 22, 1, 0, b'mixed-test'),
         {'magic': (0, 0x27051956), 'size': (12, 0x10203), 'entry': (20, 0x80123400)}),
        ('seama_header', 'false', struct.pack('>IHHI', 0x5ea3a417, 0x1234, 0x102, 0x010203),
         {'reserved': (4, 0x1234), 'metasize': (6, 0x102), 'imagesize': (8, 0x010203)}),
        ('ubi_ec_header', 'false', struct.pack('>4sB3xQIII32xI', b'UBI#', 1, 0x0102030405060708,
         0x1020, 0x3040, 0x12345678, 0x89abcdef),
         {'ec': (8, 0x0102030405060708), 'vid_hdr_offset': (16, 0x1020), 'hdr_crc': (60, 0x89abcdef)}),
        ('fit_header', 'false', dtb, {'magic': (0, 0xd00dfeed), 'totalsize': (4, 72),
                                      'off_dt_struct': (8, 56), 'off_mem_rsvmap': (16, 40)}),
        ('trx_header', 'false', struct.pack('<4sIIHH3I', b'HDR0', 0x10203, 0x12345678,
         0x102, 0x304, 0x01020304, 0x11223344, 0x55667788),
         {'length': (4, 0x10203), 'version': (14, 0x304), 'offsets': (16, [0x01020304, 0x11223344, 0x55667788])}),
        ('squashfs_super', 'false', struct.pack('<5I6H8Q', 0x73717368, 0, 0, 0x10000, 0,
         1, 16, 0, 0, 4, 0, 0, 0x102030405, 0, 0, 0, 0, 0, 0),
         {'magic': (0, 0x73717368), 'blksz': (12, 0x10000), 'vers_major': (28, 4),
          'bytes_used': (40, 0x102030405)}),
    ]
    for order, mode in (('<', 'false'), ('>', 'true')):
        cases.append(('jffs2_node', mode, struct.pack(order + 'HHII', 0x1985, 0xe001, 0x10203, 0x12345678),
                      {'magic': (0, 0x1985), 'nodetype': (2, 0xe001), 'totlen': (4, 0x10203)}))
    prefix = b'reserved-prefix!'
    for name, mode, data, expected in cases:
        for ambient in ('false', 'true'):
            output = inspect(prefix + data, f'. format/firmware.pf; e cfg.bigendian={ambient}; '
                             f'pfj.{name} @ {len(prefix)} @e:cfg.bigendian={mode}; e cfg.bigendian')
            decoded, restored = output.splitlines()
            actual = {f['name']: (f['offset'] - len(prefix), f.get('value', f.get('values')))
                      for f in json.loads(decoded)}
            assert {key: actual[key] for key in expected} == expected, (name, ambient, actual)
            assert restored == ambient, (name, ambient, restored)
    print('Scoped endian check passed from both ambient modes (all four toggling formats and LE/BE controls)')

if native_mismatches:
    report = '\n'.join(native_mismatches)
    if os.environ.get('R2_REQUIRE_ANDROID_NATIVE') == '1':
        raise SystemExit(report)
    print(report)
print('Firmware smoke test passed')
PY
```

## What improved

- **Legacy uImage:** stock magic already identifies the container. The corpus
  adds 12 named fields, including size `8`, AArch64 (`arch=22`), and entry
  `0x80004000`. The disassembly above uses file offset `0x40`, not the entry
  address printed by the header. The template's leading `e` flips Radare2's
  current endianness. The mixed-endian check verifies that a scoped
  `@e:cfg.bigendian=false` works from either ambient mode and restores it.
- **SEAMA:** previously reported `(reserved, metasize, imagesize) = (16, 1,
  515)` for this fixture. Now reports `(0, 16, 66051)` at the offsets in
  [U-Boot's SEAMA format description](https://github.com/u-boot/u-boot/blob/master/cmd/seama.c).
- **Android v0:** a duplicate definition shifted `name` and `cmdline`; those
  now start at `0x30` and `0x40`. The ID words and extra command line decode
  separately. **Android v1–v4** now have distinct layouts verified against
  [AOSP's `bootimg.h`](https://android.googlesource.com/platform/system/tools/mkbootimg/+/refs/heads/main/include/bootimg/bootimg.h)
  (blob `67ae349583e6`). A v4 fixture with `ramdisk_size=13` was previously
  displayed as `302121732` using the v0 layout, which read `os_version`
  instead. The v4 format displays `13` at `+0x0c` and also names the trailing
  `signature_size` field. Separately, the stock 6.2.7 binary loader presents
  v0-style section metadata for v3 and v4, which the padded fixtures expose. Use
  raw mode (`-n`) for this workflow. Header decoding does not verify signatures.
- **Android vendor_boot:** `VNDRBOOT` now has v3/v4 field layouts and a v4
  ramdisk table entry format. The test checks a 64-bit DTB load address above
  4 GiB and two 108-byte entries at distinct file offsets, including a ramdisk
  offset relative to the vendor ramdisk section rather than to the file.
- **FDT:** an ordinary device tree was previously labeled U-Boot FIT. The new
  result describes the shared container, not the contents of the tree.

## Checking native Android mapping

The default run verifies the raw offsets and payload markers on synthetic v3
and v4 images with a two-page kernel. Native `iSj` mismatches are printed as
known diagnostics, not treated as passing native-loader evidence. Before using
another Radare2 build's mapped sections, require its native results to match:

```bash
PATH=/path/to/other/radare2/bin:"$PATH" R2_REQUIRE_ANDROID_NATIVE=1 \
    python3 tool/run-corpus-checks.py --core-only
```

Strict native mode requires exactly one kernel and one ramdisk section per
fixture. Missing or duplicate sections fail even if one entry has the right
range. It reports both v3 and v4 mismatches before failing on 6.2.7. Upstream HEAD `5bb2b36bf7bc` still has the same `bin_bootimg.c` Git
blob (`3ac10c800282ec22e7218a0b3c27fd171eb33ea6`) as the installed build's
source. That is a source comparison, not a validation run of HEAD. Keep using
raw offsets until an actual newer build passes both fixtures. The corpus
workaround does not change the loader or boot any fixture. The local corpus
bead `r2corpus-5pq` was closed as upstream-owned, not fixed; keep this check
when testing newer Radare2 builds.
