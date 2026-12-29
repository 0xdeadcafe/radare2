#!/usr/bin/env python3
"""Read-only exact-build preflight for ELF or reviewed PE/ELF label spans."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

from label_spans import verify_spans


def digest(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(chunk)
    return result.hexdigest()


def inspect_elf(path):
    with path.open('rb') as stream:
        hdr = stream.read(64)
    if len(hdr) < 52 or hdr[:4] != b'\x7fELF' or hdr[4] not in (1, 2) or hdr[5] not in (1, 2):
        raise ValueError('expected an ELF32 or ELF64 artifact')
    bits = 32 if hdr[4] == 1 else 64
    if bits == 64 and len(hdr) != 64:
        raise ValueError('truncated ELF64 header')
    endian = 'little' if hdr[5] == 1 else 'big'
    offset = 36 if bits == 32 else 48
    abi = {
        'osabi': hdr[7], 'abi_version': hdr[8],
        'e_machine': int.from_bytes(hdr[18:20], endian),
        'e_flags': int.from_bytes(hdr[offset:offset + 4], endian),
    }
    result = subprocess.run(
        ['r2', '-NN', '-e', 'scr.color=0', '-qc', 'iIj; ?e SEGMENTS; iSSj', str(path)],
        check=True, capture_output=True, text=True, timeout=30,
    )
    if 'ERROR:' in result.stderr:
        raise ValueError('Radare2 reported an ELF metadata error')
    info_text, segments_text = result.stdout.split('\nSEGMENTS\n', 1)
    info = json.loads(info_text)
    if info.get('bintype') != 'elf' or info.get('bits') != bits or info.get('endian') != endian:
        raise ValueError('Radare2 and ELF header disagree on format, bit width, or byte order')
    mapping = [{key: seg[key] for key in ('paddr', 'vaddr', 'size', 'vsize', 'perm')}
               for seg in json.loads(segments_text) if re.fullmatch(r'LOAD\d*', seg['name'])]
    if not mapping:
        raise ValueError('expected ELF LOAD segments')
    return {'arch': info['arch'], 'bits': bits, 'endian': endian, 'elf_abi': abi,
            'image_base': info['baddr'], 'load_segments': mapping}


def verify(manifest, artifact, asset):
    record = json.loads(manifest.read_text(encoding='utf-8'))
    if (not isinstance(record, dict) or type(record.get('schema')) is not int or record['schema'] not in (1,2)
            or record.get('status') != 'verified' or record.get('address_kind') != 'image-va'
            or record.get('kind') not in ('address-labels', 'session-signatures')
            or (record['schema']==2 and record['kind']!='address-labels')):
        raise ValueError('expected a verified schema-1 ELF or schema-2 label record for an image VA')
    if not isinstance(record.get('evidence'), str) or not record['evidence'].strip():
        raise ValueError('missing independent provenance evidence')
    suffixes = ('.r2',) if record['kind'] == 'address-labels' else ('.zsig', '.sdb')
    if asset.suffix not in suffixes:
        raise ValueError('asset filename does not match its manifest kind')
    for key, path in (('artifact_sha256', artifact), ('asset_sha256', asset)):
        if not path.is_file():
            raise ValueError(f'expected a local regular file: {path}')
        expected = record.get(key)
        if not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected):
            raise ValueError(f'{key} must be a full lowercase SHA-256')
        if digest(path) != expected:
            raise ValueError(f'{key} mismatch')
    if record['schema']==2:
        return verify_spans(record,artifact,asset)
    for key, actual in inspect_elf(artifact).items():
        if record.get(key) != actual:
            raise ValueError(f'{key} mismatch')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('manifest', 'artifact', 'asset'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    try:
        spans = verify(args.manifest, args.artifact.resolve(), args.asset.resolve())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'Provenance rejected: {exc}\n')
    if spans is None:
        print('Exact ELF identity verified (schema 1); label spans not checked; no asset was loaded.')
    else:
        print(json.dumps(dict(spans=spans,asset_loaded=False),indent=2))


if __name__ == '__main__':
    main()
