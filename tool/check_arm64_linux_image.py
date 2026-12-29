#!/usr/bin/env python3
"""Replay pinned ARM64 Image extraction and header comparisons without booting."""
from hashlib import sha1, sha256
import json
import lzma
from pathlib import Path
import struct
import subprocess


def need(ok,why):
    if not ok:
        raise ValueError(why)


def run(*args):
    return subprocess.run(args,capture_output=True,check=True,text=True,timeout=30).stdout


def pinned(file,size,digest):
    need(file.stat().st_size==size,'pinned file size changed')
    data = file.read_bytes()
    need(sha256(data).hexdigest()==digest,'pinned file digest changed')
    return data


def span(data,off,n):
    need(0<=off<=off+n<=len(data) and n>0,'span outside readable bytes')
    return data[off:off+n]


def header(image):
    fields = struct.unpack('<II6QII',span(image,0,64))
    _,_,offset,size,flags,r2,r3,r4,magic,peoff = fields
    need(magic==0x644d5241,'not ARM64 Image magic')
    # This check covers modern, nonzero-size release headers only.
    need(size>=64 and not (r2 or r3 or r4 or flags>>4),'unsupported modern Image fields')
    machine = None
    if image[:2]==b'MZ':
        need(peoff>=64,'EFI header overlaps the Image header')
        pe = span(image,peoff,24)
        need(pe[:4]==b'PE\0\0','not a PE signature at EFI offset')
        machine = struct.unpack_from('<H',pe,4)[0]
        need(machine==0xaa64,'not an ARM64 PE machine')
    return fields,dict(text_offset=offset,image_size=size,flags=flags,
                       page_bytes=(None,4096,16384,65536)[(flags>>1)&3],
                       endianness='big' if flags&1 else 'little',efi_pe_offset=peoff if machine else None)


def reject(fn,args,reason):
    try:
        fn(*args)
    except ValueError as exc:
        need(str(exc).startswith(reason),str(exc))
    else:
        raise AssertionError('invalid coordinate accepted')


def compare(name,base,stored,decoded,expected):
    need(sha256(decoded).hexdigest()==expected,'decoded digest changed')
    path = Path(name+'.image')
    path.write_bytes(decoded)
    fields,result = header(decoded)
    assert 'Linux kernel ARM64 boot executable Image, little-endian, 4K pages' in run('file','-b',path)
    assert result['endianness']=='little' and result['page_bytes']==4096
    for endian in ('true','false'):
        cmd = f'. /firmware.pf;e cfg.bigendian={endian};pfj.arm64_linux_image @ 0 @e:cfg.bigendian=false;e cfg.bigendian'
        out,restored = run('r2','-NN','-nq','-e','scr.color=0','-c',cmd,path).splitlines()
        rows = json.loads(out)
        assert [r['offset'] for r in rows]==[0,4,8,16,24,32,40,48,56,60] and restored==endian
        assert tuple(r['value'] for r in rows)==fields
    if result['efi_pe_offset'] is not None:
        pe = run('llvm-readobj','--file-headers',path)
        assert 'IMAGE_FILE_MACHINE_ARM64' in pe and 'IMAGE_SUBSYSTEM_EFI_APPLICATION' in pe
    else:
        assert fields[-1]==0 and decoded[:2]!=b'MZ'
    assert result['image_size']>len(decoded)
    reject(span,(decoded,0,result['image_size']),'span outside readable bytes')
    reject(header,(decoded[1:65],),'not ARM64 Image magic')
    reject(header,(decoded[:63],),'span outside readable bytes')
    return result | dict(wrapper_payload_offset=base,stored_bytes=len(stored),stored_sha256=sha256(stored).hexdigest(),
                         decoded_bytes=len(decoded),decoded_sha256=expected,negative_controls=3)


if __name__=='__main__':
    fit = pinned(Path('/inputs/recovery.itb'),9371648,'eca557afdeb3fce102d743191617f5d4bbaec817ba9cf9a0c7b4d2e63f5ad946')
    base,n = 232,4136083
    fit_payload = span(fit,base,n)
    assert run('/fdtget','-ts','/inputs/recovery.itb','/images/kernel-1','compression').strip()=='lzma'
    run('/dumpimage','-T','flat_dt','-p','0','-o','openwrt.lzma','/inputs/recovery.itb')
    assert pinned(Path('openwrt.lzma'),n,'8bcf0d34a77e831fba0a75e56ca37680e4df0ff47773a18fbb3993f98d517a6b')==fit_payload
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE,memlimit=64<<20)
    openwrt = dec.decompress(fit_payload,max_length=(32<<20)+1)
    assert len(openwrt)<=32<<20 and dec.eof and not dec.unused_data
    boot = pinned(Path('/inputs/android.img'),67108864,'7f9d120cfb023fdfdd21596e26eaae3c6f3dd4822653d319ffc2f222243ef8c7')
    assert boot[:8]==b'ANDROID!' and struct.unpack_from('<I',boot,40)[0]==4
    btbase,btn = 4096,struct.unpack_from('<I',boot,8)[0]
    boot_payload = span(boot,btbase,btn)
    assert btn==16646044 and boot_payload[:4]==bytes.fromhex('02214c18')
    unpacker = Path('/unpack_bootimg.py')
    assert unpacker.stat().st_size<=32<<10
    script = unpacker.read_bytes()
    assert sha1(f'blob {len(script)}\0'.encode()+script).hexdigest()=='a3f1a508796b5af54216397b05637f1f5e692a3d'
    Path('aosp').mkdir()
    run('python3','/unpack_bootimg.py','--boot_img','/inputs/android.img','--out','aosp')
    assert pinned(Path('aosp/kernel'),btn,'567bb743a7d43f6dd10fbf5bcc2f468491bdc4cae6978ef2757305a6e5466bad')==boot_payload
    run('bash','-euo','pipefail','-c','lz4 -dc aosp/kernel | head -c 67108865 > bluejay.raw')
    assert Path('bluejay.raw').stat().st_size<=64<<20
    bluejay = Path('bluejay.raw').read_bytes()
    results = dict(openwrt=compare('openwrt',base,fit_payload,openwrt,'4599d3956cfaad8cd736e532c8ffd1bc8ee74248657546f1c84be0b7c09ba1d7'),
                   bluejay=compare('bluejay',btbase,boot_payload,bluejay,'db494fcbbe96b4e6695c0691001251c8e0c7018cad4b806fecaf8eac43702962'))
    too_small = struct.pack('<II6QII',0,0,0,63,0,0,0,0,0x644d5241,0)
    efi_outside = struct.pack('<II6QII',0x5a4d,0,0,4096,0,0,0,0,0x644d5241,64)
    reject(header,(too_small,),'unsupported modern Image fields')
    reject(header,(efi_outside,),'span outside readable bytes')
    print(json.dumps(dict(**results,synthetic_negative_controls=2),indent=2))
