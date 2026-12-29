#!/usr/bin/env python3
"""Report MIPS32 BE ABI metadata through PT_MIPS_ABIFLAGS, not section names."""

import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory

FIELDS = 'version isa_level isa_revision gpr_size cpr1_size cpr2_size fp_abi isa_ext ases flags1 flags2'.split()


def need(ok,reason):
    if not ok:
        raise ValueError(reason)


def record(data):
    need(len(data)==24,'ABI record length is not 24')
    row = dict(zip(FIELDS,struct.unpack('>H6B4I',data),strict=True))
    need(row['version']==0,'unsupported ABI record version')
    return row


def inspect(data):
    need(len(data)>=52 and data[:7]==b'\x7fELF\x01\x02\x01','expected ELF32 big-endian')
    kind,machine,version,_,phoff,_,flags,ehsize,width,count,*_ = struct.unpack_from('>HH5I6H',data,16)
    need(kind in (2,3) and version==1 and machine==8 and ehsize==52 and width==32 and
         0<count<=128 and ehsize<=phoff<=len(data)-width*count,'unsupported MIPS program headers')
    ph = list(struct.iter_unpack('>8I',data[phoff:phoff+width*count]))
    rows = [p for p in ph if p[0]==0x70000003]
    need(len(rows)==1,'expected exactly one PT_MIPS_ABIFLAGS')
    _,off,va,_,n,mem,_,_ = rows[0]
    need(n==mem==24 and off<=len(data)-n,'ABI record out of bounds')
    need(sum(1 for kind,p,v,_,filesz,_,_,_ in ph if kind==1 and 0<=va-v<=filesz-n and p+va-v==off)==1,
         'ABI record is not uniquely file-backed')
    interp = [p for p in ph if p[0]==3]
    need(len(interp)<=1,'ambiguous interpreter')
    name = None
    if interp:
        _,at,_,_,size,_,_,_ = interp[0]
        need(1<size<=256 and at<=len(data)-size,'interpreter out of bounds')
        text = data[at:at+size]
        need(text.endswith(b'\0') and b'\0' not in text[:-1],'invalid interpreter string')
        name = text[:-1].decode('ascii')
    return dict(elf_flags=flags,offset=off,image_va=va,interpreter=name,abi=record(data[off:off+n]))


def candidate(view):
    x = view['abi']
    return ((view['elf_flags']&0xf000f020)==0x70001000 and view['interpreter']=='/lib/ld-musl-mips-sf.so.1'
            and tuple(x[k] for k in ('isa_level','isa_revision','gpr_size','cpr1_size','fp_abi'))==(32,2,1,0,3))


def run(*args,source=None):
    return subprocess.run(args,input=source,check=True,capture_output=True,text=True,timeout=20).stdout


def check_mips(root,busybox,libc,sdk,foreign):
    def one(path):
        view = inspect(path.read_bytes())
        lines = run('readelf','-lhW',path)
        assert int(re.search(r'^\s*Flags:\s*(0x\w+)',lines,re.M)[1],16)==view['elf_flags']
        line, = [r.split() for r in lines.splitlines() if r.lstrip().startswith('ABIFLAGS ')]
        assert [int(line[i],16) for i in (1,2,4)]==[view['offset'],view['image_va'],24]
        cmd = f'. {root}/format/mips-elf.pf;pfj.mips_abiflags_v0 @ {view["offset"]} @e:cfg.bigendian=true'
        fields = json.loads(run('r2','-NN','-nq','-e','scr.color=0','-c',cmd,path))
        # Read raw offsets with -n, then compare native loader metadata separately.
        info = json.loads(run('r2','-NN','-q','-e','scr.color=0','-c','iIj',path))
        assert (info['arch'],info['bits'],info['endian'],int(info['flags'],16))==('mips',32,'big',view['elf_flags'])
        independent = re.search(r'Requesting program interpreter: ([^\]]+)',lines)
        assert (independent[1] if independent else None)==view['interpreter']==(info.get('intrp') or None)
        assert {f['name']:f['value'] for f in fields}==view['abi']
        return view
    result = dict(busybox=one(busybox),release_libc=one(libc))
    assert candidate(result['busybox']) and not candidate(result['release_libc'])
    assert not candidate(result['busybox'] | {'interpreter':'/lib/ld.so.1'})
    if sdk:
        result['sdk_libc'] = one(sdk)
        assert result['sdk_libc']['abi']==result['release_libc']['abi']
        assert 'FP ABI: Soft float' in run('readelf','-A',sdk)
    result['controls'] = {}
    with TemporaryDirectory() as w:
        for mode in ('soft','hard'):
            p = Path(w)/(mode+'.o')
            run('clang','--target=mips-linux-gnu','-march=mips32r2','-mabi=o32',f'-m{mode}-float','-c','-x','c','-','-o',p,
                source='float f(float a,float b){return a+b;}\n')
            sec = re.search(r'\.MIPS\.abiflags\s+MIPS_ABIFLAGS\s+[\da-f]+\s+([\da-f]+)\s+([\da-f]+)',run('readelf','-SW',p))
            start,n = (int(x,16) for x in sec.groups())
            row = record(p.read_bytes()[start:start+n])
            fp = row['fp_abi']
            assert (fp==3)==(mode=='soft') and f'FP ABI: {mode.title()} float' in run('readelf','-A',p)
            r = json.loads(run('r2','-NN','-q','-e','scr.color=0','-c','iIj',p))
            result['controls'][mode] = dict(fp_abi=fp,metadata=[r[k] for k in ('arch','bits','endian','flags')])
            # Evaluate the FP check alone against otherwise accepted executable metadata.
            assert candidate(result['busybox'] | {'abi':row})==(mode=='soft')
    assert result['controls']['soft']['metadata']==result['controls']['hard']['metadata']
    b = busybox.read_bytes()
    for data,reason in ((b[:result['busybox']['offset']+23],'ABI record out of bounds'),
                        (b[:5]+b'\x01'+b[6:],'expected ELF32 big-endian'),(foreign.read_bytes(),'expected ELF32 big-endian')):
        try:
            inspect(data)
        except ValueError as exc:
            assert str(exc)==reason,exc
        else:
            raise AssertionError('invalid ABI input accepted')
    return result | {'rejected_inputs':3,'wrong_interpreter_rejected':True}


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('elf',type=Path)
    parser.add_argument('--require-openwrt-soft-float',action='store_true',help='require the scoped executable ABI and interpreter')
    args = parser.parse_args()
    try:
        need(args.elf.is_file() and args.elf.stat().st_size<=16<<20,'expected a bounded regular ELF file')
        result = inspect(args.elf.read_bytes())
        match = candidate(result)
        need(not args.require_openwrt_soft_float or match,'not the scoped OpenWrt soft-float executable ABI')
        print(json.dumps(result | {'openwrt_soft_float_executable':match},indent=2))
    except (OSError,ValueError) as exc:
        parser.exit(1,f'ABI rejected: {exc}\n')
