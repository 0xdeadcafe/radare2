#!/usr/bin/env python3
"""Validate a scoped FIT reference graph and payload positions on pinned OpenWrt releases."""
from hashlib import sha1, sha256
from zlib import crc32
import json
from pathlib import Path
import re
import struct
import subprocess

from check_fdt_address_cells import properties

ROLES = ('kernel','fdt','ramdisk','loadables')
SD = 'mt7986a-bananapi-bpi-r3-sd'
MINI = 'config-mt7986a-bananapi-bpi-r3-mini'


def need(ok,reason):
    if not ok:
        raise ValueError(reason)


def run(*args):
    return subprocess.run(args,check=True,capture_output=True,text=True,timeout=25).stdout


def bounded(path,cap,digest=None):
    path = Path(path)
    need(path.stat().st_size<=cap,'input exceeds scope')
    data = path.read_bytes()
    if digest:
        need(sha256(data).hexdigest()==digest,'wrong pinned FIT build')
    return data


def strings(raw):
    need(raw.endswith(b'\0') and len(raw)<=2048,'unterminated FIT reference')
    names = raw[:-1].decode('ascii').split('\0')
    need(all(re.fullmatch(r'[a-zA-Z0-9,._+@-]+',n) for n in names),'invalid scoped FIT node reference')
    return names


def graph(props):
    nodes = lambda parent:list(dict.fromkeys(p[len(parent)+1:] for p,k in props
                     if p.startswith(parent+'/') and '/' not in p[len(parent)+1:]))
    configs,images = nodes('/configurations'),nodes('/images')
    default, = strings(props['/configurations','default'][1])
    need(default in configs,'default config does not exist')
    edges = {}
    for conf in configs:
        row = {}
        for role in ROLES:
            key = ('/configurations/'+conf,role)
            if key in props:
                targets = strings(props[key][1])
                need(all(x in images for x in targets),f'dangling FIT {role} reference')
                row[role] = targets
        edges[conf] = row
    return default,images,edges


def payload(data,tree_end,props,name):
    node = '/images/'+name
    data_key,pos_key,size_key = ((node,k) for k in ('data','data-position','data-size'))
    need((node,'data-offset') not in props,'unexpected data-offset in this canary')
    if data_key in props:
        need(pos_key not in props and size_key not in props,'ambiguous inline/external payload')
        at,raw = props[data_key]
        n = len(raw)
        need(0<=at<at+n<=tree_end,'inline payload outside FIT tree')
    else:
        at,n = (int.from_bytes(props[k][1],'big') for k in (pos_key,size_key))
        need(all(len(props[k][1])==4 for k in (pos_key,size_key)) and at>=tree_end,'invalid external position')
    need(0<=at<at+n<=len(data),'payload outside bounded FIT')
    return at,data[at:at+n]


def hashes(props,name,raw):
    node = '/images/'+name
    members = sorted(p for p,k in props if p.startswith(node+'/') and p.count('/')==3 and k=='algo')
    need(len(members)==2 and all((p,'value') in props for p in members),'missing FIT hash node')
    out = {}
    for path in members:
        algo = props[path,'algo'][1]
        need(algo in (b'crc32\0',b'sha1\0'),'unknown FIT hash algorithm')
        expected = crc32(raw).to_bytes(4,'big') if algo==b'crc32\0' else sha1(raw).digest()
        need(props[path,'value'][1]==expected,'FIT payload hash mismatch')
        out[algo[:-1].decode()] = expected.hex()
    need(set(out)=={'crc32','sha1'},'missing FIT hash algorithm')
    return out


def reject(fn,args,reason):
    try:
        fn(*args)
    except ValueError as exc:
        assert reason in str(exc),exc
    else:
        raise AssertionError('invalid FIT graph or span accepted')


def check(path,outer,base,digest=None):
    data = bounded(path,16<<20,digest)
    end, = struct.unpack_from('>I',data,4)
    need(40<=end<=len(data),'invalid FIT totalsize')
    props = properties(data[:end])
    default,images,edges = graph(props)
    assert run('/fdtget','-ts',path,'/configurations','default').strip()==default
    assert run('/fdtget','-l',path,'/configurations').split()==list(edges)
    assert run('/fdtget','-l',path,'/images').split()==images
    listing = run('/dumpimage','-l',path)
    assert re.search(r"Default Configuration: '([^']+)'",listing)[1]==default
    blocks = dict(re.findall(r'^ Configuration \d+ \(([^)]+)\)\n(.*?)(?=^ Configuration |\Z)',listing,re.M|re.S))
    assert list(blocks)==list(edges)
    for conf,row in edges.items():
        for role,label in zip(ROLES,('Kernel','FDT','Init Ramdisk','Loadables'),strict=True):
            want = row.get(role,[])
            cells = run('/fdtget','-ts','-d','',path,'/configurations/'+conf,role).split()
            assert cells==want
            shown = re.search(r'^  '+label+r':[ \t]+([^\n]+)',blocks[conf],re.M)
            assert (shown[1].split() if shown and shown[1]!='unavailable' else [])==want,(conf,role,shown)
    has_sd = SD in edges
    if has_sd:
        assert default=='config-mt7986a-bananapi-bpi-r3' and MINI not in edges and len(edges)==6
        assert edges[default]=={'kernel':['kernel-1'],'fdt':['fdt-1'],'loadables':['rootfs-1']}
        assert all(set(row)=={'fdt'} for key,row in edges.items() if key!=default)
    else:
        assert default==MINI and len(edges)==1 and edges[default]=={'kernel':['kernel-1'],'fdt':['fdt-1'],'ramdisk':['initrd-1']}
    graph_offsets = {}
    selected_edges = (('/configurations','default'),('/configurations/'+default,'fdt'),
                      ('/configurations/'+(SD if has_sd else default),'fdt' if has_sd else 'ramdisk'))
    for key in selected_edges:
        rel,raw = props[key]
        hex_view = run('r2','-NN','-nq','-e','scr.color=0','-c',f'p8 {len(raw)} @ {base+rel}',outer)
        assert bytes.fromhex(hex_view)==raw
        graph_offsets[':'.join(key)] = base+rel
    payloads = {}
    for name in dict.fromkeys(n for row in edges.values() for refs in row.values() for n in refs):
        node = '/images/'+name
        at,raw = payload(data,end,props,name)
        out = Path('payload')
        run('/dumpimage','-T','flat_dt','-p',str(images.index(name)),'-o',out,path)
        assert bounded(out,16<<20)==raw
        prefix = run('r2','-NN','-nq','-e','scr.color=0','-c',f'p8 {min(16,len(raw))} @ {base+at}',outer)
        assert bytes.fromhex(prefix)==raw[:16]
        digests = hashes(props,name,raw)
        shown = re.search(r'^ Image '+str(images.index(name))+r' \('+re.escape(name)+r'\)\n(.*?)(?=^ Image |^ Default Configuration:|\Z)',
                          listing,re.M|re.S)
        assert shown
        assert dict(re.findall(r'^  Hash algo: +([^\n]+)\n  Hash value: +([^\n]+)',shown[1],re.M))==digests
        for hash_path in (node+'/hash-1',node+'/hash-2'):
            label = props[hash_path,'algo'][1][:-1].decode()
            assert run('/fdtget','-ts',path,hash_path,'algo').strip()==label
            assert b''.join(int(x,16).to_bytes(4,'big') for x in run('/fdtget','-tx',path,hash_path,'value').split())==bytes.fromhex(digests[label])
        at_hash,stored = props[node+'/hash-2','value']
        assert bytes.fromhex(run('r2','-NN','-nq','-e','scr.color=0','-c',f'p8 {len(stored)} @ {base+at_hash}',outer))==stored
        payloads[name] = dict(fit_offset=at,outer_offset=base+at,size=len(raw),sha256=sha256(raw).hexdigest(),hashes=digests)
        if name.startswith('fdt-') and name!='fdt-1':
            fragments = run('/fdtget','-l',out,'/').split()
            assert any(x.startswith('fragment@') for x in fragments) and '__symbols__' in fragments
            payloads[name]['overlay']=True
    pick = 'fdt-'+SD if has_sd else 'fdt-1'
    at,width = (payloads[pick][k] for k in ('fit_offset','size'))
    assert data[at+1:at+1+width]!=data[at:at+width]
    half = data[:at+width-1]
    reject(payload,(half,end,props,pick),'payload outside bounded FIT')
    default_key = ('/configurations','default')
    wrong = ('/configurations/'+default,'fdt')
    reject(graph,(props | {default_key:(0,(('config-mt7986a-bananapi-bpi-r3' if not has_sd else MINI)+'\0').encode())},),'default config does not exist')
    reject(graph,(props | {wrong:(0,b'no-image\0')},),'dangling FIT fdt reference')
    key = '/images/kernel-1/hash-1'
    h = props[key,'value'][1]
    kernel_at,kernel_raw = payload(data,end,props,'kernel-1')
    reject(hashes,(props,'kernel-1',kernel_raw[1:]),'FIT payload hash mismatch')
    reject(hashes,(props,'kernel-1',kernel_raw[:-1]),'FIT payload hash mismatch')
    reject(hashes,(props | {(key,'value'):(0,h[::-1])},'kernel-1',kernel_raw),'FIT payload hash mismatch')
    reject(hashes,(props | {(key,'value'):(0,bytes([h[0]^1])+h[1:])},'kernel-1',kernel_raw),'FIT payload hash mismatch')
    reject(hashes,({k:v for k,v in props.items() if k!=(key,'value')},'kernel-1',kernel_raw),'missing FIT hash node')
    reject(hashes,(props | {(key,'algo'):(0,b'sha256\0')},'kernel-1',kernel_raw),'unknown FIT hash algorithm')
    return dict(default=default,fit_start=base,edges=edges,graph_offsets=graph_offsets,payloads=payloads,negative_controls=10)


if __name__=='__main__':
    # check_sd_wrapped_fit.py already validates GPT, available disk bounds and production extraction.
    sd = json.loads(Path('/tmp/sd-fit.json').read_text())
    standalone = check('/inputs/squashfs-sysupgrade.itb','/inputs/squashfs-sysupgrade.itb',0,
                       'e4960b641a812f03596cf8adfae3be4a4576e823feaa73158a39d73b415c3f3d')
    production = check('/tmp/production.itb','/tmp/disk.img',sd['fit_base'])
    mini = check('/inputs/recovery.itb','/inputs/recovery.itb',0,
                 'eca557afdeb3fce102d743191617f5d4bbaec817ba9cf9a0c7b4d2e63f5ad946')
    assert standalone['edges']==production['edges']
    for node,info in standalone['payloads'].items():
        observed = production['payloads'][node]
        assert observed['fit_offset']==info['fit_offset'] and observed['sha256']==info['sha256']
        assert observed['outer_offset']==info['fit_offset']+sd['fit_base']
    print(json.dumps(dict(standalone=standalone,production=production,mini=mini),indent=2))
