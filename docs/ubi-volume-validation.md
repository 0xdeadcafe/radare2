# UBI header coordinates and logical-volume validation

Bead `r2corpus-ds8.4`. The Radare2 `ubi_vid_header` view follows Linux
6.12 [`struct ubi_vid_hdr`](https://github.com/torvalds/linux/blob/v6.12/drivers/mtd/ubi/ubi-media.h).
EC and VID headers are both 64 bytes, big-endian. Read the EC header at a
physical eraseblock (PEB) base. Its `vid_hdr_offset` and `data_offset` are
relative to **that PEB**, not to the image or to the UBI volume. `vol_id`
and `lnum` identify the logical extent, not its position in the source
file. Use `@e:cfg.bigendian=false` with the leading-`e` templates.

The fixture is a 127-byte wrapper plus two 8,192-byte synthetic PEBs. It
places LEB 1 before LEB 0 physically, so simply concatenating PEB payloads
in file order produces the wrong bytes. It uses one static volume and no
volume table, OOB bytes, bad-block handling, or duplicate LEB resolution;
it is not a mountable UBI image. The header and static data CRCs check
consistency only, not authenticity. The test rejects shifted, wrong-stride,
truncated and bad-data-CRC views without writing to any device.

<!-- corpus-check: firmware-ubi-layout -->
```sh
python3 - <<'PY'
from pathlib import Path
import json
import struct
import subprocess
from tempfile import TemporaryDirectory
from zlib import crc32

peb, base, vid_at, data_at = 8192, 127, 512, 1024
volume, image_seq = 4, 0x12345678
source = [b'LEB zero\n'.ljust(peb-data_at,b'a'),b'LEB one\n']

def checksum(data):
    return crc32(data)^0xffffffff  # Linux crc32_le(~0, data) representation.

def header(body):
    assert len(body)==60
    return body+struct.pack('>I',checksum(body))

image = bytearray(b'\0'*base)
for logical in (1,0):
    data = source[logical]
    block = bytearray(b'\xff'*peb)
    block[:64] = header(struct.pack('>4sB3xQIII32x',b'UBI#',1,logical+3,vid_at,data_at,image_seq))
    block[vid_at:vid_at+64] = header(struct.pack('>4sBBBBII4xIIII4xQ12x',b'UBI!',1,2,0,0,
                                                volume,logical,len(data),2,0,checksum(data),10+logical))
    block[data_at:data_at+len(data)] = data
    image.extend(block)


def inspect(data,start,stride):
    if not (0 <= start < len(data) and stride >= 128 and (len(data)-start)%stride==0):
        raise ValueError('eraseblock bounds')
    rows = {}
    for at in range(start,len(data),stride):
        ec = data[at:at+64]
        magic,version,counter,vid,offset,seq,check = struct.unpack('>4sB3xQIII32xI',ec)
        if (magic,version,seq)!=(b'UBI#',1,image_seq) or check!=checksum(ec[:60]) or not 64<=vid<=offset-64<stride-64:
            raise ValueError('EC header or offsets')
        vh = data[at+vid:at+vid+64]
        magic,v,t,c,compat,vol,num,n,used,pad,crc,sq,check = struct.unpack('>4sBBBBII4xIIII4xQ12xI',vh)
        if ((magic,v,t,c,compat,vol,used,pad)!=(b'UBI!',1,2,0,0,volume,2,0)
                or check!=checksum(vh[:60]) or not 0<n<=stride-offset or num in rows):
            raise ValueError('unsupported or invalid static VID')
        payload = data[at+offset:at+offset+n]
        if checksum(payload)!=crc:
            raise ValueError('static payload CRC')
        rows[num] = (at,counter,vid,offset,n,crc,sq,payload)
    if set(rows)!={0,1}:
        raise ValueError('missing LEB')
    return rows

rows = inspect(image,base,peb)
assert [rows[i][0] for i in (0,1)] == [base+peb,base]
assert b''.join(rows[i][-1] for i in (0,1))==b''.join(source)
bad_data = bytearray(image)
bad_data[base+data_at]^=1
for data,start,stride in ((image,base+1,peb),(image,base,peb//2),(image[:-1],base,peb),(bad_data,base,peb)):
    try:
        inspect(data,start,stride)
    except ValueError:
        pass
    else:
        raise AssertionError('invalid UBI view accepted')
with TemporaryDirectory() as work:
    path = Path(work)/'fixture.bin'
    path.write_bytes(image)
    for mode in ('true','false'):
        for i,(at,ec,vid,offset,n,crc,sq,_) in rows.items():
            cmd = (f'. format/firmware.pf;e cfg.bigendian={mode};'
                   f'pfj.ubi_ec_header @ {at} @e:cfg.bigendian=false;'
                   f'pfj.ubi_vid_header @ {at+vid} @e:cfg.bigendian=false;e cfg.bigendian')
            e,v,restored = subprocess.check_output(['r2','-NN','-nq','-e','scr.color=0','-c',cmd,path],
                                                   text=True,timeout=12).splitlines()
            assert restored==mode
            for fields,seek,expected in (
                (e,at,{'ec':(8,ec),'vid_hdr_offset':(16,vid),'data_offset':(20,offset),'image_seq':(24,image_seq)}),
                (v,at+vid,{'vol_type':(5,2),'vol_id':(8,volume),'lnum':(12,i),'data_size':(20,n),
                           'used_ebs':(24,2),'data_pad':(28,0),'data_crc':(32,crc),'sqnum':(40,sq)}),
            ):
                items = {x['name']:x for x in json.loads(fields)}
                for name,(off,val) in expected.items():
                    assert (items[name]['offset'],items[name]['value'])==(seek+off,val), items[name]
                assert items['hdr_crc']['offset']==seek+60
    print('Two UBI EC/VID pairs at nonzero file base; reversed LEBs recovered, four controls rejected')
PY
```

## Live OpenWrt BPI-R3 Mini NAND factory release

The approved [OpenWrt 24.10.5 `snand-factory.bin`](https://downloads.openwrt.org/releases/24.10.5/targets/mediatek/filogic/)
matched publisher SHA-256 `8f59787cf15cb0aff0bfe9a5b8bb7a8114392dc5c4c1a4a61f65ff7cd3a93caf`.
The [ubi-reader 0.8.12 wheel](https://pypi.org/project/ubi-reader/0.8.12/#files)
matched SHA-256 `0eeee4d49de81b36011b13e0ae34cf2d0789151747858663046f73c214f3fe17`.
Only its UBI layer was loaded directly from the wheel, without installation
or UBIFS decompression dependencies. Firmware parsing was read-only and
network-isolated.

- CRC-checked EC headers independently establish a UBI base of **2,097,152**
  bytes and a **131,072-byte** stride through **106 PEBs**. EC `vid_hdr_offset`
  is **2,048** and `data_offset` **4,096** within each PEB. UBI Reader agreed
  when given those raw-derived coordinates. Both layout volume table copies
  agree and their record CRCs validate. The first and last `fit` PEB's EC/VID
  fields also matched Radare2 6.2.7.
- Volume **4 (`fit`)** is dynamic. All **93 logical eraseblocks** (126,976
  bytes each) map to the same outer PEB offsets in UBI Reader and raw parsing.
  Its VID `data_size` is zero, not a zero-length payload. Both reads yield
  identical 11,808,768-byte volume bytes; the first data seek is **3,805,184**
  in the factory file, not the UBI base. Shifted, half-stride, and one-byte-short
  geometry controls reject. No ambiguous or copied LEB was selected.
- The first **11,796,798 bytes** of that volume match the publisher digest
  `baf01b44788b0668c26319603fb31982732c9c011d5032ce0ae612267cc4eff7` for
  the separately listed `squashfs-sysupgrade.itb`, leaving 11,970 observed
  `0xff` bytes. This is an exact digest boundary, not a generic rule to trim
  erased bytes. `fdtget`, `dumpimage`, raw coordinates and the r2 print formats
  agree on the reconstructed FIT and its SquashFS. `rootfs-1` begins at FIT
  offset **5,689,344** (LEB 44, first factory-file byte **9,674,752**) and
  crosses through LEB 91. Its payload is 5,988,352 bytes, of which SquashFS
  `bytes_used` is 5,986,912. The factory bytes are not one contiguous rootfs
  slice because each PEB has headers before its payload.

The [JSON evidence](evidence/openwrt-bpi-r3-mini-ubi.json) records all scoped
coordinates and digests. This checks one publisher release and volume; not
bad-block/OOB reconstruction, duplicate LEB policies, authenticity, mount,
flash, or boot behavior.

From the corpus root, with the verified file, wheel, and FIT tools staged:

```sh
w=/tmp/r2corpus-ubi-suffix.hLK0UY
a=/tmp/r2corpus-nested-fautd2co
t=/tmp/r2corpus-lean-fit-8ug7zzpd
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$w" /inputs --ro-bind "$a/libfdt.so.1" /libfdt.so.1 \
  --ro-bind "$a/fdtget" /fdtget --ro-bind "$t/dumpimage" /dumpimage \
  --ro-bind "$PWD" /corpus --setenv LD_LIBRARY_PATH / --chdir /tmp \
  python3 /corpus/tool/check_openwrt_ubi_volume.py
```
