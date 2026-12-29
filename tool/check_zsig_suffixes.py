#!/usr/bin/env python3
"""Compare byte-identical suffix variants with the selected r2 on PATH."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from zsig_integrity import reload_pack


def check(root):
    results = {}
    with TemporaryDirectory() as workspace:
        for name,want,count in (
            ('go/amd64/go1.23-stdlib.zsig','b498de7168d3d41b8b65f6f38b89a028b477be4666780708da32cd0b05d0d231',3450),
            ('windows/x86/vs2012-vcruntime.sdb','7651f63e72d0e3505f65b993bf6cd3d0626f5a6610f8327426433a009af8b59f',46638),
        ):
            src = root/'zigns'/name
            assert src.stat().st_size <= 48<<20
            data = src.read_bytes()
            assert sha256(data).hexdigest()==want
            for suffix in ('.zsig','.sdb'):
                p = Path(workspace)/(src.stem+suffix)
                p.write_bytes(data)
                info = reload_pack(p)
                assert info['sha256']==want and info['expected']==count
                if suffix=='.sdb' or name.startswith('go/'):
                    assert (info['actual'],info['exit_code'],info['stderr'])==(count,0,'')
                results[p.name] = info
    return results


if __name__=='__main__':
    version = subprocess.check_output(['r2','-v'],text=True,timeout=10).splitlines()[0]
    print(json.dumps(dict(radare2=version,packs=check(Path(__file__).resolve().parents[1])),indent=2))
