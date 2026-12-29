# Binary zignature filename compatibility

Bead `r2corpus-ds8.5`. Tested the workstation Radare2 6.2.7 (`2796651a59`,
ABI 214) and official stable 6.2.6 (`06a7c9d`, ABI 174) on the same
byte-identical filenames. Each load used a fresh session in offline scratch;
no target or session packs were analyzed. Both releases produced the same
[measured results](evidence/zignature-suffix-matrix.json):

| Corpus source and SHA-256 | Raw CDB count | `.zsig` reload | `.sdb` reload |
| --- | ---: | --- | --- |
| Go amd64 1.23, `b498de7168d3d41b8b65f6f38b89a028b477be4666780708da32cd0b05d0d231` | 3,450 | 3,450, clean | 3,450, clean |
| Windows x86 VS2012 runtime, `7651f63e72d0e3505f65b993bf6cd3d0626f5a6610f8327426433a009af8b59f` | 46,638 | 0, `ERROR: Unsupported signature file format` | 46,638, clean |

All eight r2 invocations exited zero, including both failed `.zsig` loads.
Check stderr and independently counted records, not the exit code alone.
`.sdb` selects binary loading explicitly in both tested releases; changing
the suffix does not change the bytes or signature quality.

**Policy:** use `.sdb` for new binary packs that pass the reload gate. Keep
working `.zsig` names and their consumers, including externally configured
profiles. `tool/zsig_integrity.py` accepts both suffixes; the Debian generator
preserves exceptions for published files. The legacy session index still
uses `.zsig` paths. No session reload, generator-wide default change,
pack migration, or new pack was published here.

## Reproduce with the approved release

The official [6.2.6 AMD64 `.deb`](https://github.com/radareorg/radare2/releases/download/6.2.6/radare2_6.2.6_amd64.deb)
matched publisher asset SHA-256
`0dddf90e217e38a6a658881b9ec7e217198487c75b7f82a332b3cbd30834636f`.
The extracted `radare2` executable matched SHA-256
`5246879bb52bd843760279563d6e7c5e4ddee30e2910685c4022d7bdbfffe691`.
The staged executable used its own `libr_*` rather than host libraries. No
package was installed. From the corpus root with `r2.deb` staged:

```sh
w=/tmp/r2corpus-ubi-suffix.hLK0UY
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$w" /inputs --ro-bind "$PWD" /corpus --chdir /tmp bash -euo pipefail -c '
    printf "%s  /inputs/r2.deb\n" 0dddf90e217e38a6a658881b9ec7e217198487c75b7f82a332b3cbd30834636f | sha256sum --status -c -
    mkdir stage
    ar p /inputs/r2.deb data.tar.xz | xz -dc --memlimit-decompress=128MiB |
      head -c 100663296 | bsdtar -xpf - -C stage
    printf "%s  stage/usr/bin/radare2\n" 5246879bb52bd843760279563d6e7c5e4ddee30e2910685c4022d7bdbfffe691 | sha256sum --status -c -
    LD_LIBRARY_PATH=/tmp/stage/usr/lib /lib64/ld-linux-x86-64.so.2 --list /tmp/stage/usr/bin/r2 |
      awk "/libr_/ && !/=> \/tmp\/stage\/usr\/lib\// {bad=1} END{exit bad}"
    /usr/bin/python3 /corpus/tool/check_zsig_suffixes.py
    PATH=/tmp/stage/usr/bin:/usr/bin LD_LIBRARY_PATH=/tmp/stage/usr/lib R2_PREFIX=/tmp/stage/usr \
      /usr/bin/python3 /corpus/tool/check_zsig_suffixes.py
  '
```

The two-pack comparison is not a complete cross-version audit of the other
active packs. Do not require future versions to reproduce the documented
unsupported-format result; record what they actually report.
