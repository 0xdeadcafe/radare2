# Firmware recognition is not range validation

Bead `r2corpus-3ah.3`. Checked Radare2 6.2.7 (`2796651a59`) on the
[approved OpenWrt 24.10.5 BPI-R3 release FIT](wrapped-fit-release-check.md)
using offline Bubblewrap, read-only input mounts and private scratch. No target
ran. `dumpimage -T flat_dt -p 7` independently extracts an exact match to the
FIT byte range `[5709824,11661312)`, SHA-256
`56ac69e2401bd1e024d0a765fa80d4dd8f2feac4f162486ead4fcada6dae8287`.

| Check | Result |
| --- | --- |
| Built-in `pm` on standalone rootfs at 0 and FIT at 5,709,824 | Identifies SquashFS 4.0 LE; reports **wrong** size (1,516,389,631), block size (0), and timestamp. |
| Corpus-only `pm magic/firmware.magic` on the same rootfs sites | `data`; no duplicate canonical SquashFS signature added. |
| Host `file`, raw LE words and corpus `pfj.squashfs_super` | `bytes_used` **5,951,388** at superblock +40; block size **262,144** at +12. The built-in rule reads those details at +63 and +51 and the date at +39 instead of +8. |
| Shift FIT seek by +1 | Built-in `pm` no longer recognizes SquashFS at that seek. |
| Limit available rootfs to 5,951,387 bytes | Built-in `pm` still recognizes the prefix. Independent `96 <= bytes_used <= available_bytes` rejects the range. The released slice has 100 bytes beyond `bytes_used`; no meaning assigned to the tail. |
| Outer FIT and its plain `fdt-1` DTB | Both share the FDT header magic; `dumpimage` extracts the latter at index 1, length 31,935. Neither corpus magic output claims confirmed FIT identity. |

Use `b 512; pm @ <offset>` for a candidate, then load `format/firmware.pf`
and use `pfj.squashfs_super @ <offset> @e:cfg.bigendian=false` for SquashFS
v4 LE fields. Bound reads against the independently established containing
range and the actual file. This does not validate the complete filesystem or
establish authenticity. The incorrect built-in detail values are an r2
upstream issue; no installed database was changed.

## OpenWrt sysupgrade tar

The old byte-zero `sysupgrade-tar` and `SYSUPGRADE` signatures matched ordinary
ustar archives whose first member names started that way. Neither matched
an archive shaped like the [OpenWrt 24.10.5 producer](https://github.com/openwrt/openwrt/blob/v24.10.5/scripts/sysupgrade-tar.sh).
The filename of the producer's temporary archive is not part of the tar header.
Both rules were removed. At the true archive base, use a block of at least
512 bytes for `pm` to see `ustar` at +257; a GNU tar hit by itself is not
OpenWrt identity. List bounded members with an independent tar reader. Look
for a `sysupgrade-<board>/` layout, a regular `CONTROL` containing matching
`BOARD=`, and declared payload members under the same directory. Do not
assume metadata resides at byte zero, and do not extract paths in-place.

### Approved real release tar: OpenWrt 24.10.5 Acer Predator W6

The [published sysupgrade `.bin`](https://downloads.openwrt.org/releases/24.10.5/targets/mediatek/filogic/)
matched SHA-256 `cf365160b41813e2252f53812555ab3eded48ed0ebbc4c8ffb2d8b316df17bbb`.
Its [release recipe](https://github.com/openwrt/openwrt/blob/v24.10.5/target/linux/mediatek/image/filogic.mk)
uses `sysupgrade-tar | append-metadata`. Both r2 magic views reported generic
GNU tar, not a device ID. GNU tar block numbers, Python `tarfile` ranges,
libarchive extraction and raw disk reads agreed:

| Member under `sysupgrade-acer_predator-w6/` | File range, end exclusive | Independent identity |
| --- | --- | --- |
| `CONTROL` | `[1024,1047)` | `BOARD=acer_predator-w6` |
| `kernel` | `[2048,4164472)` | Inline FIT; FDT `totalsize` 4,162,424 |
| `root` | `[4165120,10686976)` | SquashFS v4 LE; `bytes_used` 6,520,980, block size 262,144 |

The FIT's 25,216-byte DTB is at FIT-relative byte **4,135,840**, or outer
file byte **4,137,888**. U-Boot `dumpimage`, raw bytes, libfdt and Radare2
agree on the extracted DTB; `fdtget` reads `acer,predator-w6` and
`mediatek,mt7986a`. `fdt_check_full` rejects one byte less than the DTB's
size. Python's tar reader rejects the root member cut one byte short;
independent filesystem bounds also reject `bytes_used - 1`. A one-byte
shifted rootfs seek is not recognized. On the real rootfs Radare2's built-in
magic again prints wrong detail values; the corpus superblock format agrees
with `file` and raw bytes at both the outer and standalone offsets. The
3,890 bytes after the last member include at least two zero tar end blocks;
this check does not interpret the remainder or verify signatures.

Reproduce from the corpus root with the staged files (script verifies the
release digest, reads only the selected members, and checks sizes before
interpreting ranges):

```sh
w=/tmp/r2corpus-bsd-tar.rDco3w
t=/tmp/r2corpus-lean-fit-8ug7zzpd
a=/tmp/r2corpus-nested-fautd2co
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$w" /inputs --ro-bind "$PWD" /corpus \
  --ro-bind "$t/dumpimage" /dumpimage --ro-bind "$a/fdtget" /fdtget \
  --ro-bind "$a/libfdt.so.1" /libfdt.so.1 --setenv LD_LIBRARY_PATH / \
  --chdir /tmp python3 /corpus/tool/check_openwrt_sysupgrade_tar.py
```

The following corpus baseline uses synthetic controls, not a downloaded release.

<!-- corpus-check: firmware-tar-recognition -->
```sh
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
mkdir "$w/sysupgrade-fixture"
printf 'BOARD=fixture\n' > "$w/sysupgrade-fixture/CONTROL"
printf 'fixture\n' > "$w/sysupgrade-fixture/kernel"
printf 'fixture\n' > "$w/sysupgrade-fixture/root"
tar --format=gnu --sort=name -C "$w" -cf "$w/layout.tar" sysupgrade-fixture
for member in sysupgrade-tar-not-firmware SYSUPGRADE-not-firmware; do
  : > "$w/$member"
  tar --format=ustar -C "$w" -cf "$w/$member.tar" "$member"
done
for archive in "$w"/*.tar; do
  default=$(r2 -NN -nq -e scr.color=0 -c 'b 512;pm @ 0' "$archive" 2>"$w/diagnostics")
  [[ "$default" == *'POSIX tar archive'* ]]
  custom=$(r2 -NN -nq -e scr.color=0 -c 'b 512;pm magic/firmware.magic @ 0' "$archive")
  [[ "$custom" != *'OpenWrt sysupgrade'* ]]
done
[[ $(tar -xOf "$w/layout.tar" sysupgrade-fixture/CONTROL) == 'BOARD=fixture' ]]
```
