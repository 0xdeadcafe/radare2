# Shipped amd64 zlib pack: source provenance candidates

Bead `r2corpus-lxy.2`. The shipped `debian/amd64/zlib.zsig` has 125 records
and SHA-256 `424edf3d9929b1bcbd3bcaa66c27246d4c232223d0de171ade3ba3169fc8175c`.
The generator's Jammy configuration is not a manifest for this existing pack.
We tested both public Jammy amd64 package versions listed as published by
[Launchpad](https://launchpad.net/ubuntu/jammy/amd64/zlib1g-dev), plus Debian
12 and Ubuntu 24.04 controls. Packages were downloaded, not installed. Only
`libz.a` was extracted, compiled into benign test ELFs, and inspected statically.

| `zlib1g-dev` version (amd64, epoch 1) | SHA-256 of extracted `libz.a` | Shared normalized names | Identical byte/mask pairs | Matches under shipped mask |
| --- | --- | ---: | ---: | ---: |
| Ubuntu Jammy `1.2.11.dfsg-2ubuntu9` | `31f4f2669e8edf89ce5905eb0726e701cc0890ef9d55ec8156a51a58f5b1c1b7` | 114 | 2 | 16 |
| Ubuntu Jammy `1.2.11.dfsg-2ubuntu9.2` | `478ed7d354847b3df2004a638966e6288adf25dae2a38504f5a16ac82dc2a35c` | 114 | 2 | 16 |
| Debian `1.2.13.dfsg-1` | `b5a4f0439559010349877f4100e6f704185840d0cc02cd3adaf49e4d4bf51b29` | 121 | 0 | 0 |
| Ubuntu Noble `1.3.dfsg-3.1ubuntu2` | `436f7e661f703c8959b1e7a77b0450fd9b89ccafce9736804665c27f1bfb27b2` | 119 | 1 | 22 |

Archive sources: [Ubuntu package pool mirror](https://mirrors.edge.kernel.org/ubuntu/pool/main/z/zlib/)
and [Debian package pool](https://deb.debian.org/debian/pool/main/z/zlib/).
Each archive member was analyzed with Radare2 6.2.7 (`aa; zg`), exported to a
temporary CDB, and reloaded. Signature names were normalized only by removing
a leading `sym.`. Identical pairs compare stored bytes and mask; masked
matches check the regenerated prefix under the shipped mask. These are
comparisons to current generator output, not proof about the build history;
analysis version and function boundaries can affect both results.

For a second check, each archive was linked into a separate non-PIE ELF with
GNU GCC/ld (`-rdynamic`, `--whole-archive`), then stripped. The dynamic symbol
table serves only as the image-VA oracle; `zb` ranks byte candidates with
non-byte metrics off and applies no names or types. To repeat for an approved
local archive, from the corpus root:

```sh
archive=/path/to/libz.a
work=$(mktemp -d "$PWD/.zlib-link.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
printf 'int main(void) { return 0; }\n' | gcc -x c -c - -o "$work/driver.o"
gcc -rdynamic -no-pie "$work/driver.o" -Wl,--whole-archive "$archive" \
    -Wl,--no-whole-archive -o "$work/linked.elf"
strip --strip-all "$work/linked.elf"
python3 tool/check_zlib_precision.py "$work/linked.elf"
```

All four linked ELFs yielded **0 correct, 0 wrong unique, 0 ambiguous and 5
misses** with the shipped pack at the existing exact-score threshold; each
same-artifact calibration gave **5 correct**. The separate unrelated C
control returned no exact candidate at either site. Observed linked ELF
SHA-256 values in table order:

```text
3d4b574c1957c693ae0b353da4098da20eb4c80149c1eb375d696363459add97
87971bd0702be6bb9a7859708c7caca676e8831b73bf2d38a75b7272192af204
983adbdb20ea8c65e8e2152ac00f9d137ed31df25760237978b348f64dcc6bca
4ad118d685df97300ff9ab7fd382b7da75b932b68382ea30c37f11599e4e3529
```

None of these results establishes the shipped pack's exact source. It is
kept for explicit candidate evaluation but is no longer preloaded by the
Linux/glibc, macOS, or FreeBSD x86-64 profiles. This does not change the zlib
type header or its ABI tests. Do not promote the higher-overlap Noble
candidate to exact provenance, lower the threshold, infer prototypes, or
overwrite the shipped pack. The legacy pack's positive benchmark would require the original build artifact
and generation manifest, or independently reproduced signature evidence.
`r2corpus-lxy.2` instead delivered a [separate Jammy pilot](zlib-candidate-check.md)
with verified provenance for five functions. This closes the scoped work
without asserting provenance or precision for the legacy pack.
