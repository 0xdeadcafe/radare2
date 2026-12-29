# FreeBSD and macOS profile preflight controls

Bead `r2corpus-3ah.2`. The [manual preflight](../profiles/README.md#freebsd-and-macos-identify-before-loading)
uses independent object-format tools before sourcing an r2 script. A profile
can set CPU and bit width regardless of the target. It is not an OS oracle.

| Control | Independent result | Radare2 6.2.7 | Decision |
| --- | --- | --- | --- |
| Installed Linux AMD64 `rg` ([pin](corpus-validation-next.md)) | `readelf -lW`: `/lib64/ld-linux-x86-64.so.2` | Linux ELF x86-64 | Reject FreeBSD and macOS profiles |
| Clang FreeBSD-branded AMD64 ELF object | `readelf -hlW`: FreeBSD OSABI, `ET_REL`, no program headers | `os=freebsd` | Branding does not make this a verified FreeBSD userland executable |
| Clang macOS AArch64 object | LLVM: Mach-O `OBJECT`, `LC_BUILD_VERSION`, platform `macos` | `os=macos` | macOS object metadata positive only; not a linked release binary |
| Clang iOS AArch64 object | LLVM: same format and CPU, platform `ios` | `os=ios` | Reject macOS profile |

The FreeBSD and macOS profiles no longer load foreign Debian packs by
default, and there is no remaining cross-OS recognition-rate claim to
benchmark. The macOS profiles retain native-candidate packs; a reload says
nothing about a match. The local controls did not execute any target or
apply any labels.

To reproduce the synthetic controls from the corpus root:

```sh
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
for target in x86_64-unknown-freebsd14.4 arm64-apple-macos13 arm64-apple-ios16; do
  printf 'int corpus_fixture;\n' | clang --target="$target" -x c -c - -o "$w/$target.o"
  r2 -NN -q -c iIj "$w/$target.o" | jq '{bintype,arch,bits,os}'
done
readelf -hlW "$w/x86_64-unknown-freebsd14.4.o"
llvm-objdump --macho --private-headers "$w/arm64-apple-macos13.o"
llvm-objdump --macho --private-headers "$w/arm64-apple-ios16.o"
```

## Approved real release positives

| Release | Publisher archive pin | Selected member |
| --- | --- | --- |
| [FreeBSD 14.4-RELEASE AMD64 `base.txz`](https://download.freebsd.org/releases/amd64/amd64/14.4-RELEASE/) | `769f60a6eea2938ad6b7943cfbcc17dfaf7d1f7ba59a32b869a00349302df853` from the release `MANIFEST` | Extract only `bin/ls`; compare ELF identity, interpreter, notes and preflight outcome. |
| [ripgrep 15.1.0 x86_64-apple-darwin](https://github.com/BurntSushi/ripgrep/releases/tag/15.1.0) | `64811cb24e77cac3057d6c40b63ac9becf9082eedd54ca411b475b755d334882` from the publisher release asset | Extract only `rg`; compare Mach-O platform and selected CPU, then the profile settings. |

Both archive digests matched, and both binaries were independently identified
before their profiles loaded. No executable was run and no labels were applied.

| Member SHA-256 | Independent identity | Radare2 metadata and profile result |
| --- | --- | --- |
| FreeBSD `ls`: `c0a8e36142f6767a90dee0ddc98d2a0fee704ff1dbc647e98bae8b351b9f4fa5` | GNU `readelf`: LE AMD64 ELF64 PIE, FreeBSD notes, `/libexec/ld-elf.so.1` interpreter | `elf`, `freebsd`, `x86`/64/LE; matching settings after `freebsd-x64.r2`, **0** signature records |
| macOS `rg`: `3bafa7e6ee51ba3ac4ed065883484a309be09b26ea6dad561ae4049bfe049c50` | LLVM: `MH_MAGIC_64`, x86-64 `EXECUTE`, `LC_VERSION_MIN_MACOSX` 10.12, SDK 15.5 | `mach0`, `macos`, `x86`/64/LE; matching settings after `macos-x64.r2`, **1,329** Apple-candidate records |

The pinned Linux `rg` was rejected at preflight and the FreeBSD-branded
relocatable control stayed unverified; neither received a profile in this
comparison. This preflight's arm64 platform distinction was synthetic.
The separate [release coordinate check](macho-coordinate-validation.md)
now covers real ARM64 Mach-O metadata, not profile or signature precision.

Reproduce from the corpus root after verifying the archive hashes above:

```sh
w=/tmp/r2corpus-bsd-tar.rDco3w
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$w" /inputs --ro-bind "$PWD" /home/corpus/.local/share/radare2 \
  --setenv HOME /home/corpus --setenv XDG_DATA_HOME /home/corpus/.local/share \
  --chdir /tmp bash -euo pipefail -c '
    xz -dc --memlimit-decompress=128MiB /inputs/base.txz | head -c 1258291200 |
      bsdtar -xOf - ./bin/ls | head -c 2097152 > freebsd-ls
    bsdtar -xOf /inputs/rg.tar.gz ripgrep-15.1.0-x86_64-apple-darwin/rg |
      head -c 8388608 > darwin-rg
    sha256sum freebsd-ls darwin-rg
    readelf -hlW -nW freebsd-ls
    llvm-objdump --macho --private-headers darwin-rg
  '
```

Compare the extracted hashes and preflight evidence before profile loading.
In the same sandbox, `r2 -NN -q -e "dir.zigns=$root/zigns" -c
"iIj;. $root/profiles/$profile.r2;e asm.arch;e asm.bits;e cfg.bigendian;zk~?"
"$file"` reports the scoped settings for each accepted artifact; `root` is
`$HOME/.local/share/radare2`. Do not source the profile for an unknown or
rejected input.
