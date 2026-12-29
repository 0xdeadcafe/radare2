# Scoped evidence for three profiles

Bead `r2corpus-lxy.8`. Tests used Radare2 6.2.7 (`2796651a59`) without startup
scripts or external plugins. Each row covers the settings, one type/format
claim, and a negative control; it does not certify all assets loaded by the
profile. No firmware or fixture was executed and no recovered label was
applied. Run `sha256sum -c docs/evidence/profile-scope.sha256` from the corpus
root before reusing this evidence. A changed input or fixture recipe means
rerun the scoped check, not refresh the hash from a file that was not reviewed.

| Profile | Exact fixture/asset and observed scope | Incompatible control and remaining gap |
| --- | --- | --- |
| `profiles/linux-glibc-x64.r2` | Installed `/usr/lib/libarchive.so.13.8.11` (`b8656faeadaa4622fcb6d1e58bd84ac83589db12ecae59e27e57abe895750b14`). GNU `readelf` confirmed ELF64 x86-64 LE and `libz.so.1`/`deflateInit2_`; full profile preserved x86/64/LE, `iij` saw the imports, and `types/zlib/zlib.h` gave eight args for `deflateInit2_` and `const char *` for `zlibVersion`. See the [native/classic ABI oracle](zlib-ng-abi-check.md). | Installed Git imports native `zng_*` and needs `libz-ng.so.2`; the native compiler oracle expects six init arguments and rejects the classic stream layout. This does not validate other glibc library prototypes or any signature matches. |
| `profiles/windows-x64.r2` | [PE fixture recipe](mips-pe-profile-check.md) (Clang 23.1.5 and GNU ld 2.47). Full profile preserved x86/64/LE. PE RVA `0x1000` maps to file offset `0x400`; LLVM and raw entry bytes agreed. `types/windows/functions.h` supplied the documented `GetTickCount` and `GetTickCount64` return types. | Same-layout fixture variant has a different SHA-256; matching RVA alone does not establish exact provenance. Import names and prototype return types do not certify the rest of the Windows SDK or signature precision. |
| `profiles/openwrt-mips_24kc.r2` | [MIPS32 BE relocatable ELF fixture recipe](mips-pe-profile-check.md) (Clang/LLVM 23.1.5). Full profile preserved MIPS/32/BE, executable `.text` range and asymmetric instruction decoding agreed with LLVM. The selected `types/lua/lua.h` declaration `lua_gettop` loads as one pointer argument and returns `int`; the Lua public header uses an opaque `lua_State *`. | Applying `profiles/openwrt-mipsel_24kc.r2` to the same fixture makes the first instruction decode incorrectly and does not load the BE profile's Lua declaration. This is not proof of any live MIPS memory map or musl signature match. |

To replay the real-ELF profile checks on the exact recorded libarchive build:

```sh
r2 -NN -q -e scr.color=0 -e "dir.zigns=$PWD/zigns" \
  -c '. profiles/linux-glibc-x64.r2; e asm.arch; e asm.bits; e cfg.bigendian; tk func.deflateInit2_.args; tk func.zlibVersion.ret; iij' \
  /usr/lib/libarchive.so.13.8.11
```

Revalidate the profile ID, target build, headers, and relevant settings if
anything in this evidence changes. The returned function types come from the
corpus declarations, not from decompiler inference. No broad semantic claim
was added to any of these rows in `coverage.json`.
