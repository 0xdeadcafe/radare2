# Android recovery userspace: provider, ABI, and API

Bead `r2corpus-3ah.5`. Reused the approved [LineageOS Bluejay vendor_boot v4](nested-firmware-release-check.md)
and only its already bounded first ramdisk fragment. No binary was run or
APK inspected. Checks used Radare2 6.2.7 (`2796651a59`) with relocations not
applied. This is separate from native Android **boot-image** loader behavior.

| Release member | SHA-256 | Independent identification |
| --- | --- | --- |
| `system/lib64/libc.so` | `e2af256494297b0124368f4583a199fbd135eeea7968f3f58801868bc45ac314` | AArch64 LE Android ELF64, Android note 37, bionic `LIBC*` symbol versions, GNU build ID `657ba7f8d92b2de2c2ab6e09f331b2e0` |
| `system/bin/toybox` | `9cb6990494f6587e81e76678ed830b41dca922ac53013b3b3309ba7655bfcb5a` | AArch64 LE Android ELF64 with `PT_INTERP=/system/bin/linker64` and `DT_NEEDED=libc.so`, Android note 37 |

`prop.default` independently reports Android 17 / API 37 and `arm64-v8a`.
The Android ELF note is not an app manifest or the SDK package's provenance.
The pinned AArch64 OpenWrt SDK musl ELF has the same CPU/width/endianness,
but lacks the Android ident note and Radare2 reports a non-Android OS. It
was rejected before loading the Android profile. Do not select bionic by
`libc.so` or CPU alone. For an ELF without reliable producer or platform
markers, leave the provider unverified rather than sourcing the profile.

GNU dynamic symbols and Radare2 `isj` agreed on six bionic export VAs and
sizes. For the declaration and API oracles, see the pinned AOSP
[`string.h`](https://github.com/aosp-mirror/platform_bionic/blob/09a271af557444c9a6b3f3146d6d474156fd6cdb/libc/include/string.h#L200)
and [`libc.map.txt`](https://github.com/aosp-mirror/platform_bionic/blob/09a271af557444c9a6b3f3146d6d474156fd6cdb/libc/libc.map.txt).
The AOSP reference is not a claim that LineageOS used that exact source commit.

| Selected exports | Version in release | Public API floor on ARM64 |
| --- | --- | ---: |
| `strlcpy`, `strlcat` | `LIBC` | 21 (ARM64 baseline) |
| `getrandom`, `getentropy` | `LIBC_P` | 28 |
| `android_get_device_api_level` export | `LIBC_Q` | 29 |
| `memfd_create` | `LIBC_R` | 30 |

Fixed `strlcpy`/`strlcat`: return and count are `size_t`, and the source is
`const char *`. Both load with 8-byte counts on the real ARM64 libc. Clang
checks equivalent target header declarations at both 32/64 bits; the
[synthetic API floor control](profile-smoke-test.md) also rejects an API-29
call to a declaration marked introduced in API 30. An export on a newer
release does not prove availability at an older API. The profile loaded
9,063 candidate records; no matches or prototype inference from export
names were tested. The corpus generator takes NDK **static** libraries;
NDK library `.so` link stubs are a different artifact again, not the release
implementations, even when symbol and SONAME agree.

## Reproduce against the approved release

```sh
sdk=/tmp/r2corpus-musl-sysroots.OxwZqG/staged
w=/tmp/r2corpus-win-ndk.n3yig8
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$PWD" /home/corpus/.local/share/radare2 \
  --setenv HOME /home/corpus --setenv XDG_DATA_HOME /home/corpus/.local/share \
  --ro-bind /tmp/r2corpus-nested-fautd2co/vendor_boot.img /vendor_boot.img \
  --ro-bind "$sdk/arm/lib/libc.so" /musl.so \
  --ro-bind "$w/android-ndk-r27d-linux.zip" /ndk.zip --chdir /tmp \
  python3 /home/corpus/.local/share/radare2/tool/check_android_userspace.py /ndk.zip
```

## Packaged NDK comparison

Verified Google's [NDK r27d for Linux](https://dl.google.com/android/repository/android-ndk-r27d-linux.zip)
(version `27.3.13750724`, 663,956,036 bytes) against the [publisher SHA-1](https://github.com/android/ndk/wiki/Unsupported-Downloads#r27d)
`22105e410cf29afcf163760cc95522b9fb981121`. Recorded archive SHA-256
`601246087a682d1944e1e16dd85bc6e49560fe8b6d61255be2829178c8ed15d9`.
Only the sysroot headers and two ARM64 `libc.so` link stubs were extracted
for testing. The packaged compiler and all target binaries were left
unexecuted; installed Clang used the extracted headers in syntax-only mode.

| NDK stub API | Selected matching versioned exports | Packaged header check |
| --- | --- | --- |
| 29 | 5 of 6; no `memfd_create` | The `memfd_create` call was rejected; corpus `strlcpy` and `strlcat` declarations agree with NDK `string.h`. |
| 30 | 6 of 6, including `memfd_create@@LIBC_R` | The `memfd_create` call compiled; both string declarations again agree. |

GNU and LLVM agreed on both SDK stub symbol tables at the measured sites.
Every measured stub export was eight bytes; the corresponding recovery
implementation was 20–368 bytes. The NDK and release share a SONAME and
scoped symbol versions, but not executable implementations. Use the NDK
artifact to verify API availability, not to name recovery code. The
[JSON evidence](evidence/android-bluejay-ndk-r27d.json) includes both stub
digests, measured symbols, and compiler outcomes. This does not establish
the historical r27c pack's exact source or validate profiles outside the
measured ARM64 scope.
