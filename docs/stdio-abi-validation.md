# Shared libc stdio and conversion declaration check

Bead `r2corpus-ds8.1`. The shared `types/libc/functions.h` now models
`FILE` as opaque for the scoped declarations. `fread`/`fwrite` use `size_t`
for the return and both counts, and `fwrite` uses a const source pointer.
`fopen`/`fclose` take the SDK types, `asprintf` uses `char **` and the
ellipsis, `snprintf` keeps its `size_t` count, and `strtol`/`strtoul` use
`char **` for the end pointer and distinct signed/unsigned returns.

| Pinned live ELF / matching headers | `size_t` | Loaded declarations and GNU export VAs agreed |
| --- | ---: | ---: |
| Arch glibc x86-64 | 8 B | 8/8 |
| OpenWrt musl AArch64 LE | 8 B | 8/8 |
| OpenWrt musl MIPS32 BE o32 | 4 B | 8/8 |

Clang 23.1.5 compiled the actual corpus prototypes after including system
`<stdio.h>` and `<stdlib.h>` with `_GNU_SOURCE`. On each ABI the compiler
rejected the previous `int` `fread`, non-variadic/untyped `asprintf`, and
signed-return `strtoul` controls. Radare2 6.2.7 `tfj` matched the expected
parameter types, widths, return types, and ellipsis after full selected
profile loads. GNU `readelf -sWD` supplied the independent export VAs;
it did not supply C types. See [the measured export VAs](evidence/stdio-abi.json).

The shared `void *ap` declarations for `vprintf`, `vfprintf`, `vsprintf`,
`vsnprintf` and `vasprintf` were removed rather than publishing an unverified
cross-ABI `va_list` model. Any Radare2 built-ins for those names remain
unchanged by these profiles; this check does not certify them. `FILE`
internals, other stdio declarations, glibc ILP32, non-default feature modes,
fortified variants and calling-convention locations are outside scope.

Reproduce using the [live POSIX command and pinned inputs](live-posix-profile-check.md#reproduce-live-evidence)
with `--abi-headers`; it also runs the socket checks. No release binary ran.
