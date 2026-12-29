# zlib Type Definitions for radare2

Type definitions for the zlib compression library.

## Files

| File | Contents |
|------|----------|
| `zlib.h` | C declarations, constants, and function prototypes |
| [`format/zlib.pf`](../../format/zlib.pf) | Verified Linux x86-64 LP64 and i386 ILP32 memory layouts |

## Usage

```r2
# Load zlib types
to \~/.local/share/radare2/types/zlib/zlib.h

# Look up flush values
te zlib_flush

# Look up return codes
te zlib_error

# Show a little-endian z_stream in memory (select the verified ABI)
. \~/.local/share/radare2/format/zlib.pf
pf.z_stream_lp64 @ 0x1000
pf.z_stream_ilp32 @ 0x1000

# Show function signature
tfc deflate
tfc inflate
```

## Quick Reference

### Return codes
```
Z_OK = 0           - Success
Z_STREAM_END = 1   - End of stream
Z_NEED_DICT = 2    - Dictionary needed
Z_ERRNO = -1       - File error (check errno)
Z_STREAM_ERROR = -2 - Invalid stream state
Z_DATA_ERROR = -3  - Data corrupted
Z_MEM_ERROR = -4   - Out of memory
Z_BUF_ERROR = -5   - Buffer too small
Z_VERSION_ERROR = -6 - Version mismatch
```

### Compression levels
```
Z_NO_COMPRESSION = 0
Z_BEST_SPEED = 1
Z_BEST_COMPRESSION = 9
Z_DEFAULT_COMPRESSION = -1
```

### Flush values
```
Z_NO_FLUSH = 0
Z_PARTIAL_FLUSH = 1
Z_SYNC_FLUSH = 2
Z_FULL_FLUSH = 3
Z_FINISH = 4
```

## z_stream Structure

On radare2 6.2.7, `tp` and `tss` are not layout oracles for these declarations:
the generated format can omit ABI padding or treat a pointer as inline text.
Use `pf.z_stream_lp64` / `pf.gz_header_lp64` on x86-64 SysV or the `_ilp32`
versions on i386 SysV after confirming the target ABI. See the
[compiler-oracle layout check](../../docs/zlib-abi-smoke-test.md).

```c
struct z_stream {
    void *next_in;      /* input buffer pointer */
    uint32_t avail_in;  /* bytes available in input */
    unsigned long total_in;  /* total bytes read */
    void *next_out;     /* output buffer pointer */
    uint32_t avail_out; /* space in output buffer */
    unsigned long total_out; /* total bytes written */
    char *msg;          /* error message or NULL */
    void *state;        /* internal state */
    ...
};
```

## Native zlib-ng is a separate ABI

For verified native `zng_*` imports, see the [zlib-ng ABI check](../../docs/zlib-ng-abi-check.md).
Do not use the classic stream display for `zng_stream_s`. A `libz.so.1`
SONAME alone does not distinguish classic zlib from a compatibility build.

## Combining with zsigs

The amd64 zlib pack is not preloaded by generic profiles. Its exact build
provenance is unverified; for opt-in candidate evaluation, see the
[benchmark](../../docs/zlib-pack-provenance.md). The type header is independent
of signature matching.

```r2
# Load type information
to \~/.local/share/radare2/types/zlib/zlib.h

# Print only at a verified memory address for this ABI
. \~/.local/share/radare2/format/zlib.pf
pf.z_stream_lp64 @ 0x1000
```
