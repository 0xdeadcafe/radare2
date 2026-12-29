/* Native zlib-ng, not the zlib compatibility API. Load only for zng_* imports.
 * Verified against zlib-ng 2.3.3 on Linux x86-64. Use the LP64 print format
 * in format/zlib.pf rather than inferred struct offsets. */
#ifndef CORPUS_ZLIB_NG_TYPES_H
#define CORPUS_ZLIB_NG_TYPES_H

struct zng_stream_s {
    const uint8_t *next_in;
    uint32_t avail_in;
    size_t total_in;
    uint8_t *next_out;
    uint32_t avail_out;
    size_t total_out;
    const char *msg;
    struct internal_state *state;
    void *(*zalloc)(void *opaque, unsigned int items, unsigned int size);
    void (*zfree)(void *opaque, void *address);
    void *opaque;
    int data_type;
    uint32_t adler;
    unsigned long reserved;
};

int32_t zng_deflateInit2(struct zng_stream_s *strm, int32_t level, int32_t method,
                       int32_t windowBits, int32_t memLevel, int32_t strategy);
int32_t zng_deflateEnd(struct zng_stream_s *strm);
int32_t zng_inflateEnd(struct zng_stream_s *strm);

#endif
