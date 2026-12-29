# Linux aarch64 with glibc Analysis Profile
# For standard Debian/Ubuntu ARM64 userland binaries (Raspberry Pi OS 64-bit,
# HPE iLO 7, server ARM64, AWS Graviton workloads, etc.)
#
# Loads: glibc libc6 + libssl + libcurl + ffmpeg + zlib zsigs (13 libraries)
#        Full POSIX type definitions + OpenSSL + zlib + FFmpeg types
#
# Usage: r2 -i profiles/linux-glibc-arm64.r2 binary
#        Or from r2: . profiles/linux-glibc-arm64.r2
#
# NOT for musl ARM64 (Alpine) — use linux-musl-arm64.r2
# NOT for Android ARM64 (Bionic) — use android-arm64.r2

# ── Architecture settings ────────────────────────────────────────────────────
e asm.arch=arm
e asm.bits=64
e cfg.bigendian=false

# ── Analysis settings ────────────────────────────────────────────────────────
e anal.hasnext=true
e anal.jmptbl=true
e anal.strings=true
e bin.demangle=true
e anal.trycatch=true

# ── Zignature quality flags ──────────────────────────────────────────────────
e zign.graph=true
e zign.refs=true
e zign.mincc=1
e zign.minsz=4

# ── Load glibc type definitions ──────────────────────────────────────────────
to \~/.local/share/radare2/types/libc/functions.h
to \~/.local/share/radare2/types/libc/socket-layout.h
to \~/.local/share/radare2/types/libc/socket.h
to \~/.local/share/radare2/types/libc/fcntl.h
to \~/.local/share/radare2/types/libc/errno.h
to \~/.local/share/radare2/types/libc/signal.h
to \~/.local/share/radare2/types/openssl/ssl.h
to \~/.local/share/radare2/types/openssl/crypto.h
to \~/.local/share/radare2/types/zlib/zlib.h
to \~/.local/share/radare2/types/ffmpeg/avformat.h
to \~/.local/share/radare2/types/ffmpeg/avutil.h
to \~/.local/share/radare2/types/ffmpeg/avcodec.h

# ── Load glibc / library signatures ─────────────────────────────────────────
zo debian/arm64/libc6.zsig
zo debian/arm64/libgcc.zsig
zo debian/arm64/libstdc++.zsig
zo debian/arm64/libssl.zsig
zo debian/arm64/libcrypto-static.sdb
zo debian/arm64/zlib.zsig
zo debian/arm64/libbz2.zsig
zo debian/arm64/liblzma.zsig
zo debian/arm64/libbrotli.zsig
zo debian/arm64/libmbedtls.zsig
zo debian/arm64/libcurl.zsig
zo debian/arm64/libevent.zsig
zo debian/arm64/libgnutls.zsig
zo debian/arm64/libprotobuf.sdb
zo debian/arm64/libsodium.zsig
zo debian/arm64/libsqlite3.zsig
zo debian/arm64/libxml2.zsig
zo debian/arm64/libzstd.zsig
zo debian/arm64/liblz4.zsig
zo debian/arm64/libsnappy.zsig
zo debian/arm64/libpcre2.zsig
zo debian/arm64/libavformat.zsig
zo debian/arm64/libavutil.zsig

# ── Visual settings ──────────────────────────────────────────────────────────
e asm.describe=true
e asm.comments=true
e asm.cmt.col=60
e asm.var=true

# ── Post-load notes ──────────────────────────────────────────────────────────
# After this profile loads:
#   aa         - full analysis
#   z/         - apply loaded zsigs
#   aaft       - propagate type info to matched functions
#   . ~/.local/share/radare2/scripts/elf-sinks.r2   - label dangerous sinks
