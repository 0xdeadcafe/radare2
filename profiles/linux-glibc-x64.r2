# Linux x86-64 with glibc Analysis Profile
# For standard Debian/Ubuntu/RHEL x86-64 userland binaries.
# Also suitable for: server daemons, CTF binaries, security tools.
#
# Loads: glibc, OpenSSL, libcurl, FFmpeg, and other library signatures.
#        Full POSIX type definitions + OpenSSL + zlib + FFmpeg types.
#
# Usage: r2 -i profiles/linux-glibc-x64.r2 binary
#        Or from r2: . profiles/linux-glibc-x64.r2

# ── Architecture settings ────────────────────────────────────────────────────
e asm.arch=x86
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
# Default mincc=10 silently kills single-BB glibc wrappers (syscall stubs)
e zign.mincc=1
e zign.minsz=4

# ── Load glibc type definitions ──────────────────────────────────────────────
to \~/.local/share/radare2/types/libc/functions.h
to \~/.local/share/radare2/types/libc/socket-layout.h
to \~/.local/share/radare2/types/libc/socket.h
to \~/.local/share/radare2/types/libc/socket-glibc-lp64.h
to \~/.local/share/radare2/types/libc/fcntl.h
to \~/.local/share/radare2/types/libc/glibc-lp64-io.h
to \~/.local/share/radare2/types/libc/thread-handle-glibc-x64.h
to \~/.local/share/radare2/types/libc/threads.h
to \~/.local/share/radare2/types/libc/readiness.h
to \~/.local/share/radare2/types/libc/descriptor.h
to \~/.local/share/radare2/types/libc/resolver.h
to \~/.local/share/radare2/types/libc/errno.h
to \~/.local/share/radare2/types/libc/signal.h
to \~/.local/share/radare2/types/openssl/ssl.h
to \~/.local/share/radare2/types/openssl/crypto.h
to \~/.local/share/radare2/types/zlib/zlib.h
to \~/.local/share/radare2/types/ffmpeg/avformat.h
to \~/.local/share/radare2/types/ffmpeg/avutil.h
to \~/.local/share/radare2/types/ffmpeg/avcodec.h

# ── Load glibc / library signatures ─────────────────────────────────────────
# zo uses dir.zigns as base (set by install.sh / .radare2rc.local)
zo debian/amd64/libc6.zsig
zo debian/amd64/libgcc.zsig
zo debian/amd64/libstdc++.zsig
zo debian/amd64/libssl.zsig
zo debian/amd64/libcrypto-static.zsig
# amd64 zlib signatures are opt-in until build provenance is verified.
zo debian/amd64/libbz2.zsig
zo debian/amd64/liblzma.zsig
zo debian/amd64/libbrotli.zsig
zo debian/amd64/libmbedtls.zsig
zo debian/amd64/libcurl.zsig
zo debian/amd64/libevent.zsig
zo debian/amd64/libgnutls.zsig
zo debian/amd64/libprotobuf.zsig
zo debian/amd64/libsodium.zsig
zo debian/amd64/libsqlite3.zsig
zo debian/amd64/libxml2.zsig
zo debian/amd64/libzstd.zsig
zo debian/amd64/liblz4.zsig
zo debian/amd64/libsnappy.zsig
zo debian/amd64/libpcre2.zsig
zo debian/amd64/libavformat.zsig
zo debian/amd64/libavutil.zsig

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
