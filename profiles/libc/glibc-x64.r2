# libc/glibc-x64.r2 — GNU libc (glibc) x86-64
#
# Targets:
#   Debian/Ubuntu x86-64 userland binaries
#   Any x86-64 binary with intrp: /lib64/ld-linux-x86-64.so.2
#
# Source: zigns/debian/amd64/*.zsig

# Zignature matching thresholds (default mincc=10 kills syscall wrappers)
e zign.mincc=1
e zign.minsz=4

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
