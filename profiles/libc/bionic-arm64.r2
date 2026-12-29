# libc/bionic-arm64.r2 — Android Bionic libc AArch64
#
# Targets:
#   Android native ARM64 binaries (arm64-v8a ABI)
#   intrp: /system/bin/linker64
#
# Source: zigns/android/arm64-v8a/ndk-r27c.zsig

# Zignature matching thresholds (default mincc=10 kills syscall wrappers)
e zign.mincc=1
e zign.minsz=4

zo android/arm64-v8a/ndk-r27c.zsig
to \~/.local/share/radare2/types/android/jni.h
to \~/.local/share/radare2/types/android/functions.h
to \~/.local/share/radare2/types/android/log.h
to \~/.local/share/radare2/types/android/asset.h
to \~/.local/share/radare2/types/libc/functions.h
to \~/.local/share/radare2/types/libc/socket-layout.h
to \~/.local/share/radare2/types/libc/socket.h
