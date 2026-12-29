# libc/bionic-arm32.r2 — Android Bionic libc ARM32
#
# Targets:
#   Android native ARM32 binaries (armeabi-v7a ABI)
#   intrp: /system/bin/linker

# Zignature matching thresholds (default mincc=10 kills syscall wrappers)
e zign.mincc=1
e zign.minsz=4

zo android/armeabi-v7a/ndk-r27c.zsig
to \~/.local/share/radare2/types/android/jni.h
to \~/.local/share/radare2/types/android/functions.h
to \~/.local/share/radare2/types/android/log.h
to \~/.local/share/radare2/types/android/asset.h
to \~/.local/share/radare2/types/libc/functions.h
to \~/.local/share/radare2/types/libc/socket-layout.h
to \~/.local/share/radare2/types/libc/socket.h
