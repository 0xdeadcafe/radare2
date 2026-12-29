# Android Native (armeabi-v7a) Analysis Profile
# Loads NDK libc signatures for stripped native binaries
#
# Usage: r2 -i profiles/android-arm32.r2 libnative.so
#        Or from r2: . profiles/android-arm32.r2

# Architecture settings
e asm.arch=arm
e asm.bits=32
e cfg.bigendian=false

# Analysis settings
e anal.hasnext=true
e anal.jmptbl=true
e anal.strings=true
e bin.demangle=true

# Zignature settings
e zign.graph=true
e zign.refs=true
# Lower matching thresholds — default mincc=10 kills simple functions (1-3 BBs)
e zign.mincc=1
e zign.minsz=4

# Load Android type definitions
to \~/.local/share/radare2/types/android/jni.h
to \~/.local/share/radare2/types/android/functions.h
to \~/.local/share/radare2/types/android/log.h
to \~/.local/share/radare2/types/android/asset.h
to \~/.local/share/radare2/types/libc/functions.h
to \~/.local/share/radare2/types/libc/socket-layout.h
to \~/.local/share/radare2/types/libc/socket.h

# Load NDK signatures (libc, libm, libc++)
# zo uses dir.zigns as base; ~ is expanded by r2
zo android/armeabi-v7a/ndk-r27c.zsig

# Visual settings
e asm.describe=true
e asm.comments=true
e asm.cmt.col=60

# After loading, run analysis:
#   aa      - Full analysis (aaa only for stripped <5 MB binaries)
#   z/      - Apply signatures to functions
