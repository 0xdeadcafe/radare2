# Linux aarch64 with musl libc Analysis Profile
# For Alpine Linux binaries and other musl-based systems
#
# Usage: r2 -i profiles/linux-musl-arm64.r2 binary
#        Or from r2: . profiles/linux-musl-arm64.r2

# Architecture settings
e asm.arch=arm
e asm.bits=64
e cfg.bigendian=false

# PLT→GOT resolution for AArch64 PIE
# iij .plt field is ground truth; aaef force-renames stubs; /ad bl finds callers.
# load_profile() in aether_r2profile.py calls aaef + resolve_aarch64_plt() automatically.
# Analysis settings
e anal.hasnext=true
e anal.jmptbl=true
e anal.strings=true
e bin.demangle=true

# Zignature settings
e zign.graph=true
e zign.refs=true
# Lower matching thresholds — default mincc=10 kills simple syscall wrappers (1 BB)
e zign.mincc=1
e zign.minsz=4

# Load public POSIX and musl-specific type definitions
to \~/.local/share/radare2/types/libc/functions.h
to \~/.local/share/radare2/types/musl/posix-io.h
to \~/.local/share/radare2/types/musl/thread-handle.h
to \~/.local/share/radare2/types/libc/threads.h
to \~/.local/share/radare2/types/libc/readiness.h
to \~/.local/share/radare2/types/libc/descriptor.h
to \~/.local/share/radare2/types/libc/resolver.h
to \~/.local/share/radare2/types/libc/socket-layout.h
to \~/.local/share/radare2/types/musl/socket-arm64.h
to \~/.local/share/radare2/types/musl/functions.h
to \~/.local/share/radare2/types/musl/functions-zsig.h
to \~/.local/share/radare2/types/mbedtls/mbedtls.h

# Load musl libc signatures (zo uses dir.zigns as base; ~ is expanded by r2)
# Architecture matches are only a starting point. On a reviewed OpenWrt build,
# this pack gave three exact-score names across six exported sites.
# See docs/openwrt-sectionless-elf-review.md before applying candidate labels.
zo musl/aarch64/musl-libc.zsig

# Visual settings
e asm.describe=true
e asm.comments=true
e asm.cmt.col=60

# After loading, run analysis:
#   aa      - Full analysis (aaa only for stripped <5 MB binaries)
#   z/      - Apply signatures to functions
