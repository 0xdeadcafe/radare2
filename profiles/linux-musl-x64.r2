# Linux x64 with musl libc Analysis Profile
# For Alpine Linux binaries and other musl-based systems
#
# Usage: r2 -i profiles/linux-musl-x64.r2 binary
#        Or from r2: . profiles/linux-musl-x64.r2

# Architecture settings
e asm.arch=x86
e asm.bits=64
e cfg.bigendian=false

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

# Load musl type definitions
to \~/.local/share/radare2/types/musl/functions.h
to \~/.local/share/radare2/types/musl/functions-zsig.h

# Load musl libc signatures (zo uses dir.zigns as base; ~ is expanded by r2)
zo musl/x86_64/musl-libc.zsig

# Visual settings
e asm.describe=true
e asm.comments=true
e asm.cmt.col=60

# After loading, run analysis:
#   aa      - Full analysis (aaa only for stripped <5 MB binaries)
#   z/      - Apply signatures to functions
