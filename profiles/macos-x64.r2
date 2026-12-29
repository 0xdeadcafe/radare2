# macOS x86-64 (Intel) Analysis Profile
# For Mach-O binaries on Intel macOS 10.15–13.x (Catalina through Ventura).
# Verify the target OS and ABI before loading; see profiles/README.md.
# Also useful for macOS Mach-O dylibs and frameworks.
#
# Usage: r2 -i profiles/macos-x64.r2 binary
#        Or from r2: . profiles/macos-x64.r2
#
# Require a thin x86-64 Mach-O slice with macOS platform metadata.

# ── Architecture settings ────────────────────────────────────────────────────
e asm.arch=x86
e asm.bits=64
e cfg.bigendian=false

# ── Mach-O specific settings ─────────────────────────────────────────────────
# bin.lang: helps with ObjC/Swift demangle
e bin.lang=objc
e bin.demangle=true
e anal.hasnext=true
e anal.jmptbl=true
e anal.strings=true
e anal.trycatch=true

# ── Zignature quality flags ──────────────────────────────────────────────────
e zign.graph=true
e zign.refs=true
e zign.mincc=1
e zign.minsz=4

# ── Signatures ───────────────────────────────────────────────────────────────
# Native macOS zsigs (compiled from Apple open source + SDK)
zo macos/x86_64/libSystem.zsig
zo macos/x86_64/libm.zsig

# ── Visual settings ──────────────────────────────────────────────────────────
e asm.describe=true
e asm.comments=true
e asm.cmt.col=60
e asm.var=true

# ── Post-load notes ──────────────────────────────────────────────────────────
# macOS-specific analysis tips:
#   ii~dylib_stub   - list Mach-O stubs (imported functions)
#   iS              - list Mach-O segments (__TEXT, __DATA, __OBJC, etc.)
#   iz              - strings (includes ObjC selector strings)
#   axt sym.imp.objc_msgSend   - find all ObjC message sends
#   /c dlopen       - find dynamic loading
#   /c NSURLSession - find URL networking calls
#
# For Swift binaries:
#   e bin.lang=swift
#   aa; afl~swift   - list Swift functions
