# macOS ARM64 (Apple Silicon) Analysis Profile
# For Mach-O binaries on Apple Silicon (M1/M2/M3/M4) — macOS 12.x+ (Monterey+).
# Verify the target OS and ABI before loading; see profiles/README.md.
#
# Usage: r2 -i profiles/macos-arm64.r2 binary
#        Or from r2: . profiles/macos-arm64.r2
#
# Require a thin AArch64 Mach-O slice with macOS platform metadata.
# Apple uses the AArch64 ABI with Apple-specific PAC (Pointer Authentication).

# ── Architecture settings ────────────────────────────────────────────────────
e asm.arch=arm
e asm.bits=64
e cfg.bigendian=false

# ── Mach-O / Apple AArch64 specific ─────────────────────────────────────────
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
zo macos/arm64/libm.zsig
zo macos/arm64/libSystem.zsig

# ── Visual settings ──────────────────────────────────────────────────────────
e asm.describe=true
e asm.comments=true
e asm.cmt.col=60
e asm.var=true

# ── Post-load notes ──────────────────────────────────────────────────────────
# Apple Silicon AArch64 specifics:
#   - PAC (Pointer Authentication) instructions: PACIA, PACIB, AUTIA, AUTIB
#     r2 6.x decodes these correctly with asm.arch=arm + bits=64
#   - BTI (Branch Target Identification): look for HINT #34/#36 (BTI c/j/jc)
#   - Rosetta 2 translation layer may be present in some binaries
#   - For universal binaries, verify the selected slice before loading.
#
#   iS              - list Mach-O segments
#   iz              - strings (ObjC selectors, Swift method names)
#   axt sym.imp.objc_msgSend   - ObjC dispatch
#   /c _dispatch_async - GCD (Grand Central Dispatch) async blocks
#   /c xpc_connection_create   - XPC inter-process communication
