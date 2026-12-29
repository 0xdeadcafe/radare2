# FreeBSD x86-64 Analysis Profile
# For FreeBSD-based binaries: JunOS daemons, pfSense, OPNsense, TrueNAS.
# Verify the target OS and ABI before loading; see profiles/README.md.
#
# Usage: r2 -i profiles/freebsd-x64.r2 binary
#        Or from r2: . profiles/freebsd-x64.r2
#
# Require AMD64 ELF with independent FreeBSD userland evidence.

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
e zign.mincc=1
e zign.minsz=4

# ── Load type definitions ────────────────────────────────────────────────────
# freebsd.h adds BSD-specific extensions (kqueue, Capsicum, jail, BSD stat).
to \~/.local/share/radare2/types/freebsd/freebsd.h
to \~/.local/share/radare2/types/openssl/ssl.h
to \~/.local/share/radare2/types/openssl/crypto.h
to \~/.local/share/radare2/types/zlib/zlib.h

# No foreign Debian packs loaded by default.

# ── Visual settings ──────────────────────────────────────────────────────────
e asm.describe=true
e asm.comments=true
e asm.cmt.col=60
e asm.var=true

# ── Post-load notes ──────────────────────────────────────────────────────────
# Juniper JunOS specifics:
#   - Use profiles/juniper-srx.r2 for JunOS MIPS64 SRX binaries
#   - Use profiles/juniper-ppc32.r2 for JunOS PPC32 family_f5e1d8fb
#   - Use profiles/freebsd-x64.r2 for general FreeBSD x64 userland
#
# After this profile loads:
#   aa         - full analysis
#   axt sym.imp.kqueue   - find all kqueue-based event loops
#   axt sym.imp.cap_enter - find Capsicum sandbox entry points
