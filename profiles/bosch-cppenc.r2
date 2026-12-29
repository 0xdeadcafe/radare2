# Bosch CPP-ENC VIP X Platform Analysis Profile
# Target:  Bosch VIP X series — CPP-ENC (encrypted/obfuscated) firmware modules
# CPU:     ARM Cortex-M (Thumb-2 LE), base 0x80000000
# OS:      Proprietary bare-metal / embedded RTOS
# Format:  Proprietary module container:
#            - Main image magic: 0x80020000
#            - DLL magic: 0xC200
#            - r2/rabin2 cannot auto-detect — must open as raw with -b 16
#
# Confirmed from finding: a082bf81 (Bosch VIP X, CPP-ENC platform)
# Status: POC_FOUND
#
# Usage:
#   r2 -NN -n -i profiles/bosch-cppenc.r2 payload.bin
#   For a verified raw load address, add -m <address> when opening the payload.

# =============================================================================
# Architecture — ARM Thumb-2
# =============================================================================
e asm.arch=arm
e asm.bits=16
e cfg.bigendian=false

# =============================================================================
# Analysis settings
# =============================================================================
e anal.hasnext=true
e anal.jmptbl=true
e anal.jmp.indir=true
e anal.strings=true
e anal.datarefs=true
e bin.demangle=true

# Zignature matching thresholds (lower defaults so manual zo+z/ works)
e zign.graph=true
e zign.refs=true
e zign.mincc=1
e zign.minsz=4

# =============================================================================
# Type definitions
# =============================================================================
to \~/.local/share/radare2/types/libc/functions.h
to \~/.local/share/radare2/types/libc/socket-layout.h
to \~/.local/share/radare2/types/libc/socket.h
to \~/.local/share/radare2/types/libc/fcntl-arm32.h
to \~/.local/share/radare2/types/libc/errno.h

# =============================================================================
# Memory map notes
#
# Historical flat binary load address: 0x80000000. Verify it for the exact
# artifact before passing it to r2 -m. The profile does not change the mapping.
#
# Module identification:
#   Main image: first 4 bytes = 0x80020000 (little-endian)
#   DLL module: first 2 bytes = 0xC200
#
# The proprietary module format wraps a Thumb-2 ELF or flat binary.
# After stripping the container header, analysis proceeds as ARM Thumb-2.
# =============================================================================

# =============================================================================
# Crypto/protocol scan
# =============================================================================
# Optional: /m $(%HOME)/.local/share/radare2/magic/crypto_tables.magic
# Optional: /m $(%HOME)/.local/share/radare2/magic/proto_fingerprint.magic

# =============================================================================
# Display
# =============================================================================
e asm.describe=true
e asm.comments=true
e asm.cmt.col=55

?e [bosch-cppenc] ARM Thumb-2 LE raw binary profile loaded.
?e [bosch-cppenc] Load address unchanged; verify raw payload mapping independently.
