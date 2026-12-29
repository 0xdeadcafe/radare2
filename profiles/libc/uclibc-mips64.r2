# libc/uclibc-mips64.r2 — uClibc MIPS64 Big-Endian, N64 ABI (Cavium Octeon+)
#
# Targets:
#   Juniper JunOS MIPS64 daemons (kmd, httpd-gk) — Cavium Octeon+ CN6xxx, N64 ABI
#   Legacy enterprise firmware on MIPS64 BE + N64 ABI
#
# Source: zigns/uclibc/mips64/uclibc-libc.zsig
# Coverage: ~2,800 function signatures (libc, libm, libpthread)
#
# NOT for N32 ABI — use uclibc-mips64-n32.r2
# NOT for MIPS32 BE uClibc — use uclibc-mips32.r2

# Zignature matching thresholds (default mincc=10 kills syscall wrappers)
e zign.mincc=1
e zign.minsz=4

zo uclibc/mips64/uclibc-libc.zsig
to \~/.local/share/radare2/types/libc/functions.h
to \~/.local/share/radare2/types/libc/socket-layout.h
to \~/.local/share/radare2/types/libc/fcntl.h
to \~/.local/share/radare2/types/libc/errno.h
to \~/.local/share/radare2/types/libc/signal.h
