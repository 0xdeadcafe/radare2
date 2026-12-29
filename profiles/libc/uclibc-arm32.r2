# libc/uclibc-arm32.r2 — uClibc-ng ARM32 (armv5-eabi soft-float)
#
# Targets:
#   Supermicro BMC ARM926EJ-S (ARMv5TE, uClibc-ng)
#   Embedded appliances using Buildroot + uClibc arm cross-toolchain
#   Any ARM32 binary with interpreter: /lib/ld-uClibc.so.0
#
# Source: zigns/uclibc/arm32/uclibc-libc.zsig (Bootlin armv5-eabi 2024.02)
# Coverage: 3269 signatures (76% named — libc, libm, libpthread, librt)

e zign.mincc=1
e zign.minsz=4

zo uclibc/arm32/uclibc-libc.zsig
to \~/.local/share/radare2/types/libc/functions.h
to \~/.local/share/radare2/types/libc/socket-layout.h
to \~/.local/share/radare2/types/libc/socket.h
to \~/.local/share/radare2/types/libc/fcntl-arm32.h
to \~/.local/share/radare2/types/libc/errno.h
to \~/.local/share/radare2/types/libc/signal.h
