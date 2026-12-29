# Linux libc Type Definitions for radare2

Type definitions for Linux C library functions and structures.

## Files

| File | Contents |
|------|----------|
| `errno.h` | Linux errno values (EPERM, ENOENT, etc.) |
| `signal.h` | Signal numbers (SIGKILL, SIGSEGV, etc.) |
| `socket.h` | Socket types, address families, sockaddr structs |
| `fcntl.h` | Shared Linux file constants, not libc layouts or complete flag sets |
| `functions.h` | Common libc function signatures |

## Usage

```r2
# Load all libc types
to types/libc/errno.h
to types/libc/signal.h
to types/libc/socket-layout.h
to types/libc/fcntl.h
to types/libc/functions.h

# Look up errno value
te linux_errno 13           # EACCES

# Look up signal
te linux_signal 11          # SIGSEGV

# Show socket types
te linux_af                 # Address families
te linux_sock_type          # SOCK_STREAM, etc.

# Show open flags
te linux_open_flags

# Show function signature
tfc malloc
tfc socket

# Select a verified byte layout after confirming the libc and ABI
. format/linux-file.pf
pfj.stat_glibc_x64 @ 0x2000 @e:cfg.bigendian=false
```

## Quick Reference

### Common errno values
```
EPERM = 1      - Operation not permitted
ENOENT = 2     - No such file or directory
ESRCH = 3      - No such process
EINTR = 4      - Interrupted system call
EIO = 5        - I/O error
EBADF = 9      - Bad file descriptor
ENOMEM = 12    - Out of memory
EACCES = 13    - Permission denied
EFAULT = 14    - Bad address
EEXIST = 17    - File exists
EINVAL = 22    - Invalid argument
EPIPE = 32     - Broken pipe
```

### Common signals
```
SIGINT = 2     - Interrupt (Ctrl+C)
SIGQUIT = 3    - Quit
SIGILL = 4     - Illegal instruction
SIGABRT = 6    - Abort
SIGKILL = 9    - Kill (cannot be caught)
SIGSEGV = 11   - Segmentation fault
SIGTERM = 15   - Termination
```

### Socket constants
```
AF_INET = 2    - IPv4
AF_INET6 = 10  - IPv6
AF_UNIX = 1    - Unix domain

SOCK_STREAM = 1 - TCP
SOCK_DGRAM = 2  - UDP
SOCK_RAW = 3    - Raw socket
```

### Open flags
```
O_RDONLY = 0
O_WRONLY = 1
O_RDWR = 2
O_TRUNC = 512
```

## Architecture Notes

`fcntl-arm32.h` remains a compatibility name for `fcntl.h`, not an ARM32
layout. The common flag set omits values that varied across the tested
headers. `stat` and `dirent` declarations leave pointed-to data opaque.
`descriptor.h` supplies scoped Linux event/signal/timer descriptor
prototypes after `readiness.h`; MIPS o32 additionally loads
`../musl/descriptor-time64-o32.h`. Generic `functions.h` does not promise
these interfaces on other providers. See the
[descriptor ABI evidence](../../docs/descriptor-relro-gpt-validation.md),
[file ABI evidence](../../docs/file-abi-validation.md) and
[socket ABI evidence](../../docs/socket-layout-validation.md) for usable
`pf` views and their precise scope.

## Combining with zsigs

Load types alongside function signatures:

```r2
# Load Debian amd64 signatures
zo zigns/debian/amd64/libc6.zsig

# Load type information
to types/libc/functions.h
to types/libc/errno.h

# Analyze
aaa
z/              # Match signatures
```
