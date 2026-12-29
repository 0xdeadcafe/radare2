/* Linux musl: off_t is signed 64-bit even on MIPS o32. Unlike glibc,
 * ioctl takes int. Verified with OpenWrt MIPS32 BE and AArch64 headers. */
int64_t lseek(int fd, int64_t offset, int whence);
ssize_t pread(int fd, void *buf, size_t count, int64_t offset);
ssize_t pwrite(int fd, const void *buf, size_t count, int64_t offset);
ssize_t sendfile(int out_fd, int in_fd, int64_t *offset, size_t count);
ssize_t splice(int fd_in, int64_t *off_in, int fd_out, int64_t *off_out, size_t len, unsigned int flags);
void *mmap(void *addr, size_t length, int prot, int flags, int fd, int64_t offset);
int ioctl(int fd, int request, ...);
