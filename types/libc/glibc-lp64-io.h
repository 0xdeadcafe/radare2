/* Linux glibc LP64 only; do not load for ILP32, musl, or kernel syscalls. */
off_t lseek(int fd, off_t offset, int whence);
ssize_t pread(int fd, void *buf, size_t count, off_t offset);
ssize_t pwrite(int fd, const void *buf, size_t count, off_t offset);
void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset);
int ioctl(int fd, unsigned long request, ...);
