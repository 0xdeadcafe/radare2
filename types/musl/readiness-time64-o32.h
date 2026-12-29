/* MIPS o32 musl C-header redirect; does not describe the legacy timespec. */
int __ppoll_time64(struct pollfd *fds, nfds_t nfds, const struct timespec *timeout, const sigset_t *sigmask);
