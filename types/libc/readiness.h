/* Checked Linux glibc x86-64 and musl AArch64/MIPS o32 userland only. */
typedef unsigned long nfds_t;
typedef struct corpus_sigset sigset_t;
int poll(struct pollfd *fds, nfds_t nfds, int timeout);
int ppoll(struct pollfd *fds, nfds_t nfds, const struct timespec *timeout, const sigset_t *sigmask);
int epoll_ctl(int epfd, int op, int fd, struct epoll_event *event);
int epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout);
