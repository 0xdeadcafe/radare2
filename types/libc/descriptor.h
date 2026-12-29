/* Checked Linux glibc x86-64 and musl AArch64/MIPS o32; load after readiness.h. */
int eventfd(unsigned int initval, int flags);
int signalfd(int fd, const sigset_t *mask, int flags);
int timerfd_create(int clockid, int flags);
int timerfd_settime(int fd, int flags, const struct itimerspec *new_value, struct itimerspec *old_value);
int timerfd_gettime(int fd, struct itimerspec *curr_value);
