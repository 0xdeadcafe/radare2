/* MIPS o32 musl _TIME_BITS=64 C-header redirect; no legacy time32 layout claim. */
int __timerfd_settime64(int fd, int flags, const struct itimerspec *new_value, struct itimerspec *old_value);
int __timerfd_gettime64(int fd, struct itimerspec *curr_value);
