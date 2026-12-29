/* MIPS o32 musl header redirect. No legacy time32 layout is declared. */
int __pthread_cond_timedwait_time64(pthread_cond_t *cond, pthread_mutex_t *mutex, const struct timespec *abstime);
