/* Load only after the checked provider's pthread_t declaration. No object layouts. */
typedef struct corpus_pthread_attr pthread_attr_t;
typedef struct corpus_pthread_cond pthread_cond_t;
typedef struct corpus_pthread_mutex pthread_mutex_t;
typedef struct corpus_sem sem_t;
typedef unsigned int pthread_key_t;
typedef void *(*corpus_thread_start)(void *);

int pthread_create(pthread_t *thread, const pthread_attr_t *attr, corpus_thread_start start_routine, void *arg);
int pthread_join(pthread_t thread, void **retval);
int pthread_cancel(pthread_t thread);
pthread_t pthread_self(void);
void *pthread_getspecific(pthread_key_t key);
int pthread_cond_timedwait(pthread_cond_t *cond, pthread_mutex_t *mutex, const struct timespec *abstime);
int sem_init(sem_t *sem, int pshared, unsigned int value);
