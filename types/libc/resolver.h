/* Scoped to checked Linux glibc x86-64 and musl AArch64/MIPS o32.
 * socklen_t is unsigned int in these three C ABIs.
 */
int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **result);
void freeaddrinfo(struct addrinfo *result);
int getnameinfo(const struct sockaddr *addr, unsigned int addrlen, char *host, unsigned int hostlen, char *serv, unsigned int servlen, int flags);
const char *gai_strerror(int status);
