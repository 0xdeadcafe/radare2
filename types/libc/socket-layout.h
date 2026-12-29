/* Shared Linux userspace socket layouts; verified for glibc x64 and
 * OpenWrt musl AArch64 LE / MIPS o32 BE. No platform constants here. */

/* Generic socket address - 16 bytes */
struct sockaddr {
    unsigned short sa_family;
    char sa_data[14];
};

/* IPv4 socket address - 16 bytes */
struct sockaddr_in {
    unsigned short sin_family;
    unsigned short sin_port;
    unsigned int sin_addr; /* in_addr.s_addr byte layout */
    unsigned char sin_zero[8];
};

/* IPv6 socket address - 28 bytes */
struct sockaddr_in6 {
    unsigned short sin6_family;
    unsigned short sin6_port;
    unsigned int sin6_flowinfo;
    unsigned char sin6_addr[16]; /* byte view of in6_addr */
    unsigned int sin6_scope_id;
};

/* Unix domain socket address - 110 bytes */
struct sockaddr_un {
    unsigned short sun_family;
    char sun_path[108];
};

/* getaddrinfo result linked list */
struct addrinfo {
    int              ai_flags;
    int              ai_family;
    int              ai_socktype;
    int              ai_protocol;
    unsigned int     ai_addrlen;
    struct sockaddr *ai_addr;
    char            *ai_canonname;
    struct addrinfo *ai_next;
};

/* struct iovec - scatter/gather I/O; iov_len is size_t, not int. */
struct iovec {
    void   *iov_base;
    size_t  iov_len;
};
