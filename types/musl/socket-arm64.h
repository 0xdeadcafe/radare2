/* OpenWrt AArch64 musl, little-endian LP64. Load after socket-layout.h. */
struct msghdr {
    void *msg_name;
    unsigned int msg_namelen;
    struct iovec *msg_iov;
    int msg_iovlen;
    int __pad1;
    void *msg_control;
    unsigned int msg_controllen;
    int __pad2;
    int msg_flags;
};

struct cmsghdr {
    unsigned int cmsg_len;
    int __pad1;
    int cmsg_level;
    int cmsg_type;
};
