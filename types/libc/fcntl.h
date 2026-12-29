/* Linux file constants common to the checked glibc x86-64 and musl
 * AArch64/MIPS o32 headers. ABI-specific flags and structures are omitted.
 * For checked byte layouts, see format/linux-file.pf.
 */

enum linux_open_flags {
    O_RDONLY = 0,
    O_WRONLY = 1,
    O_RDWR = 2,
    O_TRUNC = 512,
    O_CLOEXEC = 524288,
    O_NOATIME = 262144,
    O_PATH = 2097152
};

enum linux_mode {
    S_IFMT = 61440,
    S_IFSOCK = 49152,
    S_IFLNK = 40960,
    S_IFREG = 32768,
    S_IFBLK = 24576,
    S_IFDIR = 16384,
    S_IFCHR = 8192,
    S_IFIFO = 4096,
    S_ISUID = 2048,
    S_ISGID = 1024,
    S_ISVTX = 512,
    S_IRWXU = 448,
    S_IRUSR = 256,
    S_IWUSR = 128,
    S_IXUSR = 64,
    S_IRWXG = 56,
    S_IRGRP = 32,
    S_IWGRP = 16,
    S_IXGRP = 8,
    S_IRWXO = 7,
    S_IROTH = 4,
    S_IWOTH = 2,
    S_IXOTH = 1
};

enum linux_seek {
    SEEK_SET = 0,
    SEEK_CUR = 1,
    SEEK_END = 2,
    SEEK_DATA = 3,
    SEEK_HOLE = 4
};

enum linux_fcntl_cmd {
    F_DUPFD = 0,
    F_GETFD = 1,
    F_SETFD = 2,
    F_GETFL = 3,
    F_SETFL = 4,
    F_SETSIG = 10,
    F_GETSIG = 11,
    F_DUPFD_CLOEXEC = 1030
};

enum linux_access {
    F_OK = 0,
    X_OK = 1,
    W_OK = 2,
    R_OK = 4
};

enum linux_prot {
    PROT_NONE = 0,
    PROT_READ = 1,
    PROT_WRITE = 2,
    PROT_EXEC = 4,
    PROT_GROWSDOWN = 16777216,
    PROT_GROWSUP = 33554432
};

enum linux_map {
    MAP_SHARED = 1,
    MAP_PRIVATE = 2,
    MAP_FIXED = 16
};

enum linux_dtype {
    DT_UNKNOWN = 0,
    DT_FIFO = 1,
    DT_CHR = 2,
    DT_DIR = 4,
    DT_BLK = 6,
    DT_REG = 8,
    DT_LNK = 10,
    DT_SOCK = 12,
    DT_WHT = 14
};
