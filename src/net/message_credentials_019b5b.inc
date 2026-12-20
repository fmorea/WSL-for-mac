
/* DARWIN_WSL_MESSAGE_CREDENTIALS_019B5B */

extern void wsl_cred_getreal(uint32_t cred[3]);
extern int dw_msgcred_option(int fd, int value);

#define DW_CRED_MAGIC_A UINT64_C(0x4457435245443031)
#define DW_CRED_MAGIC_B UINT64_C(0xa91ec28f17d305b4)

struct dw_cred_packet {
    uint64_t magic_a;
    uint64_t magic_b;
    uint32_t cred[3];
    uint32_t reserved;
};

_Static_assert(
    sizeof(struct dw_cred_packet) == 32,
    "Credential metadata layout"
);

/*
 * Experimental cooperative transport.
 * Not an authentication boundary.
 */

static int
dw_msgcred_state(int fd)
{
    const char *enabled =
        getenv("DARWIN_WSL_MESSAGE_CREDENTIALS");

    if (!enabled || strcmp(enabled, "1"))
        return -LINUX_ENOPROTOOPT;

    int saved = errno;

    struct sockaddr_storage addr = {0};

    socklen_t len = sizeof addr;

    int type = 0;

    socklen_t type_len = sizeof type;

    bool eligible =
        getsockname(fd,
            (struct sockaddr *)&addr,
            &len) == 0 &&
        addr.ss_family == AF_UNIX &&
        getsockopt(fd, SOL_SOCKET, SO_TYPE,
            &type, &type_len) == 0 &&
        type == SOCK_DGRAM;

    errno = saved;

    if (!eligible)
        return -LINUX_EOPNOTSUPP;

    return dw_msgcred_option(fd, -1);
}

int
dw_host_msgcred_managed(int fd)
{
    return dw_msgcred_state(fd) >= 0;
}

/*
 * Use an unlinked native file instead of
 * a pipe: pread cannot wait for metadata
 * from a still-open pipe writer.
 */

static int
dw_msgcred_create(const uint32_t cred[3])
{
    char path[PATH_MAX];
    const char *tmp = getenv("TMPDIR");
    int plen = snprintf(path, sizeof path, "%s/dwcred.XXXXXX", (tmp && tmp[0] == '/') ? tmp : "/tmp");
    if (plen < 0 || (size_t)plen >= sizeof path)
        return -1;

    int fd = mkstemp(path);

    if (fd < 0)
        return -1;

    if (unlink(path) < 0 ||
        fcntl(fd, F_SETFD, FD_CLOEXEC) < 0)
        goto fail;

    struct dw_cred_packet packet = {
        .magic_a = DW_CRED_MAGIC_A,
        .magic_b = DW_CRED_MAGIC_B,
        .reserved = 0
    };

    memcpy(packet.cred, cred,
           sizeof packet.cred);

    ssize_t n = write(
        fd, &packet, sizeof packet);

    if (n != sizeof packet) {

        if (n >= 0)
            errno = EIO;

        goto fail;
    }

    return fd;

fail:
    {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
}

static bool
dw_msgcred_decode(int fd, uint32_t cred[3])
{
    struct stat st;

    if (fstat(fd, &st) < 0 ||
        !S_ISREG(st.st_mode) ||
        st.st_nlink != 0 ||
        st.st_size != sizeof(struct dw_cred_packet))
        return false;

    struct dw_cred_packet packet;

    if (pread(fd, &packet, sizeof packet, 0)
        != sizeof packet)
        return false;

    if (packet.magic_a != DW_CRED_MAGIC_A ||
        packet.magic_b != DW_CRED_MAGIC_B ||
        packet.reserved != 0 ||
        packet.cred[0] == 0)
        return false;

    memcpy(cred, packet.cred,
           sizeof packet.cred);

    return true;
}

/*
 * Insert metadata before ordinary rights
 * in a single native SCM_RIGHTS message.
 *
 * Native return convention: -1 and errno.
 */

static ssize_t
dw_host_msgcred_sendmsg(
    int fd, const struct msghdr *original,
    int flags, const uint32_t *explicit_cred)
{
    if (!dw_host_msgcred_managed(fd)) {

        if (explicit_cred) {
            errno = EOPNOTSUPP;
            return -1;
        }

        return sendmsg(fd, original, flags);
    }

    if (original->msg_name &&
        original->msg_namelen) {

        errno = EOPNOTSUPP;
        return -1;
    }

    int rights[253];

    size_t count = 0;

    struct msghdr msg = *original;

    if (msg.msg_controllen) {

        struct cmsghdr *c = CMSG_FIRSTHDR(&msg);

        if (!c ||
            c->cmsg_level != SOL_SOCKET ||
            c->cmsg_type != SCM_RIGHTS ||
            c->cmsg_len < CMSG_LEN(0) ||
            c->cmsg_len > msg.msg_controllen ||
            CMSG_NXTHDR(&msg, c)) {

            errno = EINVAL;
            return -1;
        }

        size_t bytes =
            c->cmsg_len - CMSG_LEN(0);

        if (bytes % sizeof(int) ||
            bytes / sizeof(int) > 252) {

            errno = EINVAL;
            return -1;
        }

        count = bytes / sizeof(int);

        memcpy(rights + 1,
               CMSG_DATA(c), bytes);
    }

    uint32_t credentials[3];

    if (explicit_cred)
        memcpy(credentials, explicit_cred,
               sizeof credentials);
    else
        wsl_cred_getreal(credentials);

    int metadata =
        dw_msgcred_create(credentials);

    if (metadata < 0)
        return -1;

    rights[0] = metadata;
    count++;

    union {
        struct cmsghdr align;
        unsigned char bytes[2048];
    } control = {0};

    msg.msg_control = control.bytes;
    msg.msg_controllen =
        CMSG_SPACE(count * sizeof(int));

    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);

    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(count * sizeof(int));

    memcpy(CMSG_DATA(c), rights,
           count * sizeof(int));

    ssize_t ret = sendmsg(fd, &msg, flags);

    int saved = errno;

    close(metadata);

    errno = saved;

    return ret;
}

static ssize_t
dw_host_msgcred_sendto(
    int fd, const void *buf, size_t size,
    int flags, const struct sockaddr *addr,
    socklen_t len)
{
    if (!dw_host_msgcred_managed(fd))
        return sendto(fd, buf, size,
                      flags, addr, len);

    struct iovec iov = {
        .iov_base = (void *)buf,
        .iov_len = size
    };

    struct msghdr msg = {0};

    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    msg.msg_name = (void *)addr;
    msg.msg_namelen = len;

    return dw_host_msgcred_sendmsg(
        fd, &msg, flags, NULL);
}

ssize_t
dw_host_msgcred_writev(
    int fd, const struct iovec *iov, size_t count)
{
    if (count > INT_MAX) {

        errno = EINVAL;
        return -1;
    }

    if (count == 0)
        return 0;

    struct msghdr msg = {0};

    msg.msg_iov = (struct iovec *)iov;
    msg.msg_iovlen = count;

    return dw_host_msgcred_sendmsg(
        fd, &msg, 0, NULL);
}

