
/* DARWIN_WSL_ANCILLARY_DISCARD_019B5A2 */

#define DW_DISCARD_CONTROL_SIZE (64 * 1024)

int
dw_host_is_unix_socket(int fd)
{
    int saved = errno;

    struct sockaddr_storage addr = {0};

    socklen_t len = sizeof addr;

    int result =
        getsockname(fd,
            (struct sockaddr *)&addr,
            &len) == 0 &&
        addr.ss_family == AF_UNIX;

    errno = saved;

    return result;
}

/*
 * Native return convention:
 * -1 and errno on failure.
 *
 * Only used when ancillary data must
 * be discarded rather than delivered.
 */

static ssize_t
dw_host_recvmsg_discard(
    int fd, struct msghdr *msg, int flags)
{
    struct msghdr native = *msg;

    unsigned char *control =
        calloc(1, DW_DISCARD_CONTROL_SIZE);

    if (!control) {
        errno = ENOMEM;
        return -1;
    }

    native.msg_control = control;
    native.msg_controllen =
        DW_DISCARD_CONTROL_SIZE;

    ssize_t ret = recvmsg(fd, &native, flags);

    int saved = errno;

    if (ret >= 0) {

        bool discarded =
            native.msg_controllen != 0;

        /*
         * XNU does not externalize SCM_RIGHTS
         * when MSG_PEEK is set.
         *
         * Never close peeked descriptor values.
         */

        if (!(flags & MSG_PEEK)) {

            size_t capacity = native.msg_controllen;

            if (capacity > DW_DISCARD_CONTROL_SIZE)
                capacity = DW_DISCARD_CONTROL_SIZE;

            size_t offset = 0;

            while (capacity - offset >=
                   sizeof(struct cmsghdr)) {

                struct cmsghdr *c =
                    (struct cmsghdr *)(control + offset);

                size_t length = c->cmsg_len;

                if (length < CMSG_LEN(0))
                    break;

                size_t available = capacity - offset;

                /*
                 * Only inspect bytes actually
                 * present in the native buffer.
                 */

                size_t usable =
                    length < available
                    ? length : available;

                if (c->cmsg_level == SOL_SOCKET &&
                    c->cmsg_type == SCM_RIGHTS) {

                    size_t count =
                        (usable - CMSG_LEN(0))
                        / sizeof(int);

                    for (size_t i = 0; i < count; i++) {

                        int received;

                        memcpy(&received,
                            CMSG_DATA(c) +
                                i * sizeof(int),
                            sizeof received);

                        if (received >= 0)
                            close(received);
                    }
                }

                if (length > available)
                    break;

                size_t step = (length + 3) & ~(size_t)3;

                if (!step || step > available)
                    break;

                offset += step;
            }
        }

        msg->msg_namelen = native.msg_namelen;

        msg->msg_flags = native.msg_flags;

        if (discarded)
            msg->msg_flags |= MSG_CTRUNC;

        msg->msg_controllen = 0;
    }

    free(control);

    errno = saved;

    return ret;
}

/*
 * AF_UNIX readv replacement.
 *
 * Do not consume a message for a zero-length
 * read request.
 */

ssize_t
dw_host_unix_readv(
    int fd, const struct iovec *iov, size_t count)
{
    if (count > INT_MAX) {

        errno = EINVAL;
        return -1;
    }

    bool nonempty = false;

    for (size_t i = 0; i < count; i++) {

        if (iov[i].iov_len) {
            nonempty = true;
            break;
        }
    }

    if (!nonempty)
        return 0;

    struct msghdr msg = {0};

    msg.msg_iov = (struct iovec *)iov;
    msg.msg_iovlen = count;

    return dw_host_recvmsg_discard(fd, &msg, 0);
}

/*
 * Preserve ordinary recvfrom semantics
 * for non-UNIX sockets.
 */

static ssize_t
dw_host_recvfrom(
    int fd, void *buf, size_t length,
    int flags, struct sockaddr *addr,
    socklen_t *addrlen)
{
    if (!dw_host_is_unix_socket(fd))
        return recvfrom(
            fd, buf, length, flags,
            addr, addrlen);

    struct iovec iov = {
        .iov_base = buf,
        .iov_len = length
    };

    struct msghdr msg = {0};

    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    if (addr && addrlen) {

        msg.msg_name = addr;
        msg.msg_namelen = *addrlen;
    }

    ssize_t ret =
        dw_host_recvmsg_discard(fd, &msg, flags);

    if (ret >= 0 && addrlen)
        *addrlen = msg.msg_namelen;

    return ret;
}

