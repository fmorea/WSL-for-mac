
/* DARWIN_WSL_ABSTRACT_LIFETIME_019B4C */

/*
 * All records are protected by fdtable_lock.
 * Native flock references are inherited by fork.
 *
 * Never issue LOCK_UN: that would release the
 * shared lock while another process still holds it.
 */

struct dw_abs_lease {

    struct dw_abs_lease *next;

    int lockfd;

    dev_t device;
    ino_t inode;
};

static struct dw_abs_lease *dw_abs_leases;

static bool
dw_abs_guest_fd_locked(int fd)
{
    struct fdtable *t = &proc.fileinfo.fdtable;

    if (fd < t->start ||
        fd - t->start >= t->size)
        return false;

    unsigned int i = fd - t->start;

    return (
        t->open_fds[i / 64] &
        (UINT64_C(1) << (i % 64))
    ) != 0;
}

static bool
dw_abs_matches(
    const struct dw_abs_lease *r,
    const struct stat *st)
{
    return S_ISSOCK(st->st_mode) &&
           st->st_ino != 0 &&
           r->device == st->st_dev &&
           r->inode == st->st_ino;
}

bool
dw_abs_is_bound_locked(int fd)
{
    if (!dw_abs_leases ||
        !dw_abs_guest_fd_locked(fd))
        return false;

    struct stat st;

    if (fstat(fd, &st) < 0)
        return false;

    for (struct dw_abs_lease *r = dw_abs_leases;
         r; r = r->next) {

        if (dw_abs_matches(r, &st))
            return true;
    }

    return false;
}

/*
 * Reserve a descriptor in Noah's existing
 * internal descriptor table.
 */

/* Report, never repair, an unexpected private allocation failure. The caller
 * holds fdtable_lock. This is diagnostic only and never closes unknown FDs. */
static void dw11_private_fault(const char *where,int source,int result)
{
    const char *trace=getenv("DARWIN_WSL_PRIVATE_FD_TRACE");
    if(!trace||strcmp(trace,"1"))return;
    int saved=errno;
    struct fdtable *t=&proc.fileinfo.vkern_fdtable;
    unsigned marked=0,live=0,stale=0,untracked=0,unknown=0;
    for(int i=0;i<t->size;i++){
        int fd=t->start+i;bool bit=(t->open_fds[i/64]&(UINT64_C(1)<<(i%64)))!=0;
        int flag=fcntl(fd,F_GETFD);int error=errno;
        if(bit)marked++;
        if(flag>=0){live++;if(!bit)untracked++;}
        else if(error==EBADF){if(bit)stale++;}
        else unknown++;
    }
    struct rlimit rl={0};(void)getrlimit(RLIMIT_NOFILE,&rl);
    fprintf(stderr,"DW_PRIVATE_FD_FAULT where=%s source=%d result=%d start=%d size=%d marked=%u live=%u stale=%u untracked=%u unknown=%u soft=%llu hard=%llu\n",where,source,result,t->start,t->size,marked,live,stale,untracked,unknown,(unsigned long long)rl.rlim_cur,(unsigned long long)rl.rlim_max);
    errno=saved;
}

static int
dw_abs_internal_dup_locked(int fd)
{
    struct fdtable *t =
        &proc.fileinfo.vkern_fdtable;

    int r = syswrap(fcntl(
        fd, F_DUPFD_CLOEXEC, t->start));

    if (r < 0) {
        if(r==-LINUX_EMFILE)dw11_private_fault("fcntl",fd,r);
        return r;
    }

    if (r < t->start ||
        r - t->start >= t->size) {

        dw_epoll_host_close(r);
        dw11_private_fault("range",fd,r);

        return -LINUX_EMFILE;
    }

    unsigned int i = r - t->start;

    if (t->open_fds[i / 64] &
        (UINT64_C(1) << (i % 64))) {

        dw_epoll_host_close(r);
        dw11_private_fault("bitmap",fd,r);

        return -LINUX_EMFILE;
    }

    set_fdbit(t, t->open_fds, r);
    set_fdbit(t, t->cloexec_fds, r);

    alloc_file(t, r);

    return r;
}

static void
dw_abs_internal_close_locked(int fd)
{
    struct fdtable *t =
        &proc.fileinfo.vkern_fdtable;

    /*
     * Close only this reference to flock.
     * Other inherited references remain valid.
     */

    dw_epoll_host_close(fd);

    clear_fdbit(t, t->open_fds, fd);
    clear_fdbit(t, t->cloexec_fds, fd);
}

/*
 * Release a local lease when no guest descriptor
 * in this process refers to the bound socket.
 *
 * A child process may retain its own copy.
 */

static void
dw_abs_reap_locked(void)
{
    if (!dw_abs_leases)
        return;

    struct fdtable *t =
        &proc.fileinfo.fdtable;

    struct dw_abs_lease **p =
        &dw_abs_leases;

    while (*p) {

        struct dw_abs_lease *r = *p;

        bool alive = false;

        for (int i = 0; i < t->size; i++) {

            if (!(t->open_fds[i / 64] &
                  (UINT64_C(1) << (i % 64))))
                continue;

            struct stat st;

            if (fstat(t->start + i, &st) == 0 &&
                dw_abs_matches(r, &st)) {

                alive = true;
                break;
            }
        }

        if (alive) {

            p = &r->next;
            continue;
        }

        *p = r->next;

        dw_abs_internal_close_locked(r->lockfd);

        free(r);
    }
}

/*
 * Bind an abstract socket while holding a
 * native lifetime lease.
 *
 * Paths belong to a fresh, private,
 * explicitly provisioned test namespace.
 */

int
dw_abs_bind_lease(
    int fd,
    const struct sockaddr *addr,
    socklen_t length,
    const char *path)
{
    pthread_rwlock_wrlock(
        &proc.fileinfo.fdtable_lock);

    int ret = -LINUX_EBADF;

    int temporary = -1;
    int lease = -1;

    struct dw_abs_lease *record = NULL;

    struct stat identity;
    struct stat st;

    dw_abs_reap_locked();

    if (!dw_abs_guest_fd_locked(fd))
        goto done;

    if (fstat(fd, &identity) < 0) {

        ret = syswrap(-1);
        goto done;
    }

    if (!S_ISSOCK(identity.st_mode) ||
        !identity.st_ino) {

        ret = -LINUX_ENOTSOCK;
        goto done;
    }

    if (dw_abs_is_bound_locked(fd)) {

        ret = -LINUX_EINVAL;
        goto done;
    }

    char lockpath[256];

    int n = snprintf(
        lockpath, sizeof lockpath,
        "%s.lock", path);

    if (n < 0 || (size_t)n >= sizeof lockpath) {

        ret = -LINUX_ENAMETOOLONG;
        goto done;
    }

    record = calloc(1, sizeof *record);

    if (!record) {

        ret = -LINUX_ENOMEM;
        goto done;
    }

    temporary = open(
        lockpath,
        O_CREAT | O_RDWR |
        O_CLOEXEC | O_NOFOLLOW,
        0600);

    if (temporary < 0) {

        ret = syswrap(-1);
        goto done;
    }

    if (fstat(temporary, &st) < 0) {

        ret = syswrap(-1);
        goto done;
    }

    if (!S_ISREG(st.st_mode) ||
        st.st_uid != getuid() ||
        (st.st_mode & 077)) {

        ret = -LINUX_EACCES;
        goto done;
    }

    if (flock(
            temporary,
            LOCK_EX | LOCK_NB) < 0) {

        ret = (errno == EWOULDBLOCK ||
               errno == EAGAIN)
            ? -LINUX_EADDRINUSE
            : syswrap(-1);

        goto done;
    }

    lease = dw_abs_internal_dup_locked(
        temporary);

    if (lease < 0) {

        ret = lease;
        goto done;
    }

    dw_epoll_host_close(temporary);
    temporary = -1;

    /*
     * The exclusive lease has been acquired.
     *
     * Only now may a stale native socket
     * pathname be reclaimed.
     */

    if (lstat(path, &st) == 0) {

        if (!S_ISSOCK(st.st_mode) ||
            st.st_uid != getuid()) {

            ret = -LINUX_EADDRINUSE;
            goto done;
        }

        if (unlink(path) < 0) {

            ret = syswrap(-1);
            goto done;
        }

    } else if (errno != ENOENT) {

        ret = syswrap(-1);
        goto done;
    }

    ret = syswrap(bind(fd, addr, length));

    if (ret < 0)
        goto done;

    record->lockfd = lease;
    record->device = identity.st_dev;
    record->inode = identity.st_ino;

    record->next = dw_abs_leases;

    dw_abs_leases = record;

    record = NULL;
    lease = -1;

done:

    if (temporary >= 0)
        dw_epoll_host_close(temporary);

    if (lease >= 0)
        dw_abs_internal_close_locked(lease);

    free(record);

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    return ret;
}

