
/* DARWIN_WSL_REGISTRY_019B3F */

/* DARWIN_WSL_HEADER_ISOLATION_019B3G */
#pragma push_macro("ifc_buf")
#undef ifc_buf
#pragma push_macro("ifc_req")
#undef ifc_req
#pragma push_macro("ifr_hwaddr")
#undef ifr_hwaddr
#pragma push_macro("ifr_name")
#undef ifr_name

#include <sqlite3.h>
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/stat.h>
#include <sys/un.h>

#pragma pop_macro("ifr_name")
#pragma pop_macro("ifr_hwaddr")
#pragma pop_macro("ifc_req")
#pragma pop_macro("ifc_buf")


extern void wsl_cred_getowner(
    uint32_t *, uint32_t *);

extern int dw_peer_store_locked(
    int fd, const uint32_t cred[3]);

static bool dw_ipc_fd_valid_locked(int fd);

enum {
    DW_REG_LISTENER = 1,
    DW_REG_CLIENT = 2,
    DW_REG_ACCEPTED = 3
};

struct dw_reg_identity {

    char own[40];
    char peer[40];
    char birth[48];

    uint64_t reported_inode;
};

static const char *
dw_reg_path(void)
{
    const char *path =
        getenv("DARWIN_WSL_PEER_REGISTRY");

    return path && path[0] == '/'
        ? path : NULL;
}

static bool
dw_reg_generation(int pid, char out[48])
{
    struct proc_bsdinfo p = {0};

    int n = proc_pidinfo(
        pid, PROC_PIDTBSDINFO,
        0, &p, sizeof p);

    if (n != sizeof p)
        return false;

    snprintf(out, 48, "%llu:%llu",
        (unsigned long long)p.pbi_start_tvsec,
        (unsigned long long)p.pbi_start_tvusec);

    return true;
}

static bool
dw_reg_inspect(
    int pid, int fd,
    struct dw_reg_identity *out)
{
    struct socket_fdinfo info = {0};

    char before[48];
    char after[48];

    if (!dw_reg_generation(pid, before))
        return false;

    int n = proc_pidfdinfo(
        pid, fd, PROC_PIDFDSOCKETINFO,
        &info, sizeof info);

    if (n != sizeof info)
        return false;

    if (!dw_reg_generation(pid, after) ||
        strcmp(before, after))
        return false;

    if (info.psi.soi_family != AF_UNIX ||
        info.psi.soi_kind != SOCKINFO_UN ||
        info.psi.soi_type != SOCK_STREAM)
        return false;

    if (!info.psi.soi_so ||
        !info.psi.soi_pcb)
        return false;

    snprintf(out->own, sizeof out->own,
        "%016llx:%016llx",
        (unsigned long long)info.psi.soi_so,
        (unsigned long long)info.psi.soi_pcb);

    uint64_t peer =
        info.psi.soi_proto.pri_un.unsi_conn_so;

    uint64_t pcb =
        info.psi.soi_proto.pri_un.unsi_conn_pcb;

    out->peer[0] = '\0';

    if (peer && pcb)
        snprintf(out->peer, sizeof out->peer,
            "%016llx:%016llx",
            (unsigned long long)peer,
            (unsigned long long)pcb);

    memcpy(out->birth, before,
           strlen(before) + 1);

    out->reported_inode =
        info.psi.soi_stat.vst_ino;

    return true;
}

static sqlite3 *
dw_reg_open(void)
{
    const char *path = dw_reg_path();

    if (!path)
        return NULL;

    struct stat st;

    if (lstat(path, &st) < 0 ||
        !S_ISREG(st.st_mode) ||
        st.st_uid != getuid() ||
        (st.st_mode & 077))
        return NULL;

    sqlite3 *db = NULL;

    int rc = sqlite3_open_v2(
        path, &db,
        SQLITE_OPEN_READWRITE |
        SQLITE_OPEN_FULLMUTEX,
        NULL);

    if (rc != SQLITE_OK) {

        if (db)
            sqlite3_close(db);

        return NULL;
    }

    sqlite3_busy_timeout(db, 2000);

    return db;
}

static bool
dw_reg_publish(
    sqlite3 *db, int fd, int role,
    const struct dw_reg_identity *id,
    const uint32_t cred[3])
{
    sqlite3_stmt *st = NULL;

    const char *sql =
        "INSERT OR REPLACE INTO records "
        "(pid,birth,fd,role,identity,inode,"
        "cred_pid,uid,gid) "
        "VALUES(?,?,?,?,?,?,?,?,?)";

    if (sqlite3_prepare_v2(
            db, sql, -1, &st, NULL)
        != SQLITE_OK)
        return false;

    sqlite3_bind_int(st, 1, getpid());
    sqlite3_bind_text(st, 2, id->birth,
                      -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 3, fd);
    sqlite3_bind_int(st, 4, role);
    sqlite3_bind_text(st, 5, id->own,
                      -1, SQLITE_TRANSIENT);

    sqlite3_bind_int64(st, 6,
        (sqlite3_int64)id->reported_inode);

    sqlite3_bind_int64(st, 7, cred[0]);
    sqlite3_bind_int64(st, 8, cred[1]);
    sqlite3_bind_int64(st, 9, cred[2]);

    bool ok = sqlite3_step(st) == SQLITE_DONE;

    sqlite3_finalize(st);

    return ok;
}

/*
 * Called only with fdtable_lock held.
 */

void
dw_reg_forget_locked(int fd)
{
    sqlite3 *db = dw_reg_open();

    if (!db)
        return;

    sqlite3_stmt *st = NULL;

    if (sqlite3_prepare_v2(
            db,
            "DELETE FROM records "
            "WHERE pid=? AND fd=?",
            -1, &st, NULL) == SQLITE_OK) {

        sqlite3_bind_int(st, 1, getpid());
        sqlite3_bind_int(st, 2, fd);

        sqlite3_step(st);
    }

    sqlite3_finalize(st);
    sqlite3_close(db);
}

/*
 * Resolve only live records.
 *
 * The opaque socket address is never
 * sufficient by itself.
 */

static bool
dw_reg_find(
    sqlite3 *db,
    int role,
    const char *identity,
    const char *expected_peer,
    int required_pid,
    int required_fd,
    uint32_t cred[3])
{
    sqlite3_stmt *st = NULL;

    const char *sql =
        "SELECT pid,birth,fd,inode,"
        "cred_pid,uid,gid "
        "FROM records "
        "WHERE role=? AND identity=?";

    if (sqlite3_prepare_v2(
            db, sql, -1, &st, NULL)
        != SQLITE_OK)
        return false;

    sqlite3_bind_int(st, 1, role);

    sqlite3_bind_text(st, 2, identity,
                      -1, SQLITE_TRANSIENT);

    int matches = 0;
    int rc;

    uint32_t result[3];

    while ((rc = sqlite3_step(st))
           == SQLITE_ROW) {

        int pid = sqlite3_column_int(st, 0);
        int fd = sqlite3_column_int(st, 2);

        if (required_pid >= 0 &&
            pid != required_pid)
            continue;

        if (required_fd >= 0 &&
            fd != required_fd)
            continue;

        const char *birth =
            (const char *)
            sqlite3_column_text(st, 1);

        struct dw_reg_identity live;

        if (!dw_reg_inspect(pid, fd, &live))
            continue;

        if (!birth ||
            strcmp(birth, live.birth) ||
            strcmp(identity, live.own))
            continue;

        uint64_t inode =
            sqlite3_column_int64(st, 3);

        if (inode &&
            inode != live.reported_inode)
            continue;

        if (expected_peer &&
            strcmp(expected_peer, live.peer))
            continue;

        for (int i = 0; i < 3; i++)
            result[i] = sqlite3_column_int64(
                st, 4 + i);

        matches++;
    }

    sqlite3_finalize(st);

    if (rc != SQLITE_DONE || matches != 1)
        return false;

    memcpy(cred, result, sizeof result);

    return true;
}

static void
dw_reg_current_credentials(uint32_t cred[3])
{
    cred[0] = getpid();

    wsl_cred_getowner(
        &cred[1], &cred[2]);
}

static int
dw_reg_listen(int fd, int backlog)
{
    if (!dw_reg_path())
        return syswrap(listen(fd, backlog));

    uint32_t cred[3];

    dw_reg_current_credentials(cred);

    pthread_rwlock_wrlock(
        &proc.fileinfo.fdtable_lock);

    int ret = syswrap(listen(fd, backlog));

    if (ret == 0) {

        struct dw_reg_identity id;

        if (dw_reg_inspect(
                getpid(), fd, &id)) {

            sqlite3 *db = dw_reg_open();

            if (db) {

                dw_reg_publish(
                    db, fd, DW_REG_LISTENER,
                    &id, cred);

                sqlite3_close(db);
            }
        }
    }

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    return ret;
}

/*
 * Publish before the native connect:
 * accept may complete in the remote
 * process before connect returns.
 */

static bool
dw_reg_before_connect(
    int fd, const struct sockaddr *addr)
{
    if (!dw_reg_path() ||
        addr->sa_family != AF_UNIX)
        return false;

    uint32_t cred[3];

    dw_reg_current_credentials(cred);

    pthread_rwlock_wrlock(
        &proc.fileinfo.fdtable_lock);

    bool ok = false;

    struct dw_reg_identity id;

    int fl = fcntl(fd, F_GETFL);

    if (dw_ipc_fd_valid_locked(fd) &&
        fl >= 0 && !(fl & O_NONBLOCK) &&
        dw_reg_inspect(getpid(), fd, &id) &&
        !id.peer[0]) {

        sqlite3 *db = dw_reg_open();

        if (db) {

            ok = dw_reg_publish(
                db, fd, DW_REG_CLIENT,
                &id, cred);

            sqlite3_close(db);
        }
    }

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    return ok;
}

static void
dw_reg_connect_failed(int fd)
{
    pthread_rwlock_wrlock(
        &proc.fileinfo.fdtable_lock);

    dw_reg_forget_locked(fd);

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);
}

/*
 * Eager server-side snapshot.
 *
 * accept already holds fdtable_lock.
 */

static void
dw_reg_accepted_locked(
    int listener, int accepted)
{
    if (!dw_reg_path())
        return;

    struct dw_reg_identity local;
    struct dw_reg_identity listen_id;

    if (!dw_reg_inspect(
            getpid(), accepted, &local) ||
        !local.peer[0] ||
        !dw_reg_inspect(
            getpid(), listener, &listen_id))
        return;

    sqlite3 *db = dw_reg_open();

    if (!db)
        return;

    uint32_t client[3];
    uint32_t server[3];

    bool have_client = dw_reg_find(
        db, DW_REG_CLIENT,
        local.peer, local.own,
        -1, -1, client);

    bool have_server = dw_reg_find(
        db, DW_REG_LISTENER,
        listen_id.own, NULL,
        getpid(), listener, server);

    if (have_client &&
        have_server &&
        dw_peer_store_locked(
            accepted, client) == 0) {

        dw_reg_publish(
            db, accepted, DW_REG_ACCEPTED,
            &local, server);
    }

    sqlite3_close(db);
}

/*
 * Client-side resolution after the
 * server has completed accept().
 *
 * The resulting snapshot is cached
 * in the existing VFS metadata.
 */

static int
dw_reg_resolve(int fd, uint32_t cred[3])
{
    if (!dw_reg_path())
        return -LINUX_ENOSYS;

    int ret = -LINUX_ENOSYS;

    pthread_rwlock_wrlock(
        &proc.fileinfo.fdtable_lock);

    struct dw_reg_identity local;

    if (!dw_ipc_fd_valid_locked(fd)) {

        ret = -LINUX_EBADF;
        goto done;
    }

    if (!dw_reg_inspect(
            getpid(), fd, &local) ||
        !local.peer[0])
        goto done;

    sqlite3 *db = dw_reg_open();

    if (!db)
        goto done;

    uint32_t own[3];

    bool have_client = dw_reg_find(
        db, DW_REG_CLIENT,
        local.own, local.peer,
        getpid(), fd, own);

    bool have_server = dw_reg_find(
        db, DW_REG_ACCEPTED,
        local.peer, local.own,
        -1, -1, cred);

    if (have_client && have_server)
        ret = dw_peer_store_locked(fd, cred);

    sqlite3_close(db);

done:

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    return ret;
}

