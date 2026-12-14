
/* DARWIN_WSL_ABSTRACT_019B4B */

#define DW_UNIX_NAME_MAX 108

/*
 * Experimental namespace.
 *
 * The directory is provisioned by the host.
 * Binary names are stored as SQLite BLOBs.
 * No automatic stale-path removal yet.
 */

static const char *
dw_abs_directory(void)
{
    const char *path =
        getenv("DARWIN_WSL_ABSTRACT_DIR");

    struct stat st;

    if (!path || path[0] != '/')
        return NULL;

    if (lstat(path, &st) < 0 ||
        !S_ISDIR(st.st_mode) ||
        st.st_uid != getuid() ||
        (st.st_mode & 077))
        return NULL;

    /*
     * Reserve enough space for
     * "/s" plus a 16-digit identifier.
     */

    if (strlen(path) + 18 >=
        sizeof(((struct sockaddr_un *)0)->sun_path))
        return NULL;

    return path;
}

static sqlite3 *
dw_abs_open(void)
{
    const char *directory = dw_abs_directory();

    if (!directory)
        return NULL;

    char path[256];

    int n = snprintf(path, sizeof path,
                     "%s/names.sqlite", directory);

    if (n < 0 || (size_t)n >= sizeof path)
        return NULL;

    struct stat st;

    if (lstat(path, &st) < 0 ||
        !S_ISREG(st.st_mode) ||
        st.st_uid != getuid() ||
        (st.st_mode & 077))
        return NULL;

    sqlite3 *db = NULL;

    if (sqlite3_open_v2(
            path, &db,
            SQLITE_OPEN_READWRITE |
            SQLITE_OPEN_FULLMUTEX,
            NULL) != SQLITE_OK) {

        if (db)
            sqlite3_close(db);

        return NULL;
    }

    sqlite3_busy_timeout(db, 2000);

    return db;
}

static int
dw_abs_encode(
    const unsigned char *name,
    size_t size,
    bool publishing,
    struct sockaddr_un *out)
{
    if (!size || size > DW_UNIX_NAME_MAX ||
        name[0] != 0)
        return -LINUX_EINVAL;

    const char *directory = dw_abs_directory();

    if (!directory)
        return -LINUX_ENOSYS;

    sqlite3 *db = dw_abs_open();

    if (!db)
        return -LINUX_EIO;

    sqlite3_stmt *st = NULL;

    sqlite3_int64 id = 0;

    int ret = -LINUX_EIO;

    if (publishing) {

        if (sqlite3_prepare_v2(
                db,
                "INSERT OR IGNORE INTO names(name) "
                "VALUES(?)",
                -1, &st, NULL) != SQLITE_OK)
            goto done;

        sqlite3_bind_blob(
            st, 1, name, (int)size,
            SQLITE_TRANSIENT);

        if (sqlite3_step(st) != SQLITE_DONE)
            goto done;

        sqlite3_finalize(st);
        st = NULL;
    }

    if (sqlite3_prepare_v2(
            db,
            "SELECT id FROM names WHERE name=?",
            -1, &st, NULL) != SQLITE_OK)
        goto done;

    sqlite3_bind_blob(
        st, 1, name, (int)size,
        SQLITE_TRANSIENT);

    int rc = sqlite3_step(st);

    if (rc == SQLITE_DONE) {

        ret = -LINUX_ECONNREFUSED;
        goto done;
    }

    if (rc != SQLITE_ROW)
        goto done;

    id = sqlite3_column_int64(st, 0);

    if (id <= 0)
        goto done;

    memset(out, 0, sizeof *out);

    out->sun_family = AF_UNIX;

    int n = snprintf(
        out->sun_path,
        sizeof out->sun_path,
        "%s/s%016llx",
        directory,
        (unsigned long long)id);

    if (n < 0 ||
        (size_t)n >= sizeof out->sun_path) {

        ret = -LINUX_ENAMETOOLONG;
        goto done;
    }

    out->sun_len =
        offsetof(struct sockaddr_un, sun_path)
        + n;

    ret = 0;

done:

    sqlite3_finalize(st);
    sqlite3_close(db);

    return ret;
}

/*
 * Return:
 *   1: decoded abstract name
 *   0: ordinary native pathname
 *  <0: registry error
 */

static int
dw_abs_decode(
    const char *path,
    unsigned char name[DW_UNIX_NAME_MAX],
    size_t *size)
{
    const char *directory = dw_abs_directory();

    if (!directory)
        return 0;

    size_t prefix = strlen(directory);

    if (strncmp(path, directory, prefix) ||
        path[prefix] != '/' ||
        path[prefix + 1] != 's')
        return 0;

    const char *digits = path + prefix + 2;

    if (strlen(digits) != 16)
        return 0;

    for (int i = 0; i < 16; i++) {

        char c = digits[i];

        if (!((c >= '0' && c <= '9') ||
              (c >= 'a' && c <= 'f')))
            return 0;
    }

    unsigned long long id =
        strtoull(digits, NULL, 16);

    if (!id || id > INT64_MAX)
        return -LINUX_EIO;

    sqlite3 *db = dw_abs_open();

    if (!db)
        return -LINUX_EIO;

    sqlite3_stmt *st = NULL;

    int ret = -LINUX_EIO;

    if (sqlite3_prepare_v2(
            db,
            "SELECT name FROM names WHERE id=?",
            -1, &st, NULL) != SQLITE_OK)
        goto done;

    sqlite3_bind_int64(
        st, 1, (sqlite3_int64)id);

    if (sqlite3_step(st) != SQLITE_ROW)
        goto done;

    int n = sqlite3_column_bytes(st, 0);

    const unsigned char *blob =
        sqlite3_column_blob(st, 0);

    if (!blob || n < 1 ||
        n > DW_UNIX_NAME_MAX ||
        blob[0] != 0)
        goto done;

    memcpy(name, blob, n);

    *size = n;

    ret = 1;

done:

    sqlite3_finalize(st);
    sqlite3_close(db);

    return ret;
}

/*
 * Linux sockaddr input.
 * Never allocate according to an unchecked
 * guest-controlled address length.
 */

static int
dw_address_input(
    gaddr_t ptr,
    uint64_t length,
    bool publishing,
    struct sockaddr_storage *storage,
    socklen_t *native_len,
    bool *abstract)
{
    unsigned char raw[128] = {0};

    if (length < 2 || length > sizeof raw)
        return -LINUX_EINVAL;

    if (dw_copy_from_user(raw, ptr, length))
        return -LINUX_EFAULT;

    uint16_t family;

    memcpy(&family, raw, sizeof family);

    memset(storage, 0, sizeof *storage);

    *abstract = false;

    if (family == 1) {

        if (length == 2)
            return -LINUX_EOPNOTSUPP;

        if (length > 110)
            return -LINUX_EINVAL;

        struct sockaddr_un *un =
            (struct sockaddr_un *)storage;

        if (raw[2] == 0) {

            *abstract = true;

            int ret = dw_abs_encode(
                raw + 2,
                length - 2,
                publishing, un);

            if (ret < 0)
                return ret;

        } else {

            size_t n = strnlen(
                (const char *)raw + 2,
                length - 2);

            if (n >= sizeof un->sun_path)
                return -LINUX_ENAMETOOLONG;

            un->sun_family = AF_UNIX;

            /* WSL033P: explicit disposable-root NSS route, not a general Unix VFS. */
            const char *rooted = getenv("DARWIN_WSL_033P_ROOTED_NSS");
            const unsigned char *pathname = raw + 2;
            if (rooted && !strcmp(rooted, "1")) {
                struct stat here, root;
                if (fstat(proc.fileinfo.rootfd, &root) || stat(".", &here) ||
                    root.st_dev != here.st_dev || root.st_ino != here.st_ino)
                    return -LINUX_EACCES;
                if (strcmp((const char *)pathname, "/var/run/nscd/socket") &&
                    strcmp((const char *)pathname, "/run/nscd/socket"))
                    return -LINUX_EACCES;
                /* Root is the fresh, symlink-free test directory; relative sockaddr avoids Darwin sun_path limits. */
                ++pathname;
                --n;
            }
            memcpy(un->sun_path, pathname, n);

            un->sun_len =
                offsetof(struct sockaddr_un, sun_path)
                + n;
        }

        *native_len = un->sun_len;

        return 0;
    }

    struct sockaddr *converted = NULL;

    if (linux_to_darwin_sockaddr(
            &converted,
            (const struct l_sockaddr *)raw,
            length) < 0)
        return -LINUX_EINVAL;

    size_t n = converted->sa_len;

    if (n < 2 || n > sizeof *storage) {

        free(converted);

        return -LINUX_EINVAL;
    }

    memcpy(storage, converted, n);

    free(converted);

    *native_len = n;

    return 0;
}

static int
dw_address_capacity(
    gaddr_t ptr, int32_t *capacity)
{
    if (dw_copy_from_user(
            capacity, ptr, sizeof *capacity))
        return -LINUX_EFAULT;

    if (*capacity < 0)
        return -LINUX_EINVAL;

    return 0;
}

/*
 * Translate native addresses independently
 * of the size of the guest output buffer.
 *
 * Linux reports the complete address length
 * even if the supplied buffer is shorter.
 */

static int
dw_address_output(
    const struct sockaddr_storage *storage,
    socklen_t native_len,
    gaddr_t address,
    gaddr_t length_ptr,
    int32_t capacity)
{
    unsigned char raw[128] = {0};

    size_t used = 0;

    if (native_len > sizeof *storage)
        return -LINUX_EIO;

    if (native_len >= 2) {

        uint16_t family =
            darwin_to_linux_sa_family(
                storage->ss_family);

        memcpy(raw, &family, 2);

        if (storage->ss_family == AF_UNIX) {

            const struct sockaddr_un *un =
                (const struct sockaddr_un *)storage;

            size_t n = native_len - 2;

            if (n > sizeof un->sun_path)
                n = sizeof un->sun_path;

            if (!n || !un->sun_path[0]) {

                used = 2;

            } else {

                char path[105] = {0};

                memcpy(path, un->sun_path, n);

                size_t decoded = 0;

                int ret = dw_abs_decode(
                    path, raw + 2, &decoded);

                if (ret < 0)
                    return ret;

                if (ret == 1) {

                    used = 2 + decoded;

                } else {

                    size_t actual = strlen(path);

                    memcpy(raw + 2, path, actual);

                    used = 2 + actual + 1;
                }
            }

        } else {

            memcpy(raw, storage, native_len);
            memcpy(raw, &family, 2);

            used = native_len;
        }
    }

    size_t copied = used;

    if (copied > (size_t)capacity)
        copied = capacity;

    if (copied &&
        dw_copy_to_user(address, raw, copied))
        return -LINUX_EFAULT;

    uint32_t reported = used;

    if (dw_copy_to_user(
            length_ptr,
            &reported, sizeof reported))
        return -LINUX_EFAULT;

    return 0;
}

static int
dw_address_getname(
    int fd, gaddr_t addr,
    gaddr_t len_ptr, bool remote)
{
    int32_t capacity;

    int ret = dw_address_capacity(
        len_ptr, &capacity);

    if (ret < 0)
        return ret;

    struct sockaddr_storage storage = {0};

    socklen_t n = sizeof storage;

    ret = remote
        ? syswrap(getpeername(
            fd, (struct sockaddr *)&storage, &n))
        : syswrap(getsockname(
            fd, (struct sockaddr *)&storage, &n));

    if (ret < 0)
        return ret;

    return dw_address_output(
        &storage, n,
        addr, len_ptr, capacity);
}

