#include <aio.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>

/* The caller retains the fd, buffer and request until the kernel completes it. */
static ssize_t dw4_append_io(int backend, int fd, const void *buf, size_t size, off_t pos)
{
    if (backend == 1)
        return pwrite(fd, buf, size, pos);

    struct aiocb request = {0};
    request.aio_fildes = fd;
    request.aio_offset = pos;
    request.aio_buf = (volatile void *)buf;
    request.aio_nbytes = size;
    request.aio_sigevent.sigev_notify = SIGEV_NONE;
    if (aio_write(&request) < 0)
        return -1;

    const struct aiocb *list[] = {&request};
    int error;
    while ((error = aio_error(&request)) == EINPROGRESS)
        (void)aio_suspend(list, 1, NULL);

    ssize_t count = aio_return(&request);
    if (error > 0) {
        errno = error;
        return -1;
    }
    return count;
}
