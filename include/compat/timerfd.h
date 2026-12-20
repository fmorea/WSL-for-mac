#ifndef WSL_COMPAT_TIMERFD_H
#define WSL_COMPAT_TIMERFD_H

/*
 * Minimal compatibility header providing POSIX struct itimerspec
 * when external libepoll-shim headers (epoll-shim-018e) are absent.
 * timerfd_create/settime/gettime are still resolved at runtime via dlsym.
 */
#include <time.h>

#if defined(COMPAT_ENABLE_ITIMERSPEC) && !defined(WSL_ITIMERSPEC_DEFINED)
#define WSL_ITIMERSPEC_DEFINED 1
struct itimerspec {
    struct timespec it_interval;
    struct timespec it_value;
};
#endif

#endif /* WSL_COMPAT_TIMERFD_H */
