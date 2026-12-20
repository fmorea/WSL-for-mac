#pragma once
#include <stdbool.h>
#include <time.h>
#include <poll.h>
#include <sys/select.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/time.h>
bool dw10_enabled(void);
int dw10_deadline(clockid_t, const struct timespec *, struct timespec *);
int dw10_slice(clockid_t, const struct timespec *, struct timespec *);
int dw10_ms(const struct timespec *);
int dw10_poll(int (*fn)(struct pollfd *,nfds_t,int),struct pollfd *,nfds_t,int);
int dw10_select(int,fd_set *,fd_set *,fd_set *,const struct timespec *);
int dw10_sleep(const struct timespec *,struct timespec *);
pid_t dw10_wait4(pid_t,int *,int,struct rusage *);
void dw10_child_close_pins(void);
