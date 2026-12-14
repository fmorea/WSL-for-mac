#ifndef WSL028G1_LIFETIME_H
#define WSL028G1_LIFETIME_H
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#include <sys/resource.h>
#include <limits.h>

/* Host-only endpoints. The write end is never registered in the guest
 * descriptor table. No bytes are written: EOF is the lifetime event. */
struct wsl028g1_life { int r, w; };
#define WSL028G1_LIFE_INIT { -1, -1 }
static inline void wsl028g1_close(int *fd)
{
    int saved=errno;
    if(*fd>=0)close(*fd);
    *fd=-1;errno=saved;
}
static inline void wsl028g1_dispose(struct wsl028g1_life *p)
{
    wsl028g1_close(&p->r);wsl028g1_close(&p->w);
}
/* This is an admission check, not an atomic reservation. Leave a margin
 * for the already-existing exec leases; never probe outside the bounded
 * private band. Native fcntl still arbitrates actual allocation. */
static inline int wsl028g1_room(int floor,int keep)
{
    struct rlimit lim;
    if(floor<3||keep<0||keep>128||getrlimit(RLIMIT_NOFILE,&lim)<0||
       lim.rlim_cur>INT_MAX||lim.rlim_cur<=(rlim_t)floor||lim.rlim_cur-(rlim_t)floor>128)return 0;
    int free_slots=0;
    for(int f=floor;f<(int)lim.rlim_cur;f++){
        if(fcntl(f,F_GETFD)<0&&errno==EBADF&&++free_slots>=keep+2)return 1;
    }
    return 0;
}
/* The floor is above BOTH the guest table and the virtual-kernel table.
 * F_DUPFD_CLOEXEC reserves unused native slots without overwriting any
 * other private descriptors. If there is no capacity, fail cleanly. */
static inline int wsl028g1_make(struct wsl028g1_life *p,int floor)
{
    if(p->r>=0||p->w>=0||floor<3){errno=EINVAL;return -1;}
    int f[2];if(pipe(f)<0)return -1;
    int a=fcntl(f[0],F_DUPFD_CLOEXEC,floor);
    int b=-1,fl;
    if(a<0)goto bad;
    b=fcntl(f[1],F_DUPFD_CLOEXEC,floor);
    if(b<0)goto bad;
    fl=fcntl(a,F_GETFL);
    if(fl<0||fcntl(a,F_SETFL,fl|O_NONBLOCK)<0)goto bad;
    close(f[0]);close(f[1]);p->r=a;p->w=b;return 0;
 bad:{int e=errno;close(f[0]);close(f[1]);if(a>=0)close(a);if(b>=0)close(b);errno=e;return -1;}
}
/* 1: lifetime ended; 0: still open; -1: unexpected native state.
 * Never consume bytes or an event. In particular do not equate mere
 * POLLIN with death: a byte in this private pipe would be an invariant
 * violation. Native EOF/HUP persists until the last read alias closes. */
static inline int wsl028g1_state(int fd)
{
    if(fd<0){errno=EBADF;return -1;}
    struct pollfd p={fd,POLLIN,0};int r;
    do{r=poll(&p,1,0);}while(r<0&&errno==EINTR);
    if(r<=0)return r;
    if(p.revents&(POLLERR|POLLNVAL)){errno=EIO;return -1;}
    if(p.revents&POLLHUP)return 1;
    errno=EIO;return -1;
}
#endif
