/* Native cooperative waits. No guest locks held across a checkpoint. */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include "dw_parallel.h"
#include "dw_blockwait.h"
#include "dw_elfuse_timespec.h"
#define DW_SLICE_NS 10000000L
bool dw10_enabled(void){const char *v=getenv("DARWIN_WSL_BLOCKING_FORK_EXPERIMENTAL");return v&&!strcmp(v,"1")&&dw9_enabled();}
int dw10_deadline(clockid_t c,const struct timespec *rel,struct timespec *end){
    if(!timespec_valid(rel->tv_sec,rel->tv_nsec)){errno=EINVAL;return -1;}
    if(clock_gettime(c,end)<0)return -1;
    if(__builtin_add_overflow(end->tv_sec,rel->tv_sec,&end->tv_sec)){errno=EOVERFLOW;return -1;}
    end->tv_nsec+=rel->tv_nsec;
    if(end->tv_nsec>=1000000000L){end->tv_nsec-=1000000000L;if(__builtin_add_overflow(end->tv_sec,1,&end->tv_sec)){errno=EOVERFLOW;return -1;}}
    return 0;
}
static int remaining(clockid_t c,const struct timespec *end,struct timespec *out){
    struct timespec now;if(clock_gettime(c,&now)<0)return -1;
    if(end->tv_sec<now.tv_sec||(end->tv_sec==now.tv_sec&&end->tv_nsec<=now.tv_nsec)){*out=(struct timespec){0,0};return 0;}
    out->tv_sec=end->tv_sec-now.tv_sec;out->tv_nsec=end->tv_nsec-now.tv_nsec;
    if(out->tv_nsec<0){out->tv_sec--;out->tv_nsec+=1000000000L;}return 1;
}
/* Return 0 when deadline elapsed, 1 when a host call may wait, -1 error. */
int dw10_slice(clockid_t c,const struct timespec *end,struct timespec *out){
    dw9_checkpoint();
    if(!end){*out=(struct timespec){0,DW_SLICE_NS};return 1;}
    int r=remaining(c,end,out);if(r<=0)return r;
    if(out->tv_sec||out->tv_nsec>DW_SLICE_NS)*out=(struct timespec){0,DW_SLICE_NS};
    return 1;
}
int dw10_ms(const struct timespec *t){return timespec_to_poll_ms(t->tv_sec,t->tv_nsec);}
int dw10_poll(int (*fn)(struct pollfd *,nfds_t,int),struct pollfd *f,nfds_t n,int ms){
    if(!dw10_enabled()||ms==0)return fn(f,n,ms);
    struct timespec end,delta={ms>0?ms/1000:0,ms>0?(ms%1000)*1000000L:0};
    if(ms>0&&dw10_deadline(CLOCK_MONOTONIC,&delta,&end)<0)return -1;
    for(;;){struct timespec s;int more=dw10_slice(CLOCK_MONOTONIC,ms>0?&end:NULL,&s);if(more<0)return -1;
        int rc=fn(f,n,dw10_ms(&s));if(rc||!more)return rc;}
}
/* Rebuild the input sets each time. pselect has no host sigmask here, as in
 * the pre-existing guest path. Never expose a synthetic slice timeout. */
int dw10_select(int n,fd_set *r,fd_set *w,fd_set *e,const struct timespec *rel){
    if(!dw10_enabled())return pselect(n,r,w,e,rel,NULL);
    if(n<0||n>FD_SETSIZE){errno=EINVAL;return -1;}
    struct timespec end;if(rel&&dw10_deadline(CLOCK_MONOTONIC,rel,&end)<0)return -1;
    fd_set rr,ww,ee,ar,aw,ae;if(r)rr=*r;if(w)ww=*w;if(e)ee=*e;
    for(;;){struct timespec s;int more=dw10_slice(CLOCK_MONOTONIC,rel?&end:NULL,&s);if(more<0)return -1;
        if(r)ar=rr;if(w)aw=ww;if(e)ae=ee;
        int rc=pselect(n,r?&ar:NULL,w?&aw:NULL,e?&ae:NULL,&s,NULL);
        if(rc<0)return rc;if(rc||!more){if(r)*r=ar;if(w)*w=aw;if(e)*e=ae;return rc;}}
}
int dw10_sleep(const struct timespec *rel,struct timespec *rem){
    if(!dw10_enabled())return nanosleep(rel,rem);
    struct timespec end;if(dw10_deadline(CLOCK_MONOTONIC,rel,&end)<0)return -1;
    for(;;){struct timespec s;int more=dw10_slice(CLOCK_MONOTONIC,&end,&s);if(more<=0)return more;
        if(nanosleep(&s,NULL)<0){int saved=errno;if(saved==EINTR&&rem){*rem=(struct timespec){0,0};(void)remaining(CLOCK_MONOTONIC,&end,rem);}errno=saved;return -1;}}
}
pid_t dw10_wait4(pid_t p,int *status,int opt,struct rusage *ru){
    if(!dw10_enabled()||(opt&WNOHANG))return wait4(p,status,opt,ru);
    for(;;){dw9_checkpoint();pid_t rc=wait4(p,status,opt|WNOHANG,ru);if(rc)return rc;
        struct timespec s={0,DW_SLICE_NS};if(nanosleep(&s,NULL)<0)return -1;}
}
