#include "seqcore.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/uio.h>

/* Native prototype. All fds are owned by one endpoint, never guest-visible.
 * Nonblocking operations only. Credit readiness is NOT a complete POLLOUT ABI. */
static void init(struct dw_seq *s) { *s=(struct dw_seq){-1,-1,-1,-1,-1,0}; }
static int setup(int fd) {
    int fl=fcntl(fd,F_GETFL), df=fcntl(fd,F_GETFD);
    if(fl<0 || df<0 || fcntl(fd,F_SETFL,fl|O_NONBLOCK)<0 || fcntl(fd,F_SETFD,df|FD_CLOEXEC)<0) return -1;
#ifdef SO_NOSIGPIPE
    int one=1;
    if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof one)<0) return -1;
#endif
    return 0;
}
static int pair(int type,int f[2]) {
    if(socketpair(AF_UNIX,type,0,f)<0) return -1;
    if(setup(f[0])<0 || setup(f[1])<0) {
        int e=errno; close(f[0]); close(f[1]); f[0]=f[1]=-1; errno=e; return -1;
    }
    return 0;
}
static int duplicate(int fd) {
    int n=dup(fd);
    if(n>=0 && setup(n)<0) { int e=errno; close(n); errno=e; return -1; }
    return n;
}
#ifdef MSG_NOSIGNAL
#define NOSIG MSG_NOSIGNAL
#else
#define NOSIG 0
#endif
static int token(int fd) {
    char c='C'; ssize_t r;
    do { r=send(fd,&c,1,NOSIG); } while(r<0 && errno==EINTR);
    if(r==1) return 0;
    if(r>=0) errno=EIO;
    return -1;
}
static int take(int fd) {
    char c; ssize_t r;
    do { r=recv(fd,&c,1,0); } while(r<0 && errno==EINTR);
    if(r==1 && c=='C') return 0;
    if(r>=0) errno=EIO;
    return -1;
}
void dw_seq_close(struct dw_seq *s) {
    int f[]={s->data,s->life,s->tx,s->restore,s->give};
    for(size_t i=0;i<sizeof f/sizeof f[0];i++) if(f[i]>=0) close(f[i]);
    init(s);
}
int dw_seq_pair(struct dw_seq *a,struct dw_seq *b) {
    int d[2]={-1,-1},l[2]={-1,-1},ab[2]={-1,-1},ba[2]={-1,-1};
    init(a); init(b);
    if(pair(SOCK_DGRAM,d)<0 || pair(SOCK_STREAM,l)<0 || pair(SOCK_DGRAM,ab)<0 || pair(SOCK_DGRAM,ba)<0) goto fail;
    int tx=131072,rx=262144;
    for(int i=0;i<2;i++) if(setsockopt(d[i],SOL_SOCKET,SO_SNDBUF,&tx,sizeof tx)<0 || setsockopt(d[i],SOL_SOCKET,SO_RCVBUF,&rx,sizeof rx)<0) goto fail;
    a->data=d[0]; b->data=d[1]; d[0]=d[1]=-1;
    a->life=l[0]; b->life=l[1]; l[0]=l[1]=-1;
    a->tx=ab[0]; b->give=ab[1]; ab[0]=ab[1]=-1;
    b->tx=ba[0]; a->give=ba[1]; ba[0]=ba[1]=-1;
    if((a->restore=duplicate(b->give))<0 || (b->restore=duplicate(a->give))<0) goto fail;
    for(unsigned i=0;i<DW_SEQ_CREDITS;i++) if(token(a->give)<0 || token(b->give)<0) goto fail;
    return 0;
fail: {
    int e=errno; int *pairs[]={d,l,ab,ba};
    for(int i=0;i<4;i++) for(int j=0;j<2;j++) if(pairs[i][j]>=0) close(pairs[i][j]);
    dw_seq_close(a); dw_seq_close(b); errno=e; return -1;
}}
int dw_seq_dup(const struct dw_seq *s,struct dw_seq *out) {
    init(out); out->tx_closed=s->tx_closed;
    if((out->data=duplicate(s->data))<0 || (out->life=duplicate(s->life))<0 || (out->tx=duplicate(s->tx))<0 || (out->restore=duplicate(s->restore))<0 || (out->give=duplicate(s->give))<0) {
        int e=errno; dw_seq_close(out); errno=e; return -1;
    }
    return 0;
}
int dw_seq_shutdown_write(struct dw_seq *s) {
    if(shutdown(s->life,SHUT_WR)<0) return -1;
    s->tx_closed=1; return 0;
}
int dw_seq_credit_ready(const struct dw_seq *s) {
    if(s->tx_closed) return 0;
    struct pollfd p={s->tx,POLLIN,0};
    int n=poll(&p,1,0);
    return n<0 ? -1 : !!(p.revents&POLLIN);
}
ssize_t dw_seq_send(struct dw_seq *s,const void *data,size_t len,const int *fds,size_t nfds) {
    if(s->tx_closed) {errno=EPIPE;return -1;}
    if(len>DW_SEQ_MAX || nfds>DW_SEQ_RIGHTS) {errno=EMSGSIZE;return -1;}
    if(take(s->tx)<0) return -1;
    char tag='R'; struct iovec v[2]={{&tag,1},{(void *)data,len}};
    union {struct cmsghdr align; unsigned char bytes[CMSG_SPACE(DW_SEQ_RIGHTS*sizeof(int))];} c;
    struct msghdr m={0}; m.msg_iov=v; m.msg_iovlen=2;
    if(nfds) {
        memset(&c,0,sizeof c); m.msg_control=c.bytes; m.msg_controllen=CMSG_SPACE(nfds*sizeof(int));
        struct cmsghdr *h=CMSG_FIRSTHDR(&m); h->cmsg_level=SOL_SOCKET;h->cmsg_type=SCM_RIGHTS;h->cmsg_len=CMSG_LEN(nfds*sizeof(int));
        memcpy(CMSG_DATA(h),fds,nfds*sizeof(int));
    }
    ssize_t n=sendmsg(s->data,&m,NOSIG);
    if(n<0) {
        int e=errno;
        if(token(s->restore)<0) {errno=EIO;return -1;}
        errno=e==ENOBUFS ? EAGAIN : e; return -1;
    }
    if((size_t)n!=len+1) {errno=EIO;return -1;}
    return (ssize_t)len;
}
static int life_eof(const struct dw_seq *s) {
    char b; ssize_t n=recv(s->life,&b,1,MSG_PEEK);
    if(n==0) return 1;
    if(n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) return 0;
    if(n>0) errno=EPROTO;
    return -1;
}
static int record(struct dw_seq *s,void *out,size_t cap,int peek,int keep,struct dw_seq_result *r) {
    unsigned char buf[DW_SEQ_MAX+1];
    union {struct cmsghdr align; unsigned char bytes[65536];} c;
    struct iovec v={buf,sizeof buf}; struct msghdr m={0}; m.msg_iov=&v;m.msg_iovlen=1;
    if(!peek) {m.msg_control=c.bytes; m.msg_controllen=sizeof c.bytes;}
    ssize_t n=recvmsg(s->data,&m,peek?MSG_PEEK:0);
    if(n<0) return -1;
    r->flags=m.msg_flags&(MSG_TRUNC|MSG_CTRUNC);
    if(!peek) {
        for(struct cmsghdr *h=CMSG_FIRSTHDR(&m);h;h=CMSG_NXTHDR(&m,h)) {
            if(h->cmsg_level!=SOL_SOCKET || h->cmsg_type!=SCM_RIGHTS || h->cmsg_len<CMSG_LEN(0)) continue;
            size_t count=(h->cmsg_len-CMSG_LEN(0))/sizeof(int);
            for(size_t i=0;i<count;i++) {
                int fd; memcpy(&fd,(unsigned char *)CMSG_DATA(h)+i*sizeof(int),sizeof fd);
                if(keep && r->nrights<DW_SEQ_RIGHTS) r->rights[r->nrights++]=fd;
                else {close(fd);r->flags|=MSG_CTRUNC;}
            }
        }
        if (token(s->give)<0) {
            int e=errno;
            /* Darwin may report EDESTADDRREQ once the peer of a connected
             * datagram credit channel has disappeared. Only tolerate a
             * disconnect-class error if the lifetime channel also has EOF.
             * EOF alone is not enough: a half-close can still return credit. */
            if ((e==EDESTADDRREQ || e==ECONNREFUSED || e==ECONNRESET ||
                 e==ENOTCONN || e==EPIPE) && life_eof(s)==1)
                r->credit_abandoned=e;
            else
                r->credit_error=e;
        }
    }
    if(n<1 || buf[0]!='R' || (m.msg_flags&MSG_TRUNC)) {
        for(size_t i=0;i<r->nrights;i++) close(r->rights[i]);
        r->nrights=0;errno=EPROTO;return -1;
    }
    r->length=(size_t)n-1; r->copied=r->length<cap?r->length:cap;
    if(r->copied) memcpy(out,buf+1,r->copied);
    if(r->copied<r->length) r->flags|=MSG_TRUNC;
    return 0;
}
int dw_seq_recv(struct dw_seq *s,void *out,size_t cap,int peek,int keep,struct dw_seq_result *r) {
    memset(r,0,sizeof *r);
    if(peek && keep) {errno=EOPNOTSUPP;return -1;}
    if(record(s,out,cap,peek,keep,r)==0) return 0;
    if(errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=ECONNRESET && errno!=ENOTCONN && errno!=EDESTADDRREQ) return -1;
    int old=errno,eof=life_eof(s);
    if(eof<0) return -1;
    if(!eof) {errno=old;return -1;}
    /* Drain queued records before reporting EOF on the independent lifetime fd. */
    if(record(s,out,cap,peek,keep,r)==0) return 0;
    if(errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=ECONNRESET && errno!=ENOTCONN && errno!=EDESTADDRREQ) return -1;
    r->eof=1; return 0;
}
