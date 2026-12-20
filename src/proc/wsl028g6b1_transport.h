#ifndef WSL028G6B1_TRANSPORT_H
#define WSL028G6B1_TRANSPORT_H
#include <sys/socket.h>
#include <sys/types.h>
#include <poll.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
/* Isolated request/reply endpoint, exactly one receiver at a time.
 * These helpers transfer an already authorized native descriptor. They do
 * not decide guest ptrace permissions or expose any guest fd table. */
static int g6_send(int sock,unsigned char code,const int *fds,size_t nfds){
    if(nfds>16){errno=EINVAL;return -1;}
    union {struct cmsghdr align;unsigned char bytes[CMSG_SPACE(16*sizeof(int))];} ctl;
    struct iovec io={&code,1};struct msghdr m;memset(&m,0,sizeof m);memset(&ctl,0,sizeof ctl);
    m.msg_iov=&io;m.msg_iovlen=1;
    if(nfds){m.msg_control=ctl.bytes;m.msg_controllen=CMSG_SPACE(nfds*sizeof(int));
        struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(nfds*sizeof(int));
        memcpy(CMSG_DATA(c),fds,nfds*sizeof(int));}
    ssize_t n;do{n=sendmsg(sock,&m,0);}while(n<0&&errno==EINTR);
    if(n==1)return 0;
    if(n>=0)errno=EIO;
    return -1;
}
static int g6_recv(int sock,unsigned char *code,int *out){
    *out=-1;*code=0;
    struct pollfd p={sock,POLLIN,0};int r;do{r=poll(&p,1,3000);}while(r<0&&errno==EINTR);
    if(r<=0){if(!r)errno=ETIMEDOUT;return -1;}
    union {struct cmsghdr align;unsigned char bytes[65536];} ctl;
    struct iovec io={code,1};struct msghdr m;memset(&m,0,sizeof m);memset(&ctl,0,sizeof ctl);
    m.msg_iov=&io;m.msg_iovlen=1;m.msg_control=ctl.bytes;m.msg_controllen=sizeof ctl.bytes;
    int flags=0;
#ifdef MSG_CMSG_CLOEXEC
    flags=MSG_CMSG_CLOEXEC;
#endif
    ssize_t n;do{n=recvmsg(sock,&m,flags);}while(n<0&&errno==EINTR);
    if(n<0)return -1;
    /* Do not deliberately truncate SCM_RIGHTS on Darwin: the kernel may
     * install descriptors whose numbers never reach the receiver. The
     * private sender is bounded to 16 descriptors; reserve 64 KiB for
     * ancillary data, not merely the one descriptor we expect.
     * EMSGSIZE means unexpected control truncation: caller must retire
     * the receiving worker, not reuse it as a long-lived endpoint. */
    int truncated=(m.msg_flags&MSG_CTRUNC)!=0;
    int bad=n!=1||(m.msg_flags&(MSG_CTRUNC|MSG_TRUNC));int count=0;
    if(m.msg_controllen>sizeof ctl.bytes){m.msg_controllen=sizeof ctl.bytes;bad=1;truncated=1;}
    for(struct cmsghdr *c=CMSG_FIRSTHDR(&m);c;c=CMSG_NXTHDR(&m,c)){
        size_t remain=m.msg_controllen-(size_t)((unsigned char *)c-ctl.bytes);
        if(c->cmsg_len<CMSG_LEN(0)||remain<CMSG_LEN(0)){bad=1;break;}
        size_t used=c->cmsg_len;int clipped=used>remain;
        if(clipped){bad=1;used=remain;truncated=1;}
        if(c->cmsg_level!=SOL_SOCKET||c->cmsg_type!=SCM_RIGHTS){bad=1;if(clipped)break;continue;}
        size_t z=used-CMSG_LEN(0);if(z%sizeof(int))bad=1;
        for(size_t i=0;i<z/sizeof(int);i++){int f;memcpy(&f,(unsigned char *)CMSG_DATA(c)+i*sizeof(int),sizeof f);++count;
            if(count==1)*out=f;else close(f);}
        if(clipped)break;
    }
    /* R is success with one descriptor, D/B are explicit rejection without
     * descriptors. All other combinations are protocol errors. */
    if(!bad&&((*code=='R'&&count==1)||((*code=='D'||*code=='B'||*code=='U'||*code=='M')&&count==0))){
        if(*out<0)return 0;
        if(fcntl(*out,F_SETFD,FD_CLOEXEC)==0)return 0;
    }else errno=truncated?EMSGSIZE:EPROTO;
    int e=errno;if(*out>=0)close(*out);*out=-1;errno=e;return -1;
}
#endif
