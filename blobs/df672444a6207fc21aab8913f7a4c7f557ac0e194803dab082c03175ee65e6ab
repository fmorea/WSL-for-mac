#include "seqhandoff.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <sys/uio.h>
#define NFD 5
#define MAXFD 32
#ifdef MSG_NOSIGNAL
#define DW_NOSIG MSG_NOSIGNAL
#else
#define DW_NOSIG 0
#endif
static int check_socket(int fd, int type) {
    int got; socklen_t len=sizeof got;
    struct sockaddr_storage ss; socklen_t sl=sizeof ss;
    if (getsockopt(fd,SOL_SOCKET,SO_TYPE,&got,&len)<0 || getsockname(fd,(struct sockaddr *)&ss,&sl)<0) return -1;
    if (got!=type || ss.ss_family!=AF_UNIX) {errno=EPROTOTYPE;return -1;}
    return 0;
}
int dw_seq_handoff_send(int control,const struct dw_seq *s) {
    if (!s || (s->tx_closed!=0 && s->tx_closed!=1)) {errno=EINVAL;return -1;}
    if (check_socket(control,SOCK_DGRAM)<0) return -1;
    int f[NFD]={s->data,s->life,s->tx,s->restore,s->give};
    for (int i=0;i<NFD;i++) if (check_socket(f[i],i==1?SOCK_STREAM:SOCK_DGRAM)<0) return -1;
    unsigned char wire[6]={'D','W','S','Q',1,(unsigned char)s->tx_closed};
    struct iovec v={wire,sizeof wire};
    union {struct cmsghdr align; unsigned char bytes[CMSG_SPACE(sizeof f)];} c;
    memset(&c,0,sizeof c);
    struct msghdr m={0};m.msg_iov=&v;m.msg_iovlen=1;m.msg_control=c.bytes;m.msg_controllen=sizeof c.bytes;
    struct cmsghdr *h=CMSG_FIRSTHDR(&m);h->cmsg_level=SOL_SOCKET;h->cmsg_type=SCM_RIGHTS;h->cmsg_len=CMSG_LEN(sizeof f);memcpy(CMSG_DATA(h),f,sizeof f);
    ssize_t n=sendmsg(control,&m,DW_NOSIG);
    if(n<0)return -1;
    if(n!=(ssize_t)sizeof wire){errno=EIO;return -1;}
    return 0;
}
int dw_seq_handoff_recv(int control,struct dw_seq *out) {
    if(!out){errno=EINVAL;return -1;}
    *out=(struct dw_seq){-1,-1,-1,-1,-1,0};
    if(check_socket(control,SOCK_DGRAM)<0)return -1;
    int f[MAXFD],count=0,bad=0;
    unsigned char wire[6]={0};struct iovec v={wire,sizeof wire};
    union {struct cmsghdr align; unsigned char bytes[CMSG_SPACE(MAXFD*sizeof(int))];} c;
    memset(&c,0,sizeof c);
    struct msghdr m={0};m.msg_iov=&v;m.msg_iovlen=1;m.msg_control=c.bytes;m.msg_controllen=sizeof c.bytes;
#ifdef MSG_CMSG_CLOEXEC
    ssize_t n=recvmsg(control,&m,MSG_CMSG_CLOEXEC);
#else
    ssize_t n=recvmsg(control,&m,0);
#endif
    if(n<0)return -1;
    for(struct cmsghdr *h=CMSG_FIRSTHDR(&m);h;h=CMSG_NXTHDR(&m,h)) {
        if(h->cmsg_level!=SOL_SOCKET || h->cmsg_type!=SCM_RIGHTS || h->cmsg_len<CMSG_LEN(0)){bad=1;continue;}
        size_t bytes=h->cmsg_len-CMSG_LEN(0);
        if(bytes%sizeof(int))bad=1;
        for(size_t i=0;i<bytes/sizeof(int);i++) {
            int fd;memcpy(&fd,(unsigned char *)CMSG_DATA(h)+i*sizeof(int),sizeof fd);
            if(count<MAXFD)f[count++]=fd;else{close(fd);bad=1;}
        }
    }
    int err=EPROTO;
    if(bad || n!=(ssize_t)sizeof wire || (m.msg_flags&(MSG_TRUNC|MSG_CTRUNC)) || memcmp(wire,"DWSQ",4) || wire[4]!=1 || wire[5]>1 || count!=NFD)goto fail;
    for(int i=0;i<NFD;i++) {
        if(check_socket(f[i],i==1?SOCK_STREAM:SOCK_DGRAM)<0){err=errno;goto fail;}
        int flags=fcntl(f[i],F_GETFL);
        if(flags<0 || fcntl(f[i],F_SETFD,FD_CLOEXEC)<0){err=errno;goto fail;}
        /* Imported descriptors are shared open file descriptions. Do not
         * mutate their status flags, reject incompatible senders instead. */
        if(!(flags&O_NONBLOCK)){err=EINVAL;goto fail;}
    }
    *out=(struct dw_seq){f[0],f[1],f[2],f[3],f[4],wire[5]};return 0;
fail:
    for(int i=0;i<count;i++)close(f[i]);
    errno=err;return -1;
}
