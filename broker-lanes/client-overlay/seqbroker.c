#include "seqbroker.h"
#include "pipe_atomic_core.h"
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <netinet/in.h>
#include <stdio.h>
#ifdef MSG_NOSIGNAL
#define DW_B_NOSIG MSG_NOSIGNAL
#else
#define DW_B_NOSIG 0
#endif
#ifndef DW_BROKER_CLIENT_ONLY
#ifdef __APPLE__
#include <sys/event.h>
#include "../proc/wsl028g3b3_identity.h"
#include "../proc/wsl028g1_lifetime.h"
#elif defined(__linux__)
#include <sys/epoll.h>
#endif
struct broker_watch { uint64_t id, data, rd, wr; uint32_t key, events, last; int armed,pending,native,native_fd,edge_queue; };
struct virtual_pipe {
    struct dw_pipe fifo;
    unsigned endpoints;
    uint64_t reservation, owner_endpoint;
    size_t owner, reserved;
};
struct endpoint {
    struct virtual_pipe *vp;
    unsigned vp_write;
    int epoll_object,native_object,native_fd;unsigned cursor;
    const uint32_t *pidfd_word;uint32_t pidfd_seen,pidfd_observed,pidfd_pid;uint64_t pidfd_unique;
    struct broker_watch watch[DW_B_EP_WATCH];
    struct dw_seq transport;
    uint64_t id, peer, read_epoch, write_epoch, pipe_peer;
    unsigned refs[DW_BROKER_MAX_CLIENTS], queued, queued_bytes, inflight;
    uint64_t queued_right[DW_SEQ_CREDITS][DW_BROKER_RIGHTS_MAX];
    int error, nonblock, named, connected, listening, bound, held, read_closed;
    unsigned recv_ms,send_ms;
    unsigned name_len, peer_len, backlog, count;
    unsigned char name[110], peer_name[110];
    uint64_t pending[DW_BROKER_SLOTS];
};
struct client {
    size_t group;
    int fd, pending, replying, received_fd;
    size_t hdr_in, body_in, hdr_out, body_out;
    struct dw_broker_reply response;
    int64_t deadline;
    struct dw_broker_request req;
    unsigned char data[DW_SEQ_MAX];
};
struct broker {
    unsigned group_lanes[DW_BROKER_MAX_CLIENTS];
    int thread_lanes;
    struct endpoint slots[DW_BROKER_SLOTS];
    struct client clients[DW_BROKER_MAX_CLIENTS];
    size_t n, scan;
    uint64_t token;
    int virtual_pipes;
    int dynamic, cyclic_rights, nativewatch, nativeofd, nativewrite, pidfdstate, pidfdlife, nativestream, streamclose, namedstream, tcp4, udp4, tcpasync, pipeedge, pipemanaged;
    uint64_t serial;
};
static int64_t now_ms(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t)<0)return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
#endif
static int read_all(int fd,void *ptr,size_t len) {
    unsigned char *p=ptr;
    while(len){ssize_t n=recv(fd,p,len,0);if(n<0 && errno==EINTR)continue;
        if(n<=0){if(!n)errno=ECONNRESET;return -1;}p+=n;len-=(size_t)n;}
    return 0;
}
static int write_all(int fd,const void *ptr,size_t len) {
    const unsigned char *p=ptr;
    while(len){ssize_t n=send(fd,p,len,DW_B_NOSIG);if(n<0 && errno==EINTR)continue;
        if(n<=0){if(!n)errno=EPIPE;return -1;}p+=n;len-=(size_t)n;}
    return 0;
}
static int protect(int fd) {
    int d=fcntl(fd,F_GETFD);
    if(d<0 || fcntl(fd,F_SETFD,d|FD_CLOEXEC)<0)return -1;
#ifdef SO_NOSIGPIPE
    int one=1;if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof one)<0)return -1;
#endif
    return 0;
}
/* Explicitly bound private RPC lane. Caller retains FD ownership, and must
 * reserve the lane on its exclusively owned channel before starting a task.
 * No lazy allocation, no global RPC mutex, no fallback on wrong group. */
static _Thread_local int dw_lane_primary=-1, dw_lane_private=-1;
static _Thread_local pid_t dw_lane_pid;
int dw_broker_lane_bind(int primary,int lane){
    if(dw_lane_private>=0){errno=EBUSY;return -1;}
    if(primary<0||lane<0||primary==lane){errno=EINVAL;return -1;}
    int type=0;socklen_t len=sizeof type;
    struct sockaddr_storage peer;socklen_t plen=sizeof peer;
    if(fcntl(primary,F_GETFD)<0 || getsockopt(lane,SOL_SOCKET,SO_TYPE,&type,&len)<0 || getpeername(lane,(struct sockaddr*)&peer,&plen)<0)return -1;
    if(type!=SOCK_STREAM||peer.ss_family!=AF_UNIX){errno=EINVAL;return -1;}
    if(protect(lane)<0)return -1;
    dw_lane_primary=primary;dw_lane_private=lane;dw_lane_pid=getpid();return 0;
}
int dw_broker_lane_unbind(void){
    if(dw_lane_private<0){errno=ENOENT;return -1;}
    if(dw_lane_pid!=getpid()){errno=ECHILD;return -1;}
    int fd=dw_lane_private;dw_lane_private=dw_lane_primary=-1;dw_lane_pid=0;return fd;
}
static int dw_broker_lane_route(int fd){
    if(dw_lane_private<0)return fd;
    if(dw_lane_pid!=getpid()){errno=ECHILD;return -1;}
    if(fd!=dw_lane_primary){errno=EXDEV;return -1;}
    return dw_lane_private;
}

static int input_op(uint32_t op){return op==DW_B_SEND || op==DW_B_SEND_RIGHT || op==DW_B_SEND_RIGHTS || op==DW_B_BIND || op==DW_B_CONNECT || op==DW_B_FORK_CHANNEL || op==DW_B_WAIT_VECTOR || op==DW_B_PIPE_WRITE || op==DW_B_VPIPE_WRITE;}
static int output_op(uint32_t op){return op==DW_B_RECV || op==DW_B_RECV_RIGHT || op==DW_B_RECV_RIGHTS || op==DW_B_NAME || op==DW_B_ACCEPT || op==DW_B_EP_WAIT || op==DW_B_VPIPE_READ || op==DW_B_VPIPE_PEEK;}
int dw_broker_call(int fd,const struct dw_broker_request *q,const void *input,
                   struct dw_broker_reply *r,void *output,size_t cap) {
    fd=dw_broker_lane_route(fd);if(fd<0)return -1;
    if(!q || !r || (q->op==DW_B_FORK_CHANNEL || q->op==DW_B_THREAD_CHANNEL) || (q->op==DW_B_NATIVE_OPEN || q->op==DW_B_PIDFD_OPEN || q->op==DW_B_PIDFD_LIFE) || (q->op==DW_B_EP_NATIVE_CTL && q->flags==1) || q->length>DW_SEQ_MAX || (input_op(q->op) && q->length && !input) ||
       (output_op(q->op) && (q->length>cap || (q->length && !output)))){errno=EINVAL;return -1;}
    if(protect(fd)<0 || write_all(fd,q,sizeof *q)<0 ||
       (input_op(q->op) && write_all(fd,input,q->length)<0) || read_all(fd,r,sizeof *r)<0)return -1;
    if(r->length>cap || r->length>DW_SEQ_MAX || (r->length && !output)){errno=EPROTO;return -1;}
    if(read_all(fd,output,r->length)<0)return -1;
    if(r->error){errno=r->error;return -1;}return 0;
}
/* Private native-watch transport. Do not change the supplied OFD flags. */
static int native_fd_call(int fd,const struct dw_broker_request *q,int target,struct dw_broker_reply *r){
    fd=dw_broker_lane_route(fd);if(fd<0)return -1;
    if(protect(fd)<0||write_all(fd,q,sizeof *q)<0)return -1;
    unsigned char byte=0x46;struct iovec v={&byte,1};
    union {struct cmsghdr align;unsigned char data[CMSG_SPACE(sizeof(int))];} cbuf;
    memset(&cbuf,0,sizeof cbuf);
    struct msghdr m={0};m.msg_iov=&v;m.msg_iovlen=1;m.msg_control=cbuf.data;m.msg_controllen=sizeof cbuf.data;
    struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(int));memcpy(CMSG_DATA(c),&target,sizeof target);
    ssize_t n;do{n=sendmsg(fd,&m,DW_B_NOSIG);}while(n<0&&errno==EINTR);
    if(n!=1){if(n>=0)errno=EIO;return -1;}
    if(read_all(fd,r,sizeof *r)<0)return -1;
    if(r->length){errno=EPROTO;return -1;}
    if(r->error){errno=r->error;return -1;}return 0;
}
int dw_broker_ep_native_add(int fd,uint64_t ep,uint64_t token,int target,uint32_t events,uint64_t data){
    if(!ep||!token||target<0||(events&~(UINT32_C(0x59)|DW_B_EP_ONESHOT))){errno=EINVAL;return -1;}
    if(fcntl(target,F_GETFD)<0)return -1;
    struct dw_broker_request q={.op=DW_B_EP_NATIVE_CTL,.handle=ep,.target=token,.flags=1,.rights={0,events,data}};
    struct dw_broker_reply r;return native_fd_call(fd,&q,target,&r);
}
int dw_broker_native_open(int fd,int target,uint64_t *id){
    if(!id||target<0){errno=EINVAL;return -1;}
    if(fcntl(target,F_GETFD)<0)return -1;
    struct dw_broker_request q={.op=DW_B_NATIVE_OPEN};struct dw_broker_reply r;
    if(native_fd_call(fd,&q,target,&r)<0)return -1;
    if(!r.first){errno=EPROTO;return -1;}*id=r.first;return 0;
}
int dw_broker_pidfd_open(int fd,int target,uint64_t *id){
    if(!id||target<0){errno=EINVAL;return -1;}
    if(fcntl(target,F_GETFD)<0)return -1;
    struct dw_broker_request q={.op=DW_B_PIDFD_OPEN};struct dw_broker_reply r;
    if(native_fd_call(fd,&q,target,&r)<0)return -1;
    if(!r.first){errno=EPROTO;return -1;}*id=r.first;return 0;
}
int dw_broker_pidfd_life(int fd,uint64_t id,int target,uint32_t pid,uint64_t unique){
    if(!id||target<0||!pid||pid>INT_MAX||!unique){errno=EINVAL;return -1;}
    if(fcntl(target,F_GETFD)<0)return -1;
    struct dw_broker_request q={.op=DW_B_PIDFD_LIFE,.handle=id,.target=pid,.rights={unique}};struct dw_broker_reply r;
    return native_fd_call(fd,&q,target,&r);
}
/* SCM_RIGHTS travels in the request, while the caller owns BOTH ends.
 * The successful reply is the adoption acknowledgement. */
static int new_channel(int fd,const uint64_t *ids,size_t count,uint32_t op) {
    fd=dw_broker_lane_route(fd);if(fd<0)return -1;
    if(op==DW_B_FORK_CHANNEL&&dw_lane_private>=0){errno=EOPNOTSUPP;return -1;}
    if(count>DW_BROKER_SLOTS || (count&&!ids)){errno=EINVAL;return -1;}
    int sv[2];if(socketpair(AF_UNIX,SOCK_STREAM,0,sv)<0)return -1;
    struct dw_broker_request q={.op=op,.length=(uint32_t)(count*sizeof *ids)};
    struct dw_broker_reply r;
    if(protect(fd)<0||protect(sv[0])<0||protect(sv[1])<0||
       write_all(fd,&q,sizeof q)<0||write_all(fd,ids,q.length)<0)goto fail;
    unsigned char byte=0x46;struct iovec v={&byte,1};
    union {struct cmsghdr align;unsigned char data[CMSG_SPACE(sizeof(int))];} cbuf;
    memset(&cbuf,0,sizeof cbuf);
    struct msghdr m={0};m.msg_iov=&v;m.msg_iovlen=1;m.msg_control=cbuf.data;m.msg_controllen=sizeof cbuf.data;
    struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(int));memcpy(CMSG_DATA(c),&sv[1],sizeof(int));
    ssize_t n;do{n=sendmsg(fd,&m,DW_B_NOSIG);}while(n<0&&errno==EINTR);
    if(n!=1){if(n>=0)errno=EIO;goto fail;}
    if(read_all(fd,&r,sizeof r)<0)goto fail;
    if(r.length){errno=EPROTO;goto fail;}
    if(r.error){errno=r.error;goto fail;}
    close(sv[1]);return sv[0];
fail: {int e=errno;close(sv[0]);close(sv[1]);errno=e;return -1;}
}
int dw_broker_fork_channel(int fd,const uint64_t *ids,size_t count){return new_channel(fd,ids,count,DW_B_FORK_CHANNEL);}
int dw_broker_thread_channel(int fd){return new_channel(fd,NULL,0,DW_B_THREAD_CHANNEL);}
#ifndef DW_BROKER_CLIENT_ONLY
/* 1: complete; 0: wait; -1: malformed or disconnected. */
static int receive_control(struct client *c,int native) {
    unsigned char byte=0;struct iovec v={&byte,1};
    union {struct cmsghdr align;unsigned char data[CMSG_SPACE(8*sizeof(int))];} buf;
    memset(&buf,0,sizeof buf);
    struct msghdr m={0};m.msg_iov=&v;m.msg_iovlen=1;m.msg_control=buf.data;m.msg_controllen=sizeof buf.data;
    ssize_t n;do{n=recvmsg(c->fd,&m,0);}while(n<0&&errno==EINTR);
    if(n<0)return errno==EAGAIN||errno==EWOULDBLOCK?0:-1;
    int got=-1,bad=(n!=1||byte!=0x46||(m.msg_flags&MSG_CTRUNC));
    for(struct cmsghdr *h=CMSG_FIRSTHDR(&m);h;h=CMSG_NXTHDR(&m,h)){
        if(h->cmsg_level!=SOL_SOCKET||h->cmsg_type!=SCM_RIGHTS||h->cmsg_len<CMSG_LEN(0)){bad=1;continue;}
        size_t bytes=h->cmsg_len-CMSG_LEN(0);if(bytes%sizeof(int))bad=1;
        for(size_t j=0;j<bytes/sizeof(int);j++){int x;memcpy(&x,(unsigned char*)CMSG_DATA(h)+j*sizeof x,sizeof x);if(got<0)got=x;else{close(x);bad=1;}}
    }
    if(got<0||bad){if(got>=0)close(got);errno=EPROTO;return -1;}
    if(native){
        int flags=fcntl(got,F_GETFD);
        if(flags<0||fcntl(got,F_SETFD,flags|FD_CLOEXEC)<0){close(got);return -1;}
        c->received_fd=got;return 1;
    }
    int typ=0;socklen_t tl=sizeof typ;struct sockaddr_storage a;socklen_t al=sizeof a;
    if(getsockopt(got,SOL_SOCKET,SO_TYPE,&typ,&tl)<0||typ!=SOCK_STREAM||getpeername(got,(struct sockaddr*)&a,&al)<0||a.ss_family!=AF_UNIX||protect(got)<0){close(got);errno=EPROTO;return -1;}
    c->received_fd=got;return 1;
}
static struct endpoint *find(struct broker *b,uint64_t id) {
    if(!id)return NULL;
    for(size_t j=0;j<DW_BROKER_SLOTS;j++)if(b->slots[j].id==id)return &b->slots[j];
    return NULL;
}
static unsigned total(const struct endpoint *e) {
    unsigned n=(unsigned)e->held+e->inflight;for(size_t j=0;j<DW_BROKER_MAX_CLIENTS;j++)n+=e->refs[j];return n;
}
/* Pending children and queued rights are strong edges; peer links are weak. */
static int reaches(struct broker *b,struct endpoint *e,uint64_t target,uint64_t *seen){
    if(!e)return 0;
    if(e->id==target)return 1;
    uint64_t mask=UINT64_C(1)<<(size_t)(e-b->slots);
    if(*seen&mask)return 0;
    *seen|=mask;
    for(size_t j=0;j<e->count;j++)if(reaches(b,find(b,e->pending[j]),target,seen))return 1;
    for(size_t j=0;j<DW_SEQ_CREDITS;j++)for(size_t k=0;k<DW_BROKER_RIGHTS_MAX;k++)if(reaches(b,find(b,e->queued_right[j][k]),target,seen))return 1;
    return 0;
}
/* Store fd+1 so zero-initialized watches own no queue. */
static void edge_queue_close(struct broker_watch *w){
    if(w->edge_queue){close(w->edge_queue-1);w->edge_queue=0;}
}
static void watch_clear(struct broker_watch *w){edge_queue_close(w);memset(w,0,sizeof *w);}
static void retire(struct broker *b,struct endpoint *e);
static void release_right(struct broker *b,uint64_t id){
    struct endpoint *e=find(b,id);
    if(e&&e->inflight){--e->inflight;if(!total(e))retire(b,e);}
}
static void vp_cancel(struct virtual_pipe *p){p->reservation=0;p->owner_endpoint=0;p->reserved=0;p->owner=0;}
static void vp_epochs(struct broker *b,struct virtual_pipe *p){
    for(size_t j=0;j<DW_BROKER_SLOTS;j++)if(b->slots[j].vp==p){b->slots[j].read_epoch=p->fifo.read_epoch;b->slots[j].write_epoch=p->fifo.write_epoch;}
}
static void retire(struct broker *b,struct endpoint *e) {
    if(e->vp){
        struct virtual_pipe *p=e->vp;
        for(size_t j=0;j<DW_BROKER_SLOTS;j++)if(b->slots[j].epoll_object)
            for(unsigned k=0;k<DW_B_EP_WATCH;k++)if(!b->slots[j].watch[k].native&&b->slots[j].watch[k].id==e->id)watch_clear(&b->slots[j].watch[k]);
        if(e->vp_write)dw_pipe_close_write(&p->fifo);else{vp_cancel(p);dw_pipe_close_read(&p->fifo);}
        memset(e,0,sizeof *e);if(--p->endpoints==0)free(p);else vp_epochs(b,p);return;
    }
    if(e->native_object){
        /* Watches are weak: remove them before releasing the broker FD. */
        for(size_t j=0;j<DW_BROKER_SLOTS;j++)if(b->slots[j].epoll_object)
            for(unsigned k=0;k<DW_B_EP_WATCH;k++){
                struct broker_watch *w=&b->slots[j].watch[k];
                if(!w->native&&w->id==e->id)watch_clear(w);
            }
        if(e->native_object==3){munmap((void*)e->pidfd_word,sizeof(uint32_t));if(e->native_fd>=0)close(e->native_fd);}
        else close(e->native_fd);memset(e,0,sizeof *e);return;
    }
    if(e->epoll_object)for(unsigned j=0;j<DW_B_EP_WATCH;j++){if(e->watch[j].native)close(e->watch[j].native_fd);edge_queue_close(&e->watch[j]);}
    for(size_t j=0;j<DW_SEQ_CREDITS;j++)for(size_t k=0;k<DW_BROKER_RIGHTS_MAX;k++){
        uint64_t id=e->queued_right[j][k];e->queued_right[j][k]=0;release_right(b,id);
    }
    while(e->count){struct endpoint *child=find(b,e->pending[--e->count]);if(child){struct endpoint *peer=find(b,child->peer);if(peer)peer->error=ECONNRESET;child->held=0;if(!total(child))retire(b,child);}}
    struct endpoint *p=find(b,e->peer);
    if(p){p->peer=0;++p->read_epoch;++p->write_epoch;if(e->queued)p->error=ECONNRESET;}
    if(e->connected)dw_seq_close(&e->transport);
    memset(e,0,sizeof *e);
}
static unsigned client_refs(const struct endpoint *e){
    unsigned n=0;for(size_t i=0;i<DW_BROKER_MAX_CLIENTS;i++)n+=e->refs[i];return n;
}
static void mark_reachable(struct broker *b,struct endpoint *e,uint64_t *marked){
    if(!e)return;
    uint64_t bit=UINT64_C(1)<<(size_t)(e-b->slots);
    if(*marked&bit)return;
    *marked|=bit;
    for(size_t j=0;j<e->count;j++)mark_reachable(b,find(b,e->pending[j]),marked);
    for(size_t j=0;j<DW_SEQ_CREDITS;j++)for(size_t k=0;k<DW_BROKER_RIGHTS_MAX;k++)mark_reachable(b,find(b,e->queued_right[j][k]),marked);
}
/* Serialized mark/sweep. Roots are client-owned OFDs (including replies
 * already committed but not yet delivered). Pending children and queued
 * rights are strong edges. First detach every dead edge, WITHOUT recursive
 * retirement, then destroy dead vertices. A marked endpoint has a path
 * from a root and therefore cannot be freed by removal of dead edges. */
static void collect_cycles(struct broker *b){
    if(!b->cyclic_rights)return;
    _Static_assert(DW_BROKER_SLOTS<=64,"GC mask capacity");
    uint64_t marked=0,dead=0;
    for(size_t j=0;j<DW_BROKER_SLOTS;j++)if(b->slots[j].id&&client_refs(&b->slots[j]))mark_reachable(b,&b->slots[j],&marked);
    for(size_t j=0;j<DW_BROKER_SLOTS;j++)if(b->slots[j].id&&!(marked&(UINT64_C(1)<<j)))dead|=UINT64_C(1)<<j;
    for(size_t j=0;j<DW_BROKER_SLOTS;j++)if(dead&(UINT64_C(1)<<j)){
        struct endpoint *e=&b->slots[j];
        for(size_t k=0;k<DW_SEQ_CREDITS;k++)for(size_t l=0;l<DW_BROKER_RIGHTS_MAX;l++){
            struct endpoint *r=find(b,e->queued_right[k][l]);e->queued_right[k][l]=0;
            if(r&&r->inflight)--r->inflight;
        }
        while(e->count){
            struct endpoint *child=find(b,e->pending[--e->count]);
            if(child){struct endpoint *peer=find(b,child->peer);if(peer)peer->error=ECONNRESET;child->held=0;}
        }
    }
    for(size_t j=0;j<DW_BROKER_SLOTS;j++)if(dead&(UINT64_C(1)<<j))retire(b,&b->slots[j]);
}
static void drop(struct broker *b,size_t i) {
    struct client *c=&b->clients[i];if(c->fd<0)return;
    close(c->fd);c->fd=-1;c->pending=0;if(c->received_fd>=0){close(c->received_fd);c->received_fd=-1;}
    for(size_t j=0;j<DW_BROKER_SLOTS;j++){
        struct virtual_pipe *p=b->slots[j].vp;
        if(p&&p->reservation&&p->owner==i)vp_cancel(p);
    }
    if(--b->group_lanes[c->group]==0)for(size_t j=0;j<DW_BROKER_SLOTS;j++){
        struct endpoint *e=&b->slots[j];if(e->id && e->refs[c->group]){e->refs[c->group]=0;if(!total(e))retire(b,e);}
    }
    collect_cycles(b);
    while(b->scan>1&&b->clients[b->scan-1].fd<0)--b->scan;
}
static int fork_channel(struct broker *b,size_t i) {
    struct client *c=&b->clients[i];
    if(!b->dynamic)return EOPNOTSUPP;
    int same=c->req.op==DW_B_THREAD_CHANNEL;
    if(same&&!b->thread_lanes)return EOPNOTSUPP;
    size_t count=c->req.length/sizeof(uint64_t),j;
    struct endpoint *refs[DW_BROKER_SLOTS];
    for(j=0;j<count;j++){
        uint64_t id;memcpy(&id,c->data+j*sizeof id,sizeof id);
        refs[j]=find(b,id);if(!refs[j]||!refs[j]->refs[b->clients[i].group])return EBADF;
        for(size_t k=0;k<j;k++)if(refs[k]==refs[j])return EINVAL;
    }
    size_t target;for(target=0;target<b->n;target++)if(b->clients[target].fd<0)break;
    if(target==b->n)return EAGAIN;
    size_t group=c->group;
    if(!same){for(group=0;group<b->n;group++)if(!b->group_lanes[group])break; if(group==b->n)return EAGAIN;}
    if(c->received_fd<0)return EPROTO;
    int fd=c->received_fd,fl=fcntl(fd,F_GETFL);
    if(fl<0||fcntl(fd,F_SETFL,fl|O_NONBLOCK)<0)return errno;
    struct client *child=&b->clients[target];memset(child,0,sizeof *child);child->fd=fd;child->received_fd=-1;
    child->group=group;++b->group_lanes[group];
    for(j=0;j<count;j++)refs[j]->refs[group]=1;
    if(target>=b->scan)b->scan=target+1;
    c->received_fd=-1;return 0;
}
static int allocate(struct broker *b,size_t i,struct dw_broker_reply *r) {
    struct endpoint *a=NULL,*z=NULL;
    for(size_t j=0;j<DW_BROKER_SLOTS;j++)if(!b->slots[j].id){if(!a)a=&b->slots[j];else{z=&b->slots[j];break;}}
    if(!z)return EMFILE;
    if(b->serial>UINT64_MAX-2)return EOVERFLOW;
    if(dw_seq_pair(&a->transport,&z->transport)<0)return errno;
    a->connected=z->connected=1;a->id=++b->serial;z->id=++b->serial;a->peer=z->id;z->peer=a->id;
    a->nonblock=z->nonblock=!!b->clients[i].req.flags;a->refs[b->clients[i].group]=z->refs[b->clients[i].group]=1;r->first=a->id;r->second=z->id;return 0;
}
static int vp_ready(struct endpoint *e){return e->vp_write?dw_pipe_write_ready(&e->vp->fifo):dw_pipe_read_ready(&e->vp->fifo);}
static int ready(struct broker *b,struct endpoint *e) {
    if(e->vp)return vp_ready(e);
    if(!e->connected)return e->listening?(e->count?POLLIN:0):POLLOUT|POLLHUP;
    struct endpoint *p=find(b,e->peer);int events=0;
    struct pollfd f={e->transport.data,POLLIN,0};
    if(poll(&f,1,0)<0)return -1;
    int rd=e->read_closed||!p||p->transport.tx_closed;
    int wr=e->transport.tx_closed||!p||p->read_closed;
    if((f.revents&POLLIN)||rd)events|=POLLIN;
    if(rd&&wr)events|=POLLHUP;
    if(e->error)events|=POLLERR;
    if(wr)events|=POLLOUT;
    else{int n=dw_seq_credit_ready(&e->transport);if(n<0)return -1;if(n)events|=POLLOUT;}
    return events;
}
static struct endpoint *free_slot(struct broker *b){for(size_t j=0;j<DW_BROKER_SLOTS;j++)if(!b->slots[j].id)return &b->slots[j];return NULL;}
static struct endpoint *bound_slot(struct broker *b,const unsigned char *name,unsigned len){for(size_t j=0;j<DW_BROKER_SLOTS;j++){struct endpoint *e=&b->slots[j];if(e->id&&e->bound&&e->name_len==len&&!memcmp(e->name,name,len))return e;}return NULL;}
static void address_reply(struct client *c,struct dw_broker_reply *r,const unsigned char *name,unsigned len){
    if(!len){c->data[0]=1;c->data[1]=0;len=2;}else memcpy(c->data,name,len);
    r->length=len;r->result=(int)len;
}
static int named_op(struct broker *b,size_t i,struct endpoint *e,struct dw_broker_reply *r){
    struct client *c=&b->clients[i];const struct dw_broker_request *q=&c->req;
    if(q->op==DW_B_SOCKET){e=free_slot(b);if(!e)return EMFILE;if(b->serial==UINT64_MAX)return EOVERFLOW;e->id=++b->serial;e->named=1;e->nonblock=!!q->flags;e->refs[b->clients[i].group]=1;r->first=e->id;return 0;}
    if(!e||!e->refs[b->clients[i].group])return EBADF;
    if(q->op==DW_B_ACCEPTCONN){r->result=e->listening;return 0;}
    if(!e->named && q->op!=DW_B_NAME)return EOPNOTSUPP;
    if(q->op==DW_B_BIND||q->op==DW_B_CONNECT){if(q->length<4||q->length>110||c->data[0]!=1||c->data[1]||c->data[2])return EINVAL;}
    switch(q->op){
    case DW_B_BIND:
        if(e->bound||e->connected)return EINVAL;
        if(bound_slot(b,c->data,q->length))return EADDRINUSE;
        e->bound=1;e->name_len=q->length;memcpy(e->name,c->data,q->length);return 0;
    case DW_B_LISTEN:
        if(!e->bound||e->connected)return EINVAL;
        e->listening=1;e->backlog=q->target>=DW_BROKER_SLOTS?DW_BROKER_SLOTS-1:(unsigned)q->target;return 0;
    case DW_B_CONNECT:{
        if(e->connected)return EISCONN;
        if(e->listening)return EINVAL;
        struct endpoint *l=bound_slot(b,c->data,q->length);
        if(!l||!l->listening)return ECONNREFUSED;
        if(l->count>l->backlog||l->count>=DW_BROKER_SLOTS)return EAGAIN;
        struct endpoint *p=free_slot(b);if(!p)return EMFILE;if(b->serial==UINT64_MAX)return EOVERFLOW;
        if(dw_seq_pair(&e->transport,&p->transport)<0)return errno;
        p->id=++b->serial;p->named=p->connected=p->held=1;e->connected=1;e->peer=p->id;p->peer=e->id;
        p->name_len=l->name_len;memcpy(p->name,l->name,l->name_len);
        p->peer_len=e->name_len;memcpy(p->peer_name,e->name,e->name_len);
        e->peer_len=l->name_len;memcpy(e->peer_name,l->name,l->name_len);
        l->pending[l->count++]=p->id;++l->read_epoch;++e->write_epoch;return 0;}
    case DW_B_ACCEPT:{
        if(!e->listening)return EINVAL;
        if(!e->count)return EAGAIN;
        struct endpoint *p=find(b,e->pending[0]);if(!p||!p->held)return EIO;
        --e->count;memmove(e->pending,e->pending+1,e->count*sizeof e->pending[0]);
        p->held=0;p->refs[b->clients[i].group]=1;p->nonblock=!!q->flags;r->first=p->id;
        address_reply(c,r,p->peer_name,p->peer_len);return 0;}
    case DW_B_NAME:
        if(q->flags&&!e->connected)return ENOTCONN;
        address_reply(c,r,q->flags?e->peer_name:e->name,q->flags?e->peer_len:e->name_len);return 0;
    default:return EINVAL;
    }
}
/* Return errno, or EAGAIN for a still-pending request. Broker serializes all
 * mutations; blocking is a pending RPC, never a blocking transport call. */
static uint32_t native_ep_ready(struct broker_watch *,int,int *);
/* Connected AF_UNIX SOCK_STREAM only. Do not query SO_ERROR or consume
 * payload, and do not apply the pipe-specific FIONREAD/EOF normalization.
 * RDHUP, ET and exact cross-platform shutdown masks remain out of scope. */
static uint32_t native_stream_ready(int fd,uint32_t mask,int *error){
    struct pollfd p={fd,POLLIN|POLLOUT,0};int rc;
    do{rc=poll(&p,1,0);}while(rc<0&&errno==EINTR);
    if(rc<0){*error=errno;return 0;}
    if(p.revents&POLLNVAL){*error=EBADF;return 0;}
    uint32_t v=0;
    if(p.revents&POLLIN)v|=0x41;
    if(p.revents&POLLOUT)v|=0x104;
    if(p.revents&POLLERR)v|=8;
    if(p.revents&POLLHUP)v|=0x51; /* connected stream EOF is readable */
    return v&(mask|0x18u);
}
/* Opt-in directional EOF normalization for connected UNIX streams.
 * kqueue is private and temporary; no socket data or SO_ERROR is consumed.
 * Keep native ET disabled.  Darwin and Linux send-buffer policies differ. */
static uint32_t native_stream_close_ready(int fd,uint32_t mask,int *error){
    struct pollfd p={fd,POLLIN|POLLOUT,0};int rc;
#ifndef __APPLE__
    p.events|=0x2000; /* Linux POLLRDHUP */
#endif
    do{rc=poll(&p,1,0);}while(rc<0&&errno==EINTR);
    if(rc<0){*error=errno;return 0;}
    if(p.revents&POLLNVAL){*error=EBADF;return 0;}
    uint32_t v=0;
    if(p.revents&POLLIN)v|=0x41;
    if(p.revents&POLLOUT)v|=0x104;
    if(p.revents&POLLERR)v|=8;
#ifdef __APPLE__
    int q=kqueue();if(q<0){*error=errno;return 0;}
    struct kevent add[2],out[2];struct timespec zero={0,0};
    EV_SET(&add[0],fd,EVFILT_READ,EV_ADD|EV_ENABLE,0,0,NULL);
    EV_SET(&add[1],fd,EVFILT_WRITE,EV_ADD|EV_ENABLE,0,0,NULL);
    do{rc=kevent(q,add,2,out,2,&zero);}while(rc<0&&errno==EINTR);
    int saved=errno;close(q);
    if(rc<0){*error=saved;return 0;}
    int reof=0,weof=0;
    /* In particular Darwin poll can suppress POLLOUT when read EOF is set.
     * A write filter without EOF independently confirms reverse readiness. */
    for(int i=0;i<rc;i++){
        if(out[i].flags&EV_ERROR){*error=out[i].data?(int)out[i].data:EIO;return 0;}
        if(out[i].fflags&&(out[i].flags&EV_EOF))v|=8;
        if(out[i].filter==EVFILT_READ){v|=0x41;reof=!!(out[i].flags&EV_EOF);}
        if(out[i].filter==EVFILT_WRITE){weof=!!(out[i].flags&EV_EOF);if(!weof)v|=0x104;}
    }
    if(reof)v|=0x2041;
    if(reof&&weof)v|=0x10;
#else
    if(p.revents&0x2000)v|=0x2041;
    if(p.revents&POLLHUP)v|=0x10;
#endif
    return v&(mask|0x18u);
}
/* Listener read readiness is accept-queue readiness, not data/EOF.
 * Do not sample SO_ERROR or advertise reverse-direction write readiness. */
static uint32_t named_stream_ready(struct broker *b,int fd,uint32_t mask,int *error){
#ifndef __APPLE__
    (void)b;
#endif
    int listening=0;
#ifdef __APPLE__
    /* XNU does not expose SO_ACCEPTCONN through getsockopt on this path.
     * Inspect only our own received socket FD; do not consume SO_ERROR.
     * The kernel reports socket options from the shared OFD, including
     * listen() performed in a different process after SCM_RIGHTS. */
    struct socket_fdinfo info;memset(&info,0,sizeof info);errno=0;
    int n=proc_pidfdinfo(getpid(),fd,PROC_PIDFDSOCKETINFO,&info,(int)sizeof info);
    if(n!=(int)sizeof info){*error=(n<=0&&errno)?errno:EIO;return 0;}
    if(info.psi.soi_type!=SOCK_STREAM||(info.psi.soi_family!=AF_UNIX&&!(b->tcp4&&info.psi.soi_family==AF_INET&&info.psi.soi_protocol==IPPROTO_TCP))){*error=EOPNOTSUPP;return 0;}
    listening=!!(info.psi.soi_options&SO_ACCEPTCONN);
    if(b->tcpasync&&!listening&&info.psi.soi_family==AF_INET){
        uint32_t v=0;
        unsigned state=(unsigned short)info.psi.soi_state;
        /* A TCP handshake is not writable merely because the send buffer
         * is empty. The snapshot is observational: SO_ERROR remains owned
         * by the application. No per-alias cached error is introduced. */
        /* XNU terminal shutdown can coexist with transitional flags.
         * Resolve the terminal snapshot before the handshake branch;
         * an observed socket error is not read/cleared via getsockopt. */
        const unsigned closed=SOI_S_CANTSENDMORE|SOI_S_CANTRCVMORE;
        if((state&SOI_S_ISDISCONNECTED)||((state&closed)==closed)||
           (info.psi.soi_error&&!(state&(SOI_S_ISCONNECTED|SOI_S_ISDISCONNECTING)))){
            v=0x2155u; /* read EOF, write completion, HUP and RDHUP */
            if(info.psi.soi_error)v|=8;
            return v&(mask|0x18u);
        }
        if(state&SOI_S_ISCONNECTING)return 0;
        if(!(state&(SOI_S_ISCONNECTED|SOI_S_ISDISCONNECTING|closed)))
            return 0x114u&(mask|0x18u); /* fresh/bound TCP */
        v=native_stream_close_ready(fd,mask,error);
        if(!*error&&info.psi.soi_error)v|=8;
        return v;
    }
#else
    socklen_t len=sizeof listening;
    if(getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&listening,&len)<0){*error=errno;return 0;}
#endif
    if(!listening)return native_stream_close_ready(fd,mask,error);
    struct pollfd p={fd,POLLIN,0};int rc;
    do{rc=poll(&p,1,0);}while(rc<0&&errno==EINTR);
    if(rc<0){*error=errno;return 0;}
    if(p.revents&POLLNVAL){*error=EBADF;return 0;}
    uint32_t v=0;if(p.revents&POLLIN)v|=0x41;if(p.revents&POLLERR)v|=8;if(p.revents&POLLHUP)v|=16;
    return v&(mask|0x18u);
}
/* UDP records, including empty records, are data, not stream EOF.
 * Do not read SO_ERROR or FIONREAD: neither is needed for LT readiness.
 * Shutdown, asynchronous errors and ET are not normalized by this pilot. */
static uint32_t native_udp4_ready(int fd,uint32_t mask,int *error){
    struct pollfd p={fd,POLLIN|POLLOUT,0};int rc;
    do{rc=poll(&p,1,0);}while(rc<0&&errno==EINTR);
    if(rc<0){*error=errno;return 0;}
    if(p.revents&POLLNVAL){*error=EBADF;return 0;}
    uint32_t v=0;
    if(p.revents&POLLIN)v|=0x41;
    if(p.revents&POLLOUT)v|=0x104;
    if(p.revents&POLLERR)v|=8;
    if(p.revents&POLLHUP)v|=16;
    return v&(mask|0x18u);
}
static uint32_t ep_ready(struct broker *b,struct endpoint *e,uint32_t mask,int *error){
    if(e->native_object==5)return native_udp4_ready(e->native_fd,mask,error);
    if(e->native_object==3){
        uint32_t v=__atomic_load_n(e->pidfd_word,__ATOMIC_ACQUIRE);
        if(v>2||v<e->pidfd_seen){*error=EIO;return 0;}
        e->pidfd_seen=v;
#ifdef __APPLE__
        /* The published word and independent observation are monotonic
         * separately. A slow publisher cannot undo a confirmed death. */
        if(e->native_fd>=0&&v<2&&e->pidfd_observed<2){
            int life=wsl028g1_state(e->native_fd);
            if(life<0){*error=errno;return 0;}
            if(life){
                int state=wsl028g3b3_observe((pid_t)e->pidfd_pid,e->pidfd_unique);
                if(state<0){*error=errno;return 0;}
                if((state==1||state==2)&&(uint32_t)state>e->pidfd_observed)e->pidfd_observed=(uint32_t)state;
            }
        }
        if(v<e->pidfd_observed)v=e->pidfd_observed;
#endif
        return (v?(v==2?0x51u:0x41u):0u)&(mask|0x18u);
    }
    if(e->native_object==4&&b->namedstream)return named_stream_ready(b,e->native_fd,mask,error);
    if(e->native_object==4)return b->streamclose?native_stream_close_ready(e->native_fd,mask,error):native_stream_ready(e->native_fd,mask,error);
    if(e->native_object){struct broker_watch w={.native_fd=e->native_fd,.events=mask};return native_ep_ready(&w,e->native_object==2,error);}
    int n=ready(b,e);if(n<0){*error=errno;return 0;}
    uint32_t v=0;if(n&POLLIN)v|=0x41;if(n&POLLOUT)v|=0x104;if(n&POLLERR)v|=8;if(n&POLLHUP)v|=16;
    struct endpoint *p=find(b,e->peer);if(!e->vp&&e->connected&&(e->read_closed||!p||p->transport.tx_closed))v|=0x2000;
    return v&(mask|0x18);
}
/* Only read-side FIFO descriptors are admitted. Explicit token lifecycle;
 * no guest fd identity inference, and no ET promise for native readiness. */
static int native_ep_ctl(struct broker *b,size_t i,struct endpoint *ep){
    struct client *c=&b->clients[i];const struct dw_broker_request *q=&c->req;
    if(!b->nativewatch)return EOPNOTSUPP;
    if(!ep||!ep->epoll_object||!ep->refs[b->clients[i].group])return EBADF;
    struct broker_watch *w=NULL,*empty=NULL;
    for(unsigned j=0;j<DW_B_EP_WATCH;j++){
        struct broker_watch *x=&ep->watch[j];
        if(!x->native&&x->id&&!find(b,x->id))watch_clear(x);
        if(x->native&&x->id==q->target)w=x;
        if(!x->id&&!empty)empty=x;
    }
    if(q->flags==1){
        if(w)return EEXIST;if(!empty)return ENOSPC;
        int fd=c->received_fd;struct stat st;
        if(fd<0)return EBADF;
        if(fstat(fd,&st)<0)return errno;
        int fl=fcntl(fd,F_GETFL);if(fl<0)return errno;
        if(!S_ISFIFO(st.st_mode)||(fl&O_ACCMODE)!=O_RDONLY)return EOPNOTSUPP;
        w=empty;*w=(struct broker_watch){.id=q->target,.native=1,.native_fd=fd};c->received_fd=-1;
    }else{
        if(!w)return ENOENT;
        if(q->flags==2){close(w->native_fd);memset(w,0,sizeof *w);return 0;}
    }
    w->events=(uint32_t)q->rights[1];w->data=q->rights[2];w->armed=1;return 0;
}
static short native_pollmask(const struct broker_watch *w,int writing){return writing?((w->events&0x104)?POLLOUT:0):((w->events&0x41)?POLLIN:0);}
static uint32_t native_ep_ready(struct broker_watch *w,int writing,int *err){
    /* Observe read-side EOF even when the guest requests no read events.
     * Only the final Linux mask controls which bits are delivered. */
    struct pollfd p={w->native_fd,writing?POLLOUT:POLLIN,0};
    int rc;do{rc=poll(&p,1,0);}while(rc<0&&errno==EINTR);
    if(rc<0){*err=errno;return 0;}
    if(p.revents&POLLNVAL){*err=EBADF;return 0;}
    if(writing){
        /* XNU reports write-side EOF as HUP, Linux as ERR. Keep native
         * output readiness only when actually reported; Darwin cannot
         * distinguish full from nonfull at EOF in this foundation. */
        uint32_t v=0;if(p.revents&POLLOUT)v|=0x104;
        if(p.revents&(POLLERR|POLLHUP))v|=8;
        return v&(w->events|8);
    }
    uint32_t v=0;if(p.revents&POLLIN)v|=0x41;if(p.revents&POLLERR)v|=8;if(p.revents&POLLHUP)v|=16;
    /* Darwin poll may report readable EOF as POLLIN|POLLHUP. Linux
     * anonymous pipe readiness reports EPOLLIN only for queued bytes.
     * Keep HUP (including when unrequested), and never consume data. */
    if(p.revents&POLLHUP){
        int bytes=0,rc2;do{rc2=ioctl(w->native_fd,FIONREAD,&bytes);}while(rc2<0&&errno==EINTR);
        if(rc2<0){*err=errno;return 0;}
        if(bytes>0)v|=0x41;else v&=~UINT32_C(0x41);
    }
    return v&(w->events|0x18);
}
static int native_open(struct broker *b,size_t i,struct dw_broker_reply *r){
    if(!b->nativeofd)return EOPNOTSUPP;
    struct client *c=&b->clients[i];int fd=c->received_fd;struct stat st;
    if(fd<0)return EBADF;if(fstat(fd,&st)<0){int err=errno;if(b->namedstream)fprintf(stderr,"WSL029F684C_NATIVE_OPEN fstat errno=%d\n",err);return err;}
    int fl=fcntl(fd,F_GETFL);if(fl<0){int err=errno;if(b->namedstream)fprintf(stderr,"WSL029F684C_NATIVE_OPEN getfl errno=%d\n",err);return err;}
    int writing=(fl&O_ACCMODE)==O_WRONLY,kind=writing?2:1;
    if(S_ISSOCK(st.st_mode)&&b->nativestream){
        int type=0;socklen_t len=sizeof type;
        struct sockaddr_storage local,peer;socklen_t ll=sizeof local,pl=sizeof peer;
        if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&len)<0)return errno;
        if((fl&O_ACCMODE)!=O_RDWR)return EOPNOTSUPP;
        if(type==SOCK_DGRAM&&b->udp4){
#ifdef __APPLE__
            struct socket_fdinfo info;memset(&info,0,sizeof info);errno=0;
            int n=proc_pidfdinfo(getpid(),fd,PROC_PIDFDSOCKETINFO,&info,(int)sizeof info);
            if(n!=(int)sizeof info)return (n<=0&&errno)?errno:EIO;
            if(info.psi.soi_type!=SOCK_DGRAM||info.psi.soi_family!=AF_INET||info.psi.soi_protocol!=IPPROTO_UDP)return EOPNOTSUPP;
#else
            if(getsockname(fd,(struct sockaddr*)&local,&ll)<0)return errno;
            if(local.ss_family!=AF_INET)return EOPNOTSUPP;
            int protocol=0;socklen_t plen=sizeof protocol;
            if(getsockopt(fd,SOL_SOCKET,SO_PROTOCOL,&protocol,&plen)<0)return errno;
            if(protocol!=IPPROTO_UDP)return EOPNOTSUPP;
#endif
            kind=5;
            goto allocate_native;
        }
        if(type!=SOCK_STREAM)return EOPNOTSUPP;
        /* Named UNIX streams are admitted by their immutable local domain,
         * not by a live peer. A queued connection may have closed before
         * accept, while its unread bytes and EOF remain observable. */
        if(b->namedstream){
#ifdef __APPLE__
            struct socket_fdinfo info;memset(&info,0,sizeof info);errno=0;
            int n=proc_pidfdinfo(getpid(),fd,PROC_PIDFDSOCKETINFO,&info,(int)sizeof info);
            if(n!=(int)sizeof info){int err=(n<=0&&errno)?errno:EIO;fprintf(stderr,"WSL029F684C_NATIVE_OPEN socketinfo errno=%d\n",err);return err;}
            if(info.psi.soi_type!=SOCK_STREAM||(info.psi.soi_family!=AF_UNIX&&!(b->tcp4&&info.psi.soi_family==AF_INET&&info.psi.soi_protocol==IPPROTO_TCP)))return EOPNOTSUPP;
#else
            if(getsockname(fd,(struct sockaddr*)&local,&ll)<0)return errno;
            if(local.ss_family!=AF_UNIX){
                if(!b->tcp4||local.ss_family!=AF_INET)return EOPNOTSUPP;
                int protocol=0;socklen_t plen=sizeof protocol;
                if(getsockopt(fd,SOL_SOCKET,SO_PROTOCOL,&protocol,&plen)<0)return errno;
                if(protocol!=IPPROTO_TCP)return EOPNOTSUPP;
            }
#endif
        }else{
            if(getsockname(fd,(struct sockaddr*)&local,&ll)<0)return errno;
            if(local.ss_family!=AF_UNIX)return EOPNOTSUPP;
            if(getpeername(fd,(struct sockaddr*)&peer,&pl)<0){
                if(errno!=ENOTCONN)return errno;
                return EOPNOTSUPP;
            }else if(peer.ss_family!=AF_UNIX)return EOPNOTSUPP;
        }
        kind=4;
    }else if(!S_ISFIFO(st.st_mode)||((fl&O_ACCMODE)!=O_RDONLY&&!(writing&&b->nativewrite)))return EOPNOTSUPP;
allocate_native:;
    struct endpoint *e=free_slot(b);if(!e)return EMFILE;
    if(b->serial==UINT64_MAX)return EOVERFLOW;
    memset(e,0,sizeof *e);e->id=++b->serial;e->native_object=kind;e->native_fd=fd;e->refs[b->clients[i].group]=1;
    c->received_fd=-1;r->first=e->id;return 0;
}
/* The publisher is trusted engine code, never a guest-selected path or FD.
 * Separate type preserves PIDFD semantics, not ordinary pipe EOF semantics. */
static int pidfd_open(struct broker *b,size_t i,struct dw_broker_reply *r){
    if(!b->pidfdstate)return EOPNOTSUPP;
    int fd=b->clients[i].received_fd;struct stat st;
    if(fd<0)return EBADF;if(fstat(fd,&st)<0)return errno;
    int fl=fcntl(fd,F_GETFL);if(fl<0)return errno;
    if(!S_ISREG(st.st_mode)||st.st_nlink!=0||st.st_size!=sizeof(uint32_t)||(fl&O_ACCMODE)!=O_RDONLY)return EINVAL;
    struct endpoint *e=free_slot(b);if(!e)return EMFILE;
    if(b->serial==UINT64_MAX)return EOVERFLOW;
    void *p=mmap(NULL,sizeof(uint32_t),PROT_READ,MAP_SHARED,fd,0);if(p==MAP_FAILED)return errno;
    uint32_t state=__atomic_load_n((const uint32_t*)p,__ATOMIC_ACQUIRE);
    if(state>2){munmap(p,sizeof(uint32_t));return EINVAL;}
    memset(e,0,sizeof *e);e->id=++b->serial;e->native_object=3;e->native_fd=-1;e->pidfd_word=p;e->pidfd_seen=state;e->refs[b->clients[i].group]=1;
    r->first=e->id;return 0; /* reply closes transferred FD, mapping remains */
}
static int pidfd_life(struct broker *b,size_t i,struct endpoint *e){
    if(!b->pidfdlife)return EOPNOTSUPP;
    if(!e||!e->refs[b->clients[i].group]||e->native_object!=3)return EBADF;
    if(e->native_fd>=0)return EEXIST;
#ifdef __APPLE__
    struct client *c=&b->clients[i];const struct dw_broker_request *q=&c->req;
    int fd=c->received_fd;struct stat st;
    if(fd<0)return EBADF;
    if(fstat(fd,&st)<0)return errno;
    int fl=fcntl(fd,F_GETFL);if(fl<0)return errno;
    if(!S_ISFIFO(st.st_mode)||(fl&O_ACCMODE)!=O_RDONLY)return EINVAL;
    int life=wsl028g1_state(fd);if(life<0)return errno;
    struct wsl028g3b3_reply identity;int rc=wsl028g3b3_snapshot((pid_t)q->target,&identity);
    if(rc<0)return errno;
    if(rc==0&&identity.ident.unique!=q->rights[0])return ESRCH;
    if(rc==1&&!life)return ESRCH;
    if(rc==1){int state=wsl028g3b3_observe((pid_t)q->target,q->rights[0]);if(state<0)return errno;if(state!=2)return ESRCH;e->pidfd_observed=2;}
    e->native_fd=fd;e->pidfd_pid=(uint32_t)q->target;e->pidfd_unique=q->rights[0];c->received_fd=-1;
    return 0;
#else
    return EOPNOTSUPP;
#endif
}
/* Native read-pipe ET pilot. A private queue per watch preserves alias
 * keys and avoids losing drain/refill cycles between broker RPCs.
 * Darwin EV_CLEAR is a notification source, not a proof of Linux ET:
 * XNU can notify on reads as well as writes. Do not enable in the guest
 * until differential edge semantics have been resolved. */
static int pipeedge_open(int fd,uint32_t mask){
#if defined(__APPLE__)
    (void)mask;
    int q=kqueue();if(q<0)return -1;
    if(fcntl(q,F_SETFD,FD_CLOEXEC)<0)goto fail;
    struct kevent ev;EV_SET(&ev,fd,EVFILT_READ,EV_ADD|EV_ENABLE|EV_CLEAR,0,0,NULL);
    if(kevent(q,&ev,1,NULL,0,NULL)<0)goto fail;
#elif defined(__linux__)
    int q=epoll_create1(EPOLL_CLOEXEC);if(q<0)return -1;
    struct epoll_event ev={.events=(mask&0x59)|EPOLLET};
    if(epoll_ctl(q,EPOLL_CTL_ADD,fd,&ev)<0)goto fail;
#else
    (void)fd;(void)mask;errno=ENOTSUP;return -1;
#endif
#if defined(__APPLE__) || defined(__linux__)
    if(q==INT_MAX){errno=EMFILE;goto fail;}
    return q;
fail: {int saved=errno;close(q);errno=saved;return -1;}
#endif
}
static int pipeedge_take(int q){
    int n;
#ifdef __APPLE__
    struct kevent ev;struct timespec zero={0,0};
    do{n=kevent(q,NULL,0,&ev,1,&zero);}while(n<0&&errno==EINTR);
    if(n>0&&(ev.flags&EV_ERROR)){errno=ev.data?(int)ev.data:EIO;return -1;}
#elif defined(__linux__)
    struct epoll_event ev;do{n=epoll_wait(q,&ev,1,0);}while(n<0&&errno==EINTR);
#else
    (void)q;errno=ENOTSUP;n=-1;
#endif
    return n;
}
static int shared_ep_op(struct broker *b,size_t i,struct endpoint *ep,struct dw_broker_reply *r){
    struct client *c=&b->clients[i];const struct dw_broker_request *q=&c->req;
    if(q->op==DW_B_EP_CREATE){ep=free_slot(b);if(!ep)return EMFILE;if(b->serial==UINT64_MAX)return EOVERFLOW;
        memset(ep,0,sizeof *ep);ep->id=++b->serial;ep->epoll_object=1;ep->refs[b->clients[i].group]=1;r->first=ep->id;return 0;}
    if(!ep||!ep->refs[b->clients[i].group]||!ep->epoll_object)return EBADF;
    if(q->op==DW_B_EP_CTL){
        struct endpoint *e=find(b,q->target);if(!e||!e->refs[b->clients[i].group])return EBADF;if(e->epoll_object)return EOPNOTSUPP;
        if(e->native_object&&q->flags!=2&&(q->rights[1]&~(uint64_t)((e->native_object==3?DW_B_EP_MASK|DW_B_EP_ET:e->native_object==4&&b->streamclose?0x215d:(e->native_object==2||e->native_object==4||e->native_object==5)?0x15d:0x59)|DW_B_EP_ONESHOT|((e->native_object==1&&b->pipeedge)?DW_B_EP_ET:0))))return EINVAL;
        struct broker_watch *w=NULL,*empty=NULL;
        for(unsigned j=0;j<DW_B_EP_WATCH;j++){struct broker_watch *x=&ep->watch[j];
            if(x->native)continue;
            if(x->id&&!find(b,x->id))watch_clear(x);
            if(x->id==e->id&&x->key==(uint32_t)q->rights[0])w=x;
            if(!x->id&&!empty)empty=x;}
        if(q->flags==1&&w)return EEXIST;if(q->flags!=1&&!w)return ENOENT;
        if(q->flags==2){watch_clear(w);return 0;}
        if(!w)w=empty;if(!w)return ENOSPC;
        uint32_t mask=(uint32_t)q->rights[1];int err=0,edge=0;
        if(e->native_object==1&&(mask&DW_B_EP_ET)){
            if(b->pipemanaged&&!e->pipe_peer)return EOPNOTSUPP;
            int fd=pipeedge_open(e->native_fd,mask);if(fd<0)return errno;edge=fd+1;
        }
        uint32_t state=ep_ready(b,e,mask,&err);if(err){if(edge)close(edge-1);return err;}
        /* Commit only after the new registration succeeds; failed MOD
         * leaves the old watch and pending events intact. */
        edge_queue_close(w);
        *w=(struct broker_watch){.id=e->id,.data=q->rights[2],.rd=e->read_epoch,.wr=e->write_epoch,.key=(uint32_t)q->rights[0],.events=mask,.last=state,.armed=1,.pending=(edge&&!(b->pipemanaged&&e->pipe_peer))?0:state!=0,.edge_queue=edge};return 0;
    }
    unsigned cap=q->length/sizeof(struct dw_broker_event),n=0,last=ep->cursor;
    for(unsigned k=0;k<DW_B_EP_WATCH;k++){
        unsigned j=(ep->cursor+k)%DW_B_EP_WATCH;struct broker_watch *w=&ep->watch[j];if(!w->id)continue;
        struct endpoint *e=w->native?NULL:find(b,w->id);if(!w->native&&!e){watch_clear(w);continue;}if(!w->armed)continue;
        if(w->edge_queue){
            /* Leave undelivered kernel notifications queued when maxevents
             * is exhausted. No raw FD level polling in the ET path. */
            if(n==cap)continue;
            int notice=pipeedge_take(w->edge_queue-1);if(notice<0)return errno;if(!notice&&!(b->pipemanaged&&e&&e->pipe_peer))continue;
        }
        int err=0;uint32_t v=w->native?native_ep_ready(w,0,&err):ep_ready(b,e,w->events,&err);if(err)return err;
        if((w->events&DW_B_EP_ET)&&(!w->edge_queue||(b->pipemanaged&&e&&e->pipe_peer))){uint32_t activity=0;if(w->rd!=e->read_epoch)activity|=0x2041;if(w->wr!=e->write_epoch)activity|=0x104;
            if(v&(~w->last|activity))w->pending=1;if(!v)w->pending=0;
            w->rd=e->read_epoch;w->wr=e->write_epoch;w->last=v;if(!w->pending)continue;}
        if(!v||n==cap)continue;
        struct dw_broker_event ev={v,w->data};memcpy(c->data+n*sizeof ev,&ev,sizeof ev);n++;last=(j+1)%DW_B_EP_WATCH;
        w->pending=0;if(w->events&DW_B_EP_ONESHOT)w->armed=0;
    }
    if(!n)return EAGAIN;ep->cursor=last;r->result=(int)n;r->length=n*sizeof(struct dw_broker_event);return 0;
}
/* Trusted engine-only pair association. Native write is performed here,
 * so the read epoch is committed before the broker handles other RPCs.
 * No blocking writes or flag changes; all data writes must use this route.
 * Raw external writers and concurrent changes of O_NONBLOCK are excluded. */
static int pipe_managed_op(struct broker *b,size_t i,struct endpoint *e,struct dw_broker_reply *r){
    const struct dw_broker_request *q=&b->clients[i].req;
    if(!b->pipemanaged)return EOPNOTSUPP;
    if(!e||!e->refs[b->clients[i].group])return EBADF;
    if(q->op==DW_B_PIPE_LINK){
        struct endpoint *w=find(b,q->target);
        if(!w||!w->refs[b->clients[i].group])return EBADF;
        if(e->native_object!=1||w->native_object!=2)return EINVAL;
        if(e->pipe_peer||w->pipe_peer)return EEXIST;
        int fl=fcntl(w->native_fd,F_GETFL);if(fl<0)return errno;
        if(!(fl&O_NONBLOCK))return EOPNOTSUPP;
        /* Caller is the trusted creator of both ends. Linux exposes a
         * common inode; Darwin pipe endpoints do not promise this. */
#ifdef __linux__
        struct stat a,z;if(fstat(e->native_fd,&a)<0||fstat(w->native_fd,&z)<0)return errno;
        if(a.st_dev!=z.st_dev||a.st_ino!=z.st_ino)return EINVAL;
#endif
        for(size_t j=0;j<DW_BROKER_SLOTS;j++)if(b->slots[j].epoll_object)
            for(unsigned k=0;k<DW_B_EP_WATCH;k++)if(b->slots[j].watch[k].id==e->id&&!b->slots[j].watch[k].native)return EBUSY;
        e->pipe_peer=w->id;w->pipe_peer=e->id;return 0;
    }
    if(e->native_object!=2||!e->pipe_peer)return EINVAL;
    int fl=fcntl(e->native_fd,F_GETFL);if(fl<0)return errno;
    if(!(fl&O_NONBLOCK))return EOPNOTSUPP;
    struct endpoint *rd=find(b,e->pipe_peer);
    if(rd&&(rd->native_object!=1||rd->pipe_peer!=e->id))return EIO;
    if(rd&&rd->read_epoch==UINT64_MAX)return EOVERFLOW;
    ssize_t n;do{n=write(e->native_fd,b->clients[i].data,q->length);}while(n<0&&errno==EINTR);
    if(n<0){int err=errno;/* Linux pipe_write wakes poll readers even on a full pipe. */
        if(rd&&(err==EAGAIN||err==EWOULDBLOCK)&&q->length)++rd->read_epoch;return err;}
    if(n>0&&rd)++rd->read_epoch;
    r->result=(int)n;return 0;
}
static int vp_op(struct broker *b,size_t i,struct endpoint *e,struct dw_broker_reply *r){
    struct client *c=&b->clients[i];const struct dw_broker_request *q=&c->req;
    if(!b->virtual_pipes)return EOPNOTSUPP;
    if(q->op==DW_B_VPIPE_PAIR){
        struct endpoint *a=NULL,*z=NULL;
        for(size_t j=0;j<DW_BROKER_SLOTS;j++)if(!b->slots[j].id){if(!a)a=&b->slots[j];else{z=&b->slots[j];break;}}
        if(!z)return EMFILE;if(b->serial>UINT64_MAX-2)return EOVERFLOW;
        struct virtual_pipe *p=calloc(1,sizeof *p);if(!p)return ENOMEM;dw_pipe_init(&p->fifo);p->endpoints=2;
        a->vp=z->vp=p;z->vp_write=1;a->id=++b->serial;z->id=++b->serial;a->refs[b->clients[i].group]=z->refs[b->clients[i].group]=1;
        r->first=a->id;r->second=z->id;return 0;
    }
    if(!e||!e->refs[b->clients[i].group]||!e->vp)return EBADF;
    struct virtual_pipe *p=e->vp;int rc=0;
    switch(q->op){
    case DW_B_VPIPE_WRITE:
        if(!e->vp_write)return EBADF;rc=dw_pipe_write(&p->fifo,c->data,q->length);break;
    case DW_B_VPIPE_READ:
        if(e->vp_write)return EBADF;if(q->length&&p->reservation)return EAGAIN;
        rc=dw_pipe_read(&p->fifo,c->data,q->length);if(rc>=0){r->length=(uint32_t)rc;r->eof=!rc&&!p->fifo.write_open;}break;
    case DW_B_VPIPE_PEEK:
        if(e->vp_write)return EBADF;if(q->length&&p->reservation)return EAGAIN;
        rc=dw_pipe_peek(&p->fifo,c->data,q->length);
        if(rc>0){if(b->token==UINT64_MAX)return EOVERFLOW;p->reservation=++b->token;p->owner=i;p->owner_endpoint=e->id;p->reserved=(size_t)rc;r->first=p->reservation;}
        if(rc>=0){r->length=(uint32_t)rc;r->eof=!rc&&!p->fifo.write_open;}break;
    case DW_B_VPIPE_FINISH:
        if(e->vp_write)return EBADF;
        if(!p->reservation||p->reservation!=q->target||p->owner!=i||p->owner_endpoint!=e->id)return EINVAL;
        if(q->flags>p->reserved)return EINVAL;
        rc=dw_pipe_read(&p->fifo,c->data,q->flags);if(rc!=(int)q->flags)return EIO;vp_cancel(p);break;
    case DW_B_VPIPE_XFER:{
        struct endpoint *z=find(b,q->target);
        if(e->vp_write||!z||!z->vp||!z->refs[b->clients[i].group]||!z->vp_write)return EBADF;
        if(p==z->vp)return EINVAL;
        if(q->length&&p->reservation)return EAGAIN;
        rc=dw_pipe_transfer(&p->fifo,&z->vp->fifo,q->length,(int)q->flags,c->data);vp_epochs(b,z->vp);
        if(rc==0&&q->length&&!p->fifo.write_open&&!p->fifo.used)r->eof=1;break;}
    default:return EINVAL;
    }
    vp_epochs(b,p);if(rc<0)return -rc;r->result=rc;return 0;
}
static int execute(struct broker *b,size_t i,struct dw_broker_reply *r) {
    struct client *c=&b->clients[i];const struct dw_broker_request *q=&c->req;
    struct endpoint *e=find(b,q->handle),*p;struct dw_seq_result x;
    if(q->op==DW_B_FORK_CHANNEL||q->op==DW_B_THREAD_CHANNEL)return fork_channel(b,i);
    if(q->op==DW_B_NATIVE_OPEN)return native_open(b,i,r);
    if(q->op==DW_B_PIDFD_OPEN)return pidfd_open(b,i,r);
    if(q->op==DW_B_PIDFD_LIFE)return pidfd_life(b,i,e);
    if(q->op==DW_B_PIPE_LINK||q->op==DW_B_PIPE_WRITE)return pipe_managed_op(b,i,e,r);
    if(q->op>=DW_B_VPIPE_PAIR&&q->op<=DW_B_VPIPE_XFER)return vp_op(b,i,e,r);
    if(e&&e->vp){
        if(!e->refs[b->clients[i].group])return EBADF;
        if(q->op==DW_B_INQ){r->result=(int)e->vp->fifo.used;return 0;}
        if(q->op==DW_B_READY){int v=vp_ready(e);r->result=((v&POLLIN)?0x41:0)|((v&POLLOUT)?0x104:0)|((v&POLLERR)?8:0)|((v&POLLHUP)?16:0);r->first=e->read_epoch;r->second=e->write_epoch;return 0;}
        if(q->op!=DW_B_CLOSE&&q->op!=DW_B_DUP&&q->op!=DW_B_GRANT&&q->op!=DW_B_GETFL&&q->op!=DW_B_SETFL)return EOPNOTSUPP;
    }
    if(e&&e->native_object){
        if(!e->refs[b->clients[i].group])return EBADF;
        if(q->op!=DW_B_CLOSE&&q->op!=DW_B_DUP)return EOPNOTSUPP;
    }
    if(q->op==DW_B_WAIT_VECTOR){
        int found=0;for(size_t j=0;j<q->length/sizeof(struct dw_broker_interest);j++){
            struct dw_broker_interest w;memcpy(&w,c->data+j*sizeof w,sizeof w);
            if(w.reserved||w.mask&~DW_B_EP_MASK)return EINVAL;
            struct endpoint *v=find(b,w.id);if(!v||!v->refs[b->clients[i].group]||v->epoll_object||v->native_object)return EBADF;
            int err=0;uint32_t state=ep_ready(b,v,w.mask,&err);if(err)return err;if(state&w.mask)found++;
        }if(!found)return EAGAIN;r->result=found;return 0;
    }
    if(q->op==DW_B_EP_NATIVE_CTL)return native_ep_ctl(b,i,e);
    if(q->op==DW_B_PAIR)return allocate(b,i,r);
    if(q->op>=DW_B_EP_CREATE&&q->op<=DW_B_EP_WAIT)return shared_ep_op(b,i,e,r);
    if(e&&e->epoll_object&&q->op!=DW_B_CLOSE&&q->op!=DW_B_GRANT&&q->op!=DW_B_DUP)return EOPNOTSUPP;
    if(q->op==DW_B_INQ){if(!e||!e->refs[b->clients[i].group])return EBADF;if(e->listening)return EINVAL;r->result=(int)e->queued_bytes;return 0;}
    if(q->op==DW_B_GETTIMEO || q->op==DW_B_SETTIMEO){
        if(!e||!e->refs[b->clients[i].group])return EBADF;
        unsigned *ms=q->flags?&e->send_ms:&e->recv_ms;
        if(q->op==DW_B_SETTIMEO)*ms=(unsigned)q->target;
        r->result=(int)*ms;return 0;
    }
    if(q->op==DW_B_SHUT_RDWR){
        if(!e||!e->refs[b->clients[i].group])return EBADF;
        if(!e->connected)return ENOTCONN;
        p=find(b,e->peer);
        if(q->flags!=0&&!e->transport.tx_closed){
            if(dw_seq_shutdown_write(&e->transport)<0)return errno;
            if(p)++p->read_epoch;
            ++e->write_epoch;
        }
        if(q->flags!=1&&!e->read_closed){e->read_closed=1;++e->read_epoch;if(p)++p->write_epoch;}
        return 0;
    }
    if(q->op>=DW_B_SOCKET && q->op<=DW_B_ACCEPTCONN)return named_op(b,i,e,r);
    if(!e || !e->refs[b->clients[i].group])return EBADF;
    switch(q->op){
    case DW_B_GRANT:
        if(q->target>=b->n || b->clients[q->target].fd<0)return ESRCH;
        if(e->refs[b->clients[q->target].group]>=1024)return EMFILE;
        ++e->refs[b->clients[q->target].group];return 0;
    case DW_B_DUP:if(e->refs[b->clients[i].group]>=1024)return EMFILE;++e->refs[b->clients[i].group];return 0;
    case DW_B_CLOSE:
        if(!--e->refs[b->clients[i].group]){if(e->vp&&e->vp->reservation&&b->clients[e->vp->owner].group==b->clients[i].group&&e->vp->owner_endpoint==e->id)vp_cancel(e->vp);if(!total(e))retire(b,e);}return 0;
    case DW_B_ERROR:r->result=e->error;e->error=0;return 0;
    case DW_B_READY:{int n=ready(b,e);if(n<0)return errno;r->result=n;r->first=e->read_epoch;r->second=e->write_epoch;struct endpoint *peer=find(b,e->peer);r->flags=e->connected&&(e->read_closed||!peer||peer->transport.tx_closed);return 0;}
    case DW_B_GETFL:r->result=e->nonblock;r->first=e->recv_ms;r->second=e->send_ms;return 0;
    case DW_B_SETFL:e->nonblock=!!q->flags;return 0;
    case DW_B_SHUT_WR:if(!e->connected)return ENOTCONN;if(e->transport.tx_closed)return 0;if(dw_seq_shutdown_write(&e->transport)<0)return errno;p=find(b,e->peer);if(p)++p->read_epoch;++e->write_epoch;return 0;
    case DW_B_WAIT_READ:{int events=ready(b,e);if(events<0)return errno;
        if(events&(POLLIN|POLLERR|POLLHUP)){r->result=events;return 0;}return EAGAIN;}
    case DW_B_SEND_RIGHTS:
    case DW_B_SEND_RIGHT:
    case DW_B_SEND:{
        struct endpoint *rights[DW_BROKER_RIGHTS_MAX]={0};
        size_t count=q->op==DW_B_SEND_RIGHT?1:q->op==DW_B_SEND_RIGHTS?(size_t)q->target:0;
        for(size_t j=0;j<count;j++){rights[j]=find(b,q->op==DW_B_SEND_RIGHT?q->target:q->rights[j]);if(!rights[j]||!rights[j]->refs[b->clients[i].group])return EBADF;if(rights[j]->epoll_object||rights[j]->native_object||rights[j]->vp)return EOPNOTSUPP;}
        if(!e->connected)return ENOTCONN;
        if(e->error){int err=e->error;e->error=0;return err;}
        p=find(b,e->peer);if(!p||p->read_closed||e->transport.tx_closed)return EPIPE;
        if(!(q->flags&DW_B_RIGHT_CYCLES))for(size_t j=0;j<count;j++){uint64_t seen=0;if(reaches(b,rights[j],p->id,&seen))return EOPNOTSUPP;}
        if(p->queued>=DW_SEQ_CREDITS)return EAGAIN;
        ssize_t n=dw_seq_send(&e->transport,c->data,q->length,NULL,0);if(n<0)return errno;
        memset(p->queued_right[p->queued],0,sizeof p->queued_right[0]);
        for(size_t j=0;j<count;j++){p->queued_right[p->queued][j]=rights[j]->id;++rights[j]->inflight;}
        if(count&&(q->flags&DW_B_RIGHT_CYCLES))b->cyclic_rights=1;
        ++p->queued;p->queued_bytes+=(unsigned)n;++p->read_epoch;r->result=(int)n;return 0;}
    case DW_B_RECV_RIGHTS:
    case DW_B_RECV_RIGHT:
    case DW_B_RECV:
        if(!e->connected)return ENOTCONN;
        if(e->error){int err=e->error;e->error=0;return err;}
        if(e->read_closed&&!e->queued){r->eof=1;return 0;}
        if(dw_seq_recv(&e->transport,c->data,q->length,!!(q->flags&MSG_PEEK),0,&x)<0)return errno;
        r->flags=(uint32_t)x.flags;
        if(!x.eof&&e->queued){
            uint64_t ids[DW_BROKER_RIGHTS_MAX];memcpy(ids,e->queued_right[0],sizeof ids);
            size_t cap=q->op==DW_B_RECV_RIGHTS?(size_t)q->target:q->op==DW_B_RECV_RIGHT?(size_t)q->target:0;
            for(size_t j=0;j<DW_BROKER_RIGHTS_MAX&&ids[j];j++){
                struct endpoint *right=find(b,ids[j]);
                if(r->right_count<cap&&right&&right->refs[b->clients[i].group]<1024){
                    size_t k=r->right_count++;++right->refs[b->clients[i].group];r->rights[k]=ids[j];
                    if(right->named)r->named_mask|=1u<<k;
                }else{r->flags|=MSG_CTRUNC;cap=0;}
            }
            if(q->op==DW_B_RECV_RIGHT&&r->right_count){r->first=r->rights[0];r->second=r->named_mask&1u;}
            if(!(q->flags&MSG_PEEK)){
                memmove(e->queued_right,e->queued_right+1,(DW_SEQ_CREDITS-1)*sizeof e->queued_right[0]);
                memset(e->queued_right[DW_SEQ_CREDITS-1],0,sizeof e->queued_right[0]);
                --e->queued;if(e->queued_bytes>=x.length)e->queued_bytes-=(unsigned)x.length;else e->queued_bytes=0;
                p=find(b,e->peer);if(p)++p->write_epoch;
                for(size_t j=0;j<DW_BROKER_RIGHTS_MAX&&ids[j];j++)release_right(b,ids[j]);
            }
        }
        r->result=(int)x.copied;r->reserved=(uint32_t)x.length;r->length=(uint32_t)x.copied;r->eof=(uint32_t)x.eof;
        return 0;
    default:return EINVAL;
    }
}
static int validate(const struct dw_broker_request *q) {
    if(q->op<DW_B_PAIR || q->op>DW_B_THREAD_CHANNEL || q->length>DW_SEQ_MAX || q->timeout_ms< -1 || q->timeout_ms>DW_BROKER_MAX_WAIT_MS)return 0;
    if(q->op>=DW_B_VPIPE_PAIR&&q->op<=DW_B_VPIPE_XFER){
        if(q->timeout_ms)return 0;for(unsigned j=0;j<DW_BROKER_RIGHTS_MAX;j++)if(q->rights[j])return 0;
        if(q->op==DW_B_VPIPE_PAIR)return !q->handle&&!q->target&&!q->flags&&!q->length;
        if(!q->handle)return 0;
        if(q->op==DW_B_VPIPE_FINISH)return q->target&&!q->length&&q->flags<=DW_SEQ_MAX;
        if(q->op==DW_B_VPIPE_XFER)return q->target&&q->flags<=1;
        return !q->target&&!q->flags;
    }
    if(q->op==DW_B_PIPE_LINK||q->op==DW_B_PIPE_WRITE){
        if(!q->handle||q->flags||q->timeout_ms)return 0;
        for(unsigned j=0;j<DW_BROKER_RIGHTS_MAX;j++)if(q->rights[j])return 0;
        return q->op==DW_B_PIPE_LINK?q->target&&!q->length:!q->target;
    }
    if(q->op==DW_B_SEND_RIGHTS)return q->target>0&&q->target<=DW_BROKER_RIGHTS_MAX&&!(q->flags&~DW_B_RIGHT_CYCLES);
    if(q->op==DW_B_RECV_RIGHTS)return q->target<=DW_BROKER_RIGHTS_MAX&&!(q->flags&~(uint32_t)MSG_PEEK);
    if(q->op==DW_B_WAIT_VECTOR)return !q->handle&&!q->target&&!q->flags&&q->length>=sizeof(struct dw_broker_interest)&&q->length<=DW_B_WAIT_VECTOR_MAX*sizeof(struct dw_broker_interest)&&!(q->length%sizeof(struct dw_broker_interest));
    if(q->op==DW_B_PIDFD_LIFE){if(!q->handle||!q->target||q->target>INT_MAX||!q->rights[0]||q->flags||q->length||q->timeout_ms)return 0;for(unsigned i=1;i<DW_BROKER_RIGHTS_MAX;i++)if(q->rights[i])return 0;return 1;}
    if(q->op==DW_B_NATIVE_OPEN||q->op==DW_B_PIDFD_OPEN){if(q->handle||q->target||q->flags||q->length||q->timeout_ms)return 0;for(unsigned i=0;i<DW_BROKER_RIGHTS_MAX;i++)if(q->rights[i])return 0;return 1;}
    if(q->op==DW_B_EP_NATIVE_CTL)return q->handle&&q->target&&!q->length&&!q->timeout_ms&&q->flags>=1&&q->flags<=3&&!q->rights[0]&&!(q->rights[1]&~(uint64_t)(0x59|DW_B_EP_ONESHOT))&&!q->rights[3]&&!q->rights[4]&&!q->rights[5]&&!q->rights[6]&&!q->rights[7];
    if(q->op==DW_B_EP_CREATE)return !q->handle&&!q->target&&!q->flags&&!q->length&&!q->timeout_ms;
    if(q->op==DW_B_EP_CTL)return q->handle&&q->target&&!q->length&&!q->timeout_ms&&q->flags>=1&&q->flags<=3&&q->rights[0]<=INT_MAX&&!(q->rights[1]&~(uint64_t)(DW_B_EP_MASK|DW_B_EP_ET|DW_B_EP_ONESHOT));
    if(q->op==DW_B_EP_WAIT)return q->handle&&!q->target&&!q->flags&&q->length>=sizeof(struct dw_broker_event)&&q->length<=DW_B_EP_WATCH*sizeof(struct dw_broker_event)&&!(q->length%sizeof(struct dw_broker_event));
    if(q->op==DW_B_WAIT_READ)return !q->target&&!q->flags&&!q->length;
    if(q->op==DW_B_SEND_RIGHT)return q->target&&!(q->flags&~DW_B_RIGHT_CYCLES);
    if(q->op==DW_B_RECV_RIGHT)return q->target<=1&&!(q->flags&~(uint32_t)MSG_PEEK);
    if(q->op==DW_B_SHUT_RDWR)return !q->length&&q->flags<=2&&!q->timeout_ms&&!q->target;
    if(q->op==DW_B_INQ)return !q->length&&!q->flags&&!q->timeout_ms&&!q->target;
    if(q->op==DW_B_THREAD_CHANNEL){for(unsigned j=0;j<DW_BROKER_RIGHTS_MAX;j++)if(q->rights[j])return 0;return !q->flags&&!q->timeout_ms&&!q->handle&&!q->target&&!q->length;}
    if(q->op==DW_B_FORK_CHANNEL)return !q->flags&&!q->timeout_ms&&!q->handle&&!q->target&&q->length<=DW_BROKER_SLOTS*sizeof(uint64_t)&&!(q->length%sizeof(uint64_t));
    if(q->op==DW_B_GETTIMEO||q->op==DW_B_SETTIMEO)return !q->length&&!q->timeout_ms&&q->flags<=1&&q->target<=(uint64_t)DW_BROKER_MAX_WAIT_MS;
    if(q->op>=DW_B_SOCKET){
        if(q->op==DW_B_BIND||q->op==DW_B_CONNECT){if(q->length<4||q->length>110||q->flags)return 0;return q->op==DW_B_CONNECT||!q->timeout_ms;}
        if(q->op==DW_B_NAME||q->op==DW_B_ACCEPT){return q->length==110&&q->flags<=1&&(q->op==DW_B_ACCEPT||!q->timeout_ms);}
        return !q->length&&!q->timeout_ms&&(q->op==DW_B_SOCKET?q->flags<=1:!q->flags);
    }
    if(q->op!=DW_B_SEND && q->op!=DW_B_RECV && (q->length || q->timeout_ms))return 0;
    if(q->op==DW_B_PAIR||q->op==DW_B_SETFL){if(q->flags>1)return 0;}else if(q->flags && (q->op!=DW_B_RECV || (q->flags&~(uint32_t)MSG_PEEK)))return 0;
    return 1;
}
static void reply(struct client *c,const struct dw_broker_reply *r) {
    if(c->received_fd>=0){close(c->received_fd);c->received_fd=-1;}
    c->pending=0;c->replying=1;c->response=*r;c->hdr_out=c->body_out=0;
}
/* Nonblocking framing prevents partial request/reply traffic on one client
 * from stalling all other clients. Return 1 complete, 0 would block, -1 fatal. */
static int step_io(int fd,void *ptr,size_t len,size_t *off,int sending) {
    unsigned char *p=ptr;
    while(*off<len){ssize_t n=sending?send(fd,p+*off,len-*off,DW_B_NOSIG):recv(fd,p+*off,len-*off,0);
        if(n<0 && errno==EINTR)continue;
        if(n<0 && (errno==EAGAIN || errno==EWOULDBLOCK))return 0;
        if(n<=0)return -1;
        *off+=(size_t)n;
    }
    return 1;
}
static int ingest(struct client *c) {
    int n=step_io(c->fd,&c->req,sizeof c->req,&c->hdr_in,0);
    if(n<=0)return n;
    if(!validate(&c->req))return -1;
    if(input_op(c->req.op)){n=step_io(c->fd,c->data,c->req.length,&c->body_in,0);if(n<=0)return n;}
    if(c->req.op==DW_B_FORK_CHANNEL||c->req.op==DW_B_THREAD_CHANNEL||c->req.op==DW_B_NATIVE_OPEN||c->req.op==DW_B_PIDFD_OPEN||c->req.op==DW_B_PIDFD_LIFE||(c->req.op==DW_B_EP_NATIVE_CTL&&c->req.flags==1)){n=receive_control(c,c->req.op!=DW_B_FORK_CHANNEL&&c->req.op!=DW_B_THREAD_CHANNEL);if(n<=0)return n;}
    int64_t now=now_ms();if(now<0)return -1;
    c->deadline=now+c->req.timeout_ms;c->pending=1;return 1;
}
static int flush_reply(struct client *c) {
    int n=step_io(c->fd,&c->response,sizeof c->response,&c->hdr_out,1);
    if(n<=0)return n;
    n=step_io(c->fd,c->data,c->response.length,&c->body_out,1);
    if(n<=0)return n;
    c->replying=0;c->hdr_in=c->body_in=0;return 1;
}
int dw_broker_serve(const int *controls,size_t n) {
    if(!controls || !n || n>DW_BROKER_MAX_CLIENTS){errno=EINVAL;return -1;}
    struct broker *b=calloc(1,sizeof *b);if(!b)return -1;b->dynamic=n==1;
    for(size_t i=0;i<DW_BROKER_MAX_CLIENTS;i++){b->clients[i].fd=-1;b->clients[i].received_fd=-1;}
    for(size_t i=0;i<n;i++){b->clients[i].fd=controls[i];b->clients[i].group=i;b->group_lanes[i]=1;}
    int result=0;
    for(size_t i=0;i<n;i++){
        int flags=fcntl(controls[i],F_GETFL);
        if(flags<0 || protect(controls[i])<0 || fcntl(controls[i],F_SETFL,flags|O_NONBLOCK)<0){result=-1;goto done;}
    }
    if(b->dynamic){
        n=DW_BROKER_CLIENTS;
        const char *v=getenv("DARWIN_WSL_BROKER_MAX_CLIENTS");
        if(v&&*v){char *end=NULL;long cap=strtol(v,&end,10);
            if(!*end&&cap>=DW_BROKER_CLIENTS&&cap<=DW_BROKER_MAX_CLIENTS)n=(size_t)cap;}
    }
    b->n=n;b->scan=b->dynamic?1:n;
    const char *lanes=getenv("DARWIN_WSL_BROKER_THREAD_LANES");b->thread_lanes=b->dynamic&&lanes&&!strcmp(lanes,"1");
    const char *vp=getenv("DARWIN_WSL_BROKER_VPIPE_029F699J");b->virtual_pipes=b->dynamic&&vp&&!strcmp(vp,"1");
    const char *nativewatch=getenv("DARWIN_WSL_BROKER_NATIVEWATCH_029F6");b->nativewatch=b->dynamic&&nativewatch&&!strcmp(nativewatch,"1");
    const char *nativeofd=getenv("DARWIN_WSL_BROKER_NATIVEOFD_029F62");b->nativeofd=b->nativewatch&&nativeofd&&!strcmp(nativeofd,"1");
    const char *nativewrite=getenv("DARWIN_WSL_BROKER_NATIVEWRITE_029F64");b->nativewrite=b->nativeofd&&nativewrite&&!strcmp(nativewrite,"1");
    const char *pidfdstate=getenv("DARWIN_WSL_BROKER_PIDFDSTATE_029F67");b->pidfdstate=b->nativeofd&&pidfdstate&&!strcmp(pidfdstate,"1");
    const char *pidfdlife=getenv("DARWIN_WSL_BROKER_PIDFDLIFE_029F672");b->pidfdlife=b->pidfdstate&&pidfdlife&&!strcmp(pidfdlife,"1");
    const char *nativestream=getenv("DARWIN_WSL_BROKER_NATIVESTREAM_029F68");b->nativestream=b->nativeofd&&nativestream&&!strcmp(nativestream,"1");
    const char *streamclose=getenv("DARWIN_WSL_BROKER_STREAMCLOSE_029F681");b->streamclose=b->nativestream&&streamclose&&!strcmp(streamclose,"1");
    const char *namedstream=getenv("DARWIN_WSL_BROKER_NAMEDSTREAM_029F684");b->namedstream=b->streamclose&&namedstream&&!strcmp(namedstream,"1");
    const char *tcp4=getenv("DARWIN_WSL_BROKER_TCP4_029F69");b->tcp4=b->namedstream&&tcp4&&!strcmp(tcp4,"1");
    const char *udp4=getenv("DARWIN_WSL_BROKER_UDP4_029F693");b->udp4=b->tcp4&&udp4&&!strcmp(udp4,"1");
    const char *tcpasync=getenv("DARWIN_WSL_BROKER_TCPASYNC_029F696");b->tcpasync=b->tcp4&&tcpasync&&!strcmp(tcpasync,"1");
    const char *pipeedge=getenv("DARWIN_WSL_BROKER_PIPEEDGE_029F699");b->pipeedge=b->nativeofd&&pipeedge&&!strcmp(pipeedge,"1");
    const char *managed=getenv("DARWIN_WSL_BROKER_PIPEMANAGED_029F699A");b->pipemanaged=b->pipeedge&&b->nativewrite&&managed&&!strcmp(managed,"1");
    if(b->pipemanaged&&signal(SIGPIPE,SIG_IGN)==SIG_ERR){result=-1;goto done;}
    for(;;){
        struct pollfd f[DW_BROKER_MAX_CLIENTS+DW_BROKER_SLOTS*DW_B_EP_WATCH];int live=0,wait=-1,progress;
        /* Re-evaluate after RPCs, then sleep until a control/native event or deadline. */
        do {
            progress=0;wait=-1;
            int64_t now=now_ms();if(now<0){result=-1;goto done;}
            for(size_t i=0;i<b->scan;i++){
                struct client *c=&b->clients[i];if(c->fd<0 || !c->pending)continue;
                struct dw_broker_reply r={0};int err=execute(b,i,&r);
                if(!err&&(c->req.op==DW_B_CLOSE||c->req.op==DW_B_RECV||c->req.op==DW_B_RECV_RIGHT||c->req.op==DW_B_RECV_RIGHTS))collect_cycles(b);
                if(err==EWOULDBLOCK)err=EAGAIN;
                if(err==EAGAIN && (c->req.timeout_ms==-1 || (c->req.timeout_ms>0 && now<c->deadline))){
                    if(c->req.timeout_ms>0){int rem=(int)(c->deadline-now);if(wait<0 || rem<wait)wait=rem;}
                }else{r.error=err;reply(c,&r);progress=1;}
            }
        }while(progress);
        const size_t scan=b->scan;
        for(size_t i=0;i<scan;i++){
            struct client *c=&b->clients[i];
            f[i]=(struct pollfd){c->fd,c->replying?POLLOUT:POLLIN,0};if(c->fd>=0)live++;
        }
        if(!live)break;
        /* Only poll armed native interests of pending waits. Native pipe
         * readiness can change without any RPC; no timer polling required. */
        size_t nf=scan;
        if(b->nativewatch)for(size_t j=0;j<DW_BROKER_SLOTS;j++){
            struct endpoint *ep=&b->slots[j];if(!ep->id||!ep->epoll_object)continue;
            int pending=0;for(size_t i=0;i<scan;i++)if(b->clients[i].fd>=0&&b->clients[i].pending&&b->clients[i].req.op==DW_B_EP_WAIT&&b->clients[i].req.handle==ep->id){pending=1;break;}
            if(!pending)continue;
            for(unsigned k=0;k<DW_B_EP_WATCH;k++){
                struct broker_watch *w=&ep->watch[k];if(!w->id||!w->armed)continue;
                struct endpoint *e=w->native?NULL:find(b,w->id);
                if(w->edge_queue){
                    f[nf++]=(struct pollfd){w->edge_queue-1,POLLIN,0};continue;
                }
                if(e&&(e->native_object==3||(e->native_object==4&&b->streamclose))){if(wait<0||wait>10)wait=10;continue;}
                if(w->native||(e&&e->native_object)){
                    short mask=e&&(e->native_object==4||e->native_object==5)?((w->events&0x41?POLLIN:0)|(w->events&0x104?POLLOUT:0)):native_pollmask(w,e&&e->native_object==2);
                    /* A zero host mask can hide EOF on Darwin. Sample those
                     * interests at a bounded interval without polling for
                     * unrequested buffered data (which would busy-loop). */
                    if(!mask&&(wait<0||wait>10))wait=10;
                    f[nf++]=(struct pollfd){w->native?w->native_fd:e->native_fd,mask,0};
                }
            }
        }
        int rc=poll(f,(nfds_t)nf,wait);if(rc<0){if(errno==EINTR)continue;result=-1;break;}
        for(size_t i=0;i<scan;i++){
            struct client *c=&b->clients[i];if(c->fd<0 || f[i].fd!=c->fd || !f[i].revents)continue;
            if(f[i].revents&(POLLERR|POLLHUP|POLLNVAL)){drop(b,i);continue;}
            if(c->replying){if((f[i].revents&POLLOUT) && flush_reply(c)<0)drop(b,i);continue;}
            if(!(f[i].revents&POLLIN))continue;
            if(c->pending || ingest(c)<0)drop(b,i);
        }
    }
done:
    for(size_t i=0;i<n;i++)drop(b,i);
    free(b);return result;
}

#endif /* DW_BROKER_CLIENT_ONLY */
