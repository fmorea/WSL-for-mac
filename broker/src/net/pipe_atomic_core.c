/* Behavioral reconstruction: 64 KiB FIFO, PIPE_BUF atomic writes, epochs.
 * Host errno values at the broker boundary. Single broker event-loop owner. */
#include "pipe_atomic_core.h"
#include <errno.h>
#include <poll.h>
#include <string.h>
static size_t mn(size_t a,size_t b){return a<b?a:b;}
void dw_pipe_init(struct dw_pipe *p){memset(p,0,sizeof *p);p->read_open=p->write_open=1;}
static void append(struct dw_pipe *p,const void *src,size_t n){
    size_t pos=(p->head+p->used)%DW_PIPE_CAPACITY, first=mn(n,DW_PIPE_CAPACITY-pos);
    memcpy(p->data+pos,src,first);if(n>first)memcpy(p->data,(const unsigned char*)src+first,n-first);
    p->used+=n;++p->read_epoch;
}
static void consume(struct dw_pipe *p,size_t n){p->head=(p->head+n)%DW_PIPE_CAPACITY;p->used-=n;++p->write_epoch;}
int dw_pipe_write(struct dw_pipe *p,const void *src,size_t n){
    if(!p->write_open)return -EBADF;if(!n)return 0;if(!p->read_open)return -EPIPE;if(!src)return -EFAULT;
    size_t room=DW_PIPE_CAPACITY-p->used;
    if(!room||(n<=DW_PIPE_ATOMIC&&n>room)){if(p->used)++p->read_epoch;return -EAGAIN;}
    n=mn(n,room);append(p,src,n);return (int)n;
}
int dw_pipe_peek(const struct dw_pipe *p,void *dst,size_t n){
    if(!p->read_open)return -EBADF;if(!n)return 0;if(!p->used)return p->write_open?-EAGAIN:0;if(!dst)return -EFAULT;
    n=mn(n,p->used);size_t first=mn(n,DW_PIPE_CAPACITY-p->head);
    memcpy(dst,p->data+p->head,first);if(n>first)memcpy((unsigned char*)dst+first,p->data,n-first);return (int)n;
}
int dw_pipe_read(struct dw_pipe *p,void *dst,size_t n){int rc=dw_pipe_peek(p,dst,n);if(rc>0)consume(p,(size_t)rc);return rc;}
void dw_pipe_close_read(struct dw_pipe *p){if(p->read_open){p->read_open=0;p->head=p->used=0;++p->write_epoch;}}
void dw_pipe_close_write(struct dw_pipe *p){if(p->write_open){p->write_open=0;++p->read_epoch;}}
int dw_pipe_read_ready(const struct dw_pipe *p){return p->read_open?((p->used?POLLIN:0)|(!p->write_open?POLLHUP:0)):0;}
int dw_pipe_write_ready(const struct dw_pipe *p){return p->write_open?((DW_PIPE_CAPACITY-p->used>=DW_PIPE_ATOMIC?POLLOUT:0)|(!p->read_open?POLLERR:0)):0;}
/* Both buffers are owned by the same event loop. No partial transaction on failure.
 * The caller validates direction, references and reservations before entry. */
int dw_pipe_transfer(struct dw_pipe *src,struct dw_pipe *dst,size_t n,int move,void *scratch){
    if(src==dst)return -EINVAL;if(!src->read_open||!dst->write_open)return -EBADF;if(!n)return 0;
    if(!src->used)return src->write_open?-EAGAIN:0;if(!dst->read_open)return -EPIPE;
    n=mn(n,mn(src->used,DW_PIPE_CAPACITY-dst->used));if(!n)return -EAGAIN;if(!scratch)return -EFAULT;
    int got=dw_pipe_peek(src,scratch,n);if(got!=(int)n)return -EIO;append(dst,scratch,n);if(move)consume(src,n);return (int)n;
}
