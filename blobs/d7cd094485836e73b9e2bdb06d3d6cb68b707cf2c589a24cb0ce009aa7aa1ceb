#ifndef WSL028G6B1_RESPONDER_H
#define WSL028G6B1_RESPONDER_H
#include "wsl028g6b1_transport.h"
#include "wsl028g6b1_abi.h"
#include "wsl028g1_lifetime.h"
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
/* Private channel only. Request credentials must be constructed by trusted
 * caller backend, never copied from guest request memory. One outstanding RPC.
 * No CAP_SYS_PTRACE grant. Target callback serializes credentials + FD pin. */
typedef unsigned char (*g6_pin_fn)(void *,const struct g6_request *,int *,struct g6_meta *);
struct g6_worker {int sock,wake[2],running;uint32_t last;uint64_t nonce[2];struct g6_request pending;size_t used;pthread_t thread;g6_pin_fn pin;void *ctx;};
/* One outstanding request. A successful descriptor reply is followed by
 * exactly 24 bytes of trusted tag and optional immutable peer identity.
 * Failure has no trailer.
 * Do not publish the descriptor until the complete metadata is received. */
static int g6_send_meta(int sock,const struct g6_meta *meta){
 size_t off=0;while(off<sizeof *meta){
  ssize_t n=send(sock,(const char *)meta+off,sizeof *meta-off,0);
  if(n<0&&errno==EINTR)continue;
  if(n<=0){if(!n)errno=EPIPE;return -1;}
  off+=(size_t)n;
 }return 0;
}
static int g6_recv_reply(int sock,unsigned char *code,int *fd,struct g6_meta *meta){
 *meta=(struct g6_meta){0};
 if(g6_recv(sock,code,fd)<0)return -1;
 if(*code!='R')return 0;
 struct g6_meta value={0};size_t off=0;
 while(off<sizeof value){
  struct pollfd p={sock,POLLIN,0};int r;do{r=poll(&p,1,3000);}while(r<0&&errno==EINTR);
  if(r<=0){if(!r)errno=ETIMEDOUT;goto bad;}
  ssize_t n=recv(sock,(char *)&value+off,sizeof value-off,MSG_DONTWAIT);
  if(n<0&&errno==EINTR)continue;
  if(n<=0){if(!n)errno=EPROTO;goto bad;}
  off+=(size_t)n;
 }
 if(!g6_meta_valid(&value)){errno=EPROTO;goto bad;}
 *meta=value;return 0;
 bad:{int e=errno;if(*fd>=0)close(*fd);*fd=-1;*code=0;errno=e;return -1;}
}
static void *g6_loop(void *arg){
    struct g6_worker *w=arg;sigset_t all;sigfillset(&all);pthread_sigmask(SIG_BLOCK,&all,NULL);
    struct g6_request q;int paused=0;
    for(;;){
        struct pollfd p[2]={{w->wake[0],POLLIN,0},{w->sock,POLLIN,0}};
        int n;do{n=poll(p,2,-1);}while(n<0&&errno==EINTR);
        if(n<0)break;
        if(p[0].revents){paused=1;break;}
        if(!(p[1].revents&(POLLIN|POLLHUP|POLLERR)))break;
        ssize_t got=recv(w->sock,(char *)&w->pending+w->used,sizeof q-w->used,MSG_DONTWAIT);
        if(got<0&&(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK))continue;
        if(got<=0)break;
        w->used+=(size_t)got;if(w->used!=sizeof q)continue;q=w->pending;w->used=0;
        /* A fresh sequence must be used across worker restarts; the
         * parent serializes requests and does not retry timed-out messages. */
        if(q.magic!=G6_MAGIC||q.reserved||!q.seq||q.seq<=w->last||memcmp(q.nonce,w->nonce,sizeof q.nonce))break;
        w->last=q.seq;int fd=-1;struct g6_meta meta={0};unsigned char code=w->pin(w->ctx,&q,&fd,&meta);
        if((code=='R')!=(fd>=0)||(code=='R')!=(meta.tag!=0)||(code=='R'&&!g6_meta_valid(&meta))||(code!='R'&&code!='D'&&code!='B'&&code!='U'&&code!='M')){if(fd>=0)close(fd);break;}
        int r=g6_send(w->sock,code,fd>=0?&fd:NULL,fd>=0?1:0);
        if(fd>=0)close(fd);
        if(r<0)break;
        if(code=='R'&&g6_send_meta(w->sock,&meta)<0)break;
    }
    if(!paused)shutdown(w->sock,SHUT_RDWR);
    return NULL;
}
static int g6_start(struct g6_worker *w,int floor){
    if(w->running){errno=EBUSY;return -1;}
    struct wsl028g1_life wake=WSL028G1_LIFE_INIT;
    if(wsl028g1_make(&wake,floor)<0)return -1;
    w->wake[0]=wake.r;w->wake[1]=wake.w;
    /* Inherit blocked signals from creator even during startup. */
    sigset_t all,old;sigfillset(&all);int e=pthread_sigmask(SIG_BLOCK,&all,&old);
    if(e){errno=e;goto bad;}
    e=pthread_create(&w->thread,NULL,g6_loop,w);pthread_sigmask(SIG_SETMASK,&old,NULL);
    if(e){errno=e;goto bad;}
    w->running=1;return 0;
bad: {int save=errno;close(w->wake[0]);close(w->wake[1]);errno=save;return -1;}
}
/* Caller has quiesced requests before stop. Join before native fork.
 * No cancellation and no mutex inherited from the worker. */
static int g6_stop(struct g6_worker *w){
    if(!w->running)return 0;
    ssize_t n;do{n=write(w->wake[1],"S",1);}while(n<0&&errno==EINTR);
    if(n!=1)return -1;
    int e=pthread_join(w->thread,NULL);if(e){errno=e;return -1;}
    close(w->wake[0]);close(w->wake[1]);w->wake[0]=w->wake[1]=-1;w->running=0;return 0;
}
static int g6_request_fd(int sock,const struct g6_request *q,unsigned char *code,int *fd,struct g6_meta *meta){
    *meta=(struct g6_meta){0};*fd=-1;*code=0;
    size_t off=0;while(off<sizeof *q){ssize_t n=send(sock,(const char *)q+off,sizeof *q-off,0);
        if(n<0&&errno==EINTR)continue;
        if(n<=0){if(!n)errno=EPIPE;return -1;}
        off+=(size_t)n;}
    return g6_recv_reply(sock,code,fd,meta);
}
#endif
