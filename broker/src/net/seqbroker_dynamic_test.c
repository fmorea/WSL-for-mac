#include "seqbroker.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <time.h>
#define CK(x) do{if(!(x)){fprintf(stderr,"%s:%d: %s errno=%d\n",__FILE__,__LINE__,#x,errno);abort();}}while(0)
static struct dw_broker_reply call(int f,unsigned op,uint64_t id,unsigned flags,const void *in,void *out,size_t len){struct dw_broker_request q={.op=op,.handle=id,.flags=flags,.length=(uint32_t)len};struct dw_broker_reply r;CK(dw_broker_call(f,&q,in,&r,out,out?len:0)==0);return r;}
static void wait_ok(pid_t p){int st;CK(waitpid(p,&st,0)==p&&WIFEXITED(st)&&!WEXITSTATUS(st));}
static int fdc(void){int n=0;for(int f=0;f<1024;f++)if(fcntl(f,F_GETFD)>=0)n++;return n;}
static int channel_retry(int f,const uint64_t *ids,size_t n){for(int i=0;i<100;i++){int c=dw_broker_fork_channel(f,ids,n);if(c>=0)return c;CK(errno==EAGAIN);struct timespec t={0,10000000};nanosleep(&t,NULL);}CK(0);return -1;}
static void expect_error(int fd,unsigned op,uint64_t id,unsigned flags,const void *data,size_t n,int expected){
 struct dw_broker_request q={.op=op,.handle=id,.flags=flags,.length=(uint32_t)n};struct dw_broker_reply r;
 CK(dw_broker_call(fd,&q,data,&r,NULL,0)<0&&errno==expected);
}
static void extended_test(int f){
 for(int j=0;j<128;j++){
  struct dw_broker_reply r=call(f,DW_B_PAIR,0,1,NULL,NULL,0);uint64_t a=r.first,b=r.second;char out[110];
  CK(call(f,DW_B_NAME,a,0,NULL,out,sizeof out).length==2&&out[0]==1&&!out[1]);
  CK(call(f,DW_B_NAME,a,1,NULL,out,sizeof out).length==2&&out[0]==1&&!out[1]);
  CK(call(f,DW_B_SEND,b,0,"abc",NULL,3).result==3);CK(call(f,DW_B_SEND,b,0,"",NULL,0).result==0);
  call(f,DW_B_SHUT_RDWR,a,0,NULL,NULL,0);call(f,DW_B_SHUT_RDWR,a,0,NULL,NULL,0);
  r=call(f,DW_B_READY,a,0,NULL,NULL,0);CK((r.result&POLLIN)&&r.flags&&!(r.result&POLLHUP));
  expect_error(f,DW_B_SEND,b,0,"x",1,EPIPE);
  CK(call(f,DW_B_RECV,a,MSG_PEEK,NULL,out,1).reserved==3);
  CK(call(f,DW_B_RECV,a,0,NULL,out,8).length==3&&!memcmp(out,"abc",3));
  r=call(f,DW_B_RECV,a,0,NULL,out,8);CK(r.length==0&&!r.eof);
  CK(call(f,DW_B_RECV,a,0,NULL,out,8).eof);
  CK(call(f,DW_B_SEND,a,0,"y",NULL,1).result==1);CK(call(f,DW_B_RECV,b,0,NULL,out,8).length==1&&out[0]=='y');
  call(f,DW_B_SHUT_RDWR,a,2,NULL,NULL,0);CK(call(f,DW_B_READY,a,0,NULL,NULL,0).result&POLLHUP);CK(call(f,DW_B_READY,b,0,NULL,NULL,0).result&POLLHUP);
  expect_error(f,DW_B_SEND,a,0,"x",1,EPIPE);CK(call(f,DW_B_RECV,b,0,NULL,out,8).eof);
  call(f,DW_B_CLOSE,a,0,NULL,NULL,0);call(f,DW_B_CLOSE,b,0,NULL,NULL,0);
 }
 puts("NATIVE_EXTABI_SHUTDOWN_NAMES_128_OK");
 struct dw_broker_reply r=call(f,DW_B_PAIR,0,0,NULL,NULL,0);uint64_t ids[]={r.first,r.second};
 int c=channel_retry(f,ids,2);pid_t child=fork();CK(child>=0);
 if(!child){close(f);call(c,DW_B_SHUT_RDWR,ids[0],0,NULL,NULL,0);close(c);_exit(0);}
 close(c);wait_ok(child);expect_error(f,DW_B_SEND,ids[1],0,"x",1,EPIPE);char out[8];CK(call(f,DW_B_RECV,ids[0],0,NULL,out,8).eof);
 call(f,DW_B_CLOSE,ids[0],0,NULL,NULL,0);call(f,DW_B_CLOSE,ids[1],0,NULL,NULL,0);puts("NATIVE_EXTABI_REMOTE_SHUTDOWN_OK");
}
static struct dw_broker_reply right_call(int fd,unsigned op,uint64_t id,uint64_t target,unsigned flags,const void *in,void *out,size_t len,int expected){
 struct dw_broker_request q={.op=op,.handle=id,.target=target,.flags=flags,.length=(uint32_t)len};struct dw_broker_reply r={0};
 int rc=dw_broker_call(fd,&q,in,&r,out,out?len:0);CK(expected?(rc<0&&errno==expected):rc==0);return r;
}
static void rights_test(int f){
 for(int j=0;j<128;j++){
  struct dw_broker_reply c=call(f,DW_B_PAIR,0,1,NULL,NULL,0),d=call(f,DW_B_PAIR,0,1,NULL,NULL,0);char out[8];
  CK(right_call(f,DW_B_SEND_RIGHT,c.first,d.first,0,"abc",NULL,3,0).result==3);
  call(f,DW_B_CLOSE,d.first,0,NULL,NULL,0);
  right_call(f,DW_B_SEND_RIGHT,c.first,d.first,0,"x",NULL,1,EBADF);
  CK(call(f,DW_B_SEND,d.second,0,"data",NULL,4).result==4);
  struct dw_broker_reply r=right_call(f,DW_B_RECV_RIGHT,c.second,1,MSG_PEEK,NULL,out,1,0);CK(r.first==d.first&&r.reserved==3&&(r.flags&MSG_TRUNC));
  call(f,DW_B_CLOSE,r.first,0,NULL,NULL,0);
  r=right_call(f,DW_B_RECV_RIGHT,c.second,1,0,NULL,out,sizeof out,0);CK(r.first==d.first&&r.length==3&&!memcmp(out,"abc",3));
  CK(call(f,DW_B_RECV,r.first,0,NULL,out,sizeof out).length==4&&!memcmp(out,"data",4));
  call(f,DW_B_CLOSE,r.first,0,NULL,NULL,0);CK(call(f,DW_B_RECV,d.second,0,NULL,out,sizeof out).eof);
  call(f,DW_B_CLOSE,d.second,0,NULL,NULL,0);call(f,DW_B_CLOSE,c.first,0,NULL,NULL,0);call(f,DW_B_CLOSE,c.second,0,NULL,NULL,0);
 }
 puts("NATIVE_RIGHTS_INFLIGHT_PEEK_128_OK");
 for(int j=0;j<128;j++){
  struct dw_broker_reply c=call(f,DW_B_PAIR,0,1,NULL,NULL,0),d=call(f,DW_B_PAIR,0,1,NULL,NULL,0);char out[8];
  right_call(f,DW_B_SEND_RIGHT,c.first,d.first,0,"",NULL,0,0);
  CK(call(f,DW_B_SEND,c.first,0,"x",NULL,1).result==1);
  right_call(f,DW_B_SEND_RIGHT,c.first,d.second,0,"z",NULL,1,EAGAIN);
  call(f,DW_B_CLOSE,d.first,0,NULL,NULL,0);
  if(j%2){struct dw_broker_reply r=call(f,DW_B_RECV,c.second,0,NULL,out,sizeof out);CK(!r.eof&&!r.length&&(r.flags&MSG_CTRUNC));CK(call(f,DW_B_RECV,c.second,0,NULL,out,sizeof out).length==1);}
  else{call(f,DW_B_CLOSE,c.second,0,NULL,NULL,0);c.second=0;}
  CK(call(f,DW_B_RECV,d.second,0,NULL,out,sizeof out).eof);
  call(f,DW_B_CLOSE,d.second,0,NULL,NULL,0);call(f,DW_B_CLOSE,c.first,0,NULL,NULL,0);if(c.second)call(f,DW_B_CLOSE,c.second,0,NULL,NULL,0);
 }
 puts("NATIVE_RIGHTS_DISCARD_ROLLBACK_128_OK");
 struct dw_broker_reply a=call(f,DW_B_PAIR,0,1,NULL,NULL,0),b=call(f,DW_B_PAIR,0,1,NULL,NULL,0),c=call(f,DW_B_PAIR,0,1,NULL,NULL,0);char out[8];
 right_call(f,DW_B_SEND_RIGHT,a.first,a.second,0,"x",NULL,1,EOPNOTSUPP);
 right_call(f,DW_B_SEND_RIGHT,a.first,b.second,0,"a",NULL,1,0);
 right_call(f,DW_B_SEND_RIGHT,b.first,c.second,0,"b",NULL,1,0);
 right_call(f,DW_B_SEND_RIGHT,c.first,a.second,0,"c",NULL,1,EOPNOTSUPP);
 call(f,DW_B_CLOSE,c.second,0,NULL,NULL,0);call(f,DW_B_CLOSE,b.second,0,NULL,NULL,0);call(f,DW_B_CLOSE,a.second,0,NULL,NULL,0);
 CK(call(f,DW_B_READY,c.first,0,NULL,NULL,0).result&POLLHUP);
 call(f,DW_B_CLOSE,a.first,0,NULL,NULL,0);call(f,DW_B_CLOSE,b.first,0,NULL,NULL,0);call(f,DW_B_CLOSE,c.first,0,NULL,NULL,0);puts("NATIVE_RIGHTS_CYCLE_REJECTION_OK");
 a=call(f,DW_B_PAIR,0,0,NULL,NULL,0);b=call(f,DW_B_PAIR,0,0,NULL,NULL,0);
 int ctl=channel_retry(f,&a.second,1);pid_t child=fork();CK(child>=0);
 if(!child){close(f);struct dw_broker_request q={.op=DW_B_RECV_RIGHT,.handle=a.second,.target=1,.length=sizeof out,.timeout_ms=-1};struct dw_broker_reply r;
  CK(dw_broker_call(ctl,&q,NULL,&r,out,sizeof out)==0&&r.first==b.first&&r.length==1);
  CK(call(ctl,DW_B_SEND,r.first,0,"ack",NULL,3).result==3);call(ctl,DW_B_CLOSE,r.first,0,NULL,NULL,0);close(ctl);_exit(0);}
 close(ctl);call(f,DW_B_CLOSE,a.second,0,NULL,NULL,0);
 right_call(f,DW_B_SEND_RIGHT,a.first,b.first,0,"x",NULL,1,0);call(f,DW_B_CLOSE,b.first,0,NULL,NULL,0);wait_ok(child);
 CK(call(f,DW_B_RECV,b.second,0,NULL,out,sizeof out).length==3&&!memcmp(out,"ack",3));CK(call(f,DW_B_RECV,b.second,0,NULL,out,sizeof out).eof);
 call(f,DW_B_CLOSE,a.first,0,NULL,NULL,0);call(f,DW_B_CLOSE,b.second,0,NULL,NULL,0);puts("NATIVE_RIGHTS_CROSS_PROCESS_OK");
}

static void gc_test(int f){
    char out[16];struct dw_broker_reply a,b,c,r;
    for(int j=0;j<256;j++){
        a=call(f,DW_B_PAIR,0,1,NULL,NULL,0);
        right_call(f,DW_B_SEND_RIGHT,a.first,a.second,DW_B_RIGHT_CYCLES,"s",NULL,1,0);
        if(j&1){r=right_call(f,DW_B_RECV_RIGHT,a.second,1,MSG_PEEK,NULL,out,sizeof out,0);CK(r.first==a.second);call(f,DW_B_CLOSE,r.first,0,NULL,NULL,0);}
        call(f,DW_B_CLOSE,a.second,0,NULL,NULL,0);
        CK(call(f,DW_B_READY,a.first,0,NULL,NULL,0).result&POLLHUP);
        right_call(f,DW_B_SEND_RIGHT,a.first,a.second,DW_B_RIGHT_CYCLES,"s",NULL,1,EBADF);
        call(f,DW_B_CLOSE,a.first,0,NULL,NULL,0);
    }puts("NATIVE_RIGHTS_GC_SELF_256_OK");
    for(int j=0;j<128;j++){
        a=call(f,DW_B_PAIR,0,1,NULL,NULL,0);b=call(f,DW_B_PAIR,0,1,NULL,NULL,0);
        right_call(f,DW_B_SEND_RIGHT,a.first,b.second,DW_B_RIGHT_CYCLES,"a",NULL,1,0);
        right_call(f,DW_B_SEND_RIGHT,b.first,a.second,DW_B_RIGHT_CYCLES,"b",NULL,1,0);
        call(f,DW_B_CLOSE,b.second,0,NULL,NULL,0);
        /* a.second is still rooted: b.second must remain usable via recv. */
        CK(!(call(f,DW_B_READY,b.first,0,NULL,NULL,0).result&POLLHUP));
        if(j&1){r=right_call(f,DW_B_RECV_RIGHT,a.second,1,0,NULL,out,sizeof out,0);CK(r.first==b.second&&out[0]=='a');call(f,DW_B_CLOSE,r.first,0,NULL,NULL,0);}
        call(f,DW_B_CLOSE,a.second,0,NULL,NULL,0);
        CK(call(f,DW_B_READY,a.first,0,NULL,NULL,0).result&POLLHUP);
        CK(call(f,DW_B_READY,b.first,0,NULL,NULL,0).result&POLLHUP);
        call(f,DW_B_CLOSE,a.first,0,NULL,NULL,0);call(f,DW_B_CLOSE,b.first,0,NULL,NULL,0);
    }puts("NATIVE_RIGHTS_GC_MUTUAL_ROOTS_128_OK");
    /* A third socket retains the whole cycle until its message is discarded. */
    a=call(f,DW_B_PAIR,0,1,NULL,NULL,0);b=call(f,DW_B_PAIR,0,1,NULL,NULL,0);c=call(f,DW_B_PAIR,0,1,NULL,NULL,0);
    right_call(f,DW_B_SEND_RIGHT,a.first,b.second,DW_B_RIGHT_CYCLES,"a",NULL,1,0);
    right_call(f,DW_B_SEND_RIGHT,b.first,a.second,DW_B_RIGHT_CYCLES,"b",NULL,1,0);
    right_call(f,DW_B_SEND_RIGHT,c.first,a.second,DW_B_RIGHT_CYCLES,"c",NULL,1,0);
    call(f,DW_B_CLOSE,a.second,0,NULL,NULL,0);call(f,DW_B_CLOSE,b.second,0,NULL,NULL,0);
    CK(!(call(f,DW_B_READY,b.first,0,NULL,NULL,0).result&POLLHUP));
    CK(call(f,DW_B_RECV,c.second,0,NULL,out,sizeof out).flags&MSG_CTRUNC);
    CK(call(f,DW_B_READY,a.first,0,NULL,NULL,0).result&POLLHUP);
    CK(call(f,DW_B_READY,b.first,0,NULL,NULL,0).result&POLLHUP);
    call(f,DW_B_CLOSE,a.first,0,NULL,NULL,0);call(f,DW_B_CLOSE,b.first,0,NULL,NULL,0);call(f,DW_B_CLOSE,c.first,0,NULL,NULL,0);call(f,DW_B_CLOSE,c.second,0,NULL,NULL,0);
    puts("NATIVE_RIGHTS_GC_TRANSITIVE_DISCARD_OK");
    a=call(f,DW_B_PAIR,0,1,NULL,NULL,0);b=call(f,DW_B_PAIR,0,1,NULL,NULL,0);
    uint64_t ids[]={a.second,b.second};int ch=channel_retry(f,ids,2);
    right_call(f,DW_B_SEND_RIGHT,a.first,b.second,DW_B_RIGHT_CYCLES,"a",NULL,1,0);
    right_call(f,DW_B_SEND_RIGHT,b.first,a.second,DW_B_RIGHT_CYCLES,"b",NULL,1,0);
    call(f,DW_B_CLOSE,a.second,0,NULL,NULL,0);call(f,DW_B_CLOSE,b.second,0,NULL,NULL,0);
    CK(!(call(f,DW_B_READY,a.first,0,NULL,NULL,0).result&POLLHUP));
    CK(call(ch,DW_B_READY,a.second,0,NULL,NULL,0).result&POLLIN);
    close(ch);
    for(int j=0;;j++){
        if(call(f,DW_B_READY,a.first,0,NULL,NULL,0).result&POLLHUP)break;
        CK(j<100);struct timespec t={0,10000000};nanosleep(&t,NULL);
    }
    CK(call(f,DW_B_READY,b.first,0,NULL,NULL,0).result&POLLHUP);
    call(f,DW_B_CLOSE,a.first,0,NULL,NULL,0);call(f,DW_B_CLOSE,b.first,0,NULL,NULL,0);
    puts("NATIVE_RIGHTS_GC_CLIENT_DROP_OK");
    const unsigned char name[]={1,0,0,'g','c'};
    for(int j=0;j<64;j++){
        uint64_t l=call(f,DW_B_SOCKET,0,1,NULL,NULL,0).first;
        uint64_t cl=call(f,DW_B_SOCKET,0,1,NULL,NULL,0).first;
        call(f,DW_B_BIND,l,0,name,NULL,sizeof name);
        right_call(f,DW_B_LISTEN,l,1,0,NULL,NULL,0,0);
        call(f,DW_B_CONNECT,cl,0,name,NULL,sizeof name);
        right_call(f,DW_B_SEND_RIGHT,cl,l,DW_B_RIGHT_CYCLES,"l",NULL,1,0);
        call(f,DW_B_CLOSE,l,0,NULL,NULL,0);
        CK(call(f,DW_B_READY,cl,0,NULL,NULL,0).result&POLLHUP);
        CK(call(f,DW_B_ERROR,cl,0,NULL,NULL,0).result==ECONNRESET);
        call(f,DW_B_CLOSE,cl,0,NULL,NULL,0);
    }puts("NATIVE_RIGHTS_GC_PENDING_LISTENER_64_OK");
    /* Fill every slot, close all roots and allocate the entire table again. */
    struct dw_broker_reply pairs[DW_BROKER_SLOTS/2];
    for(int j=0;j<DW_BROKER_SLOTS/2;j++)pairs[j]=call(f,DW_B_PAIR,0,1,NULL,NULL,0);
    for(int j=0;j<DW_BROKER_SLOTS/2;j++)right_call(f,DW_B_SEND_RIGHT,pairs[j].first,pairs[(j+1)%(DW_BROKER_SLOTS/2)].second,DW_B_RIGHT_CYCLES,"x",NULL,1,0);
    for(int j=0;j<DW_BROKER_SLOTS/2;j++)call(f,DW_B_CLOSE,pairs[j].second,0,NULL,NULL,0);
    for(int j=0;j<DW_BROKER_SLOTS/2;j++){CK(call(f,DW_B_READY,pairs[j].first,0,NULL,NULL,0).result&POLLHUP);call(f,DW_B_CLOSE,pairs[j].first,0,NULL,NULL,0);}
    for(int j=0;j<DW_BROKER_SLOTS/2;j++)pairs[j]=call(f,DW_B_PAIR,0,1,NULL,NULL,0);
    for(int j=0;j<DW_BROKER_SLOTS/2;j++){call(f,DW_B_CLOSE,pairs[j].first,0,NULL,NULL,0);call(f,DW_B_CLOSE,pairs[j].second,0,NULL,NULL,0);}
    puts("NATIVE_RIGHTS_GC_FULL_REGISTRY_OK");
}
static struct dw_broker_reply multireq(int f,unsigned op,uint64_t id,const uint64_t *ids,size_t count,unsigned flags,const void *in,void *out,size_t len,int wait,int err){
    struct dw_broker_request q={.op=op,.handle=id,.target=count,.flags=flags,.length=(uint32_t)len,.timeout_ms=wait};struct dw_broker_reply r={0};
    if(ids)memcpy(q.rights,ids,count*sizeof *ids);
    int rc=dw_broker_call(f,&q,in,&r,out,out?len:0);CK(err?(rc<0&&errno==err):rc==0);return r;
}
static void multi_test(int f){
    char out[16];
    for(int j=0;j<32;j++){
        struct dw_broker_reply a=call(f,DW_B_PAIR,0,1,NULL,NULL,0),b=call(f,DW_B_PAIR,0,1,NULL,NULL,0),c=call(f,DW_B_PAIR,0,1,NULL,NULL,0);
        uint64_t ids[]={b.first,c.first,b.first,b.first,c.first,c.first,b.first,c.first};
        CK(multireq(f,DW_B_SEND_RIGHTS,a.first,ids,8,DW_B_RIGHT_CYCLES,"abc",NULL,3,0,0).result==3);
        call(f,DW_B_CLOSE,b.first,0,NULL,NULL,0);call(f,DW_B_CLOSE,c.first,0,NULL,NULL,0);
        struct dw_broker_reply r=multireq(f,DW_B_RECV_RIGHTS,a.second,NULL,8,MSG_PEEK,NULL,out,1,0,0);
        CK(r.right_count==8&&r.reserved==3&&(r.flags&MSG_TRUNC)&&!memcmp(r.rights,ids,sizeof ids));
        for(size_t k=0;k<8;k++)call(f,DW_B_CLOSE,r.rights[k],0,NULL,NULL,0);
        r=multireq(f,DW_B_RECV_RIGHTS,a.second,NULL,2,0,NULL,out,sizeof out,0,0);
        CK(r.right_count==2&&(r.flags&MSG_CTRUNC)&&r.rights[0]==ids[0]&&r.rights[1]==ids[1]&&!memcmp(out,"abc",3));
        for(size_t k=0;k<2;k++)call(f,DW_B_CLOSE,r.rights[k],0,NULL,NULL,0);
        CK(call(f,DW_B_RECV,b.second,0,NULL,out,sizeof out).eof);CK(call(f,DW_B_RECV,c.second,0,NULL,out,sizeof out).eof);
        call(f,DW_B_CLOSE,b.second,0,NULL,NULL,0);call(f,DW_B_CLOSE,c.second,0,NULL,NULL,0);
        uint64_t self[]={a.second,a.second};multireq(f,DW_B_SEND_RIGHTS,a.first,self,2,0,"s",NULL,1,0,EOPNOTSUPP);
        multireq(f,DW_B_SEND_RIGHTS,a.first,self,2,DW_B_RIGHT_CYCLES,"s",NULL,1,0,0);call(f,DW_B_CLOSE,a.second,0,NULL,NULL,0);
        CK(call(f,DW_B_READY,a.first,0,NULL,NULL,0).result&POLLHUP);call(f,DW_B_CLOSE,a.first,0,NULL,NULL,0);
    }puts("NATIVE_MEGA_MULTI_RIGHTS_GC_OK");
    struct dw_broker_reply a=call(f,DW_B_PAIR,0,0,NULL,NULL,0);
    multireq(f,DW_B_WAIT_READ,a.second,NULL,0,0,NULL,NULL,0,20,EAGAIN);
    uint64_t ids[]={a.first};int ch=channel_retry(f,ids,1);pid_t child=fork();CK(child>=0);
    if(!child){close(f);struct timespec t={0,20000000};nanosleep(&t,NULL);call(ch,DW_B_SEND,a.first,0,"z",NULL,1);close(ch);_exit(0);}
    close(ch);CK(multireq(f,DW_B_WAIT_READ,a.second,NULL,0,0,NULL,NULL,0,1000,0).result&POLLIN);CK(call(f,DW_B_RECV,a.second,0,NULL,out,sizeof out).length==1&&out[0]=='z');wait_ok(child);
    call(f,DW_B_CLOSE,a.first,0,NULL,NULL,0);call(f,DW_B_CLOSE,a.second,0,NULL,NULL,0);puts("NATIVE_MEGA_WAIT_READ_OK");
}
static void scaled_test(void){
    int sv[2];CK(socketpair(AF_UNIX,SOCK_STREAM,0,sv)==0);pid_t p=fork();CK(p>=0);
    if(!p){close(sv[0]);CK(setenv("DARWIN_WSL_BROKER_MAX_CLIENTS","32",1)==0);CK(dw_broker_serve(&sv[1],1)==0);_exit(0);}
    close(sv[1]);int chans[31];for(size_t j=0;j<31;j++)chans[j]=channel_retry(sv[0],NULL,0);
    CK(dw_broker_fork_channel(sv[0],NULL,0)<0&&errno==EAGAIN);
    for(size_t j=0;j<31;j++)close(chans[j]);int ch=channel_retry(sv[0],NULL,0);close(ch);close(sv[0]);wait_ok(p);puts("NATIVE_MEGA_SCALE_32_OK");
}

static struct dw_broker_reply ep_req(int f,unsigned op,uint64_t id,uint64_t target,unsigned ctl,unsigned key,unsigned mask,uint64_t data,int ms,void *out,size_t len,int expected){
    struct dw_broker_request q={.op=op,.handle=id,.target=target,.flags=ctl,.rights={key,mask,data},.timeout_ms=ms,.length=(uint32_t)len};struct dw_broker_reply r={0};
    int rc=dw_broker_call(f,&q,NULL,&r,out,len);CK(expected?(rc<0&&errno==expected):rc==0);return r;
}
static void shared_ep_test(int f){
    struct dw_broker_event ev[2];char out[8];
    struct dw_broker_reply a=call(f,DW_B_PAIR,0,1,NULL,NULL,0);uint64_t ep=ep_req(f,DW_B_EP_CREATE,0,0,0,0,0,0,0,NULL,0,0).first;
    ep_req(f,DW_B_EP_CTL,ep,a.second,1,7,1|DW_B_EP_ONESHOT,UINT64_C(0x123456789abcdef0),0,NULL,0,0);
    uint64_t ids[]={ep,a.first,a.second};int ch=channel_retry(f,ids,3);
    call(f,DW_B_SEND,a.first,0,"x",NULL,1);
    CK(ep_req(ch,DW_B_EP_WAIT,ep,0,0,0,0,0,0,ev,sizeof ev,0).result==1&&ev[0].events==1&&ev[0].data==UINT64_C(0x123456789abcdef0));
    ep_req(f,DW_B_EP_WAIT,ep,0,0,0,0,0,0,ev,sizeof ev,EAGAIN);
    ep_req(ch,DW_B_EP_CTL,ep,a.second,3,7,1|DW_B_EP_ET,77,0,NULL,0,0);
    CK(ep_req(f,DW_B_EP_WAIT,ep,0,0,0,0,0,0,ev,sizeof ev,0).result==1&&ev[0].data==77);
    ep_req(ch,DW_B_EP_WAIT,ep,0,0,0,0,0,0,ev,sizeof ev,EAGAIN);
    CK(call(f,DW_B_RECV,a.second,0,NULL,out,sizeof out).length==1);
    pid_t p=fork();CK(p>=0);if(!p){close(f);struct timespec t={0,20000000};nanosleep(&t,NULL);call(ch,DW_B_SEND,a.first,0,"y",NULL,1);close(ch);_exit(0);}close(ch);
    CK(ep_req(f,DW_B_EP_WAIT,ep,0,0,0,0,0,1000,ev,sizeof ev,0).result==1&&ev[0].data==77);wait_ok(p);
    CK(call(f,DW_B_RECV,a.second,0,NULL,out,sizeof out).length==1);puts("NATIVE_SHARED_EPOLL_FORK_EDGE_ONESHOT_OK");
    call(f,DW_B_CLOSE,a.second,0,NULL,NULL,0);ep_req(f,DW_B_EP_WAIT,ep,0,0,0,0,0,0,ev,sizeof ev,EAGAIN);
    call(f,DW_B_CLOSE,a.first,0,NULL,NULL,0);call(f,DW_B_CLOSE,ep,0,NULL,NULL,0);
    for(int j=0;j<64;j++){ep=ep_req(f,DW_B_EP_CREATE,0,0,0,0,0,0,0,NULL,0,0).first;call(f,DW_B_CLOSE,ep,0,NULL,NULL,0);}puts("NATIVE_SHARED_EPOLL_RECLAIM_OK");
    a=call(f,DW_B_PAIR,0,1,NULL,NULL,0);struct dw_broker_interest interest[2]={{a.first,1,0},{a.second,1,0}};
    struct dw_broker_request q={.op=DW_B_WAIT_VECTOR,.length=sizeof interest,.timeout_ms=10};struct dw_broker_reply r;
    CK(dw_broker_call(f,&q,interest,&r,NULL,0)<0&&errno==EAGAIN);call(f,DW_B_SEND,a.first,0,"z",NULL,1);
    CK(dw_broker_call(f,&q,interest,&r,NULL,0)==0&&r.result==1);
    call(f,DW_B_CLOSE,a.first,0,NULL,NULL,0);call(f,DW_B_CLOSE,a.second,0,NULL,NULL,0);puts("NATIVE_SHARED_VECTOR_WAIT_OK");
}

int dw_dynamic_fork_selftest(void){
 int baseline=fdc();int sv[2];CK(socketpair(AF_UNIX,SOCK_STREAM,0,sv)==0);pid_t broker=fork();CK(broker>=0);
 if(!broker){close(sv[0]);int n=fdc();CK(dw_broker_serve(&sv[1],1)==0);CK(fdc()==n-1);_exit(0);}close(sv[1]);int f=sv[0];
 struct dw_broker_reply r=call(f,DW_B_PAIR,0,0,NULL,NULL,0);uint64_t ids[]={r.first,r.second};
 uint64_t bad[]={ids[0],UINT64_MAX};CK(dw_broker_fork_channel(f,bad,2)<0&&errno==EBADF);bad[1]=bad[0];CK(dw_broker_fork_channel(f,bad,2)<0&&errno==EINVAL);
 int c=channel_retry(f,ids,2);CK(fcntl(c,F_GETFD)&FD_CLOEXEC);pid_t child=fork();CK(child>=0);
 if(!child){close(f);int g=channel_retry(c,ids,2);pid_t p=fork();CK(p>=0);if(!p){close(c);char out[8];CK(call(g,DW_B_RECV,ids[1],0,NULL,out,sizeof out).length==3&&!memcmp(out,"pre",3));CK(call(g,DW_B_SEND,ids[1],0,"ack",NULL,3).result==3);call(g,DW_B_SETFL,ids[0],1,NULL,NULL,0);close(g);_exit(0);}close(g);wait_ok(p);close(c);_exit(0);}
 close(c);CK(call(f,DW_B_SEND,ids[0],0,"pre",NULL,3).result==3);wait_ok(child);char out[8];CK(call(f,DW_B_RECV,ids[0],0,NULL,out,sizeof out).length==3&&!memcmp(out,"ack",3));CK(call(f,DW_B_GETFL,ids[0],0,NULL,NULL,0).result==1);puts("NATIVE_DYNAMIC_FORK_NESTED_OK");
 for(int j=0;j<128;j++){uint64_t invalid[]={ids[0],UINT64_MAX};CK(dw_broker_fork_channel(f,invalid,2)<0&&errno==EBADF);c=channel_retry(f,NULL,0);struct dw_broker_request q={.op=DW_B_READY,.handle=ids[0]};struct dw_broker_reply z;CK(dw_broker_call(c,&q,NULL,&z,NULL,0)<0&&errno==EBADF);close(c);}puts("NATIVE_DYNAMIC_FORK_REJECTED_GRANTS_OK");
 CK(call(f,DW_B_SEND,ids[0],0,"abc",NULL,3).result==3);CK(call(f,DW_B_SEND,ids[0],0,"12345",NULL,5).result==5);CK(call(f,DW_B_INQ,ids[1],0,NULL,NULL,0).result==8);CK(call(f,DW_B_RECV,ids[1],MSG_PEEK,NULL,out,1).length==1);CK(call(f,DW_B_INQ,ids[1],0,NULL,NULL,0).result==8);CK(call(f,DW_B_RECV,ids[1],0,NULL,out,1).length==1);CK(call(f,DW_B_INQ,ids[1],0,NULL,NULL,0).result==5);CK(call(f,DW_B_RECV,ids[1],0,NULL,out,8).length==5);CK(call(f,DW_B_INQ,ids[1],0,NULL,NULL,0).result==0);puts("NATIVE_DYNAMIC_FORK_QUEUE_BYTES_OK");
 for(int j=0;j<256;j++){c=channel_retry(f,ids,2);CK(call(c,DW_B_READY,ids[0],0,NULL,NULL,0).result&POLLOUT);close(c);}puts("NATIVE_DYNAMIC_FORK_REUSE_256_OK");
 int channels[7];for(int j=0;j<7;j++)channels[j]=channel_retry(f,ids,2);CK(dw_broker_fork_channel(f,ids,2)<0&&errno==EAGAIN);for(int j=0;j<7;j++)close(channels[j]);c=channel_retry(f,ids,2);close(c);puts("NATIVE_DYNAMIC_FORK_CAPACITY_OK");
 call(f,DW_B_CLOSE,ids[1],0,NULL,NULL,0);call(f,DW_B_CLOSE,ids[0],0,NULL,NULL,0);extended_test(f);rights_test(f);gc_test(f);multi_test(f);shared_ep_test(f);close(f);wait_ok(broker);scaled_test();CK(fdc()==baseline);puts("NATIVE_DYNAMIC_FORK_FD_LIFECYCLE_OK");return 0;
}
