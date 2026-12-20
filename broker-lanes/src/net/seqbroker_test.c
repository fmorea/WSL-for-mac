#include "seqbroker.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/wait.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"BROKER_FAIL pid=%ld line=%d expr=%s errno=%d\n",(long)getpid(),__LINE__,#x,errno);_exit(1);}}while(0)
static int countfds(void){int n=0;for(int fd=0;fd<4096;fd++)if(fcntl(fd,F_GETFD)>=0)n++;return n;}
static void sync_send(int fd,const void *p,size_t n){CHECK(write(fd,p,n)==(ssize_t)n);}
static void sync_recv(int fd,void *p,size_t n){struct pollfd f={fd,POLLIN,0};CHECK(poll(&f,1,10000)==1 && (f.revents&POLLIN));CHECK(read(fd,p,n)==(ssize_t)n);}
static void ack(int fd){sync_send(fd,"K",1);}
static void waitack(int fd){char c;sync_recv(fd,&c,1);CHECK(c=='K');}
static void pause_ms(long ms){struct timespec t={ms/1000,(ms%1000)*1000000};while(nanosleep(&t,&t)<0 && errno==EINTR){}}
static int64_t millis(void){struct timespec t;CHECK(clock_gettime(CLOCK_MONOTONIC,&t)==0);return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;}
static struct dw_broker_reply call(int fd,uint32_t op,uint64_t id,uint64_t target){struct dw_broker_request q={.op=op,.handle=id,.target=target};struct dw_broker_reply r;CHECK(dw_broker_call(fd,&q,NULL,&r,NULL,0)==0);return r;}
static void failure(int fd,uint32_t op,uint64_t id,uint64_t target,int error){struct dw_broker_request q={.op=op,.handle=id,.target=target};struct dw_broker_reply r;CHECK(dw_broker_call(fd,&q,NULL,&r,NULL,0)==-1 && errno==error);}
static void sendrec(int fd,uint64_t id,const void *p,size_t n,int wait){struct dw_broker_request q={.op=DW_B_SEND,.handle=id,.length=(uint32_t)n,.timeout_ms=wait};struct dw_broker_reply r;CHECK(dw_broker_call(fd,&q,p,&r,NULL,0)==0 && r.result==(int)n);}
static struct dw_broker_reply receive(int fd,uint64_t id,void *p,size_t n,int wait,int flags){struct dw_broker_request q={.op=DW_B_RECV,.handle=id,.length=(uint32_t)n,.timeout_ms=wait,.flags=(uint32_t)flags};struct dw_broker_reply r;CHECK(dw_broker_call(fd,&q,NULL,&r,p,n)==0);return r;}
static void record(int fd,uint64_t id,const char *s,size_t n,int wait,int flags){unsigned char data[DW_SEQ_MAX];struct dw_broker_reply r=receive(fd,id,data,sizeof data,wait,flags);CHECK(!r.eof && r.length==n && r.result==(int)n && !memcmp(data,s,n));}
static void child_client(int fd,int sync){
    for(int i=0;i<128;i++){
        uint64_t ids[2];sync_recv(sync,ids,sizeof ids);
        failure(fd,DW_B_READY,ids[0],0,EBADF); /* ungranted handle */
        ack(sync);waitack(sync);
        call(fd,DW_B_DUP,ids[1],0);
        call(fd,DW_B_CLOSE,ids[1],0); /* shared reference survives */
        record(fd,ids[1],"one",3,1000,MSG_PEEK);
        record(fd,ids[1],"one",3,1000,0);
        record(fd,ids[1],"",0,1000,0);
        ack(sync);
        record(fd,ids[1],"three",5,1000,0);
        sendrec(fd,ids[1],"reply",5,1000);
        call(fd,DW_B_SHUT_WR,ids[1],0);
        call(fd,DW_B_CLOSE,ids[1],0);
        ack(sync);
    }
    /* Blocking receive and send wait with another process progressing. */
    uint64_t id;sync_recv(sync,&id,sizeof id);ack(sync);
    record(fd,id,"delayed",7,5000,0);
    sendrec(fd,id,"credit1",7,0);sendrec(fd,id,"credit2",7,0);
    ack(sync);sendrec(fd,id,"credit3",7,5000);ack(sync);
    /* No explicit close: broker must retire client's references on EOF. */
    close(fd);close(sync);_exit(0);
}
int dw_seq_broker_selftest(void){
    int baseline=countfds(),ctl[3][2],sync[2];
    CHECK(socketpair(AF_UNIX,SOCK_STREAM,0,ctl[0])==0);
    CHECK(socketpair(AF_UNIX,SOCK_STREAM,0,ctl[1])==0);
    CHECK(socketpair(AF_UNIX,SOCK_STREAM,0,ctl[2])==0);
    CHECK(socketpair(AF_UNIX,SOCK_STREAM,0,sync)==0);
    fflush(NULL);pid_t broker=fork();CHECK(broker>=0);
    if(!broker){close(ctl[0][0]);close(ctl[1][0]);close(ctl[2][0]);close(sync[0]);close(sync[1]);int f[]={ctl[0][1],ctl[1][1],ctl[2][1]};int before=countfds();CHECK(dw_broker_serve(f,3)==0);CHECK(countfds()==before-3);_exit(0);}
    close(ctl[0][1]);close(ctl[1][1]);close(ctl[2][1]);pid_t child=fork();CHECK(child>=0);
    if(!child){close(ctl[0][0]);close(ctl[2][0]);close(sync[0]);child_client(ctl[1][0],sync[1]);}
    close(ctl[1][0]);close(sync[1]);int fd=ctl[0][0],s=sync[0];uint64_t stale=0;
    /* Third client deliberately sends a partial header and stops. */
    struct dw_broker_request partial={.op=DW_B_PAIR};
    CHECK(write(ctl[2][0],&partial,1)==1);
    for(int i=0;i<128;i++){
        struct dw_broker_reply r=call(fd,DW_B_PAIR,0,0);uint64_t ids[]={r.first,r.second};
        if(stale)failure(fd,DW_B_READY,stale,0,EBADF);
        sync_send(s,ids,sizeof ids);waitack(s);
        call(fd,DW_B_GRANT,ids[1],1);
        sendrec(fd,ids[0],"one",3,0);sendrec(fd,ids[0],"",0,0);
        CHECK(!(call(fd,DW_B_READY,ids[0],0).result&POLLOUT));
        struct dw_broker_request q={.op=DW_B_SEND,.handle=ids[0],.length=1};
        CHECK(dw_broker_call(fd,&q,"x",&r,NULL,0)==-1 && errno==EAGAIN);
        ack(s);waitack(s);CHECK(call(fd,DW_B_READY,ids[0],0).result&POLLOUT);
        sendrec(fd,ids[0],"three",5,0);waitack(s);
        record(fd,ids[0],"reply",5,1000,0);char data[8];
        CHECK(receive(fd,ids[0],data,sizeof data,1000,0).eof);
        /* Parent still owns server endpoint. Child shutdown is shared. */
        q=(struct dw_broker_request){.op=DW_B_SEND,.handle=ids[1],.length=1};
        CHECK(dw_broker_call(fd,&q,"x",&r,NULL,0)==-1 && errno==EPIPE);
        call(fd,DW_B_CLOSE,ids[1],0);call(fd,DW_B_CLOSE,ids[0],0);stale=ids[0];
    }
    close(ctl[2][0]);puts("SEQ_BROKER_PARTIAL_CLIENT_ISOLATION_OK");
    puts("SEQ_BROKER_SHARED_REFS_128_OK");puts("SEQ_BROKER_AUTH_GENERATION_OK");puts("SEQ_BROKER_CREDITS_HALF_CLOSE_OK");
    /* Saturate registry, reclaim it, then reject stale handle. */
    uint64_t all[DW_BROKER_SLOTS];for(int i=0;i<DW_BROKER_SLOTS;i+=2){struct dw_broker_reply r=call(fd,DW_B_PAIR,0,0);all[i]=r.first;all[i+1]=r.second;}
    failure(fd,DW_B_PAIR,0,0,EMFILE);for(int i=0;i<DW_BROKER_SLOTS;i++)call(fd,DW_B_CLOSE,all[i],0);
    puts("SEQ_BROKER_CAPACITY_RECOVERY_OK");
    /* Error state shared by dup; reset consumed once. */
    struct dw_broker_reply r=call(fd,DW_B_PAIR,0,0);uint64_t a=r.first,b=r.second;
    sendrec(fd,a,"",0,0);call(fd,DW_B_DUP,a,0);call(fd,DW_B_CLOSE,b,0);
    CHECK(call(fd,DW_B_READY,a,0).result&POLLERR);CHECK(call(fd,DW_B_ERROR,a,0).result==ECONNRESET);CHECK(call(fd,DW_B_ERROR,a,0).result==0);
    call(fd,DW_B_CLOSE,a,0);call(fd,DW_B_CLOSE,a,0);puts("SEQ_BROKER_RESET_SHARED_OK");
    /* Full-size record and truncation, including a zero-length receive. */
    r=call(fd,DW_B_PAIR,0,0);a=r.first;b=r.second;
    unsigned char big[DW_SEQ_MAX], out[DW_SEQ_MAX];memset(big,0xa5,sizeof big);
    sendrec(fd,a,big,sizeof big,0);CHECK(receive(fd,b,out,sizeof out,0,0).length==sizeof big && !memcmp(big,out,sizeof big));
    sendrec(fd,a,big,sizeof big,0);r=receive(fd,b,out,7,0,0);CHECK(r.length==7 && (r.flags&MSG_TRUNC) && !memcmp(big,out,7));
    sendrec(fd,a,"x",1,0);r=receive(fd,b,NULL,0,0,0);CHECK(!r.eof && !r.length && (r.flags&MSG_TRUNC));
    call(fd,DW_B_CLOSE,a,0);call(fd,DW_B_CLOSE,b,0);puts("SEQ_BROKER_RECORD_64K_TRUNC_OK");
    /* Deadline on empty transport, then real blocked receive and send. */
    r=call(fd,DW_B_PAIR,0,0);a=r.first;b=r.second;char data[8];
    struct dw_broker_request q={.op=DW_B_RECV,.handle=a,.length=sizeof data,.timeout_ms=60};int64_t start=millis();
    CHECK(dw_broker_call(fd,&q,NULL,&r,data,sizeof data)==-1 && errno==EAGAIN);CHECK(millis()-start>=45 && millis()-start<2000);
    puts("SEQ_BROKER_TIMEOUT_OK");
    /* Transfer reference to child. Parent closes its reference, child retains. */
    call(fd,DW_B_GRANT,b,1);call(fd,DW_B_CLOSE,b,0);sync_send(s,&b,sizeof b);waitack(s);pause_ms(60);sendrec(fd,a,"delayed",7,0);
    waitack(s);pause_ms(60);record(fd,a,"credit1",7,1000,0);waitack(s);record(fd,a,"credit2",7,1000,0);record(fd,a,"credit3",7,1000,0);
    int status;CHECK(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
    CHECK(receive(fd,a,data,sizeof data,2000,0).eof);failure(fd,DW_B_READY,b,0,EBADF);call(fd,DW_B_CLOSE,a,0);
    puts("SEQ_BROKER_CONCURRENT_BLOCKING_OK");puts("SEQ_BROKER_PROCESS_EXIT_RECLAIM_OK");
    close(fd);close(s);CHECK(waitpid(broker,&status,0)==broker && WIFEXITED(status) && WEXITSTATUS(status)==0);CHECK(countfds()==baseline);
    puts("SEQ_BROKER_HOST_DESCRIPTOR_LIFECYCLE_OK");puts("NATIVE_SHARED_ENDPOINT_BROKER_ABI_OK");return 0;
}
#ifdef DW_BROKER_STANDALONE
int main(void){return dw_seq_broker_selftest();}
#endif
