#include "seqhandoff.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/uio.h>
#define CHECK(x) do { if(!(x)) {fprintf(stderr,"HANDOFF_FAIL line %d: %s errno=%d\n",__LINE__,#x,errno);exit(1);} } while(0)
static int countfds(void) {int n=0;for(int fd=0;fd<4096;fd++) if(fcntl(fd,F_GETFD)>=0)n++;return n;}
static void ready(int fd) {struct pollfd p={fd,POLLIN,0};CHECK(poll(&p,1,5000)==1);CHECK(p.revents&POLLIN);}
static void recv_record(struct dw_seq *s,const char *expected,size_t len) {char b[32];struct dw_seq_result r;ready(s->data);CHECK(dw_seq_recv(s,b,sizeof b,0,0,&r)==0);CHECK(!r.eof && !r.credit_error && r.length==len && r.copied==len && !memcmp(b,expected,len));}
static void flags(struct dw_seq *s){int f[]={s->data,s->life,s->tx,s->restore,s->give};for(int i=0;i<5;i++){CHECK(fcntl(f[i],F_GETFD)&FD_CLOEXEC);CHECK(fcntl(f[i],F_GETFL)&O_NONBLOCK);}}
static void invalid(int control,const unsigned char *wire,size_t len,const int *fds,int count) {
    struct iovec v={(void *)wire,len};union {struct cmsghdr align;unsigned char bytes[CMSG_SPACE(8*sizeof(int))];} c;memset(&c,0,sizeof c);
    struct msghdr m={0};m.msg_iov=&v;m.msg_iovlen=1;
    if(count){m.msg_control=c.bytes;m.msg_controllen=CMSG_SPACE(count*sizeof(int));struct cmsghdr *h=CMSG_FIRSTHDR(&m);h->cmsg_level=SOL_SOCKET;h->cmsg_type=SCM_RIGHTS;h->cmsg_len=CMSG_LEN(count*sizeof(int));memcpy(CMSG_DATA(h),fds,count*sizeof(int));}
    CHECK(sendmsg(control,&m,0)==(ssize_t)len);
}
int dw_seq_handoff_selftest(void) {
    int baseline=countfds(),ctl[2];CHECK(socketpair(AF_UNIX,SOCK_DGRAM,0,ctl)==0);
    struct dw_seq a,b,out;CHECK(dw_seq_pair(&a,&b)==0);int f[6]={a.data,a.life,a.tx,a.restore,a.give,b.data};
    int before=countfds();unsigned char good[6]={'D','W','S','Q',1,0},bad[6]={'D','W','S','Q',2,0};
    for(int i=0;i<4;i++){invalid(ctl[0],i==0?bad:good,6,f,i==1?0:i==2?4:i==3?6:5);CHECK(dw_seq_handoff_recv(ctl[1],&out)<0);CHECK(out.data==-1 && out.life==-1 && out.tx==-1 && out.restore==-1 && out.give==-1);CHECK(countfds()==before);}
    int tmp=f[1];f[1]=f[0];invalid(ctl[0],good,6,f,5);CHECK(dw_seq_handoff_recv(ctl[1],&out)<0);CHECK(countfds()==before);f[1]=tmp;
    puts("SEQ_HANDOFF_MALFORMED_ROLLBACK_OK");
    dw_seq_close(&a);dw_seq_close(&b);close(ctl[0]);close(ctl[1]);CHECK(countfds()==baseline);
    CHECK(socketpair(AF_UNIX,SOCK_DGRAM,0,ctl)==0);fflush(NULL);pid_t child=fork();CHECK(child>=0);
    if(child==0){close(ctl[0]);int childbase=countfds();for(int i=0;i<128;i++){
        ready(ctl[1]);CHECK(dw_seq_handoff_recv(ctl[1],&out)==0);flags(&out);
        recv_record(&out,"abc",3);recv_record(&out,"",0);
        CHECK(out.tx_closed==(i%2));CHECK(send(ctl[1],"D",1,0)==1);recv_record(&out,"credit",6);
        if(i%2){CHECK(dw_seq_send(&out,"x",1,NULL,0)==-1 && errno==EPIPE);}else{CHECK(dw_seq_send(&out,"reply",5,NULL,0)==5);}
        dw_seq_close(&out);CHECK(countfds()==childbase);CHECK(send(ctl[1],"K",1,0)==1);
    }close(ctl[1]);_exit(0);}
    close(ctl[1]);int parentbase=countfds();
    for(int i=0;i<128;i++){
        CHECK(dw_seq_pair(&a,&b)==0);CHECK(dw_seq_send(&a,"abc",3,NULL,0)==3);CHECK(dw_seq_send(&a,"",0,NULL,0)==0);
        CHECK(dw_seq_credit_ready(&a)==0);if(i%2)CHECK(dw_seq_shutdown_write(&b)==0);
        CHECK(dw_seq_handoff_send(ctl[0],&b)==0);dw_seq_close(&b);
        /* Synchronize with receiver after it drains records and closes. */
        ready(ctl[0]);char ack;CHECK(recv(ctl[0],&ack,1,0)==1 && ack=='D');CHECK(dw_seq_credit_ready(&a)==1);CHECK(dw_seq_send(&a,"credit",6,NULL,0)==6);
        ready(ctl[0]);CHECK(recv(ctl[0],&ack,1,0)==1 && ack=='K');
        if(!(i%2))recv_record(&a,"reply",5);
        struct dw_seq_result r;char data[8];CHECK(dw_seq_recv(&a,data,sizeof data,0,0,&r)==0 && r.eof);
        dw_seq_close(&a);CHECK(countfds()==parentbase);
    }
    int status;CHECK(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);close(ctl[0]);CHECK(countfds()==baseline);
    puts("SEQ_HANDOFF_CROSS_PROCESS_128_OK");puts("SEQ_HANDOFF_PREQUEUED_RECORDS_OK");puts("SEQ_HANDOFF_CREDIT_RETURN_OK");puts("SEQ_HANDOFF_HALF_CLOSE_FLAGS_OK");puts("SEQ_HANDOFF_HOST_DESCRIPTOR_LIFECYCLE_OK");puts("NATIVE_ENDPOINT_HANDOFF_ABI_OK");return 0;
}
#ifdef DW_HANDOFF_STANDALONE
int main(void){return dw_seq_handoff_selftest();}
#endif
