#include "seqbroker.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <fcntl.h>
static int base, lanes[4];static uint64_t r,w,x,y;static atomic_int ready;static int done[4];
static struct dw_broker_reply rpc(unsigned op,uint64_t id,unsigned n,int timeout,const void *in,void *out){
 struct dw_broker_request q={.op=op,.handle=id,.length=n,.timeout_ms=timeout};struct dw_broker_reply z={0};
 if(dw_broker_call(base,&q,in,&z,out,out?n:0)){perror("rpc");abort();}return z;
}
static void *worker(void *p){unsigned i=(unsigned)(uintptr_t)p;assert(dw_broker_lane_bind(base,lanes[i])==0);
 assert(dw_broker_lane_bind(base,lanes[i])==-1&&errno==EBUSY);
 struct dw_broker_request q={.op=DW_B_READY,.handle=r};struct dw_broker_reply z={0};
 assert(dw_broker_call(lanes[i],&q,NULL,&z,NULL,0)==-1&&errno==EXDEV);
 assert(dw_broker_fork_channel(base,NULL,0)==-1&&errno==EOPNOTSUPP);
 if(i==0){atomic_store(&ready,1);assert(rpc(DW_B_WAIT_READ,x,0,2000,NULL,NULL).result&POLLIN);char b[4];assert(rpc(DW_B_RECV,x,4,0,NULL,b).length==4&&!memcmp(b,"wake",4));}
 if(i==1){while(!atomic_load(&ready))usleep(1000);usleep(30000);assert(rpc(DW_B_SEND,y,4,0,"wake",NULL).result==4);}
 if(i==2){int f[2];uint64_t id;assert(!pipe(f));assert(!dw_broker_native_open(base,f[0],&id));assert(id);rpc(DW_B_CLOSE,id,0,0,NULL,NULL);close(f[0]);close(f[1]);}
 if(i==3){int extra=dw_broker_thread_channel(base);assert(extra>=0);close(extra);}
 for(unsigned j=0;j<200;j++){uint32_t pair[2]={i,j};assert(rpc(DW_B_VPIPE_WRITE,w,sizeof pair,0,pair,NULL).result==sizeof pair);}
 assert(dw_broker_lane_unbind()==lanes[i]);close(lanes[i]);assert(dw_broker_lane_unbind()==-1&&errno==ENOENT);done[i]=1;return NULL;
}
int main(int argc,char **argv){assert(argc==2);alarm(15);base=atoi(argv[1]);assert(dw_broker_lane_bind(base,base)==-1&&errno==EINVAL);
 struct dw_broker_reply z=rpc(DW_B_VPIPE_PAIR,0,0,0,NULL,NULL);r=z.first;w=z.second;
 z=rpc(DW_B_PAIR,0,0,0,NULL,NULL);x=z.first;y=z.second;
 for(int i=0;i<4;i++){lanes[i]=dw_broker_thread_channel(base);assert(lanes[i]>=0);}
 pthread_t t[4];for(unsigned i=0;i<4;i++)assert(!pthread_create(&t[i],NULL,worker,(void*)(uintptr_t)i));
 for(int i=0;i<4;i++){assert(!pthread_join(t[i],NULL));assert(done[i]);}
 puts("CLIENT_PASS independent_rpc_and_blocking_wait");puts("CLIENT_PASS native_scm_rights_and_nested_lane");puts("CLIENT_PASS explicit_bind_and_wrong_group_rejection");
 uint32_t data[1600];assert(rpc(DW_B_VPIPE_READ,r,sizeof data,0,NULL,data).length==sizeof data);unsigned char seen[4][200]={0};for(int i=0;i<1600;i+=2){unsigned a=data[i],b=data[i+1];assert(a<4&&b<200&&!seen[a][b]);seen[a][b]=1;}puts("CLIENT_PASS atomic_800_writes");
 int extra=dw_broker_thread_channel(base);assert(extra>=0);assert(!dw_broker_lane_bind(base,extra));pid_t child=fork();assert(child>=0);if(!child){struct dw_broker_request q={.op=DW_B_READY,.handle=r};struct dw_broker_reply a={0};_exit(dw_broker_call(base,&q,NULL,&a,NULL,0)==-1&&errno==ECHILD?0:1);}int st;assert(waitpid(child,&st,0)==child&&WIFEXITED(st)&&!WEXITSTATUS(st));assert(dw_broker_lane_unbind()==extra);close(extra);puts("CLIENT_PASS inherited_tls_rejected");
 rpc(DW_B_CLOSE,r,0,0,NULL,NULL);rpc(DW_B_CLOSE,w,0,0,NULL,NULL);rpc(DW_B_CLOSE,x,0,0,NULL,NULL);rpc(DW_B_CLOSE,y,0,0,NULL,NULL);close(base);puts("CLIENT_PASS main_channel_preserved");return 0;}
