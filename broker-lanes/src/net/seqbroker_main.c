#include "seqbroker.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
extern int dw_seq_broker_selftest(void);
extern int dw_dynamic_fork_selftest(void);
int main(int argc,char **argv){
    if(argc==2 && !strcmp(argv[1],"--dw-seq-broker-selftest-019f1"))
        return dw_seq_broker_selftest();
    if(argc==2 && !strcmp(argv[1],"--dw-dynamic-fork-selftest"))
        return dw_dynamic_fork_selftest();
    if((argc==3 || argc==1+1+DW_BROKER_CLIENTS) && !strcmp(argv[1],"--dw-broker-serve")){
        int f[DW_BROKER_CLIENTS];size_t n=(size_t)(argc-2);
        for(size_t i=0;i<n;i++){
            char *end;errno=0;long fd=strtol(argv[i+2],&end,10);
            if(errno||end==argv[i+2]||*end||fd<3||fd>INT_MAX||fcntl((int)fd,F_GETFD)<0)return 125;
            for(size_t j=0;j<i;j++)if(f[j]==fd)return 125;
            int type=0;socklen_t len=sizeof type;struct sockaddr_storage a;socklen_t al=sizeof a;
            if(getsockopt((int)fd,SOL_SOCKET,SO_TYPE,&type,&len)<0||type!=SOCK_STREAM||getpeername((int)fd,(struct sockaddr*)&a,&al)<0||a.ss_family!=AF_UNIX)return 125;
            f[i]=(int)fd;
        }
        return dw_broker_serve(f,n)<0?125:0;
    }
    fprintf(stderr,"Invalid broker invocation\n");return 125;
}
