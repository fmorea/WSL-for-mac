#include "common.h"
#include "noah.h"
#include "mm.h"
#include "linux/common.h"
#include "linux/ipc.h"
#include "dw_sysv_ipc.h"
#include <limits.h>
#include <errno.h>
DEFINE_SYSCALL(semget, l_key_t, key, int, nsems, int, semflg)
{
  int flags=dw_ipc_create_flags(semflg);
  if(flags<0 || nsems<0)return -LINUX_EINVAL;
  return syswrap(semget(key,nsems,flags));
}
DEFINE_SYSCALL(semop, int, semid, gaddr_t, tsops_ptr, unsigned, nsops)
{
  if(!nsops)return -LINUX_EINVAL;
  if(nsops>1024)return -LINUX_E2BIG;
  struct l_sembuf *in=calloc(nsops,sizeof *in);
  struct sembuf *out=calloc(nsops,sizeof *out);
  int rc=-LINUX_ENOMEM;
  if(!in||!out)goto done;
  if(dw_copy_from_user(in,tsops_ptr,nsops*sizeof *in)){rc=-LINUX_EFAULT;goto done;}
  for(unsigned i=0;i<nsops;i++){
    if(in[i].sem_flg&~(LINUX_IPC_NOWAIT|LINUX_SEM_UNDO)){rc=-LINUX_EINVAL;goto done;}
    out[i].sem_num=in[i].sem_num;out[i].sem_op=in[i].sem_op;
    out[i].sem_flg=((in[i].sem_flg&LINUX_IPC_NOWAIT)?IPC_NOWAIT:0)|((in[i].sem_flg&LINUX_SEM_UNDO)?SEM_UNDO:0);
  }
  rc=syswrap(semop(semid,out,nsops));
 done:free(in);free(out);return rc;
}
DEFINE_SYSCALL(semctl, int, semid, int, semnum, int, cmd, uint64_t, arg)
{
  if(!dw_sysv_enabled())return -LINUX_ENOSYS;
  union dw_host_semun u={0};struct semid_ds host={0};struct dw_semid wire={0};int rc,op;
  cmd&=~LINUX_IPC_64;
  switch(cmd){
    case LINUX_IPC_RMID:return syswrap(semctl(semid,semnum,IPC_RMID,u));
    case LINUX_GETPID:op=GETPID;break;
    case LINUX_GETVAL:op=GETVAL;break;
    case LINUX_GETNCNT:op=GETNCNT;break;
    case LINUX_GETZCNT:op=GETZCNT;break;
    case LINUX_SETVAL:u.val=(int)arg;op=SETVAL;break;
    case LINUX_IPC_STAT:case LINUX_IPC_SET:case LINUX_GETALL:case LINUX_SETALL:
      u.buf=&host;rc=syswrap(semctl(semid,0,IPC_STAT,u));if(rc<0)return rc;
      if(cmd==LINUX_IPC_STAT){DW_IPC_EXPORT(wire.perm,host.sem_perm);wire.otime=host.sem_otime;wire.ctime=host.sem_ctime;wire.nsems=host.sem_nsems;return dw_copy_to_user(arg,&wire,sizeof wire)?-LINUX_EFAULT:0;}
      if(cmd==LINUX_IPC_SET){if(dw_copy_from_user(&wire,arg,sizeof wire))return -LINUX_EFAULT;DW_IPC_IMPORT(host.sem_perm,wire.perm);return syswrap(semctl(semid,0,IPC_SET,u));}
      if(!host.sem_nsems||host.sem_nsems>65535)return -LINUX_EOVERFLOW;
      size_t bytes=host.sem_nsems*sizeof(unsigned short);unsigned short *a=malloc(bytes);if(!a)return -LINUX_ENOMEM;
      u.array=a;
      if(cmd==LINUX_SETALL)rc=dw_copy_from_user(a,arg,bytes)?-LINUX_EFAULT:syswrap(semctl(semid,0,SETALL,u));
      else {rc=syswrap(semctl(semid,0,GETALL,u));if(rc>=0&&dw_copy_to_user(arg,a,bytes))rc=-LINUX_EFAULT;}
      free(a);return rc;
    default:return -LINUX_ENOSYS;
  }
  return syswrap(semctl(semid,semnum,op,u));
}

#include "dw_mega5.h"
#include <time.h>
DEFINE_SYSCALL(semtimedop,int,id,gaddr_t,ptr,unsigned,n,gaddr_t,timeout)
{
    if(!dw5_enabled() || !dw_sysv_enabled())return -LINUX_ENOSYS;
    if(!timeout)return sys_semop(id,ptr,n);
    if(!n)return -LINUX_EINVAL;
    if(n>1024)return -LINUX_E2BIG;
    int64_t t[2];
    if(dw_copy_from_user(t,timeout,sizeof t))return -LINUX_EFAULT;
    if(t[0]<0 || t[1]<0 || t[1]>=1000000000)return -LINUX_EINVAL;
    struct l_sembuf *in=calloc(n,sizeof *in);
    struct sembuf *out=calloc(n,sizeof *out);
    int rc=-LINUX_ENOMEM;
    if(!in || !out)goto done;
    if(dw_copy_from_user(in,ptr,n*sizeof *in)){rc=-LINUX_EFAULT;goto done;}
    unsigned immediate=0;
    for(unsigned i=0;i<n;i++){
        if(in[i].sem_flg&~(LINUX_IPC_NOWAIT|LINUX_SEM_UNDO)){rc=-LINUX_EINVAL;goto done;}
        if(in[i].sem_flg&LINUX_IPC_NOWAIT)immediate++;
        out[i].sem_num=in[i].sem_num;out[i].sem_op=in[i].sem_op;
        out[i].sem_flg=IPC_NOWAIT|((in[i].sem_flg&LINUX_SEM_UNDO)?SEM_UNDO:0);
    }
    if(immediate && immediate!=n){rc=-LINUX_EOPNOTSUPP;goto done;}
    struct timespec start,now;
    if(clock_gettime(CLOCK_MONOTONIC,&start)){rc=-LINUX_EIO;goto done;}
    for(;;){
        if(!semop(id,out,n)){rc=0;break;}
        rc=-darwin_to_linux_errno(errno);
        if(rc!=-LINUX_EAGAIN || immediate)break;
        if(has_sigpending()){rc=-LINUX_EINTR;break;}
        if(clock_gettime(CLOCK_MONOTONIC,&now)){rc=-LINUX_EIO;break;}
        int64_t sec=now.tv_sec-start.tv_sec,ns=now.tv_nsec-start.tv_nsec;
        if(ns<0){sec--;ns+=1000000000;}
        if(sec>t[0] || (sec==t[0] && ns>=t[1]))break;
        struct timespec delay={0,1000000};
        if(sec==t[0] && t[1]-ns<delay.tv_nsec)delay.tv_nsec=t[1]-ns;
        nanosleep(&delay,NULL);
    }
done:
    free(in);free(out);return rc;
}

