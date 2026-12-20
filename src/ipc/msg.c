/* Native host SysV message queues; only explicitly enabled guests. */
#include "common.h"
#include "noah.h"
#include "mm.h"
#include "linux/common.h"
#include "linux/ipc.h"
#include "dw_sysv_ipc.h"
#include <limits.h>
#define DW_MSG_CAP (1024u*1024u)
DEFINE_SYSCALL(msgget, l_key_t, key, int, flags)
{
  if(!dw_sysv_enabled())return -LINUX_ENOSYS;
  int f=dw_ipc_create_flags(flags);return f<0?-LINUX_EINVAL:syswrap(msgget(key,f));
}
DEFINE_SYSCALL(msgsnd, int, id, gaddr_t, ptr, size_t, len, int, flags)
{
  if(!dw_sysv_enabled())return -LINUX_ENOSYS;
  if(len>DW_MSG_CAP || (flags&~LINUX_IPC_NOWAIT))return -LINUX_EINVAL;
  char *buf=malloc(sizeof(long)+len);if(!buf)return -LINUX_ENOMEM;
  int rc=dw_copy_from_user(buf,ptr,sizeof(long)+len)?-LINUX_EFAULT:syswrap(msgsnd(id,buf,len,(flags&LINUX_IPC_NOWAIT)?IPC_NOWAIT:0));free(buf);return rc;
}
DEFINE_SYSCALL(msgrcv, int, id, gaddr_t, ptr, size_t, len, int64_t, type, int, flags)
{
  if(!dw_sysv_enabled())return -LINUX_ENOSYS;
  if(len>DW_MSG_CAP || (flags&~(LINUX_IPC_NOWAIT|010000)))return -LINUX_EINVAL;
  if(proc.nr_tasks!=1||type<0)return -LINUX_EOPNOTSUPP; /* Darwin selects first match, Linux lowest type. */
  if(dw_check_user_write(ptr,sizeof(long)+len))return -LINUX_EFAULT;
  char *buf=malloc(sizeof(long)+len);if(!buf)return -LINUX_ENOMEM;
  int f=((flags&LINUX_IPC_NOWAIT)?IPC_NOWAIT:0)|((flags&010000)?MSG_NOERROR:0);
  ssize_t n=msgrcv(id,buf,len,(long)type,f);int rc=n<0?-darwin_to_linux_errno(errno):(int)n;
  if(n>=0 && dw_copy_to_user(ptr,buf,sizeof(long)+(size_t)n))rc=-LINUX_EFAULT;
  free(buf);return rc;
}
DEFINE_SYSCALL(msgctl, int, id, int, cmd, gaddr_t, ptr)
{
  if(!dw_sysv_enabled())return -LINUX_ENOSYS;
  cmd&=~LINUX_IPC_64;
  if(cmd==LINUX_IPC_RMID)return syswrap(msgctl(id,IPC_RMID,NULL));
  if(cmd!=LINUX_IPC_STAT&&cmd!=LINUX_IPC_SET)return -LINUX_ENOSYS;
  struct msqid_ds h={0};struct dw_msgid w={0};int rc=syswrap(msgctl(id,IPC_STAT,&h));if(rc<0)return rc;
  if(cmd==LINUX_IPC_SET){if(dw_copy_from_user(&w,ptr,sizeof w))return -LINUX_EFAULT;DW_IPC_IMPORT(h.msg_perm,w.perm);h.msg_qbytes=w.qbytes;if((uint64_t)h.msg_qbytes!=w.qbytes)return -LINUX_EINVAL;return syswrap(msgctl(id,IPC_SET,&h));}
  DW_IPC_EXPORT(w.perm,h.msg_perm);w.stime=h.msg_stime;w.rtime=h.msg_rtime;w.ctime=h.msg_ctime;w.cbytes=DW_MSG_CBYTES(h);w.qnum=h.msg_qnum;w.qbytes=h.msg_qbytes;w.lspid=h.msg_lspid;w.lrpid=h.msg_lrpid;
  return dw_copy_to_user(ptr,&w,sizeof w)?-LINUX_EFAULT:0;
}
