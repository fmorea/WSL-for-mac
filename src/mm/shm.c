#include "common.h"
#include "noah.h"
#include "mm.h"
#include "guest-memory-032.h"
#include "linux/common.h"
#include "linux/mman.h"
#include "linux/ipc.h"
#include "dw_sysv_ipc.h"
#include <errno.h>
#include <limits.h>
/* Attachments use native shmat/shmdt and must remain whole regions. */
DEFINE_SYSCALL(shmget, l_key_t, key, size_t, size, int, flags)
{
  if(!dw_sysv_enabled())return -LINUX_ENOSYS;
  int f=dw_ipc_create_flags(flags);return f<0?-LINUX_EINVAL:syswrap(shmget(key,size,f));
}
DEFINE_SYSCALL(shmat, int, id, gaddr_t, addr, int, flags)
{
  if(!dw_sysv_enabled())return -LINUX_ENOSYS;
  if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
  if(flags&~LINUX_SHM_RDONLY)return -LINUX_EOPNOTSUPP;
  if(addr&4095)return -LINUX_EINVAL;
  struct shmid_ds h={0};int rc=syswrap(shmctl(id,IPC_STAT,&h));if(rc<0)return rc;
  size_t len=h.shm_segsz;if(!len||len>SIZE_MAX-4095)return -LINUX_EINVAL;len=(len+4095)&~(size_t)4095;
  int prot=LINUX_PROT_READ|((flags&LINUX_SHM_RDONLY)?0:LINUX_PROT_WRITE);
  pthread_rwlock_wrlock(&proc.mm->alloc_lock);
  if(!addr)addr=dw_find_mmap_space(0,len);
  if(!addr||addr>=user_addr_max||len>user_addr_max-addr){rc=-LINUX_ENOMEM;goto done;}
  if(find_region_range(addr,len,proc.mm)){rc=-LINUX_EINVAL;goto done;}
  void *p=shmat(id,NULL,(flags&LINUX_SHM_RDONLY)?SHM_RDONLY:0);
  if(p==(void *)-1){rc=-darwin_to_linux_errno(errno);goto done;}
  struct mm_region *r=record_region(proc.mm,p,addr,len,prot,LINUX_MAP_SHARED|LINUX_MAP_ANON,-1,0);
  r->sysv_shm=true;
  dw_guest_map(addr,len,prot,p);
  pthread_rwlock_unlock(&proc.mm->alloc_lock);return addr;
 done:pthread_rwlock_unlock(&proc.mm->alloc_lock);return rc;
}
DEFINE_SYSCALL(shmdt, gaddr_t, addr)
{
  if(!dw_sysv_enabled())return -LINUX_ENOSYS;
  if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
  pthread_rwlock_wrlock(&proc.mm->alloc_lock);
  struct mm_region *r=find_region(addr,proc.mm);int rc=-LINUX_EINVAL;
  if(r&&r->sysv_shm&&r->gaddr==addr)rc=do_munmap(addr,r->size);
  pthread_rwlock_unlock(&proc.mm->alloc_lock);return rc;
}
DEFINE_SYSCALL(shmctl, int, id, int, cmd, gaddr_t, ptr)
{
  if(!dw_sysv_enabled())return -LINUX_ENOSYS;
  cmd&=~LINUX_IPC_64;
  if(cmd==LINUX_IPC_RMID)return syswrap(shmctl(id,IPC_RMID,NULL));
  if(cmd!=LINUX_IPC_STAT&&cmd!=LINUX_IPC_SET)return -LINUX_ENOSYS;
  struct shmid_ds h={0};struct dw_shmid w={0};int rc=syswrap(shmctl(id,IPC_STAT,&h));if(rc<0)return rc;
  if(cmd==LINUX_IPC_SET){if(dw_copy_from_user(&w,ptr,sizeof w))return -LINUX_EFAULT;DW_IPC_IMPORT(h.shm_perm,w.perm);return syswrap(shmctl(id,IPC_SET,&h));}
  DW_IPC_EXPORT(w.perm,h.shm_perm);w.size=h.shm_segsz;w.atime=h.shm_atime;w.dtime=h.shm_dtime;w.ctime=h.shm_ctime;w.cpid=h.shm_cpid;w.lpid=h.shm_lpid;w.nattch=h.shm_nattch;
  return dw_copy_to_user(ptr,&w,sizeof w)?-LINUX_EFAULT:0;
}
