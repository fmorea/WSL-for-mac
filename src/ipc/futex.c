/* DARWIN_WSL_UACCESS_017E4 */
#include <pthread.h>
#include <errno.h>
#include <time.h>
#include "common.h"
#include "dw_parallel.h"
#include "dw_elfuse_timespec.h"
#include "dw_threadstage.h"
#include "noah.h"
#include "mm.h"
#include "linux/common.h"
#include "linux/futex.h"
#include "linux/mman.h"
#include "dw_memstage.h"
#include <os/os_sync_wait_on_address.h>
#include "linux/time.h"

#include <assert.h>

/* DARWIN_WSL_ASSERT_HOOK_015F4 */

extern void dw_assert_rtn(
    const char *, const char *,
    int, const char *)
    __attribute__((noreturn));

extern void dw_host_trace(
    const char *, ...);

#define __assert_rtn dw_assert_rtn

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <sys/time.h>

/*
FUTEX_UNLOCK_PI_PRIVATE
FUTEX_LOCK_PI_PRIVATE
FUTEX_WAIT_BITSET_PRIVATE
FUTEX_CMP_REQUEUE_PI_PRIVATE
FUTEX_CMP_REQUEUE_PI_PRIVATE
FUTEX_WAIT_PRIVATE
FUTEX_WAKE_PRIVATE
FUTEX_WAIT_REQUEUE_PI_PRIVATE
FUTEX_WAKE_OP_PRIVATE
FUTEX_WAIT
*/

static struct list_head *
pfutex_get(gaddr_t uaddr)
{
  int ret;
  khiter_t k = kh_put(pfutex, proc.pfutex, uaddr, &ret);
  if(ret<0)return NULL;
  if(ret!=0){
    struct list_head *head=malloc(sizeof *head);
    if(!head){kh_del(pfutex,proc.pfutex,k);return NULL;}
    INIT_LIST_HEAD(head);kh_value(proc.pfutex,k)=head;
  }
  return kh_value(proc.pfutex, k);
}

static void dw9_prune(gaddr_t addr)
{
  khiter_t k=kh_get(pfutex,proc.pfutex,addr);
  if(k==kh_end(proc.pfutex))return;
  struct list_head *h=kh_value(proc.pfutex,k);
  if(h->next==h){kh_del(pfutex,proc.pfutex,k);free(h);}
}
static int
do_private_futex_wake(gaddr_t uaddr, int count, bool use_bitset, uint32_t bitset)
{
  if(count<=0)return 0;
  khiter_t k=kh_get(pfutex,proc.pfutex,uaddr);
  if(k==kh_end(proc.pfutex))return 0;
  struct list_head *p,*n,*head=kh_value(proc.pfutex,k);
  int ret = 0;
  list_for_each_safe (p, n, head) {
    if (count == 0)
      break;
    struct pfutex_entry *entry = container_of(p, struct pfutex_entry, head);
    if (use_bitset) {
      if ((entry->bitset & bitset) == 0)
        continue;
    }
    list_del_init(p);
    if(entry->group_cond){
      if(*entry->group_winner<0)*entry->group_winner=(int)entry->group_index;
      pthread_cond_signal(entry->group_cond);
    }else pthread_cond_signal(&entry->cond);
    ret++; count--;
  }
  dw9_prune(uaddr);
  return ret;
}

int
do_futex_wake(gaddr_t uaddr, int count)
{
  pthread_mutex_lock(&proc.futex_mutex);
  int ret = do_private_futex_wake(uaddr, count, false, 0);
  pthread_mutex_unlock(&proc.futex_mutex);
  return ret;
}


/* DARWIN_WSL_FUTEX_017C */

static int
__cond_wait(
    pthread_cond_t *cond,
    pthread_mutex_t *mutex,
    bool use_timeout,
    struct timespec *ts,
    clockid_t clock)
{
    int ret;

    if (!use_timeout) {

        ret = pthread_cond_wait(
            cond, mutex);

    } else if (clock == CLOCK_MONOTONIC) {

        struct timespec now;

        if (clock_gettime(
                CLOCK_MONOTONIC, &now) != 0)
            return -LINUX_EIO;

        if (ts->tv_sec < now.tv_sec ||
            (ts->tv_sec == now.tv_sec &&
             ts->tv_nsec <= now.tv_nsec))
            return -LINUX_ETIMEDOUT;

        struct timespec remaining = {
            .tv_sec = ts->tv_sec - now.tv_sec,
            .tv_nsec = ts->tv_nsec - now.tv_nsec
        };

        if (remaining.tv_nsec < 0) {

            remaining.tv_sec--;
            remaining.tv_nsec += 1000000000L;
        }

        ret = pthread_cond_timedwait_relative_np(
            cond, mutex, &remaining);

    } else {

        ret = pthread_cond_timedwait(
            cond, mutex, ts);
    }

    if (ret == 0)
        return 0;

    if (ret == ETIMEDOUT)
        return -LINUX_ETIMEDOUT;

    return -LINUX_EINTR;
}


/* Short timed waits allow an idle guest to park without interrupting the
 * visible Linux deadline. A synthetic slice expiry is only a spurious wake. */
static int dw9_cond_slice(pthread_cond_t *cond,bool use_timeout,struct timespec *ts,clockid_t clock)
{
  if(!dw9_enabled())return __cond_wait(cond,&proc.futex_mutex,use_timeout,ts,clock);
  struct timespec slice;
  if(clock_gettime(clock,&slice)!=0)return -LINUX_EIO;
  slice.tv_nsec+=10000000L;if(slice.tv_nsec>=1000000000L){slice.tv_nsec-=1000000000L;slice.tv_sec++;}
  bool final=use_timeout&&(ts->tv_sec<slice.tv_sec||(ts->tv_sec==slice.tv_sec&&ts->tv_nsec<=slice.tv_nsec));
  int rc=__cond_wait(cond,&proc.futex_mutex,true,final?ts:&slice,clock);
  return rc==-LINUX_ETIMEDOUT&&!final?0:rc;
}
static int
do_private_wait(gaddr_t uaddr, bool use_timeout, struct timespec *ts, bool check_requeue, gaddr_t uaddr2, bool use_bitset, uint32_t bitset, clockid_t clock)
{
  struct pfutex_entry *entry = calloc(1,sizeof *entry);

  if (!entry)
    return -LINUX_ENOMEM;

  INIT_LIST_HEAD(&entry->head);

  if (pthread_cond_init(&entry->cond, NULL) != 0) {

    free(entry);

    return -LINUX_EAGAIN;
  }
  entry->uaddr = uaddr;
  entry->bitset = use_bitset ? bitset : FUTEX_BITSET_MATCH_ANY;
  struct list_head *queue=pfutex_get(uaddr);
  if(!queue){pthread_cond_destroy(&entry->cond);free(entry);return -LINUX_ENOMEM;}
  list_add_tail(&entry->head,queue);
  int r;

  do {

    if(dw9_requested()){
        pthread_mutex_unlock(&proc.futex_mutex);
        dw9_checkpoint();
        pthread_mutex_lock(&proc.futex_mutex);
        if(entry->head.next==&entry->head){r=0;break;}
    }
    r=dw9_cond_slice(&entry->cond,use_timeout,ts,clock);

  } while (r == 0 &&
           entry->head.next != &entry->head);

  /*
   * A notification can coincide with
   * expiration of the timeout.
   */

  if (entry->head.next == &entry->head)
    r = 0;
  if (check_requeue) {
    if (entry->uaddr != uaddr2)
      r = -LINUX_EAGAIN;
  }
  /*
   * A successful wake already removes the entry.
   * A timeout must remove it here.
   */

  if (entry->head.next != &entry->head)
    list_del_init(&entry->head);

  dw9_prune(entry->uaddr);
  pthread_cond_destroy(&entry->cond);
  free(entry);
  return r;
}

/* Adapted from mSL/NABI src/ipc/futex.c; MIT option of upstream dual license.
 * Copyright 2016-2017 Takaya Saeki and Yuichi Nishiwaki.
 * See LICENSE.NABI-MIT in the release. Uses WSL checked guest-memory copy. */
static int
dw040_futex_should_block(gaddr_t uaddr, uint32_t val)
{
  uint32_t uval;
  if (dw_copy_from_user(&uval, uaddr, sizeof uval))
    return -LINUX_EFAULT;
  if (uval != val)
    return -LINUX_EAGAIN;
  return 0;
}

static int
do_private_futex(gaddr_t uaddr, int op, uint32_t val, gaddr_t timeout_ptr, gaddr_t uaddr2, int val3)
{
  if ((op & LINUX_FUTEX_CLOCK_REALTIME) != 0) {
    printk("futex: FUTEX_CLOCK_REALTIME flags is not supported\n");
  }

  switch (op & LINUX_FUTEX_CMD_MASK) {
  case LINUX_FUTEX_WAKE: {
    return do_private_futex_wake(uaddr, val, false, 0);
  }

  case LINUX_FUTEX_WAIT: {

    int dw040_cmp = dw040_futex_should_block(uaddr, val);
    if (dw040_cmp < 0) return dw040_cmp;

    clockid_t clock =
        (op & LINUX_FUTEX_CLOCK_REALTIME) ?
        CLOCK_REALTIME : CLOCK_MONOTONIC;

    struct timespec ts = {0, 0};

    if (timeout_ptr) {

        struct l_timespec timeout;

        if (dw_copy_from_user(
              &timeout, timeout_ptr,
              sizeof timeout))
            return -LINUX_EFAULT;

        if (timeout.tv_sec < 0 ||
            timeout.tv_nsec < 0 ||
            timeout.tv_nsec >= 1000000000L)
            return -LINUX_EINVAL;

        if (clock_gettime(clock, &ts) != 0)
            return -LINUX_EIO;

        if (__builtin_add_overflow(
              ts.tv_sec,
              timeout.tv_sec,
              &ts.tv_sec))
            return -LINUX_EINVAL;

        ts.tv_nsec += timeout.tv_nsec;

        if (ts.tv_nsec >= 1000000000L) {

            if (__builtin_add_overflow(
                  ts.tv_sec, 1, &ts.tv_sec))
                return -LINUX_EINVAL;

            ts.tv_nsec -= 1000000000L;
        }
    }

    dw040_cmp = dw040_futex_should_block(uaddr, val);
    if (dw040_cmp < 0) return dw040_cmp;
    return do_private_wait(
        uaddr, timeout_ptr != 0,
        &ts, false, 0, false, 0,
        clock);
  }

  case LINUX_FUTEX_REQUEUE:
  case LINUX_FUTEX_CMP_REQUEUE: {
    if(!dw_threadstage_enabled())return -LINUX_ENOSYS;
    if((uaddr2&3)||uaddr==uaddr2||val>INT_MAX||timeout_ptr>INT_MAX)return -LINUX_EINVAL;
    uint32_t first,second;
    if(dw_copy_from_user(&first,uaddr,4)||dw_copy_from_user(&second,uaddr2,4))return -LINUX_EFAULT;
    if((op&LINUX_FUTEX_CMD_MASK)==LINUX_FUTEX_CMP_REQUEUE&&first!=(uint32_t)val3)return -LINUX_EAGAIN;
    struct list_head *dst=timeout_ptr?pfutex_get(uaddr2):NULL;
    if(timeout_ptr&&!dst)return -LINUX_ENOMEM;
    int n=do_private_futex_wake(uaddr,(int)val,false,0);
    khiter_t k=kh_get(pfutex,proc.pfutex,uaddr);
    if(k==kh_end(proc.pfutex)||!timeout_ptr){dw9_prune(uaddr2);return n;}
    struct list_head *src=kh_value(proc.pfutex,k),*p,*next;
    list_for_each_safe(p,next,src){if(!timeout_ptr)break;list_del_init(p);list_add_tail(p,dst);container_of(p,struct pfutex_entry,head)->uaddr=uaddr2;timeout_ptr--;n++;}
    dw9_prune(uaddr);dw9_prune(uaddr2);return n;
  }
  case LINUX_FUTEX_WAKE_OP: {
    /* Decode signed 12-bit operands, validate before touching memory, and
     * perform an atomic RMW against the host mapping used by the guest CPU. */
    unsigned operation=LINUX_FUTEX_GETOP((uint32_t)val3);
    unsigned cmp=LINUX_FUTEX_GETCMP((uint32_t)val3);
    int32_t arg=(int32_t)((uint32_t)val3<<8)>>20;
    int32_t cmp_arg=(int32_t)((uint32_t)val3<<20)>>20;
    if((uaddr2&3)||val>INT_MAX||timeout_ptr>INT_MAX)return -LINUX_EINVAL;
    if((operation&7)>FUTEX_OP_XOR||cmp>FUTEX_OP_CMP_GE)return -LINUX_ENOSYS;
    if(operation&FUTEX_OP_OPARG_SHIFT){if(arg<0||arg>31)return -LINUX_EINVAL;arg=(int32_t)(1u<<arg);}
    operation&=7;
    pthread_rwlock_rdlock(&proc.mm->alloc_lock);
    struct mm_region *r=find_region(uaddr2,proc.mm),*first=find_region(uaddr,proc.mm);
    if(!r||!first||(r->prot&(LINUX_PROT_READ|LINUX_PROT_WRITE))!=(LINUX_PROT_READ|LINUX_PROT_WRITE)||!(first->prot&LINUX_PROT_READ)||r->size-(uaddr2-r->gaddr)<4){pthread_rwlock_unlock(&proc.mm->alloc_lock);return -LINUX_EFAULT;}
    uint32_t *p=(uint32_t *)((char *)r->haddr+(uaddr2-r->gaddr));uint32_t old;
    switch(operation){
      case FUTEX_OP_SET:old=__atomic_exchange_n(p,(uint32_t)arg,__ATOMIC_SEQ_CST);break;
      case FUTEX_OP_ADD:old=__atomic_fetch_add(p,(uint32_t)arg,__ATOMIC_SEQ_CST);break;
      case FUTEX_OP_OR:old=__atomic_fetch_or(p,(uint32_t)arg,__ATOMIC_SEQ_CST);break;
      case FUTEX_OP_ANDN:old=__atomic_fetch_and(p,~(uint32_t)arg,__ATOMIC_SEQ_CST);break;
      default:old=__atomic_fetch_xor(p,(uint32_t)arg,__ATOMIC_SEQ_CST);break;
    }
    pthread_rwlock_unlock(&proc.mm->alloc_lock);
    int32_t prev=(int32_t)old;
    bool cond=cmp==FUTEX_OP_CMP_EQ?prev==cmp_arg:cmp==FUTEX_OP_CMP_NE?prev!=cmp_arg:cmp==FUTEX_OP_CMP_LT?prev<cmp_arg:cmp==FUTEX_OP_CMP_LE?prev<=cmp_arg:cmp==FUTEX_OP_CMP_GT?prev>cmp_arg:prev>=cmp_arg;
    int count=do_private_futex_wake(uaddr,(int)val,false,0);
    if(cond)count+=do_private_futex_wake(uaddr2,(int)timeout_ptr,false,0);
    return count;
  }
  case LINUX_FUTEX_LOCK_PI: {
    struct timespec ts;
    if (timeout_ptr != 0) {
      struct l_timespec timeout;
      if (copy_from_user(&timeout, timeout_ptr, sizeof timeout))
        return -LINUX_EFAULT;
      ts.tv_sec = timeout.tv_sec;
      ts.tv_nsec = timeout.tv_nsec;
    }
    int tid = do_gettid();
    /* TODO: check mprotect flags */
    atomic_int *mem = (atomic_int *) guest_to_host(uaddr); /* FIXME: don't cast to atomic_int */
    assert(mem);
    /* first update mem's value to something else to prevent other user processes getting the lock of this futex */
    int value = atomic_exchange(mem, tid);
    if (value == 0) {
      /* acquired the lock */
      return 0; /* NOTE: man page is telling ambiguous things about this path. My interpretation can be wrong. */
    }
    /* there are waiters other than me */
    atomic_store(mem, value | FUTEX_WAITERS);
    return do_private_wait(uaddr, timeout_ptr, &ts, false, 0, false, 0, CLOCK_REALTIME);
  }
  case LINUX_FUTEX_UNLOCK_PI: {
    do_private_futex_wake(uaddr, 1, false, 0);
    return 0;
  }
  case LINUX_FUTEX_CMP_REQUEUE_PI: {
    if (val != 1) {
      return -LINUX_EINVAL;
    }
    int oldval;
    if (copy_from_user(&oldval, uaddr, sizeof oldval)) /* FIXME: this operation must be atomic */
      return -LINUX_EFAULT;
    if (oldval != val3)
      return -LINUX_EAGAIN;
    int num = do_private_futex_wake(uaddr, val, false, 0);
    struct list_head *p, *n, *list = pfutex_get(uaddr), *list2 = pfutex_get(uaddr2);
    if(!list||!list2)return num?num:-LINUX_ENOMEM;
    int val2 = timeout_ptr;
    list_for_each_safe (p, n, list) {
      if (val2 == 0)
        break;
      list_del_init(p);
      list_add_tail(p, list2);
      container_of(p, struct pfutex_entry, head)->uaddr = uaddr2;
      val2--;
      num++;
    }
    return num;
  }
  case LINUX_FUTEX_WAIT_REQUEUE_PI: {
    struct timespec ts;
    if (timeout_ptr != 0) {
      struct l_timespec timeout;
      if (copy_from_user(&timeout, timeout_ptr, sizeof timeout))
        return -LINUX_EFAULT;
      ts.tv_sec = timeout.tv_sec;
      ts.tv_nsec = timeout.tv_nsec;
    }
    return do_private_wait(uaddr, timeout_ptr, &ts, true, uaddr2, false, 0, CLOCK_REALTIME);
  }

  case LINUX_FUTEX_WAIT_BITSET: {

    if ((uint32_t)val3 == 0)
        return -LINUX_EINVAL;

    int dw040_cmp = dw040_futex_should_block(uaddr, val);
    if (dw040_cmp < 0) return dw040_cmp;

    clockid_t clock =
        (op & LINUX_FUTEX_CLOCK_REALTIME) ?
        CLOCK_REALTIME : CLOCK_MONOTONIC;

    struct timespec ts = {0, 0};

    if (timeout_ptr) {

        struct l_timespec timeout;

        if (dw_copy_from_user(
              &timeout, timeout_ptr,
              sizeof timeout))
            return -LINUX_EFAULT;

        if (timeout.tv_sec < 0 ||
            timeout.tv_nsec < 0 ||
            timeout.tv_nsec >= 1000000000L)
            return -LINUX_EINVAL;

        ts.tv_sec = timeout.tv_sec;
        ts.tv_nsec = timeout.tv_nsec;
    }

    dw040_cmp = dw040_futex_should_block(uaddr, val);
    if (dw040_cmp < 0) return dw040_cmp;
    return do_private_wait(
        uaddr, timeout_ptr != 0,
        &ts, false, 0, true,
        (uint32_t)val3, clock);
  }

  case LINUX_FUTEX_WAKE_BITSET: {

    if ((uint32_t)val3 == 0)
        return -LINUX_EINVAL;

    return do_private_futex_wake(
        uaddr, val, true,
        (uint32_t)val3);
  }

  default:
    warnk("unsupported futex command: %d\n", op);
    return -LINUX_ENOSYS;
  }
}

/* Single-task guest: its host mapping stays alive until this syscall returns.
 * XNU keys shared waits by VM object + offset instead of the host VA. */
static int dw_shared_futex(gaddr_t addr,int op,uint32_t val,gaddr_t timeout_ptr,uint32_t bitset)
{
  if (!dw_memstage_enabled() || proc.nr_tasks!=1) return -LINUX_ENOSYS;
  int cmd=op&~LINUX_FUTEX_CLOCK_REALTIME;
  bool wait=cmd==LINUX_FUTEX_WAIT || cmd==LINUX_FUTEX_WAIT_BITSET;
  bool wake=cmd==LINUX_FUTEX_WAKE || cmd==LINUX_FUTEX_WAKE_BITSET;
  if (!wait && !wake) return -LINUX_ENOSYS;
  if ((cmd==LINUX_FUTEX_WAIT_BITSET||cmd==LINUX_FUTEX_WAKE_BITSET) && bitset!=UINT32_MAX)
    return bitset ? -LINUX_EOPNOTSUPP : -LINUX_EINVAL;
  if ((op&LINUX_FUTEX_CLOCK_REALTIME) && cmd!=LINUX_FUTEX_WAIT_BITSET)return -LINUX_ENOSYS;
  pthread_rwlock_rdlock(&proc.mm->alloc_lock);
  struct mm_region *r=find_region(addr,proc.mm);
  if (!r || !(r->prot&LINUX_PROT_READ) || !(r->mm_flags&LINUX_MAP_SHARED) ||
      addr-r->gaddr>r->size || r->size-(addr-r->gaddr)<4) {
    pthread_rwlock_unlock(&proc.mm->alloc_lock);return -LINUX_EFAULT;
  }
  void *host=(char *)r->haddr+(addr-r->gaddr);
  pthread_rwlock_unlock(&proc.mm->alloc_lock);
  if (wake) {
    if (val>INT_MAX)return -LINUX_EINVAL;
    unsigned n=0;
    while(n<val) {
      if(os_sync_wake_by_address_any(host,4,OS_SYNC_WAKE_BY_ADDRESS_SHARED)==0){n++;continue;}
      if(errno==ENOENT)break;
      return n?(int)n:-darwin_to_linux_errno(errno);
    }
    return (int)n;
  }
  uint32_t current;
  if(dw_copy_from_user(&current,addr,sizeof current))return -LINUX_EFAULT;
  if(current!=val)return -LINUX_EAGAIN;
  int rc;
  if (!timeout_ptr) rc=os_sync_wait_on_address(host,val,4,OS_SYNC_WAIT_ON_ADDRESS_SHARED);
  else {
    struct l_timespec ts;
    if(dw_copy_from_user(&ts,timeout_ptr,sizeof ts))return -LINUX_EFAULT;
    if(ts.tv_sec<0 || ts.tv_nsec<0 || ts.tv_nsec>=1000000000L)return -LINUX_EINVAL;
    int64_t sec=ts.tv_sec,nsec=ts.tv_nsec;
    if(cmd==LINUX_FUTEX_WAIT_BITSET){
      struct timespec now;
      clockid_t clock=(op&LINUX_FUTEX_CLOCK_REALTIME)?CLOCK_REALTIME:CLOCK_MONOTONIC;
      if(clock_gettime(clock,&now)<0)return -darwin_to_linux_errno(errno);
      if(sec<now.tv_sec || (sec==now.tv_sec && nsec<=now.tv_nsec))return -LINUX_ETIMEDOUT;
      sec-=now.tv_sec;nsec-=now.tv_nsec;
      if(nsec<0){sec--;nsec+=1000000000;}
    }
    if(sec>(int64_t)(UINT64_MAX/1000000000ULL)-1)return -LINUX_EOVERFLOW;
    uint64_t ns=(uint64_t)sec*1000000000ULL+(uint64_t)nsec;
    if(!ns)return -LINUX_ETIMEDOUT;
    rc=os_sync_wait_on_address_with_timeout(host,val,4,OS_SYNC_WAIT_ON_ADDRESS_SHARED,OS_CLOCK_MACH_ABSOLUTE_TIME,ns);
  }
  return rc<0?-darwin_to_linux_errno(errno):0;
}
/* Bounded traversal of the Linux robust-list ABI. PI entries deliberately skipped. */
static void dw_robust_one(uint64_t node,int64_t offset,bool pending)
{
  if(!node||(node&1))return;
  uint64_t addr;
  if(offset>=0){if(__builtin_add_overflow(node,(uint64_t)offset,&addr))return;}
  else {uint64_t magnitude=0-(uint64_t)offset;if(node<magnitude)return;addr=node-magnitude;}
  if(addr&3)return;
  bool wake=false,shared=false;
  pthread_rwlock_rdlock(&proc.mm->alloc_lock);
  struct mm_region *r=find_region(addr,proc.mm);
  if(r&&(r->prot&(LINUX_PROT_READ|LINUX_PROT_WRITE))==(LINUX_PROT_READ|LINUX_PROT_WRITE)&&r->size-(addr-r->gaddr)>=4){
    uint32_t *p=(uint32_t *)((char *)r->haddr+(addr-r->gaddr));
    uint32_t old=__atomic_load_n(p,__ATOMIC_SEQ_CST),tid=(uint32_t)do_gettid()&FUTEX_TID_MASK;
    for(unsigned tries=0;tries<128;tries++){
      if(pending&&old==0){wake=true;break;}
      if((old&FUTEX_TID_MASK)!=tid)break;
      uint32_t replacement=(old&FUTEX_WAITERS)|FUTEX_OWNER_DIED;
      if(__atomic_compare_exchange_n(p,&old,replacement,false,__ATOMIC_SEQ_CST,__ATOMIC_SEQ_CST)){wake=(old&FUTEX_WAITERS)!=0;break;}
    }
    shared=(r->mm_flags&LINUX_MAP_SHARED)!=0;
    if(wake&&shared)(void)os_sync_wake_by_address_any(p,4,OS_SYNC_WAKE_BY_ADDRESS_SHARED);
  }
  pthread_rwlock_unlock(&proc.mm->alloc_lock);
  if(wake)do_futex_wake(addr,1);
}
void dw_robust_exit(void)
{
  uint64_t head=__atomic_exchange_n(&task.robust_list,0,__ATOMIC_ACQ_REL);
  if(!head)return;
  struct linux_robust_list_head h;
  if(dw_copy_from_user(&h,head,sizeof h))return;
  uint64_t node=h.list.next,pending=h.pending_list;
  for(unsigned i=0;i<2048&&node&&(node&~UINT64_C(1))!=head;i++){
    uint64_t next;if(dw_copy_from_user(&next,node&~UINT64_C(1),sizeof next))break;
    if((node&~UINT64_C(1))!=(pending&~UINT64_C(1)))dw_robust_one(node,h.futex_offset,false);
    if(next==node)break;node=next;
  }
  if(pending&&(pending&~UINT64_C(1))!=head)dw_robust_one(pending,h.futex_offset,true);
}
DEFINE_SYSCALL(futex, gaddr_t, uaddr, int, op, uint32_t, val, gaddr_t, timeout_ptr, gaddr_t, uaddr2, uint32_t, val3)
{
  if (uaddr & 3)
    return -LINUX_EINVAL;

  if (op & LINUX_FUTEX_PRIVATE_FLAG) {
    op &= ~LINUX_FUTEX_PRIVATE_FLAG;
  } else {
    pthread_rwlock_rdlock(&proc.mm->alloc_lock);
    struct mm_region *region=find_region(uaddr,proc.mm);
    bool shared=region && (region->mm_flags&LINUX_MAP_SHARED);
    bool found=region!=NULL;
    pthread_rwlock_unlock(&proc.mm->alloc_lock);
    if(!found)return -LINUX_EFAULT;
    if(shared)return dw_shared_futex(uaddr,op,val,timeout_ptr,val3);
  }
  pthread_mutex_lock(&proc.futex_mutex);
  int ret = do_private_futex(uaddr, op, val, timeout_ptr, uaddr2, val3);
  pthread_mutex_unlock(&proc.futex_mutex);
  return ret;
}

/* Inspired by elfuse src/runtime/futex.c: one condition per wait group.
 * Independent implementation using Noah's existing queue and fork lifecycle.
 * All entries and the group are protected by proc.futex_mutex. Each entry is
 * allocated separately because the fork child frees inherited queue entries. */
struct dw_d2_waitv_wire { uint64_t val,uaddr; uint32_t flags,reserved; };
_Static_assert(sizeof(struct dw_d2_waitv_wire)==24,"Linux waitv layout");
static int dw7_wait_group(gaddr_t ptr,unsigned count,unsigned flags,gaddr_t timeout_ptr,int clockid,const struct dw_d2_waitv_wire *single,uint32_t mask)
{
  if(!dw_threadstage_enabled())return -LINUX_ENOSYS;
  if((!ptr&&!single)||!count||count>128||flags)return -LINUX_EINVAL;
  if(timeout_ptr&&clockid!=LINUX_CLOCK_MONOTONIC&&clockid!=LINUX_CLOCK_REALTIME)return -LINUX_EINVAL;
  clockid_t clock=clockid==LINUX_CLOCK_MONOTONIC?CLOCK_MONOTONIC:CLOCK_REALTIME;
  struct timespec deadline={0,0};
  if(timeout_ptr){struct l_timespec t;if(dw_copy_from_user(&t,timeout_ptr,sizeof t))return -LINUX_EFAULT;
    if(!timespec_valid(t.tv_sec,t.tv_nsec))return -LINUX_EINVAL;
    deadline.tv_sec=t.tv_sec;deadline.tv_nsec=t.tv_nsec;}
  struct dw_d2_waitv_wire w[128];struct pfutex_entry *nodes[128]={0};
  if(single)w[0]=*single;else if(dw_copy_from_user(w,ptr,count*sizeof *w))return -LINUX_EFAULT;
  for(unsigned i=0;i<count;i++){
    if(w[i].reserved||w[i].val>UINT32_MAX||(w[i].uaddr&3)||
       (w[i].flags!=2&&w[i].flags!=(2|128)))return -LINUX_EINVAL;
    /* The existing shared-address backend cannot atomically park on a set. */
    if(!(w[i].flags&128)){
      pthread_rwlock_rdlock(&proc.mm->alloc_lock);
      struct mm_region *r=find_region(w[i].uaddr,proc.mm);
      bool shared=r&&(r->mm_flags&LINUX_MAP_SHARED);bool found=r!=NULL;
      pthread_rwlock_unlock(&proc.mm->alloc_lock);
      if(!found)return -LINUX_EFAULT;if(shared)return -LINUX_EOPNOTSUPP;
    }
  }
  pthread_cond_t cv;if(pthread_cond_init(&cv,NULL))return -LINUX_EAGAIN;
  int winner=-1,rc=0;unsigned built=0;
  pthread_mutex_lock(&proc.futex_mutex);
  for(unsigned i=0;i<count;i++){
    uint32_t val;if(dw_copy_from_user(&val,w[i].uaddr,4)){rc=-LINUX_EFAULT;goto out;}
    if(val!=(uint32_t)w[i].val){rc=-LINUX_EAGAIN;goto out;}
    struct pfutex_entry *e=calloc(1,sizeof *e);if(!e){rc=-LINUX_ENOMEM;goto out;}
    struct list_head *q=pfutex_get(w[i].uaddr);if(!q){free(e);rc=-LINUX_ENOMEM;goto out;}
    e->uaddr=w[i].uaddr;e->bitset=mask;
    e->group_cond=&cv;e->group_winner=&winner;e->group_index=i;
    INIT_LIST_HEAD(&e->head);list_add_tail(&e->head,q);nodes[built++]=e;
  }
  for(;;){
    if(winner>=0){rc=winner;break;}
    if(dw9_requested()){pthread_mutex_unlock(&proc.futex_mutex);dw9_checkpoint();pthread_mutex_lock(&proc.futex_mutex);continue;}
    if(has_sigpending()){rc=-LINUX_EINTR;break;}
    /* Always bound the wait to observe signals as well as a fork request. */
    struct timespec slice;if(clock_gettime(clock,&slice)){rc=-LINUX_EIO;break;}
    slice.tv_nsec+=10000000L;if(slice.tv_nsec>=1000000000L){slice.tv_nsec-=1000000000L;slice.tv_sec++;}
    bool final=timeout_ptr&&(deadline.tv_sec<slice.tv_sec||(deadline.tv_sec==slice.tv_sec&&deadline.tv_nsec<=slice.tv_nsec));
    rc=__cond_wait(&cv,&proc.futex_mutex,true,final?&deadline:&slice,clock);
    if(winner>=0){rc=winner;break;}
    if(rc==-LINUX_ETIMEDOUT&&!final)continue;
    if(rc)break;
  }
 out:
  for(unsigned i=0;i<built;i++){struct pfutex_entry *e=nodes[i];if(!list_empty(&e->head))list_del_init(&e->head);dw9_prune(e->uaddr);free(e);}
  pthread_mutex_unlock(&proc.futex_mutex);pthread_cond_destroy(&cv);return rc;
}

DEFINE_SYSCALL(futex_waitv,gaddr_t,ptr,unsigned int,count,unsigned int,flags,gaddr_t,timeout_ptr,int,clockid)
{return dw7_wait_group(ptr,count,flags,timeout_ptr,clockid,NULL,UINT32_MAX);}

#include "dw_mega5.h"
/* Linux 6.12 futex2 U32. The private subset shares Noah's original queues. */
static int dw7_futex_flags(unsigned flags)
{
    if (flags==2) return -LINUX_EOPNOTSUPP;
    return flags==130 ? 0 : -LINUX_EINVAL;
}
DEFINE_SYSCALL(futex_wake,gaddr_t,u,uint64_t,mask,int,n,unsigned,flags)
{
    if (!dw5_enabled()) return -LINUX_ENOSYS;
    int rc=dw7_futex_flags(flags);
    if (rc) return rc;
    if (!mask || mask>UINT32_MAX || (u&3)) return -LINUX_EINVAL;
    if (!n) return 0;
    if (n<0) return -LINUX_EINVAL;
    return sys_futex(u,LINUX_FUTEX_WAKE_BITSET|LINUX_FUTEX_PRIVATE_FLAG,n,0,0,(uint32_t)mask);
}
DEFINE_SYSCALL(futex_wait,gaddr_t,u,uint64_t,val,uint64_t,mask,unsigned,flags,gaddr_t,timeout,int,clockid)
{
    if (!dw5_enabled()) return -LINUX_ENOSYS;
    int rc=dw7_futex_flags(flags);
    if (rc) return rc;
    if (val>UINT32_MAX || !mask || mask>UINT32_MAX || (u&3)) return -LINUX_EINVAL;
    struct dw_d2_waitv_wire one={val,u,flags,0};
    return dw7_wait_group(0,1,0,timeout,clockid,&one,(uint32_t)mask);
}
DEFINE_SYSCALL(futex_requeue,gaddr_t,waiters,unsigned,flags,int,wake,int,move)
{
    if (!dw5_enabled()) return -LINUX_ENOSYS;
    if (!waiters || flags || wake<0 || move<0) return -LINUX_EINVAL;
    struct {uint64_t val,addr;uint32_t flags,reserved;} pair[2];
    if (dw_copy_from_user(pair,waiters,sizeof pair)) return -LINUX_EFAULT;
    for (int i=0;i<2;i++) {
        int rc=dw7_futex_flags(pair[i].flags);
        if (rc) return rc;
        if (pair[i].reserved || pair[i].val>UINT32_MAX || (pair[i].addr&3)) return -LINUX_EINVAL;
    }
    if (pair[0].addr==pair[1].addr) return -LINUX_EOPNOTSUPP;
    return sys_futex(pair[0].addr,LINUX_FUTEX_CMP_REQUEUE|LINUX_FUTEX_PRIVATE_FLAG,
                     wake,(gaddr_t)move,pair[1].addr,(uint32_t)pair[0].val);
}

