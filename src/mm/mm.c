/* DARWIN_WSL_UACCESS_017E4 */

/* DARWIN_WSL_MM_VALIDATOR_015F7 */

struct mm;

extern void dw_mm_check(
    const char *, unsigned long long);

extern void dw_mm_check_one(
    struct mm *, const char *);
#include <assert.h>

/* DARWIN_WSL_ASSERT_HOOK_015F4 */

extern void dw_assert_rtn(
    const char *, const char *,
    int, const char *)
    __attribute__((noreturn));

extern void dw_host_trace(
    const char *, ...);

#define __assert_rtn dw_assert_rtn

#include <stdlib.h>
#include <sys/resource.h>
#include <stdbool.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <strings.h>

#include "common.h"
#include "dw_mega5.h"
#include "util/list.h"
#include "mm.h"
#include "noah.h"

#include "linux/mman.h"

#include "x86/vm.h"
#include "guest-memory-032.h"

/* 
 * Manage kernel memory space allocated by kmap.
 * Some members related to user memory space such as start_brk are meaningless in vkern_mm.
 */
struct mm vkern_mm;

void init_mmap(struct mm *mm);

const gaddr_t user_addr_max = 0x0000007fc0000000ULL;

#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
#include "mm-intel-033d.inc"
#endif

void
init_mm(struct mm *mm)
{
  bzero(mm, sizeof(struct mm));
  init_mmap(mm);

  INIT_LIST_HEAD(&mm->mm_regions);
  RB_INIT(&mm->mm_region_tree);
  pthread_rwlock_init(&mm->alloc_lock, NULL);
}

void *
guest_to_host(gaddr_t gaddr)
{
  struct mm_region *region = find_region(gaddr, proc.mm);
  if (!region) {
    region = find_region(gaddr, &vkern_mm);
  }
  if (!region) {
    return NULL;
  }
  return region->haddr + gaddr - region->gaddr;
}


int
region_compare(struct mm_region *r1, struct mm_region *r2)
{
  if (r1->gaddr >= r2->gaddr + r2->size) {
    return 1;
  }
  if (r1->gaddr + r1->size <= r2->gaddr) {
    return -1;
  }
  
  return 0;
}

RB_GENERATE(mm_region_tree, mm_region, tree, region_compare);

struct mm_region*
/* Look up the mm_region which gaddr in [mm_region->gaddr, +size) */
find_region(gaddr_t gaddr, struct mm *mm)
{
  struct mm_region find = {.gaddr = gaddr, .size = 1};
  return RB_FIND(mm_region_tree, &mm->mm_region_tree, &find);
}

struct mm_region*
/* Look up the lowest mm_region that overlaps with the region */
find_region_range(gaddr_t gaddr, size_t size, struct mm *mm)
{

  /* DARWIN_WSL_MEMORY_015F6 */

  if (size == 0 || gaddr + size < gaddr)
    return NULL;

  struct mm_region key = {
      .gaddr = gaddr,
      .size = size
  };

  struct mm_region *first =
      RB_FIND(mm_region_tree,
              &mm->mm_region_tree,
              &key);

  if (!first)
    return NULL;

  /*
   * Walk predecessors in address order.
   * The immediate left child of an RB node
   * is not necessarily its predecessor.
   */

  for (;;) {

    struct mm_region *previous =
        RB_PREV(mm_region_tree,
                &mm->mm_region_tree,
                first);

    if (!previous ||
        region_compare(&key, previous) != 0)
      break;

    first = previous;
  }

  return first;

}

void
split_region(struct mm *mm, struct mm_region *region, gaddr_t gaddr)
{
  dw_mm_check_one(mm, "split-before");

  assert(dw_guest_page_aligned(gaddr));

  struct mm_region *tail = malloc(sizeof(struct mm_region));
  size_t offset = gaddr - region->gaddr;
  tail->haddr = region->haddr + offset;
  tail->gaddr = gaddr;
  tail->size = region->size - offset;
  tail->prot = region->prot;
  tail->mm_flags = region->mm_flags;
  tail->mm_fd = region->mm_fd;
  tail->pgoff = region->pgoff;
  tail->sysv_shm = region->sysv_shm;
  tail->e5policy=region->e5policy;
  tail->g5file=region->g5file;tail->g5dev=region->g5dev;tail->g5ino=region->g5ino;
  tail->e4_regular=region->e4_regular;tail->e4_write_open=region->e4_write_open;
  tail->e4_dev=region->e4_dev;tail->e4_ino=region->e4_ino;
  tail->e4_birth_sec=region->e4_birth_sec;tail->e4_birth_nsec=region->e4_birth_nsec;
  tail->e5_lease=region->e5_lease;wsl023e5_map_get(tail->e5_lease);
  tail->is_global = region->is_global;

  region->size = offset;
  list_add(&tail->list, &region->list);
  RB_INSERT(mm_region_tree, &mm->mm_region_tree, tail);
  dw_mm_check_one(mm, "split-after");

}

struct mm_region*
record_region(struct mm *mm, void *haddr, gaddr_t gaddr, size_t size, int prot, int mm_flags, int mm_fd, int pgoff)
{
  dw_mm_check_one(mm, "record-before");

  assert(gaddr != 0);

  struct mm_region *region = malloc(sizeof *region);
  *region = (struct mm_region) {
    .haddr = haddr,
    .gaddr = gaddr,
    .size = size,
    .prot = prot,
    .mm_flags = mm_flags,
    .mm_fd = mm_fd,
    .pgoff = pgoff
  };

  if (RB_INSERT(mm_region_tree, &mm->mm_region_tree, region) != NULL) {
    panic("recording overlapping regions\n");
  }
  struct mm_region *prev = RB_PREV(mm_region_tree, &mm->mm_region_tree, region);
  if (prev == NULL) {
    list_add(&region->list, &mm->mm_regions);
  } else {
    list_add(&region->list, &prev->list);
  }

  dw_mm_check_one(mm, "record-after");
  return region;
}

bool
is_region_private(struct mm_region *region)
{
  return !(region->mm_flags & LINUX_MAP_SHARED) && region->mm_fd == -1;
}

void
destroy_mm(struct mm *mm)
{
  dw_mm_check_one(mm, "destroy-before");

  struct list_head *list, *t;
  list_for_each_safe (list, t, &mm->mm_regions) {
    struct mm_region *r = list_entry(list, struct mm_region, list);
    dw_guest_unmap(r->gaddr, r->size);
    if(r->sysv_shm) (void)shmdt(r->haddr);
    else munmap(r->haddr, r->size);
    wsl023e5_map_put(r->e5_lease);
    free(r);
  }
  RB_INIT(&mm->mm_region_tree);
  INIT_LIST_HEAD(&mm->mm_regions);
  dw_mm_check_one(mm, "destroy-after");

}



/* DARWIN_WSL_MEMORY_SERVICES_015L2 */

static int
dw_mm_service_range(
    gaddr_t addr, size_t *len)
{
    if (addr & 4095)
        return -LINUX_EINVAL;

    if (!*len)
        return 0;

    if (*len > SIZE_MAX - 4095)
        return -LINUX_ENOMEM;

    *len = roundup(*len, 4096);

    if (addr >= user_addr_max ||
        *len > user_addr_max - addr)
        return -LINUX_ENOMEM;

    return 0;
}

/*
 * Find the host backing corresponding
 * to a mapped guest interval.
 *
 * The caller holds alloc_lock.
 */

static struct mm_region *
dw_mm_service_region(gaddr_t cursor)
{
    struct mm_region *r =
        find_region(cursor, proc.mm);

    if (!r ||
        !r->haddr ||
        !r->size ||
        r->is_global ||
        cursor < r->gaddr ||
        cursor - r->gaddr >= r->size)
        return NULL;

    return r;
}

static size_t
dw_mm_service_chunk(
    struct mm_region *r,
    gaddr_t cursor,
    gaddr_t end)
{
    size_t available =
        r->size - (cursor - r->gaddr);

    size_t remaining = end - cursor;

    return available < remaining ?
        available : remaining;
}



static gaddr_t wsl025b_skip_hole(gaddr_t cursor, gaddr_t end)
{
    struct mm_region *r = find_region_range(cursor, end - cursor, proc.mm);
    if (!r) return end;
    if (r->gaddr > cursor) return r->gaddr;
    /* A region rejected by dw_mm_service_region, e.g. a global mapping. */
    gaddr_t next = r->gaddr + r->size;
    return next > cursor && next < end ? next : end;
}

DEFINE_SYSCALL(madvise,
    gaddr_t, addr,
    size_t, length,
    int, advice)
{
    int host_advice;

    switch (advice) {

    case 0:
        host_advice = MADV_NORMAL;
        break;

    case 1:
        host_advice = MADV_RANDOM;
        break;

    case 2:
        host_advice = MADV_SEQUENTIAL;
        break;

    case 3:
        host_advice = MADV_WILLNEED;
        break;

    default:

        /*
         * Discard and inheritance semantics
         * need separate implementations.
         */

        return -LINUX_EINVAL;
    }

    int ret =
        dw_mm_service_range(addr, &length);

    if (ret < 0 || !length)
        return ret;

    pthread_rwlock_rdlock(
        &proc.mm->alloc_lock);

    gaddr_t cursor = addr;
    const gaddr_t end = addr + length;

    while (cursor < end) {

        struct mm_region *r =
            dw_mm_service_region(cursor);

        if (!r) {

            ret = -LINUX_ENOMEM;

            cursor = wsl025b_skip_hole(cursor, end);

            continue;
        }

        size_t chunk =
            dw_mm_service_chunk(
                r, cursor, end);

        void *host =
            (char *)r->haddr +
            (cursor - r->gaddr);

        if (madvise(
                host, chunk,
                host_advice) != 0) {

            ret =
                -darwin_to_linux_errno(errno);

            break;
        }

        cursor += chunk;
    }

    pthread_rwlock_unlock(
        &proc.mm->alloc_lock);

    return ret;
}


/* Lock actual host backing, never the numerical guest address. */
static int dw5_mlock_range(gaddr_t addr,size_t len,bool lock)
{
  if(!len)return 0;
  size_t delta=addr&4095;if(len>SIZE_MAX-delta)return -LINUX_ENOMEM;
  addr-=delta;len+=delta;int rc=dw_mm_service_range(addr,&len);if(rc<0)return rc;
  pthread_rwlock_rdlock(&proc.mm->alloc_lock);
  gaddr_t end=addr+len,cursor=addr;
  while(cursor<end){struct mm_region *r=dw_mm_service_region(cursor);if(!r){rc=-LINUX_ENOMEM;goto done;}cursor+=dw_mm_service_chunk(r,cursor,end);}
  for(cursor=addr;cursor<end;){struct mm_region *r=dw_mm_service_region(cursor);size_t n=dw_mm_service_chunk(r,cursor,end);void *p=(char *)r->haddr+(cursor-r->gaddr);
    if((lock?mlock(p,n):munlock(p,n))<0){rc=-darwin_to_linux_errno(errno);goto done;}cursor+=n;}
 done:pthread_rwlock_unlock(&proc.mm->alloc_lock);return rc;
}
DEFINE_SYSCALL(mlock2,gaddr_t,addr,size_t,length,int,flags)
{
  if(!dw5_enabled())return -LINUX_ENOSYS;
  if(flags&~1)return -LINUX_EINVAL;
  if(flags){
    /* An aligned empty range needs no page lock. Unaligned empty ranges
     * have historical Linux page-rounding semantics; leave unsupported. */
    if(!length&&!(addr&4095)){
      struct rlimit lim;
      if(getrlimit(RLIMIT_MEMLOCK,&lim)<0)return -darwin_to_linux_errno(errno);
      if(!lim.rlim_cur)return -LINUX_EPERM;
      return 0;
    }
    return -LINUX_EOPNOTSUPP;
  }
  return dw5_mlock_range(addr,length,true);
}

DEFINE_SYSCALL(mlock, gaddr_t, addr, size_t, length)
{
  if(dw5_enabled())return dw5_mlock_range(addr,length,true);
  printk("mlock is not implemented\n");
  return 0;
}

DEFINE_SYSCALL(munlock, gaddr_t, addr, size_t, length)
{
  if(dw5_enabled())return dw5_mlock_range(addr,length,false);
  printk("munlock is not implemented\n");
  return 0;
}

DEFINE_SYSCALL(brk, unsigned long, brk)
{

  pthread_rwlock_wrlock(
      &proc.mm->alloc_lock);

  uint64_t current =
      proc.mm->current_brk;

  uint64_t result = current;

  const uint64_t page =
      DW_GUEST_PAGE_SIZE;

  /*
   * Linux brk(0) reports the current break.
   * Failed requests return the old break.
   */

  if (brk == 0 ||
      brk < proc.mm->start_brk ||
      brk >= user_addr_max ||
      brk > UINT64_MAX - page)
    goto out;

  uint64_t old_page =
      roundup(current, page);

  uint64_t new_page =
      roundup(brk, page);

  if (new_page > old_page) {

    size_t length =
        new_page - old_page;

    /*
     * Do not overwrite an existing mapping
     * unrelated to the heap.
     */

    if (find_region_range(
            old_page, length, proc.mm))
      goto out;

    gaddr_t mapped = do_mmap(
        old_page,
        length,
        PROT_READ | PROT_WRITE,
        LINUX_PROT_READ | LINUX_PROT_WRITE,
        LINUX_MAP_PRIVATE |
        LINUX_MAP_FIXED |
        LINUX_MAP_ANONYMOUS,
        -1,
        0);

    if (mapped != old_page)
      goto out;

  } else if (new_page < old_page) {

    int rc = do_munmap(
        new_page,
        old_page - new_page);

    if (rc < 0)
      goto out;
  }

  /*
   * Preserve the exact byte-level break,
   * not merely its rounded page address.
   */

  proc.mm->current_brk = brk;

  result = brk;

out:

  pthread_rwlock_unlock(
      &proc.mm->alloc_lock);

  return result;

}

#include <unistd.h>
/* Virtual NUMA node 0. Policies describe guest placement only. */
static __thread unsigned e5threadmode;
static int e5mode(unsigned mode,gaddr_t ptr,unsigned long bits,unsigned *result){
 if(mode>3)return -LINUX_EOPNOTSUPP;
 if(bits>32768)return -LINUX_EINVAL;
 uint64_t mask[512]={0};
 size_t n=bits?(bits-1+63)/64:0;
 if(ptr&&n&&dw_copy_from_user(mask,ptr,n*8))return -LINUX_EFAULT;
 if(n&&(bits-1)%64)mask[n-1]&=(UINT64_C(1)<<((bits-1)%64))-1;
 for(size_t i=1;i<n;i++)if(mask[i])return -LINUX_EINVAL;
 if(mask[0]>1||(!mode&&mask[0])||(mode>=2&&!mask[0]))return -LINUX_EINVAL;
 *result=mode|(mask[0]?8u:0u);return 0;
}
DEFINE_SYSCALL(set_mempolicy,unsigned,mode,gaddr_t,mask,unsigned long,bits){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 return e5mode(mode,mask,bits,&e5threadmode);
}
DEFINE_SYSCALL(get_mempolicy,gaddr_t,policy,gaddr_t,nmask,unsigned long,maxnode,unsigned long,addr,unsigned long,flags){
 if(flags>4||(!(flags&2)&&addr))return -LINUX_EINVAL;
 if(nmask&&(!maxnode||maxnode>32768))return -LINUX_EINVAL;
 if(!dw5_enabled()&&flags)return -LINUX_ENOSYS;
 unsigned mode=e5threadmode;
 if(flags&2){
   pthread_rwlock_rdlock(&proc.mm->alloc_lock);
   struct mm_region *r=dw_mm_service_region(addr);
   if(r)mode=r->e5policy;
   pthread_rwlock_unlock(&proc.mm->alloc_lock);
   if(!r)return -LINUX_EFAULT;
 }
 if(flags==1&&(mode&7)!=3)return -LINUX_EINVAL;
 int value=(flags&1)||flags==4?0:(int)(mode&7);
 uint64_t bits[512]={0};bits[0]=flags==4||!!(mode&8);
 if(policy&&dw_copy_to_user(policy,&value,4))return -LINUX_EFAULT;
 if(nmask&&dw_copy_to_user(nmask,bits,((maxnode+63)/64)*8))return -LINUX_EFAULT;
 return 0;
}
DEFINE_SYSCALL(mbind,gaddr_t,addr,size_t,len,unsigned,mode,gaddr_t,mask,unsigned long,bits,unsigned,flags){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 if(flags)return -LINUX_EOPNOTSUPP;
 unsigned value;int rc=e5mode(mode,mask,bits,&value);if(rc)return rc;
 rc=dw_mm_service_range(addr,&len);if(rc||!len)return rc;
 gaddr_t end=addr+len;
 pthread_rwlock_wrlock(&proc.mm->alloc_lock);
 for(gaddr_t pos=addr;pos<end;){
   struct mm_region *r=dw_mm_service_region(pos);
   if(!r){rc=-LINUX_EFAULT;goto done;}
   if(r->sysv_shm){rc=-LINUX_EOPNOTSUPP;goto done;}
   pos+=dw_mm_service_chunk(r,pos,end);
 }
 for(gaddr_t pos=addr;pos<end;){
   struct mm_region *r=dw_mm_service_region(pos);
   if(pos>r->gaddr){split_region(proc.mm,r,pos);r=dw_mm_service_region(pos);}
   if(end<r->gaddr+r->size)split_region(proc.mm,r,end);
   r->e5policy=value;pos+=r->size;
 }
 done:pthread_rwlock_unlock(&proc.mm->alloc_lock);return rc;
}
DEFINE_SYSCALL(move_pages,int,pid,unsigned long,count,gaddr_t,pages,gaddr_t,nodes,gaddr_t,status,int,flags){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 if(pid&&pid!=getpid())return -LINUX_EOPNOTSUPP;
 if(nodes||flags)return -LINUX_EOPNOTSUPP;
 if(count>1048576||pages>UINT64_MAX-count*8||status>UINT64_MAX-count*4)return -LINUX_EINVAL;
 for(unsigned long i=0;i<count;i++){
   gaddr_t p;int result=-LINUX_EFAULT;
   if(dw_copy_from_user(&p,pages+i*8,8))return -LINUX_EFAULT;
   p&=~UINT64_C(4095);
   pthread_rwlock_rdlock(&proc.mm->alloc_lock);
   struct mm_region *r=dw_mm_service_region(p);
   if(r){
     char resident=0;
     if(mincore((char*)r->haddr+(p-r->gaddr),4096,&resident)==0)
       result=(resident&1)?0:-LINUX_ENOENT;
   }
   pthread_rwlock_unlock(&proc.mm->alloc_lock);
   if(dw_copy_to_user(status+i*4,&result,4))return -LINUX_EFAULT;
 }
 return 0;
}

DEFINE_SYSCALL(msync,
    gaddr_t, addr,
    size_t, len,
    int, flags)
{
    const int supported =
        LINUX_MS_ASYNC |
        LINUX_MS_SYNC |
        LINUX_MS_INVALIDATE;

    if (flags & ~supported)
        return -LINUX_EINVAL;

    if ((flags & LINUX_MS_ASYNC) &&
        (flags & LINUX_MS_SYNC))
        return -LINUX_EINVAL;

    int ret =
        dw_mm_service_range(addr, &len);

    if (ret < 0 || !len)
        return ret;

    /*
     * Linux asynchronous synchronization
     * is advisory on this implementation.
     *
     * Explicit invalidation and synchronous
     * requests use Darwin msync().
     */

    int host_flags = 0;

    if (flags & LINUX_MS_SYNC)
        host_flags |= MS_SYNC;

    if (flags & LINUX_MS_INVALIDATE)
        host_flags |= MS_INVALIDATE;

    /* ASYNC is advisory here; INVALIDATE is translated independently. */

    pthread_rwlock_rdlock(
        &proc.mm->alloc_lock);

    gaddr_t cursor = addr;
    const gaddr_t end = addr + len;

    while (cursor < end) {

        struct mm_region *r =
            dw_mm_service_region(cursor);

        if (!r) {

            ret = -LINUX_ENOMEM;

            cursor = wsl025b_skip_hole(cursor, end);

            continue;
        }

        size_t chunk =
            dw_mm_service_chunk(
                r, cursor, end);

        /*
         * Only shared file-backed mappings
         * require file synchronization.
         */

        if (host_flags &&
            (r->mm_flags & LINUX_MAP_SHARED) &&
            !(r->mm_flags & LINUX_MAP_ANONYMOUS)) {

            void *host =
                (char *)r->haddr +
                (cursor - r->gaddr);

            if (msync(
                    host, chunk,
                    host_flags) != 0) {

                ret =
                    -darwin_to_linux_errno(errno);

                break;
            }
        }

        cursor += chunk;
    }

    pthread_rwlock_unlock(
        &proc.mm->alloc_lock);

    return ret;
}



/* DARWIN_WSL_MM_VALIDATOR_015F7 */

#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <stdio.h>

extern void dw_host_trace(const char *, ...);

static _Thread_local const char *
dw_mm_last_stage = "initial";

static _Thread_local unsigned long long
dw_mm_last_syscall;

struct dw_mm_context {
    const char *stage;
    const char *space;

    struct list_head *head;
    struct list_head *next;
    struct list_head *previous;

    uint64_t previous_end;
    unsigned int count;
};

/*
 * Read metadata through Mach.
 * An invalid pointer becomes a diagnostic
 * error instead of an immediate dereference.
 */

static bool
dw_mm_read(const void *source,
           void *destination,
           size_t length)
{
    if (!source)
        return false;

    mach_vm_size_t copied = 0;

    kern_return_t rc =
        mach_vm_read_overwrite(
            mach_task_self(),
            (mach_vm_address_t)
                (uintptr_t)source,
            (mach_vm_size_t)length,
            (mach_vm_address_t)
                (uintptr_t)destination,
            &copied);

    return rc == KERN_SUCCESS &&
           copied == length;
}

static void
dw_mm_failure(struct dw_mm_context *c,
              const char *reason,
              const void *node,
              const struct mm_region *r)
{
    dw_host_trace(
        "MM_INVARIANT_FAILED "
        "space=%s stage=%s reason=%s "
        "node=%p visited=%u "
        "last_good=%s last_syscall=%llu",
        c->space,
        c->stage,
        reason,
        node,
        c->count,
        dw_mm_last_stage,
        dw_mm_last_syscall);

    if (r) {

        dw_host_trace(
            "MM_INVALID_REGION "
            "node=%p host=%p "
            "guest=0x%llx size=0x%llx "
            "prot=0x%x prev=%p next=%p",
            node,
            r->haddr,
            (unsigned long long)r->gaddr,
            (unsigned long long)r->size,
            r->prot,
            (void *)r->list.prev,
            (void *)r->list.next);
    }

    /*
     * Do not invoke interactive panic().
     * Stop this corrupted process only.
     */

    fprintf(stderr,
        "DW_MM_INVARIANT_FAILED "
        "%s %s %s\n",
        c->space,
        c->stage,
        reason);

    _exit(87);
}

/*
 * Walk the RB tree in address order.
 * Compare every node with the corresponding
 * element of the linked list.
 */

static void
dw_mm_walk(struct dw_mm_context *c,
           struct mm_region *node,
           struct mm_region *parent,
           unsigned int depth)
{
    if (!node)
        return;

    if (depth >= 128 ||
        c->count >= 65536) {

        dw_mm_failure(
            c, "TREE_LIMIT_OR_CYCLE",
            node, NULL);
    }

    struct mm_region r;

    if (!dw_mm_read(
            node, &r, sizeof r)) {

        dw_mm_failure(
            c, "UNREADABLE_TREE_NODE",
            node, NULL);
    }

    if (RB_PARENT(&r, tree) != parent) {

        dw_mm_failure(
            c, "TREE_PARENT_MISMATCH",
            node, &r);
    }

    dw_mm_walk(
        c,
        RB_LEFT(&r, tree),
        node,
        depth + 1);

    struct list_head *link =
        (struct list_head *)(
            (uintptr_t)node +
            offsetof(struct mm_region, list));

    if (c->next != link) {

        dw_mm_failure(
            c, "TREE_LIST_NODE_MISMATCH",
            node, &r);
    }

    if (r.list.prev != c->previous) {

        dw_mm_failure(
            c, "LIST_PREVIOUS_MISMATCH",
            node, &r);
    }

    if (!r.haddr ||
        !r.gaddr ||
        !r.size) {

        dw_mm_failure(
            c, "ZERO_REGION_FIELD",
            node, &r);
    }

    if (((uintptr_t)r.haddr & 4095) ||
        (r.gaddr & 4095) ||
        (r.size & 4095)) {

        dw_mm_failure(
            c, "REGION_NOT_PAGE_ALIGNED",
            node, &r);
    }

    if (r.gaddr + r.size < r.gaddr ||
        (uintptr_t)r.haddr + r.size <
            (uintptr_t)r.haddr) {

        dw_mm_failure(
            c, "REGION_ADDRESS_OVERFLOW",
            node, &r);
    }

    if (r.gaddr < c->previous_end) {

        dw_mm_failure(
            c, "OVERLAPPING_REGIONS",
            node, &r);
    }

    if (r.prot & ~7) {

        dw_mm_failure(
            c, "INVALID_PROTECTION",
            node, &r);
    }

    c->count++;

    c->previous_end =
        r.gaddr + r.size;

    c->previous = link;
    c->next = r.list.next;

    dw_mm_walk(
        c,
        RB_RIGHT(&r, tree),
        node,
        depth + 1);
}

void
dw_mm_check_one(struct mm *mm,
                const char *stage)
{
    int saved_errno = errno;

    if (!getenv("DARWIN_WSL_MM_CHECK"))
        return;

    /*
     * Avoid unsynchronized checks of
     * multi-threaded guest processes.
     */

    if (proc.nr_tasks > 1)
        return;

    struct mm snapshot;

    struct dw_mm_context c = {
        .stage = stage,
        .space = mm == &vkern_mm ?
            "kernel" : "user"
    };

    if (!dw_mm_read(
            mm, &snapshot, sizeof snapshot)) {

        dw_mm_failure(
            &c, "UNREADABLE_MM", mm, NULL);
    }

    c.head = &mm->mm_regions;
    c.previous = c.head;
    c.next = snapshot.mm_regions.next;

    dw_mm_walk(
        &c,
        RB_ROOT(&snapshot.mm_region_tree),
        NULL,
        0);

    if (c.next != c.head) {

        dw_mm_failure(
            &c, "LIST_HAS_EXTRA_NODES",
            c.next, NULL);
    }

    if (snapshot.mm_regions.prev !=
        c.previous) {

        dw_mm_failure(
            &c, "LIST_TAIL_MISMATCH",
            snapshot.mm_regions.prev,
            NULL);
    }

    dw_mm_last_stage = stage;

    errno = saved_errno;
}

void
dw_mm_check(const char *stage,
            unsigned long long syscall_number)
{
    if (!getenv("DARWIN_WSL_MM_CHECK"))
        return;

    dw_mm_last_syscall = syscall_number;

    dw_mm_check_one(&vkern_mm, stage);
    dw_mm_check_one(proc.mm, stage);
}


DEFINE_SYSCALL(mincore,
    gaddr_t, addr,
    size_t, len,
    gaddr_t, vec)
{
    int ret = dw_mm_service_range(addr, &len);
    if (ret < 0 || !len) return ret;
    size_t pages = len / 4096;
    if (!vec || vec >= user_addr_max || pages > user_addr_max - vec)
        return -LINUX_EFAULT;

    /* Fixed scratch storage; copy each completed interval before proceeding.
     * Never hold alloc_lock across checked guest copies (they acquire it). */
    unsigned char resident[4096];
    const gaddr_t end = addr + len;
    while (addr < end) {
        pthread_rwlock_rdlock(&proc.mm->alloc_lock);
        struct mm_region *r = dw_mm_service_region(addr);
        if (!r) {
            pthread_rwlock_unlock(&proc.mm->alloc_lock);
            return -LINUX_ENOMEM;
        }
        size_t bytes = dw_mm_service_chunk(r, addr, end);
        if (bytes > sizeof resident * 4096) bytes = sizeof resident * 4096;
        if (!bytes || (bytes & 4095)) {
            pthread_rwlock_unlock(&proc.mm->alloc_lock);
            return -LINUX_ENOMEM;
        }
        void *host = (char *)r->haddr + (addr - r->gaddr);
        int rc = mincore(host, bytes, (char *)resident);
        int saved = errno;
        pthread_rwlock_unlock(&proc.mm->alloc_lock);
        if (rc != 0) return -darwin_to_linux_errno(saved);
        size_t n = bytes / 4096;
        for (size_t i = 0; i < n; ++i)
            resident[i] = (resident[i] & MINCORE_INCORE) ? 1 : 0;
        if (dw_copy_to_user(vec, resident, n)) return -LINUX_EFAULT;
        addr += bytes;
        vec += n;
    }
    return 0;
}

#include "dw_mega5.h"
#include <sys/mman.h>
static __attribute__((unused)) uint64_t dw_e2_unused_mincore(gaddr_t addr,size_t len,gaddr_t vec)
{
    if(!dw5_enabled())return -LINUX_ENOSYS;
    if(addr&4095)return -LINUX_EINVAL;
    if(!len)return 0;
    if(len>UINT64_MAX-4095)return -LINUX_ENOMEM;
    len=(len+4095)&~(size_t)4095;
    if(addr>UINT64_MAX-len || vec>UINT64_MAX-len/4096)return -LINUX_ENOMEM;
    gaddr_t end=addr+len;
    while(addr<end){
        char resident[256];
        pthread_rwlock_rdlock(&proc.mm->alloc_lock);
        struct mm_region *region=dw_mm_service_region(addr);
        if(!region){pthread_rwlock_unlock(&proc.mm->alloc_lock);return -LINUX_ENOMEM;}
        size_t bytes=dw_mm_service_chunk(region,addr,end);
        if(bytes>sizeof resident*4096)bytes=sizeof resident*4096;
        if(!bytes || (bytes&4095)){pthread_rwlock_unlock(&proc.mm->alloc_lock);return -LINUX_ENOMEM;}
        void *host=(char*)region->haddr+(addr-region->gaddr);
        int rc=mincore(host,bytes,resident);
        int saved=errno;
        pthread_rwlock_unlock(&proc.mm->alloc_lock);
        if(rc<0)return -darwin_to_linux_errno(saved);
        size_t pages=bytes/4096;
        for(size_t i=0;i<pages;i++)resident[i]&=1;
        if(dw_copy_to_user(vec,resident,pages))return -LINUX_EFAULT;
        addr+=bytes;vec+=pages;
    }
    return 0;
}


/* Limit locking to mapped guest regions. Never lock the whole emulator. */
static int m4all(bool lock){
 int rc=0;struct list_head *it;
 pthread_rwlock_rdlock(&proc.mm->alloc_lock);
 if(lock){
   struct rlimit lim;
   if(getrlimit(RLIMIT_MEMLOCK,&lim)<0){rc=-darwin_to_linux_errno(errno);goto finish4;}
   uint64_t left=lim.rlim_cur;
   for(it=proc.mm->mm_regions.next;it!=&proc.mm->mm_regions;it=it->next){
     struct mm_region *r=list_entry(it,struct mm_region,list);
     if(!r->haddr||!r->size||r->is_global)continue;
     if(r->size>left){rc=-LINUX_ENOMEM;goto finish4;}
     left-=r->size;
   }
 }
 for(it=proc.mm->mm_regions.next;it!=&proc.mm->mm_regions;it=it->next){
   struct mm_region *r=list_entry(it,struct mm_region,list);
   if(!r->haddr||!r->size||r->is_global)continue;
   int err=lock?mlock(r->haddr,r->size):munlock(r->haddr,r->size);
   if(err<0){
     if(!lock&&errno==EINVAL)continue;
     if(!rc)rc=-darwin_to_linux_errno(errno);
     if(lock)break;
   }
 }
 finish4:
 pthread_rwlock_unlock(&proc.mm->alloc_lock);
 return rc;
}
DEFINE_SYSCALL(mlockall,int,flags){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 if((flags&~7)||!(flags&3))return -LINUX_EINVAL;
 if(flags!=1)return -LINUX_EOPNOTSUPP;
 return m4all(true);
}
DEFINE_SYSCALL(munlockall){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 return m4all(false);
}


/* Node 0 is the only addressable memory node. No cross-node migration. */
static int g5nodes(gaddr_t ptr,unsigned long bits,uint64_t *out){
 if(!ptr)return -LINUX_EFAULT;
 if(bits<2||bits>32768)return -LINUX_EINVAL;
 uint64_t v[512]={0};size_t n=(bits-1+63)/64;
 if(dw_copy_from_user(v,ptr,n*8))return -LINUX_EFAULT;
 unsigned last=(bits-1)%64;if(last)v[n-1]&=(UINT64_C(1)<<last)-1;
 for(size_t i=1;i<n;i++)if(v[i])return -LINUX_EINVAL;
 if(v[0]>1)return -LINUX_EINVAL;
 *out=v[0];return 0;
}
DEFINE_SYSCALL(migrate_pages,int,pid,unsigned long,bits,gaddr_t,from,gaddr_t,to){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 if(pid&&pid!=getpid())return -LINUX_EOPNOTSUPP;
 uint64_t a,b;int r=g5nodes(from,bits,&a);if(r)return r;
 r=g5nodes(to,bits,&b);if(r)return r;
 /* All resident pages already belong to node 0. */
 return a==1&&b==1?0:-LINUX_EINVAL;
}
DEFINE_SYSCALL(set_mempolicy_home_node,gaddr_t,addr,size_t,len,unsigned long,node,unsigned long,flags){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 if(node||flags||(addr&4095))return -LINUX_EINVAL;
 int r=dw_mm_service_range(addr,&len);if(r||!len)return r;
 pthread_rwlock_wrlock(&proc.mm->alloc_lock);
 gaddr_t end=addr+len;
 for(gaddr_t p=addr;p<end;){
  struct mm_region *m=dw_mm_service_region(p);
  if(!m){r=-LINUX_EFAULT;break;}
  if((m->e5policy&7)!=2){r=-LINUX_EOPNOTSUPP;break;}
  p+=dw_mm_service_chunk(m,p,end);
 }
 /* For MPOL_BIND on a single-node machine the only possible home is 0.
    Remember explicit selection for the covered part of each mapping. */
 if(!r)for(gaddr_t p=addr;p<end;){
  struct mm_region *m=dw_mm_service_region(p);
  if(p>m->gaddr){split_region(proc.mm,m,p);m=dw_mm_service_region(p);}
  if(end<m->gaddr+m->size)split_region(proc.mm,m,end);
  m->e5policy|=16u;p+=m->size;
 }
 pthread_rwlock_unlock(&proc.mm->alloc_lock);return r;
}
