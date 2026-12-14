#include <stdint.h>

/* DARWIN_WSL_MM_VALIDATOR_015F7 */

struct mm;

extern void dw_mm_check(
    const char *, unsigned long long);

extern void dw_mm_check_one(
    struct mm *, const char *);
#include <limits.h>
#include "common.h"

#include "noah.h"
#include "mm.h"
#include "guest-memory-032.h"

#include "linux/mman.h"
#include "dw_memstage.h"
#define DW_MAP_FIXED_NOREPLACE 0x100000
#define DW_MAP_SHARED_VALIDATE 3

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

/* DARWIN_WSL_ASSERT_HOOK_015F4 */

extern void dw_assert_rtn(
    const char *, const char *,
    int, const char *)
    __attribute__((noreturn));

extern void dw_host_trace(
    const char *, ...);

#define __assert_rtn dw_assert_rtn

#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <pthread.h>


void
init_mmap(struct mm *mm)
{
  mm->current_mmap_top = 0x00000000c0000000;
}

gaddr_t
alloc_region(size_t len)
{
  len = roundup(len, DW_GUEST_PAGE_SIZE);
  proc.mm->current_mmap_top += len;
  return proc.mm->current_mmap_top - len;
}

int
do_munmap(gaddr_t gaddr, size_t size)
{
  dw_mm_check_one(proc.mm, "unmap-before");


  /* DARWIN_WSL_UNMAP_015F6 */

  uint64_t rounded;
  if (size == 0 || !dw_guest_page_round_up(size, &rounded) ||
      rounded > UINT64_MAX - gaddr || !dw_guest_page_aligned(gaddr))
    return -LINUX_EINVAL;
  size = rounded; // Linux kernel rounds to the guest page size

  struct mm_region *overlapping = find_region_range(gaddr, size, proc.mm);
  if (overlapping == NULL) {
    return 0;
  }

  /* Reject partial detach before modifying any region. */
  struct list_head *scan;
  list_for_each(scan,&proc.mm->mm_regions){
    struct mm_region *r=list_entry(scan,struct mm_region,list);
    if(r->sysv_shm && r->gaddr<gaddr+size && gaddr<r->gaddr+r->size &&
       (gaddr>r->gaddr||gaddr+size<r->gaddr+r->size))return -LINUX_EOPNOTSUPP;
  }
  struct mm_region key = {.gaddr = gaddr, .size = size};
  while (region_compare(&key, overlapping) == 0) {
    if (overlapping->gaddr < gaddr) {
      split_region(proc.mm, overlapping, gaddr);
      overlapping = list_entry(overlapping->list.next, struct mm_region, list);
    }
    if (overlapping->gaddr + overlapping->size > gaddr + size) {
      split_region(proc.mm, overlapping, gaddr + size);
    }
    struct list_head *next = overlapping->list.next;
    list_del(&overlapping->list);
    RB_REMOVE(mm_region_tree, &proc.mm->mm_region_tree, overlapping);
    dw_guest_unmap(overlapping->gaddr, overlapping->size);
    if(overlapping->sysv_shm) (void)shmdt(overlapping->haddr);
    else munmap(overlapping->haddr, overlapping->size);
    wsl023e5_map_put(overlapping->e5_lease);
    free(overlapping);
    dw_mm_check_one(proc.mm, "unmap-node-removed");

    if (next == &proc.mm->mm_regions)
      break;
    overlapping = list_entry(next, struct mm_region, list);
  }

  return 0;
}

static int
linux_to_darwin_mflags(int l_flags)
{
  int d_flags = 0;
  if (l_flags & LINUX_MAP_SHARED) d_flags |= MAP_SHARED;
  if (l_flags & LINUX_MAP_PRIVATE) d_flags |= MAP_PRIVATE;
  if (l_flags & LINUX_MAP_ANON) d_flags |= MAP_ANON;
  return d_flags;
}



/* DARWIN_WSL_ALLOCATOR_015K */

/*
 * Locate a free interval in the user
 * virtual address space.
 *
 * The caller already owns alloc_lock.
 * No host allocation or mapping is
 * performed by this function.
 */

gaddr_t
dw_find_mmap_space(gaddr_t hint, size_t len)
{
    const gaddr_t floor = 0xc0000000ULL;
    const gaddr_t limit = user_addr_max;

    if (!len || (len & 4095))
        return 0;

    if (len > limit - floor)
        return 0;

    /*
     * Prefer a valid, unoccupied hint.
     * Ignore unusable hints rather than
     * replacing an existing mapping.
     */

    hint &= ~((gaddr_t)4095);

    if (hint >= floor &&
        hint < limit &&
        len <= limit - hint &&
        !find_region_range(
            hint, len, proc.mm))
        return hint;

    /*
     * Walk the sorted region list
     * and select the first suitable gap.
     */

    gaddr_t cursor = floor;

    struct list_head *head =
        &proc.mm->mm_regions;

    struct list_head *link;

    for (link = head->next;
         link != head;
         link = link->next) {

        struct mm_region *r =
            list_entry(
                link,
                struct mm_region,
                list);

        if (!r->size ||
            r->size > UINT64_MAX - r->gaddr)
            return 0;

        gaddr_t region_end =
            r->gaddr + r->size;

        if (region_end <= cursor)
            continue;

        if (r->gaddr >= limit)
            break;

        if (r->gaddr > cursor &&
            len <= r->gaddr - cursor &&
            len <= limit - cursor)
            return cursor;

        if (region_end > cursor)
            cursor = region_end;

        if (cursor >= limit)
            return 0;

        if (cursor & 4095)
            return 0;
    }

    if (cursor < limit &&
        len <= limit - cursor)
        return cursor;

    return 0;
}

gaddr_t
do_mmap(gaddr_t addr, size_t len, int d_prot, int l_prot, int l_flags, int fd, off_t offset)
{
  assert((addr & 0xfff) == 0);

  /* some l_flags are obsolete and just ignored */
  l_flags &= ~LINUX_MAP_DENYWRITE;
  l_flags &= ~LINUX_MAP_EXECUTABLE;

  /* We ignore these currenlty */
  l_flags &= ~LINUX_MAP_NORESERVE;

  /* the linux kernel does nothing for LINUX_MAP_STACK */
  l_flags &= ~LINUX_MAP_STACK;

  len = roundup(len, DW_GUEST_PAGE_SIZE);

  if ((l_flags & ~(LINUX_MAP_SHARED | LINUX_MAP_PRIVATE | LINUX_MAP_FIXED | LINUX_MAP_ANON)) != 0) {
    return -LINUX_EOPNOTSUPP;
  }
  if (l_flags & LINUX_MAP_ANON) {
    fd = -1;
    offset = 0;
  }
  if ((l_flags & LINUX_MAP_FIXED) == 0) {
    addr = dw_find_mmap_space(addr, len);

    if (!addr)
      return -LINUX_ENOMEM;
  }

  /* Capture the file description's permissions and identity before native
   * mmap. Do not recover these from the descriptor number at mprotect. */
  struct stat backing={0};bool regular=false,write_open=false;
  if(fd>=0){
    int mode=fcntl(fd,F_GETFL);if(mode<0)return -darwin_to_linux_errno(errno);
    if(mode&O_EVTONLY)return -LINUX_EBADF;
    if(fstat(fd,&backing)<0)return -darwin_to_linux_errno(errno);
    regular=S_ISREG(backing.st_mode);
    if(regular){
      int access=mode&O_ACCMODE;
      if(access==O_WRONLY)return -LINUX_EACCES;
      write_open=access==O_RDWR;
      if((l_flags&LINUX_MAP_SHARED)&&(l_prot&LINUX_PROT_WRITE)&&!write_open)
        return -LINUX_EACCES;
    }
  }
  struct wsl023e5_mapref *lease=NULL;
  if(regular&&write_open){extern int wsl023e5_map_new(int,const struct stat *,struct wsl023e5_mapref **);
    int rc=wsl023e5_map_new(fd,&backing,&lease);if(rc<0)return rc;}
  bool maywrite=write_open;
  int seal_lease=-1;
  extern int wsl030w_map_begin(int,bool,bool *,int *,struct wsl023e5_mapref **);
  extern void wsl030w_map_end(int);
  if(regular&&(l_flags&LINUX_MAP_SHARED)){
    int rc=wsl030w_map_begin(fd,!!((l_prot|d_prot)&LINUX_PROT_WRITE),&maywrite,&seal_lease,&lease);
    if(rc<0){wsl023e5_map_put(lease);return rc;}
  }
  void *ptr = mmap(0, len, d_prot, linux_to_darwin_mflags(l_flags), fd, offset);
  /* Native mmap is the admission linearization point. The guest cannot
   * access this VMA until it is published below; FUTURE_WRITE preserves
   * rights admitted before its seal commit. */
  if (ptr == MAP_FAILED) {
    int rc=-darwin_to_linux_errno(errno);wsl023e5_map_put(lease);wsl030w_map_end(seal_lease);return rc;
  }

  
  if(regular){
    struct stat now;int mode=fcntl(fd,F_GETFL);
    if(mode<0||fstat(fd,&now)<0||!S_ISREG(now.st_mode)||
       now.st_dev!=backing.st_dev||now.st_ino!=backing.st_ino||
       now.st_birthtimespec.tv_sec!=backing.st_birthtimespec.tv_sec||
       now.st_birthtimespec.tv_nsec!=backing.st_birthtimespec.tv_nsec||
       (mode&O_EVTONLY)||(mode&O_ACCMODE)!=(write_open?O_RDWR:O_RDONLY)){
      munmap(ptr,len);wsl023e5_map_put(lease);wsl030w_map_end(seal_lease);return -LINUX_EAGAIN;
    }
  }
  /*
   * Only MAP_FIXED can replace mappings.
   * Automatic allocations have already
   * been checked for overlap.
   */

  if (l_flags & LINUX_MAP_FIXED) {

    int rc = do_munmap(addr, len);

    if (rc < 0) {
      munmap(ptr, len);
      wsl023e5_map_put(lease);wsl030w_map_end(seal_lease);return rc;
    }
  }

  struct mm_region *g5new=record_region(proc.mm, ptr, addr, len, l_prot, l_flags, fd, offset);
  g5new->e5_lease=lease;
  if(regular){
    g5new->e4_regular=true;g5new->e4_write_open=maywrite;
    g5new->e4_dev=(uint64_t)backing.st_dev;g5new->e4_ino=(uint64_t)backing.st_ino;
    g5new->e4_birth_sec=backing.st_birthtimespec.tv_sec;
    g5new->e4_birth_nsec=backing.st_birthtimespec.tv_nsec;
    if(l_flags&LINUX_MAP_SHARED){
      g5new->g5file=true;g5new->g5dev=backing.st_dev;g5new->g5ino=backing.st_ino;
    }
  }

  dw_guest_map(addr, len, l_prot, ptr);
  wsl030w_map_end(seal_lease);


  /* DARWIN_WSL_MMAP_TRACE_015F3 */

  const char *tracepath =
      getenv("DARWIN_WSL_MMAP_TRACE");

  if (tracepath && *tracepath) {

    char filename[PATH_MAX] = "[anonymous]";

    if (fd >= 0) {

      if (fcntl(fd, F_GETPATH, filename) < 0)

        snprintf(filename, sizeof filename,
                 "[fd=%d]", fd);
    }

    FILE *trace = fopen(tracepath, "a");

    if (trace) {

      fprintf(trace,
          "pid=%d start=0x%llx end=0x%llx "
          "offset=0x%llx prot=0x%x "
          "flags=0x%x file=%s\n",
          getpid(),
          (unsigned long long)addr,
          (unsigned long long)(addr + len),
          (unsigned long long)offset,
          l_prot, l_flags, filename);

      fclose(trace);
    }
  }



  
  /*
   * Preserve the high-water mark used by
   * the legacy mremap allocation path.
   */

  if (!(l_flags & LINUX_MAP_FIXED) &&
      addr + len > proc.mm->current_mmap_top)
    proc.mm->current_mmap_top = addr + len;

  return addr;

}

DEFINE_SYSCALL(mmap, gaddr_t, addr, size_t, len, int, prot, int, flags, int, fd, off_t, offset)
{
  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!(flags & LINUX_MAP_ANONYMOUS) && !dw_guest_fd_registered(fd))
    return -LINUX_EBADF;


  extern int dw_r3map(int,off_t *,size_t,int);
  if(!(flags&LINUX_MAP_ANONYMOUS)){
    int rc=dw_r3map(fd,&offset,len,flags);if(rc)return rc;
  }
  bool noreplace=false;
  if (dw_memstage_enabled()) {
    const int allowed=LINUX_MAP_TYPE|LINUX_MAP_FIXED|LINUX_MAP_ANON|
      LINUX_MAP_DENYWRITE|LINUX_MAP_EXECUTABLE|LINUX_MAP_NORESERVE|
      LINUX_MAP_STACK|DW_MAP_FIXED_NOREPLACE;
    int type=flags&LINUX_MAP_TYPE;
    if (type==DW_MAP_SHARED_VALIDATE) {
      if(flags&~allowed)return -LINUX_EOPNOTSUPP;
      if(flags&LINUX_MAP_ANON)return -LINUX_EINVAL;
      flags=(flags&~LINUX_MAP_TYPE)|LINUX_MAP_SHARED;
    } else if (type!=LINUX_MAP_SHARED && type!=LINUX_MAP_PRIVATE) return -LINUX_EINVAL;
    if(flags&~allowed)return -LINUX_EINVAL;
    if((offset<0 || (offset&4095)) && !(flags&LINUX_MAP_ANON))return -LINUX_EINVAL;
    noreplace=!!(flags&DW_MAP_FIXED_NOREPLACE);
    if(noreplace)flags=(flags&~DW_MAP_FIXED_NOREPLACE)|LINUX_MAP_FIXED;
  } else if(flags&DW_MAP_FIXED_NOREPLACE)return -LINUX_EINVAL;
  if ((flags&LINUX_MAP_TYPE)!=LINUX_MAP_SHARED &&
      (flags&LINUX_MAP_TYPE)!=LINUX_MAP_PRIVATE)return -LINUX_EINVAL;
  if (!(flags&LINUX_MAP_ANON) && (offset<0 || (offset&4095)))return -LINUX_EINVAL;
  if (len == 0)
    return -LINUX_EINVAL;

  if (len > SIZE_MAX - 4095)
    return -LINUX_ENOMEM;

  uint64_t rounded = roundup(len, 4096);

  if (rounded >= user_addr_max)
    return -LINUX_ENOMEM;

  if (flags & LINUX_MAP_FIXED) {

    if (addr & 4095)
      return -LINUX_EINVAL;

    if (addr == 0)
      return -LINUX_EPERM;

    if (addr >= user_addr_max ||
        rounded > user_addr_max - addr)
      return -LINUX_ENOMEM;

  } else {

    /*
     * A non-fixed address is merely a hint.
     * Noah's allocator may choose another one.
     */

    addr &= ~((gaddr_t)4095);
  }

  extern int wsl023e5_map_pin(int);
  extern void wsl023e5_map_unpin(int);
  int pinned=0;
  if(!(flags&LINUX_MAP_ANON)){pinned=wsl023e5_map_pin(fd);if(pinned<0)return pinned;}
  uint64_t ret;
  pthread_rwlock_wrlock(&proc.mm->alloc_lock);
  if (noreplace && find_region_range(addr,rounded,proc.mm))
    ret=(uint64_t)(int64_t)-LINUX_EEXIST;
  else ret = do_mmap(addr, len, prot, prot, flags, fd, offset);
  pthread_rwlock_unlock(&proc.mm->alloc_lock);
  wsl023e5_map_unpin(pinned);
  /* mmap is not a write syscall. Preserve set-ID metadata; the separate
   * legacy filecap profile still conservatively invalidates its xattr. */
  if(ret<user_addr_max && !(flags&LINUX_MAP_ANONYMOUS) &&
     (flags&LINUX_MAP_TYPE)==LINUX_MAP_SHARED && (prot&LINUX_PROT_WRITE)){
    extern void wsl023e4_mapping_filecap(int);
    wsl023e4_mapping_filecap(fd);
  }
  return  ret;
}

DEFINE_SYSCALL(mremap, gaddr_t, old_addr, size_t, old_size, size_t, new_size, int, flags, gaddr_t, new_addr)
{

  /* DARWIN_WSL_MREMAP_015L1 */

  const size_t page = 4096;

  if (flags & ~(LINUX_MREMAP_MAYMOVE |
                LINUX_MREMAP_FIXED))
    return -LINUX_EINVAL;

  bool fixed =
      flags & LINUX_MREMAP_FIXED;

  bool maymove =
      flags & LINUX_MREMAP_MAYMOVE;

  if (fixed && !maymove)
    return -LINUX_EINVAL;

  if ((old_addr & (page - 1)) ||
      !old_size || !new_size)
    return -LINUX_EINVAL;

  if (old_size > SIZE_MAX - (page - 1) ||
      new_size > SIZE_MAX - (page - 1))
    return -LINUX_EINVAL;

  old_size = roundup(old_size, page);
  new_size = roundup(new_size, page);

  if (old_addr >= user_addr_max ||
      old_size > user_addr_max - old_addr ||
      new_size >= user_addr_max)
    return -LINUX_EINVAL;

  const gaddr_t old_end =
      old_addr + old_size;

  if (fixed) {

    if (!new_addr ||
        (new_addr & (page - 1)) ||
        new_addr >= user_addr_max ||
        new_size > user_addr_max - new_addr)
      return -LINUX_EINVAL;

    if (new_addr < old_end &&
        old_addr < new_addr + new_size)
      return -LINUX_EINVAL;
  }

  gaddr_t ret = -LINUX_EFAULT;

  pthread_rwlock_wrlock(
      &proc.mm->alloc_lock);

  struct mm_region *r =
      find_region(old_addr, proc.mm);

  if (!r ||
      r->is_global ||
      old_addr < r->gaddr ||
      old_addr - r->gaddr >= r->size ||
      old_size >
          r->size - (old_addr - r->gaddr))
    goto out;

  /*
   * Equal-size and shrinking requests
   * without relocation.
   */

  if (!fixed && new_size == old_size) {
    ret = old_addr;
    goto out;
  }

  if (!fixed && new_size < old_size) {

    int rc = do_munmap(
        old_addr + new_size,
        old_size - new_size);

    ret = rc < 0 ?
        (gaddr_t)rc : old_addr;

    goto out;
  }

  /*
   * Growth and relocation:
   * Support private anonymous mappings, including guest PROT_NONE
   * and write-only mappings. Never copy file or shared backing.
   */

  if (!(r->mm_flags & LINUX_MAP_ANONYMOUS) ||
      !(r->mm_flags & LINUX_MAP_PRIVATE) ||
      (r->mm_flags & LINUX_MAP_SHARED) ||
      r->mm_fd != -1 || r->sysv_shm || r->e5_lease) {

    ret = -LINUX_EINVAL;
    goto out;
  }

  /*
   * Copy-based remapping is currently
   * restricted to single-task processes.
   */

  if (proc.nr_tasks > 1) {
    ret = -LINUX_EAGAIN;
    goto out;
  }

  gaddr_t dest = old_addr;

  if (fixed) {

    dest = new_addr;

    /*
     * Do not replace internal global
     * mappings in the destination range.
     */

    struct list_head *head =
        &proc.mm->mm_regions;

    for (struct list_head *it = head->next;
         it != head;
         it = it->next) {

      struct mm_region *other =
          list_entry(
              it, struct mm_region, list);

      if (other->gaddr >= dest + new_size)
        break;

      if (other->is_global &&
          other->gaddr + other->size > dest) {

        ret = -LINUX_EINVAL;
        goto out;
      }
    }

  } else {

    bool can_grow =
        new_size <= user_addr_max - old_addr;

    if (can_grow &&
        new_size > old_size) {

      size_t extra =
          new_size - old_size;

      can_grow =
          find_region_range(
              old_end, extra, proc.mm)
          == NULL;
    }

    if (!can_grow) {

      if (!maymove) {
        ret = -LINUX_ENOMEM;
        goto out;
      }

      dest = dw_find_mmap_space(
          0, new_size);

      if (!dest) {
        ret = -LINUX_ENOMEM;
        goto out;
      }
    }
  }

  /*
   * Prepare the new host backing before
   * changing either guest interval.
   */

  int lprot = r->prot;
  int lflags = r->mm_flags;
  unsigned policy = r->e5policy;

  int dprot = PROT_NONE;

  if (lprot & LINUX_PROT_READ)
    dprot |= PROT_READ;

  if (lprot & LINUX_PROT_WRITE)
    dprot |= PROT_WRITE;

  if (lprot & LINUX_PROT_EXEC)
    dprot |= PROT_EXEC;

  void *backing = mmap(
      NULL, new_size,
      PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANON,
      -1, 0);

  if (backing == MAP_FAILED) {

    ret = -darwin_to_linux_errno(errno);
    goto out;
  }

  size_t preserved =
      old_size < new_size ?
      old_size : new_size;

  /* Only the current guest task exists and alloc_lock is held.
   * Temporarily add host READ for a protected source, without granting
   * guest access (the hypervisor permissions are never relaxed).
   * Restore the source before any destructive operation or failure. */
  void *source = (char *)r->haddr + (old_addr - r->gaddr);
  bool temporary_read = !(lprot & LINUX_PROT_READ);
  if (temporary_read && mprotect(source, preserved, dprot | PROT_READ) != 0) {
    int saved = errno;
    munmap(backing, new_size);
    ret = -darwin_to_linux_errno(saved);
    goto out;
  }
  memcpy(backing, source, preserved);
  if (temporary_read && mprotect(source, preserved, dprot) != 0) {
    /* Do not continue with host and guest permission state divergent. */
    munmap(backing, new_size);
    fprintf(stderr, "mremap source protection rollback failed\n");
    _exit(1);
  }

  if (mprotect(backing, new_size, dprot)
      != 0) {

    int saved_errno = errno;

    munmap(backing, new_size);

    ret = -darwin_to_linux_errno(
        saved_errno);

    goto out;
  }

  /*
   * Host allocation and protection have
   * succeeded. Commit the guest remapping.
   */

  if (dest == old_addr) {

    int rc = do_munmap(
        old_addr, old_size);

    if (rc < 0) {

      munmap(backing, new_size);
      ret = rc;
      goto out;
    }

  } else if (fixed) {

    int rc = do_munmap(dest, new_size);

    if (rc < 0) {

      munmap(backing, new_size);
      ret = rc;
      goto out;
    }
  }

  struct mm_region *replacement = record_region(
      proc.mm,
      backing,
      dest,
      new_size,
      lprot,
      lflags,
      -1,
      0);
  replacement->e5policy = policy;

  dw_guest_map(
      dest,
      new_size,
      lprot,
      backing);

  if (dest != old_addr) {

    int rc = do_munmap(
        old_addr, old_size);

    if (rc < 0) {

      do_munmap(dest, new_size);
      ret = rc;
      goto out;
    }
  }

  if (dest + new_size >
      proc.mm->current_mmap_top)
    proc.mm->current_mmap_top =
        dest + new_size;

  ret = dest;

out:

  pthread_rwlock_unlock(
      &proc.mm->alloc_lock);

  return ret;

}

DEFINE_SYSCALL(mprotect, gaddr_t, addr, size_t, len, int, prot)
{

  /* DARWIN_WSL_MEMORY_015J */

  const uint64_t page = 4096;
  const int supported =
      LINUX_PROT_READ |
      LINUX_PROT_WRITE |
      LINUX_PROT_EXEC;

  if (addr & (page - 1))
    return -LINUX_EINVAL;

  if (len == 0)
    return 0;

  if (prot & ~supported)
    return -LINUX_EINVAL;

  if (len > SIZE_MAX - (page - 1))
    return -LINUX_ENOMEM;

  len = roundup(len, page);

  if (addr >= user_addr_max ||
      len > user_addr_max - addr)
    return -LINUX_ENOMEM;

  const gaddr_t end = addr + len;

  int host_prot = PROT_NONE;

  if (prot & LINUX_PROT_READ)
    host_prot |= PROT_READ;

  if (prot & LINUX_PROT_WRITE)
    host_prot |= PROT_WRITE;

  if (prot & LINUX_PROT_EXEC)
    host_prot |= PROT_EXEC;

  int ret = 0;

  pthread_rwlock_wrlock(
      &proc.mm->alloc_lock);

  /*
   * First pass: verify that the complete
   * requested interval is mapped.
   */

  gaddr_t cursor = addr;

  while (cursor < end) {

    struct mm_region *r =
        find_region(cursor, proc.mm);

    if (!r ||
        !r->size ||
        r->gaddr > cursor ||
        r->size > UINT64_MAX - r->gaddr) {

      ret = -LINUX_ENOMEM;
      goto out;
    }

    if(r->is_global){ret=-LINUX_ENOMEM;goto out;}
    if(r->sysv_shm){ret=-LINUX_EOPNOTSUPP;goto out;}
    /* The access right comes from the original OFD, not its reused fd. */
    if(r->e4_regular && (r->mm_flags&LINUX_MAP_SHARED) &&
       (prot&LINUX_PROT_WRITE) && !r->e4_write_open){
      ret=-LINUX_EACCES;goto out;
    }
    gaddr_t next = r->gaddr + r->size;

    if (next <= cursor) {

      ret = -LINUX_EIO;
      goto out;
    }

    cursor = next < end ? next : end;
  }

  /*
   * Second pass: split only at the actual
   * boundaries and update each region.
   */

  cursor = addr;

  while (cursor < end) {

    struct mm_region *r =
        find_region(cursor, proc.mm);

    if (cursor > r->gaddr) {

      split_region(proc.mm, r, cursor);

      r = find_region(cursor, proc.mm);
    }

    if (r->gaddr + r->size > end)
      split_region(proc.mm, r, end);

    const gaddr_t next =
        r->gaddr + r->size;

    const int previous = r->prot;

    /*
     * Synchronize Hypervisor permissions
     * with the corresponding host mapping.
     */

    if (!dw_guest_protect(r->gaddr, r->size, prot)) {

      ret = -LINUX_EIO;
      goto out;
    }

    if (mprotect(
          r->haddr, r->size, host_prot) != 0) {

      int saved_errno = errno;

      if (!dw_guest_protect(r->gaddr, r->size, previous)) {

        fprintf(stderr,
            "Memory protection rollback failed\n");

        _exit(1);
      }

      ret = -darwin_to_linux_errno(
          saved_errno);

      goto out;
    }

    /*
     * Commit Linux permission metadata
     * only after both operations succeed.
     */

    r->prot = prot;

    cursor = next;
  }

out:

  pthread_rwlock_unlock(
      &proc.mm->alloc_lock);

  return ret;

}

DEFINE_SYSCALL(munmap, gaddr_t, gaddr, size_t, size)
{
  uint64_t ret;
  pthread_rwlock_wrlock(&proc.mm->alloc_lock);
  ret = do_munmap(gaddr, size);
  pthread_rwlock_unlock(&proc.mm->alloc_lock);
  return ret;
}

#include "dw_mega5.h"
DEFINE_SYSCALL(pkey_mprotect,gaddr_t,addr,size_t,len,int,prot,int,key){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 if(key < -1 || key>0)return -LINUX_EINVAL;
 return sys_mprotect(addr,len,prot);
}


/* Replace one complete, shared, non-executable regular-file mapping.
 * Validate backing identity before reusing the descriptor number. */
DEFINE_SYSCALL(remap_file_pages,gaddr_t,addr,size_t,len,unsigned,prot,unsigned long,page,unsigned,flags){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 if(proc.nr_tasks!=1||flags)return -LINUX_EOPNOTSUPP;
 if(prot||!len||(addr&4095)||(len&4095)||len>INT32_MAX||page>(INT32_MAX-len)/4096)return -LINUX_EINVAL;
 pthread_rwlock_wrlock(&proc.mm->alloc_lock);
 struct mm_region *m=find_region(addr,proc.mm);int64_t result=-LINUX_EOPNOTSUPP;
 if(!m||m->gaddr!=addr||m->size!=len||m->is_global||m->sysv_shm||m->e5policy||
    !m->g5file||!(m->mm_flags&LINUX_MAP_SHARED)||(m->prot&~3))goto end;
 int fd=m->mm_fd,protection=m->prot;struct stat st;
 if(!dw_guest_fd_registered(fd)||fstat(fd,&st)||!S_ISREG(st.st_mode)||
    m->g5dev!=(uint64_t)st.st_dev||m->g5ino!=(uint64_t)st.st_ino||
    !m->e4_regular||m->e4_birth_sec!=st.st_birthtimespec.tv_sec||
    m->e4_birth_nsec!=st.st_birthtimespec.tv_nsec){result=-LINUX_EBADF;goto end;}
 int access=fcntl(fd,F_GETFL);
 if(access<0||(access&O_EVTONLY)||
    (access&O_ACCMODE)!=(m->e4_write_open?O_RDWR:O_RDONLY)){
    result=-LINUX_EBADF;goto end;
 }
 if(page*4096+len>(uint64_t)st.st_size){result=-LINUX_EINVAL;goto end;}
 gaddr_t mapped=do_mmap(addr,len,protection,protection,LINUX_MAP_SHARED|LINUX_MAP_FIXED,fd,page*4096);
 result=mapped==addr?0:(int64_t)mapped;
end:
 pthread_rwlock_unlock(&proc.mm->alloc_lock);return result;
}
