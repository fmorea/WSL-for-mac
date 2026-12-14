#include "linux/mman.h"
#include <stdbool.h>
#include <pthread.h>
#include "common.h"
#include "noah.h"
#include "guest-cpu-032.h"
#include "mm.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>

/* DARWIN_WSL_ASSERT_HOOK_015F4 */

extern void dw_assert_rtn(
    const char *, const char *,
    int, const char *)
    __attribute__((noreturn));

extern void dw_host_trace(
    const char *, ...);

#define __assert_rtn dw_assert_rtn

#include "linux/errno.h"

bool
addr_ok(gaddr_t addr, int access)
{
  if (addr >= user_addr_max) {
    return false;
  }
  struct mm_region *region = find_region(addr, proc.mm);
  if (!region) {
    return false;
  }
  if (access & ~region->prot) {
    return false;
  }

  return true;
}

/* DARWIN_WSL_EPT_017E2 */

extern void dw_host_trace(const char *, ...);

/*
 * EPT validation must observe a consistent
 * snapshot of the guest memory region tree.
 *
 * Only the VM-exit handler calls this helper.
 * Existing callers of addr_ok remain unchanged.
 */

bool
dw_ept_addr_ok(gaddr_t addr, int access)
{
    struct mm *mm = proc.mm;

    if (!mm)
        return false;

    pthread_rwlock_rdlock(&mm->alloc_lock);

    bool permitted = addr_ok(addr, access);

    struct mm_region *r = NULL;

    if (addr < user_addr_max)
        r = find_region(addr, mm);

    bool present = r != NULL;

    unsigned long long start =
        r ? (unsigned long long)r->gaddr : 0;

    unsigned long long size =
        r ? (unsigned long long)r->size : 0;

    int prot = r ? r->prot : 0;

    pthread_rwlock_unlock(&mm->alloc_lock);

    if (!permitted ||
        getenv("DARWIN_WSL_EPT_TRACE")) {

        dw_host_trace(
            "EPT_VALIDATION "
            "addr=0x%llx access=%d "
            "present=%d start=0x%llx "
            "size=0x%llx prot=0x%x "
            "permitted=%d",
            (unsigned long long)addr,
            access,
            (int)present,
            start,
            size,
            prot,
            (int)permitted);
    }

    return permitted;
}



size_t
copy_from_user(void *to, gaddr_t src_ptr, size_t n)
{
  while (n > 0) {
    const void *src = guest_to_host(src_ptr);
    if (src == NULL) {
      return n;
    }
    size_t size = MIN(rounddown(src_ptr + 4096, 4096) - src_ptr, n);
    memcpy(to, src, size);
    to = (char *) to + size;
    src_ptr += size;
    n -= size;
  }
  return 0;
}

// On success, returns the length of the string (not including the trailing NUL).
// If access to userspace fails, returns -EFAULT
ssize_t
strncpy_from_user(void *to, gaddr_t src_ptr, size_t n)
{
  size_t len = strnlen_user(src_ptr, n);
  if (len == 0) {
    return -LINUX_EFAULT;
  } else if (n < len) {
    if (copy_from_user(to, src_ptr, n)) {
      return -LINUX_EFAULT;
    }
    return n;
  }
  if (copy_from_user(to, src_ptr, len)) {
    return -LINUX_EFAULT;
  }
  return len - 1;
}

// Get the size of a user string INCLUDING trailing NULL
// On exception, it returns 0. For too long strings, returns a number greater than n.
ssize_t
strnlen_user(gaddr_t src_ptr, size_t n)
{
  int len = 0;
  while ((ssize_t) n > 0) {
    const void *str = guest_to_host(src_ptr);
    if (str == NULL) {
      return 0;
    }
    size_t size = MIN(rounddown(src_ptr + 4096, 4096) - src_ptr, n);
    size_t i = strnlen(str, size);
    if (i < size) {
      return len + i + 1;
    }
    assert(i == size);
    len += size;
    src_ptr += size;
    n -= size;
  }
  return len + 1;
}

size_t
copy_to_user(gaddr_t to_ptr, const void *src, size_t n)
{
  while (n > 0) {
    void *to = guest_to_host(to_ptr);
    if (to == NULL) {
      return n;
    }
    size_t size = MIN(rounddown(to_ptr + 4096, 4096) - to_ptr, n);
    memcpy(to, src, size);
    to_ptr += size;
    src = (char *) src + size;
    n -= size;
  }
  return 0;
}

DEFINE_SYSCALL(unimplemented)
{
  uint64_t rax;

  dw_cpu_read_reg(DW_REG_RAX, &rax);

  warnk("unimplemented syscall: %lld\n", rax);
  return -LINUX_ENOSYS;
}

#include "syscall.h"

#define sys_unimplemented __ignore_me__
#define SYSCALL(n, name) uint64_t _sys_##name(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
SYSCALLS
#undef SYSCALL
#undef sys_unimplemented

sc_handler_t sc_handler_table[NR_SYSCALLS] = {
#define SYSCALL(n, name) [n] = ((sc_handler_t) _sys_##name),
  SYSCALLS
#undef SYSCALL
};

char *sc_name_table[NR_SYSCALLS] = {
#define SYSCALL(n, name) [n] = #name,
  SYSCALLS
#undef SYSCALL
};

#define DEFINE_NOT_IMPLEMENTED_SYSCALL(name)      \
  DEFINE_SYSCALL(name, uint64_t, a1, uint64_t, a2, uint64_t, a3, uint64_t, a4, uint64_t, a5, uint64_t, a6)                            \
  {                                               \
    return -LINUX_ENOSYS;                         \
  }

DEFINE_NOT_IMPLEMENTED_SYSCALL(vserver)
DEFINE_NOT_IMPLEMENTED_SYSCALL(uselib)
DEFINE_NOT_IMPLEMENTED_SYSCALL(epoll_ctl_old)
DEFINE_NOT_IMPLEMENTED_SYSCALL(epoll_wait_old)
DEFINE_NOT_IMPLEMENTED_SYSCALL(getpmsg)
DEFINE_NOT_IMPLEMENTED_SYSCALL(putpmsg)
DEFINE_NOT_IMPLEMENTED_SYSCALL(nfsservctl)
DEFINE_NOT_IMPLEMENTED_SYSCALL(security)
DEFINE_NOT_IMPLEMENTED_SYSCALL(set_thread_area)
DEFINE_NOT_IMPLEMENTED_SYSCALL(get_thread_area)
DEFINE_NOT_IMPLEMENTED_SYSCALL(tuxcall)
DEFINE_NOT_IMPLEMENTED_SYSCALL(afs_syscall)


/* DARWIN_WSL_UACCESS_017E4 */

/*
 * Hold the address-space read lock throughout
 * translation, permission checking and copying.
 *
 * Return the number of bytes not transferred,
 * preserving the original Noah copy API.
 */

static size_t
dw_copy_user(
    gaddr_t address,
    void *host_destination,
    const void *host_source,
    size_t remaining,
    bool to_guest, bool check_only)
{
    if (!remaining)
        return 0;

    struct mm *mm = proc.mm;

    if (!mm)
        return remaining;

    if (pthread_rwlock_rdlock(
            &mm->alloc_lock) != 0)
        return remaining;

    while (remaining) {

        if (address >= user_addr_max)
            break;

        struct mm_region *r =
            find_region(address, mm);

        if (!r ||
            !r->haddr ||
            !r->size ||
            address < r->gaddr ||
            address - r->gaddr >= r->size)
            break;

        /*
         * Kernel mappings are not valid
         * user-memory destinations.
         */

        if (to_guest) {

            if (!(r->prot & LINUX_PROT_WRITE))
                break;

        } else {

            /*
             * Writable pages are also readable
             * in the ordinary x86-64 ABI.
             */

            if (!(r->prot &
                  (LINUX_PROT_READ |
                   LINUX_PROT_WRITE)))
                break;
        }

        size_t offset =
            address - r->gaddr;

        size_t chunk =
            r->size - offset;

        size_t page_remaining =
            4096 - (address & 4095);

        if (chunk > page_remaining)
            chunk = page_remaining;

        if (chunk > remaining)
            chunk = remaining;

        if (chunk > user_addr_max - address)
            chunk = user_addr_max - address;

        if (!chunk)
            break;

        unsigned char *guest_host =
            (unsigned char *)r->haddr +
            offset;

        if (!check_only && to_guest) {

            memcpy(
                guest_host,
                host_source,
                chunk);

            host_source =
                (const unsigned char *)
                host_source + chunk;

        } else if (!check_only) {

            memcpy(
                host_destination,
                guest_host,
                chunk);

            host_destination =
                (unsigned char *)
                host_destination + chunk;
        }

        address += chunk;
        remaining -= chunk;
    }

    pthread_rwlock_unlock(
        &mm->alloc_lock);

    return remaining;
}





size_t
dw_copy_from_user(
    void *to,
    gaddr_t address,
    size_t length)
{
    return dw_copy_user(
        address,
        to,
        NULL,
        length,
        false, false);
}

size_t
dw_copy_to_user(
    gaddr_t address,
    const void *from,
    size_t length)
{
    return dw_copy_user(
        address,
        NULL,
        from,
        length,
        true, false);
}

size_t
dw_check_user_write(gaddr_t address, size_t length)
{
    return dw_copy_user(address,NULL,NULL,length,true,true);
}
