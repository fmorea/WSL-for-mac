#ifndef DW_GUEST_MEMORY_032_H
#define DW_GUEST_MEMORY_032_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "linux/mman.h"
/* Linux x86-64 guest granule, NOT Darwin host page size. */
#define DW_GUEST_PAGE_SIZE UINT64_C(4096)
#define DW_GUEST_PAGE_MASK (DW_GUEST_PAGE_SIZE - UINT64_C(1))
static inline bool dw_guest_page_aligned(uint64_t a)
{
    return (a & DW_GUEST_PAGE_MASK) == 0;
}
static inline bool dw_guest_page_round_up(uint64_t n, uint64_t *out)
{
    if (n > UINT64_MAX - DW_GUEST_PAGE_MASK) return false;
    *out = (n + DW_GUEST_PAGE_MASK) & ~DW_GUEST_PAGE_MASK;
    return true;
}
/* Backend mapping of already allocated backing. The memory manager owns
 * backing lifetime and region metadata. Intel retains existing fatal map /
 * unmap contract. Protection returns success, allowing caller rollback.
 * These interfaces do NOT provide a 16 KiB host subpage implementation. */
void dw_guest_map(uint64_t addr, size_t len, int linux_prot, void *backing);
void dw_guest_unmap(uint64_t addr, size_t len);
bool dw_guest_protect(uint64_t addr, size_t len, int linux_prot);
#endif
