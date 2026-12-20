#ifndef NOAH_MM_H
#define NOAH_MM_H

#include <pthread.h>
#include <stdbool.h>

#include "types.h"
#include "noah.h"
#include "util/list.h"
#include "util/tree.h"

RB_HEAD(mm_region_tree, mm_region);

struct mm_region {
  RB_ENTRY(mm_region) tree;
  void *haddr;
  gaddr_t gaddr;
  size_t size;
  int prot;            /* Access permission that consists of LINUX_PROT_* */
  int mm_flags;        /* mm flags in the form of LINUX_MAP_* */
  int mm_fd;
  int pgoff;           /* offset within mm_fd in page size */
  bool sysv_shm;       /* whole native System V attachment */
  unsigned e5policy;
  bool g5file;
  uint64_t g5dev,g5ino;
  /* WSL_023E4: native file identity and the ORIGINAL access mode of
   * the open description, retained even after close/dup or VMA split. */
  bool e4_regular, e4_write_open;
  uint64_t e4_dev, e4_ino;
  int64_t e4_birth_sec, e4_birth_nsec;
  struct wsl023e5_mapref *e5_lease;
  bool is_global;      /* global page flag. Preserved during exec if global */
  struct list_head list;
};

struct mm {
  struct mm_region_tree mm_region_tree;
  struct list_head mm_regions;
  uint64_t start_brk, current_brk;
  uint64_t current_mmap_top;
  pthread_rwlock_t alloc_lock;
};

extern const gaddr_t user_addr_max;

extern struct mm vkern_mm;

void init_page();
void init_segment();
void init_mm(struct mm *mm);
void init_shm_malloc();


RB_PROTOTYPE(mm_region_tree, mm_region, tree, mm_region_cmp);
int region_compare(struct mm_region *r1, struct mm_region *r2);
struct mm_region *find_region(gaddr_t gaddr, struct mm *mm);
struct mm_region *find_region_range(gaddr_t gaddr, size_t size, struct mm *mm);
struct mm_region *record_region(struct mm *mm, void *haddr, gaddr_t gaddr, size_t size, int prot, int mm_flags, int mm_fd, int pgoff);
void split_region(struct mm *mm, struct mm_region *region, gaddr_t gaddr);
void destroy_mm(struct mm *mm);
void wsl023e5_map_get(struct wsl023e5_mapref *);
void wsl023e5_map_put(struct wsl023e5_mapref *);

bool is_region_private(struct mm_region*);

gaddr_t do_mmap(gaddr_t addr, size_t len, int d_prot, int l_prot, int l_flags, int fd, off_t offset);
int do_munmap(gaddr_t gaddr, size_t size);
gaddr_t dw_find_mmap_space(gaddr_t hint, size_t len);



/* DARWIN_WSL_UACCESS_017E4 */

size_t dw_copy_from_user(
    void *to, gaddr_t address, size_t length);

size_t dw_check_user_write(gaddr_t address, size_t length);

size_t dw_copy_to_user(
    gaddr_t address, const void *from, size_t length);

#endif
