#ifndef DW_SEALCORE_H
#define DW_SEALCORE_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#define DW_SEAL_SEAL 1u
#define DW_SEAL_SHRINK 2u
#define DW_SEAL_GROW 4u
#define DW_SEAL_WRITE 8u
#define DW_SEAL_FUTURE_WRITE 16u
#define DW_SEAL_SLOTS 64u
/* Single-owner object. All operations must be serialized by its caller.
 * Backing fd is owned by the caller and must never be mutated outside this
 * authority, except through admitted shared mappings. No guest integration. */
struct dw_seal_map { uint64_t id; unsigned maywrite; };
struct dw_seal_core { int fd; unsigned seals; uint64_t serial; struct dw_seal_map maps[DW_SEAL_SLOTS]; };
void dw_seal_init(struct dw_seal_core *,int fd,int allow);
int dw_seal_add(struct dw_seal_core *,unsigned mask,int writable);
int dw_seal_resize(struct dw_seal_core *,off_t length);
ssize_t dw_seal_pwrite(struct dw_seal_core *,const void *,size_t,off_t);
int dw_seal_map_acquire(struct dw_seal_core *,int shared,int fd_writable,int prot_write,uint64_t *id,int *maywrite);
int dw_seal_map_release(struct dw_seal_core *,uint64_t id);
int dw_seal_alloc_check(struct dw_seal_core *,off_t off,off_t len,int keep);
#endif
