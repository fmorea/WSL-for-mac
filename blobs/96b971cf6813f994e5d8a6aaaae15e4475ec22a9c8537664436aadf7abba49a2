#ifndef WSL_ABI_FRAME_032_H
#define WSL_ABI_FRAME_032_H
#include <stdint.h>
#include <stddef.h>
/* Linux x86-64 guest ABI, independent of host instruction set. */
struct dw_abi_frame { uint64_t number; uint64_t arg[6]; };
typedef uint64_t (*dw_abi_handler)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
_Static_assert(sizeof(struct dw_abi_frame)==56,"guest frame size");
_Static_assert(offsetof(struct dw_abi_frame,arg)==8,"guest arg offset");
static inline uint64_t dw_abi_dispatch(const struct dw_abi_frame *f,
    const dw_abi_handler *table, size_t count, uint64_t unsupported)
{
    if (f->number >= count || !table[f->number]) return unsupported;
    return table[f->number](f->arg[0],f->arg[1],f->arg[2],f->arg[3],f->arg[4],f->arg[5]);
}
#endif
