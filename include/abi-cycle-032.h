#ifndef WSL_ABI_CYCLE_032_H
#define WSL_ABI_CYCLE_032_H
#include "abi-frame-032.h"
#include <stdbool.h>
/* All CPU register operations belong to adapters. The frame remains guest x86-64. */
struct dw_abi_cycle_ops {
    void (*before)(void *, const struct dw_abi_frame *);
    void (*tick)(void *);
    bool (*intercept)(void *, const struct dw_abi_frame *, uint64_t *);
    void (*after)(void *, const struct dw_abi_frame *, uint64_t);
    void (*publish)(void *, uint64_t);
};
static inline int dw_abi_cycle(const struct dw_abi_frame *f,
    const dw_abi_handler *table, size_t count, uint64_t unsupported,
    uint64_t sigreturn_number, const struct dw_abi_cycle_ops *ops, void *ctx)
{
    uint64_t result;
    ops->before(ctx,f);
    ops->tick(ctx);
    if (!ops->intercept(ctx,f,&result))
        result=dw_abi_dispatch(f,table,count,unsupported);
    ops->after(ctx,f,result);
    ops->publish(ctx,result);
    return f->number==sigreturn_number ? -1 : 0;
}
#endif
