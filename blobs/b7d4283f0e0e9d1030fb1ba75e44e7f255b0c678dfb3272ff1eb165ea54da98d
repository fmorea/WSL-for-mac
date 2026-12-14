#ifndef DW_GUEST_CPU_032_H
#define DW_GUEST_CPU_032_H
#include "abi-frame-032.h"
/* Guest architectural identifiers, NOT Hypervisor.framework register numbers. */
#define DW_GUEST_GPRS(X) \
    X(RAX) \
    X(RBX) \
    X(RCX) \
    X(RDX) \
    X(RSI) \
    X(RDI) \
    X(RBP) \
    X(RSP) \
    X(R8) \
    X(R9) \
    X(R10) \
    X(R11) \
    X(R12) \
    X(R13) \
    X(R14) \
    X(R15) \
    X(RIP) \
    X(RFLAGS)
enum dw_guest_reg {
#define DW_REG_ENUM(r) DW_REG_##r,
    DW_GUEST_GPRS(DW_REG_ENUM)
#undef DW_REG_ENUM
    DW_REG_COUNT
};
/* Accesses current guest task; backends own register storage and task selection.
 * Invalid identifiers are an internal programming error, not guest input. */
void dw_cpu_read_reg(enum dw_guest_reg reg, uint64_t *value);
void dw_cpu_write_reg(enum dw_guest_reg reg, uint64_t value);
static inline void dw_cpu_capture_syscall(struct dw_abi_frame *f)
{
    dw_cpu_read_reg(DW_REG_RAX,&f->number);
    dw_cpu_read_reg(DW_REG_RDI,&f->arg[0]);
    dw_cpu_read_reg(DW_REG_RSI,&f->arg[1]);
    dw_cpu_read_reg(DW_REG_RDX,&f->arg[2]);
    dw_cpu_read_reg(DW_REG_R10,&f->arg[3]);
    dw_cpu_read_reg(DW_REG_R8,&f->arg[4]);
    dw_cpu_read_reg(DW_REG_R9,&f->arg[5]);
}
/* Architectural x86 guest state, not host VMCS encodings. */
enum dw_guest_field {
    DW_FIELD_RIP,
    DW_FIELD_FS,
    DW_FIELD_ES,
    DW_FIELD_GS,
    DW_FIELD_DS,
    DW_FIELD_CS,
    DW_FIELD_FS_BASE,
    DW_FIELD_GS_BASE,
    DW_FIELD_LDTR,
    DW_FIELD_COUNT
};
enum dw_guest_selector {
    DW_SELECTOR_CS,
    DW_SELECTOR_GS,
    DW_SELECTOR_FS,
    DW_SELECTOR_SS,
    DW_SELECTOR_COUNT
};
void dw_cpu_read_field(enum dw_guest_field, uint64_t *);
void dw_cpu_write_field(enum dw_guest_field, uint64_t);
void dw_cpu_read_selector(enum dw_guest_selector, uint64_t *);
void dw_cpu_write_selector(enum dw_guest_selector, uint64_t);

#endif
