/* Intel implementation, included once in main.c after vmm.h. */
#include "guest-cpu-032.h"
static hv_x86_reg_t dw_cpu_hv_register(enum dw_guest_reg r)
{
    switch (r) {
#define DW_REG_MAP(n) case DW_REG_##n: return HV_X86_##n;
    DW_GUEST_GPRS(DW_REG_MAP)
#undef DW_REG_MAP
    default: __builtin_trap();
    }
}
void h_intel_dw_cpu_read_reg(enum dw_guest_reg r, uint64_t *value)
{
    vmm_read_register(dw_cpu_hv_register(r),value);
}
void h_intel_dw_cpu_write_reg(enum dw_guest_reg r, uint64_t value)
{
    vmm_write_register(dw_cpu_hv_register(r),value);
}

static uint32_t dw_cpu_hv_field(enum dw_guest_field f)
{
    switch(f) {
    case DW_FIELD_RIP: return VMCS_GUEST_RIP;
    case DW_FIELD_FS: return VMCS_GUEST_FS;
    case DW_FIELD_ES: return VMCS_GUEST_ES;
    case DW_FIELD_GS: return VMCS_GUEST_GS;
    case DW_FIELD_DS: return VMCS_GUEST_DS;
    case DW_FIELD_CS: return VMCS_GUEST_CS;
    case DW_FIELD_FS_BASE: return VMCS_GUEST_FS_BASE;
    case DW_FIELD_GS_BASE: return VMCS_GUEST_GS_BASE;
    case DW_FIELD_LDTR: return VMCS_GUEST_LDTR;
    default: __builtin_trap();
    }
}
static hv_x86_reg_t dw_cpu_hv_selector(enum dw_guest_selector s)
{
    switch(s) {
    case DW_SELECTOR_CS: return HV_X86_CS;
    case DW_SELECTOR_GS: return HV_X86_GS;
    case DW_SELECTOR_FS: return HV_X86_FS;
    case DW_SELECTOR_SS: return HV_X86_SS;
    default: __builtin_trap();
    }
}
void h_intel_dw_cpu_read_field(enum dw_guest_field f,uint64_t *v) { vmm_read_vmcs(dw_cpu_hv_field(f),v); }
void h_intel_dw_cpu_write_field(enum dw_guest_field f,uint64_t v) { vmm_write_vmcs(dw_cpu_hv_field(f),v); }
void h_intel_dw_cpu_read_selector(enum dw_guest_selector s,uint64_t *v) { vmm_read_register(dw_cpu_hv_selector(s),v); }
void h_intel_dw_cpu_write_selector(enum dw_guest_selector s,uint64_t v) { vmm_write_register(dw_cpu_hv_selector(s),v); }
