#ifndef NOAH_VMM_H
#define NOAH_VMM_H

#include <Hypervisor/hv.h>
#include <Hypervisor/hv_vmx.h>
#include <Hypervisor/hv_arch_vmx.h>

#include "types.h"
#include "noah.h"
#include "x86/vmx.h"

#include "guest-task-033d.h"
_Static_assert(sizeof(((struct vcpu_snapshot *)0)->vcpu_reg)/sizeof(uint64_t)==NR_X86_REG_LIST,"Intel register snapshot layout");
_Static_assert(sizeof(((struct vcpu_snapshot *)0)->vmcs)/sizeof(uint64_t)==NR_VMCS_FIELD_MASKED,"Intel VMCS snapshot layout");
int vmm_run(void);

void vmm_read_register(hv_x86_reg_t, uint64_t *);
void vmm_write_register(hv_x86_reg_t, uint64_t);
void vmm_read_msr(uint32_t, uint64_t *);
void vmm_write_msr(uint32_t, uint64_t);
void vmm_read_vmcs(uint32_t, uint64_t *);
void vmm_write_vmcs(uint32_t, uint64_t);

void vmm_write_fpstate(void *, size_t);

void vmm_enable_native_msr(uint32_t, bool);

/* prot is obtained by or'ing HV_MEMORY_READ, HV_MEMORY_EXEC, HV_MEMORY_WRITE */
void vmm_mmap(gaddr_t addr, size_t len, int prot, void *ptr);
void vmm_munmap(gaddr_t addr, size_t len);

#endif
