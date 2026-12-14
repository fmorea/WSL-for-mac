#ifndef DW_NOAH_EXECUTION_033E_H
#define DW_NOAH_EXECUTION_033E_H
#include "guest-cpu-032.h"
#include "guest-task-033d.h"
/* Backend execution contract. Intel implements it with VMX; ARM must
 * supply real instruction execution, mappings and architectural state.
 * No portable success stubs are provided. */
void dw_cpu_check_platform(void);
void dw_cpu_boot(void);
/* Trap entry requires RIP at the x86 SYSCALL instruction. The historical
 * Noah convention advances the current RIP after dispatch, including exec,
 * clone and signal-return adjustments. Do not pre-advance it in the backend. */
int dw_noah_syscall_trap(void);
#endif
