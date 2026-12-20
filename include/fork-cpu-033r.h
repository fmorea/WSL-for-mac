#ifndef DW_FORK_CPU_033R_H
#define DW_FORK_CPU_033R_H
#include "guest-task-033d.h"
/* Opaque backend-owned snapshot, copied by the native fork rendezvous. */
void dw033r_fork_snapshot(struct vmm_snapshot *, void **);
void dw033r_fork_destroy(void *);
void dw033r_fork_reentry(struct vmm_snapshot *, void *);
#endif
