#ifndef DW_GUEST_TASK_033D_H
#define DW_GUEST_TASK_033D_H
#include <stdint.h>
/* Backend-owned snapshot storage. Intel layout preserved; no ARM64 runtime implementation yet. */
struct vcpu_snapshot {
  uint64_t vcpu_reg[51];
  uint64_t vmcs[80];
  char fpu_states[2496] __attribute__((aligned(16)));
};

struct vmm_snapshot {
  struct vcpu_snapshot first_vcpu_snapshot;
};

void vmm_create(void);
void vmm_destroy(void);
void vmm_snapshot(struct vmm_snapshot*);
void vmm_reentry(struct vmm_snapshot*);
void vmm_snapshot_vcpu(struct vcpu_snapshot*);
void vmm_restore_vcpu(struct vcpu_snapshot*);

void vmm_create_vcpu(struct vcpu_snapshot *);
void vmm_destroy_vcpu(void);

#endif
