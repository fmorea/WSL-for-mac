#ifndef DW_MM_INTEL_033C_H
#define DW_MM_INTEL_033C_H
/* Hardware-specific declarations kept outside the portable memory API. */
#if !defined(__x86_64__)
#error Intel VMM memory adapter requires an x86-64 host
#endif
#include <Hypervisor/hv.h>
#include "mm.h"
gaddr_t kmap(void *ptr, size_t size, hv_memory_flags_t flags);
int hv_mflag_to_linux_mprot(hv_memory_flags_t mflag);
hv_memory_flags_t linux_mprot_to_hv_mflag(int mprot);
#endif
