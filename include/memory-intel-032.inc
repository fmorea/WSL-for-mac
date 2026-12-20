/* Intel mapping adapter. Included once after mm.h in main.c.
 * Retain the legacy conversion symbols for the existing VMM implementation. */
#include "guest-memory-032.h"
int
hv_mflag_to_linux_mprot(hv_memory_flags_t mflag)
{
  int l_prot = 0;
  if (mflag & HV_MEMORY_READ) l_prot |= LINUX_PROT_READ;
  if (mflag & HV_MEMORY_WRITE) l_prot |= LINUX_PROT_WRITE;
  if (mflag & HV_MEMORY_EXEC) l_prot |= LINUX_PROT_EXEC;
  return l_prot;
}

hv_memory_flags_t
linux_mprot_to_hv_mflag(int mprot)
{
  hv_memory_flags_t mflag = 0;
  if (mprot & LINUX_PROT_READ) mflag |= HV_MEMORY_READ;
  if (mprot & LINUX_PROT_WRITE) mflag |= HV_MEMORY_WRITE;
  if (mprot & LINUX_PROT_EXEC) mflag |= HV_MEMORY_EXEC;
  return mflag;
}

void h_intel_dw_guest_map(uint64_t addr,size_t len,int prot,void *backing)
{
    vmm_mmap(addr,len,linux_mprot_to_hv_mflag(prot),backing);
}
void h_intel_dw_guest_unmap(uint64_t addr,size_t len)
{
    vmm_munmap(addr,len);
}
bool h_intel_dw_guest_protect(uint64_t addr,size_t len,int prot)
{
    return hv_vm_protect(addr,len,linux_mprot_to_hv_mflag(prot)) == HV_SUCCESS;
}
