#ifndef WS_INTEL_CPU_H
#define WS_INTEL_CPU_H
/* Intel adapter only. Keep the Linux AT_HWCAP word and guest CPUID.1:EDX
 * derived from one source. This is a partial filter, not full CPU emulation. */
#include <cpuid.h>
#include <stdint.h>
struct ws_cpu {unsigned a,b,c,d;};
static inline struct ws_cpu wi_raw(unsigned leaf,unsigned sub){
 struct ws_cpu r;
 __cpuid_count(leaf,sub,r.a,r.b,r.c,r.d);
 return r;
}
static inline struct ws_cpu wi_guest(unsigned leaf,unsigned sub){
 struct ws_cpu r={0};
 if(leaf>__get_cpuid_max(leaf&0x80000000u,0))return r;
 r=wi_raw(leaf,sub);
 if(leaf==1)r.c&=~((1u<<5)|(1u<<6)); /* no nested VMX or SMX */
 if(leaf==7&&!sub){
  r.b&=~((1u<<2)|(1u<<14)); /* SGX, MPX */
  r.c&=~((1u<<3)|(1u<<4)|(1u<<7)|(1u<<30)); /* PKU, OSPKE, CET SS, SGX LC */
  r.d&=~(1u<<20); /* CET IBT */
 }
 if(leaf==0x12)r=(struct ws_cpu){0};
 return r;
}
#endif
