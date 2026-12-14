/* WSL for Mac - isolated HVF -> Unicorn -> HVF execution probe.
 * SPDX-License-Identifier: GPL-2.0-only
 * HVF approach adapted from Sogen, momo5502 and contributors (GPL-2.0):
 * https://github.com/momo5502/sogen/blob/66a190ffba510baed4cd760a6d1778061f62bd3d/src/backends/hvf-x86-64-emulator/hvf_x86_64_emulator.cpp
 * WSLX codec reused from WSL for Mac 0.35e4b. No raw uc_context interchange.
 * This is a fixed execution experiment, not a production CPU backend or full migration.
 */
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
enum { DW035L_WORDS=53, DW035L_BYTES=8+DW035L_WORDS*8+4 };
struct dw035l_state { uint64_t word[DW035L_WORDS]; };
static void dw035l_put(unsigned char *p,uint64_t v,unsigned n){
 for(unsigned i=0;i<n;i++)p[i]=(unsigned char)(v>>(i*8));
}
static uint64_t dw035l_get(const unsigned char *p,unsigned n){
 uint64_t v=0;for(unsigned i=0;i<n;i++)v|=(uint64_t)p[i]<<(i*8);return v;
}
/* Borrow two pinned private anonymous Noah pages directly (RW and RO, no execute).
 * The caller owns rollback and pins pages until all mappings are removed. */
#define PT_BASE UINT64_C(0x10000000)
#define PT_PAGES 16u
#define GDT_PA (PT_BASE+14*4096)
#define IDT_PA (PT_BASE+15*4096)
#define CODE_PA UINT64_C(0x100000)
#define DATA_PA UINT64_C(0x101000)
#define RO_PA UINT64_C(0x104000)
/* Bounded x86 subset: no privileged opcodes, indirect branches, stack,
 * arbitrary addresses or flags modifications. LOOP may only repeat the
 * immediately preceding LEA, after explicit bounded ECX initialization. */
#define DW038_MAX_CODE 128u
/* WSLX indices, not x86 encoding or syscall argument positions. */
enum { DW039F_RSI=4, DW039F_RDI=5 };
/* Decode register-direct MOV with REX.W and either opcode direction.
 * x86 encoding order differs from WSLX. Destinations stay within the
 * existing publish set; never mutate address anchors, stack, or flags. */
static bool dw039i_mov(const unsigned char *c,size_t n,unsigned *dst,unsigned *src){
 static const unsigned wslx[16]={0,2,3,1,7,6,4,5,8,9,10,11,12,13,14,15};
 if(n<3||(c[0]&0xf8)!=0x48||(c[1]!=0x89&&c[1]!=0x8b)||(c[2]&0xc0)!=0xc0)return false;
 unsigned reg=wslx[((c[2]>>3)&7)|((c[0]&4)?8:0)];
 unsigned rm=wslx[(c[2]&7)|((c[0]&1)?8:0)];
 unsigned d=c[1]==0x89?rm:reg, v=c[1]==0x89?reg:rm;
 if(d!=12&&d!=13&&d!=15)return false;
 *dst=d;*src=v;return true;
}
/* Bounded MOV effective address: pinned base + scaled index + signed displacement.
 * No RIP-relative, baseless SIB, write to RO, cross-page access or wraparound.
 * Restrict index magnitude to UINT32_MAX before signed arithmetic. */
static bool dw039k_mem(const unsigned char *c,size_t n,const uint64_t *w,unsigned *reg,unsigned *off,unsigned *len,bool *store,bool *readonly){
 static const unsigned wslx[16]={0,2,3,1,7,6,4,5,8,9,10,11,12,13,14,15};
 if(n<3||(c[0]&0xf8)!=0x48||(c[1]!=0x89&&c[1]!=0x8b))return false;
 unsigned mod=c[2]>>6,rm=c[2]&7,base=rm|((c[0]&1)?8:0),r=((c[2]>>3)&7)|((c[0]&4)?8:0),pos=3;
 if(mod==3||(r!=12&&r!=13&&r!=15))return false;
 int64_t scaled=0;
 if(rm==4){
  if(n<4)return false;
  unsigned sib=c[pos++],idx=((sib>>3)&7)|((c[0]&2)?8:0);
  base=(sib&7)|((c[0]&1)?8:0);
  if(mod==0&&(sib&7)==5)return false;
  if(idx!=4){uint64_t x=w[wslx[idx]];if(x>UINT32_MAX)return false;scaled=(int64_t)x*(1u<<(sib>>6));}
 }
 if(base!=3&&base!=14)return false;
 bool wr=c[1]==0x89,ro=base==3;if(wr&&ro)return false;
 unsigned size=pos+(mod==0?0:mod==1?1:4);if(n<size)return false;
 int64_t d=mod==0?0:mod==1?(int64_t)(int8_t)c[pos]:(int64_t)(int32_t)dw035l_get(c+pos,4);
 int64_t offset=scaled+d;if(offset<0||offset>4088)return false;
 *reg=r;*off=(unsigned)offset;*len=size;*store=wr;*readonly=ro;return true;
}
/* 64-bit ADD/SUB sign-extended immediate; six defined arithmetic flags.
 * Only existing publication registers; never write address anchors or stack. */
static bool dw039l_alu(const unsigned char *c,size_t n,uint64_t *w,unsigned *len){
 if(n<4||(c[0]&0xf8)!=0x48||(c[1]!=0x81&&c[1]!=0x83)||(c[2]&0xc0)!=0xc0)return false;
 unsigned op=(c[2]>>3)&7,r=(c[2]&7)|((c[0]&1)?8:0),size=c[1]==0x83?4:7;
 if(n<size||(op!=0&&op!=5)||(r!=12&&r!=13&&r!=15))return false;
 uint64_t a=w[r],b=(uint64_t)(c[1]==0x83?(int64_t)(int8_t)c[3]:(int64_t)(int32_t)dw035l_get(c+3,4));
 bool sub=op==5;uint64_t z=sub?a-b:a+b, f=0;
 if(sub?a<b:z<a)f|=1;
 unsigned parity=(unsigned)(z&255);parity^=parity>>4;parity^=parity>>2;parity^=parity>>1;if(!(parity&1))f|=4;
 if((a^b^z)&16)f|=16;
 if(!z)f|=64;
 if(z>>63)f|=128;
 if(((sub?(a^b):~(a^b))&(a^z))>>63)f|=2048;
 w[r]=z;w[17]=(w[17]&~UINT64_C(0x8d5))|f;*len=size;return true;
}
static bool dw038_model(const uint64_t *in,uint64_t *out,const unsigned char *code,size_t avail,const unsigned char *before,const unsigned char *ro,unsigned char *after,size_t *used,unsigned *steps,bool io){
 if(!in||!out||!code||!before||!ro||!after||!used||!steps||!avail||avail>DW038_MAX_CODE||!(in[17]&2)||(in[17]&~UINT64_C(0xed7))||in[52]>UINT32_MAX||in[16]>=UINT64_C(0x800000000000)||avail>4096-(in[16]&4095))return false;
 uint64_t w[53];unsigned char page[4096];memcpy(w,in,sizeof w);memcpy(page,before,sizeof page);
 size_t p=0;unsigned count=0;bool ecx=false,lastlea=false;
 while(p<avail&&count<256){
  const unsigned char *c=code+p;size_t left=avail-p,n=0;bool lea=false;unsigned dst=0,src=0,off=0,mlen=0;bool store=false,readonly=false;
  if(left>=2&&c[0]==0x0f&&c[1]==0x05){
   if(w[0]==1){if(!io||in[14]>UINT64_MAX-8||w[DW039F_RSI]!=in[14]+8||w[DW039F_RDI]!=in[DW039F_RDI]||w[3]!=8)return false;}
   else if(w[0]!=39&&w[0]!=102&&w[0]!=104&&w[0]!=107)return false;
   w[16]=in[16]+p;memcpy(out,w,sizeof w);memcpy(after,page,sizeof page);*used=p+2;*steps=count;return count>0;
  }
  if(c[0]==0x90)n=1;
  else if(dw039i_mov(c,left,&dst,&src)){w[dst]=w[src];n=3;}
  else if(left>=5&&c[0]==0xb9){uint64_t x=dw035l_get(c+1,4);if(!x||x>64)return false;w[2]=x;ecx=true;n=5;}
  else if(left>=4&&!memcmp(c,"\x4d\x8d\x7f",3)){w[15]+=(uint64_t)(int64_t)(int8_t)c[3];n=4;lea=true;}
  else if(left>=2&&c[0]==0xe2&&c[1]==0xfa){
   if(!ecx||!lastlea||p<4||!w[2]||w[2]>64)return false;
   /* The only permitted back edge is to the preceding four-byte LEA. */
   uint64_t extra=w[2]-1;if(extra>(255-count)/2)return false;
   w[15]+=extra*(uint64_t)(int64_t)(int8_t)code[p-1];count+=(unsigned)(2*extra);w[2]=0;ecx=false;n=2;
  }
  else if(dw039l_alu(c,left,w,&mlen)){n=mlen;}
  else if(dw039k_mem(c,left,w,&dst,&off,&mlen,&store,&readonly)){
   if(store)dw035l_put(page+off,w[dst],8);else w[dst]=dw035l_get((readonly?ro:page)+off,8);n=mlen;
  }
  else if(io&&left>=4&&!memcmp(c,"\x49\x8d\x76\x08",4)){if(w[14]>UINT64_MAX-8)return false;w[DW039F_RSI]=w[14]+8;n=4;}
  else if(left>=5&&c[0]==0xb8){w[0]=dw035l_get(c+1,4);n=5;}
  else return false;
  p+=n;count++;lastlea=lea;
 }
 return false;
}
static bool map4(uint64_t *tables,unsigned *used,uint64_t va,uint64_t pa,uint64_t flags){
 if((va&4095)||(pa&4095)||va>=UINT64_C(0x800000000000)||*used<1||*used>14)return false;
 unsigned page=0;
 for(int shift=39;shift>=21;shift-=9){
  uint64_t *slot=&tables[page*512+((va>>shift)&511)];
  if(!*slot){if(*used>=14)return false;*slot=(PT_BASE+4096*(*used)++)|7;}
  uint64_t addr=*slot&~UINT64_C(4095);
  if(addr<PT_BASE||addr>=PT_BASE+4096*(*used)||(*slot&0xfff)!=7)return false;
  page=(unsigned)((addr-PT_BASE)/4096);
 }
 uint64_t *slot=&tables[page*512+((va>>12)&511)];
 if(*slot)return false;
 *slot=pa|flags;return true;
}
static bool data_address(uint64_t rip,uint64_t data){
 return data && !(data&4095) && data<UINT64_C(0x800000000000) && data!=(rip&~UINT64_C(4095)) && data!=0x102000 && data!=0x103000;
}
static bool build_tables(uint64_t *tables,uint64_t rip,uint64_t data,uint64_t ro,size_t n,bool user){
 unsigned used=1;uint64_t page=rip&~UINT64_C(4095);
 if(!data_address(rip,data)||!data_address(rip,ro)||ro==data||rip>=UINT64_C(0x800000000000)||(rip&4095)>4096-n||page==0x102000||page==0x103000)return false;
 memset(tables,0,PT_PAGES*4096);
 /* EPT already denies execution on data; ring-3 adds guest NX and supervisor-only service pages. */
 uint64_t nx=user?UINT64_C(0x8000000000000000):0;
 if(!map4(tables,&used,0x102000,GDT_PA,3|nx)||!map4(tables,&used,0x103000,IDT_PA,3|nx)||!map4(tables,&used,page,CODE_PA,5)||!map4(tables,&used,data,DATA_PA,7|nx)||!map4(tables,&used,ro,RO_PA,5|nx))return false;
 tables[14*512+1]=UINT64_C(0x0020980000000000);tables[14*512+2]=UINT64_C(0x0000900000000000);
 if(user){tables[14*512+3]=UINT64_C(0x0020fb0000000000);tables[14*512+4]=UINT64_C(0x0000f30000000000);}
 return true;
}

/* Mach absolute time: ns = ticks * numer / denom. Round up without
 * overflow and never accidentally request the infinite deadline. */
static bool dw039g_deadline(uint64_t now,uint32_t numer,uint32_t denom,uint64_t ns,uint64_t *deadline){
 if(!numer||!denom||!ns||!deadline)return false;
 __uint128_t ticks=((__uint128_t)ns*denom+numer-1)/numer;
 if(!ticks||ticks>=UINT64_MAX||ticks>=UINT64_MAX-now)return false;
 *deadline=now+(uint64_t)ticks;return true;
}

/* Test-only code, never decoded from an application. NOT [r14+120]; JMP self.
 * The original guest code is unchanged; only the private HVF RX copy is replaced.
 * The write leaves an unmistakable reversible eight-byte marker. */
static const unsigned char dw039h_probe[]={0x49,0xf7,0x56,0x78,0xeb,0xfe};
static bool dw039h_partial(const unsigned char *before,const unsigned char *data){
 for(size_t i=0;i<4096;i++){
  unsigned char want=(i>=120&&i<128)?(unsigned char)(before[i]^0xffu):before[i];
  if(data[i]!=want)return false;
 }
 return true;
}
#if defined(__APPLE__) && defined(__x86_64__) && !defined(WSL036B_MODEL)
#include <Hypervisor/Hypervisor.h>
#include <mach/mach_time.h>
#include <sys/mman.h>
#include <cpuid.h>
enum { FP_BYTES=4096, FP_MXCSR=24, FP_XMM0=160 };
static void fp_extract(struct dw035l_state *s,const unsigned char fp[FP_BYTES]){
 for(unsigned i=0;i<32;i++)s->word[20+i]=dw035l_get(fp+FP_XMM0+8*i,8);
 s->word[52]=dw035l_get(fp+FP_MXCSR,4);
}
static bool fp_insert(unsigned char fp[FP_BYTES],const struct dw035l_state *s){
 if(s->word[52]>UINT32_MAX)return false;
 uint32_t mask=(uint32_t)dw035l_get(fp+28,4);if(!mask)mask=0xffbf;
 if(s->word[52]&~(uint64_t)mask)return false;
 for(unsigned i=0;i<32;i++)dw035l_put(fp+FP_XMM0+8*i,s->word[20+i],8);
 dw035l_put(fp+FP_MXCSR,s->word[52],4);return true;
}
/* Apple fpstate uses the host XSAVE format. Mark the SSE component
 * present when writing legacy XMM data; preserve x87, AVX and layout bits.
 * Do not change the WSLX wire format or claim extended-state completeness. */
enum { FP_XSTATE_BV=512, FP_XCOMP_BV=520 };
static bool fp_mark_sse(unsigned char fp[FP_BYTES],uint64_t xcr0){
 uint64_t bv=dw035l_get(fp+FP_XSTATE_BV,8),comp=dw035l_get(fp+FP_XCOMP_BV,8);
 if(!(xcr0&2))return false;
 if(comp&&(!(comp&(UINT64_C(1)<<63))||!(comp&2)))return false;
 dw035l_put(fp+FP_XSTATE_BV,bv|2,8);return true;
}
static const hv_x86_reg_t hvregs[]={HV_X86_RAX,HV_X86_RBX,HV_X86_RCX,HV_X86_RDX,HV_X86_RSI,HV_X86_RDI,HV_X86_RBP,HV_X86_RSP,HV_X86_R8,HV_X86_R9,HV_X86_R10,HV_X86_R11,HV_X86_R12,HV_X86_R13,HV_X86_R14,HV_X86_R15,HV_X86_RIP,HV_X86_RFLAGS};
static bool hv_ok(hv_return_t r,const char *op){if(r!=HV_SUCCESS)fprintf(stderr,"HVF %s error=0x%x\n",op,(unsigned)r);return r==HV_SUCCESS;}
#define H(expr) do{if(!hv_ok((expr),#expr))return false;}while(0)
static bool hv_read(hv_vcpuid_t v,struct dw035l_state *s){
 _Alignas(64) unsigned char fp[FP_BYTES]={0};struct dw035l_state t={0};
 for(unsigned i=0;i<18;i++)H(hv_vcpu_read_register(v,hvregs[i],&t.word[i]));
 H(hv_vmx_vcpu_read_vmcs(v,VMCS_GUEST_FS_BASE,&t.word[18]));H(hv_vmx_vcpu_read_vmcs(v,VMCS_GUEST_GS_BASE,&t.word[19]));
 H(hv_vcpu_read_fpstate(v,fp,sizeof fp));
 fp_extract(&t,fp);*s=t;return true;
}
static bool hv_write(hv_vcpuid_t v,const struct dw035l_state *s){
 _Alignas(64) unsigned char fp[FP_BYTES]={0};
 uint64_t xcr0=0;H(hv_vcpu_read_register(v,HV_X86_XCR0,&xcr0));
 H(hv_vcpu_read_fpstate(v,fp,sizeof fp));
 uint64_t old_bv=dw035l_get(fp+FP_XSTATE_BV,8),comp=dw035l_get(fp+FP_XCOMP_BV,8);
 if(!fp_insert(fp,s)||!fp_mark_sse(fp,xcr0)){
  fprintf(stderr,"WSL036B_XSTATE_REJECT xcr0=%llx bv=%llx comp=%llx\n",(unsigned long long)xcr0,(unsigned long long)old_bv,(unsigned long long)comp);return false;
 }
 for(unsigned i=0;i<18;i++)H(hv_vcpu_write_register(v,hvregs[i],s->word[i]));
 H(hv_vmx_vcpu_write_vmcs(v,VMCS_GUEST_FS_BASE,s->word[18]));H(hv_vmx_vcpu_write_vmcs(v,VMCS_GUEST_GS_BASE,s->word[19]));H(hv_vcpu_write_fpstate(v,fp,sizeof fp));return true;
}
#undef H
#define H(expr) do{if(!hv_ok((expr),#expr))return false;}while(0)
/* Adapted from Noah Sequoia patch 06 (lib/vmm.c): a rejected write
 * is safe only when a successful readback proves the required value.
 * Do not suppress errors on writable fields with different values. */
static bool vmcs_set(hv_vcpuid_t v,uint32_t field,uint64_t value,const char *name){
 hv_return_t wr=hv_vmx_vcpu_write_vmcs(v,field,value);
 if(wr==HV_SUCCESS)return true;
 uint64_t actual=0;
 hv_return_t rd=hv_vmx_vcpu_read_vmcs(v,field,&actual);
 if(rd==HV_SUCCESS&&actual==value){
  fprintf(stderr,"WSL036B_VMCS_READBACK_OK %s field=0x%x write=0x%x value=0x%llx\n",name,field,(unsigned)wr,(unsigned long long)actual);return true;
 }
 fprintf(stderr,"WSL036B_VMCS_WRITE_FAILED %s field=0x%x write=0x%x read=0x%x wanted=0x%llx actual=0x%llx\n",name,field,(unsigned)wr,(unsigned)rd,(unsigned long long)value,(unsigned long long)actual);return false;
}
/* Noah include/x86/vmx.h masks LINK_POINTER: HVF owns it. This fixture
 * never enables VMCS shadowing or nested VMX. If the field is visible,
 * require the architectural no-link value. Otherwise log the precise
 * API status; actual guest entry remains mandatory. */
static bool vmcs_link_default(hv_vcpuid_t v){
 uint64_t value=0;hv_return_t rd=hv_vmx_vcpu_read_vmcs(v,VMCS_GUEST_LINK_POINTER,&value);
 if(rd==HV_SUCCESS&&value!=UINT64_MAX){fprintf(stderr,"WSL036B_LINK_UNEXPECTED value=0x%llx\n",(unsigned long long)value);return false;}
 if(rd!=HV_SUCCESS&&rd!=HV_BAD_ARGUMENT&&rd!=HV_UNSUPPORTED){fprintf(stderr,"WSL036B_LINK_READ_FAILED rc=0x%x\n",(unsigned)rd);return false;}
 fprintf(stderr,"WSL036B_LINK_HVF_OWNED read=0x%x value=0x%llx\n",(unsigned)rd,(unsigned long long)value);return true;
}
#define V(field,val) do{if(!vmcs_set(v,(field),(val),#field))return false;}while(0)
static bool cap_controls(hv_vcpuid_t v,uint32_t field,hv_vmx_capability_t cap,uint64_t requested){
 uint64_t bits=0;H(hv_vmx_read_capability(cap,&bits));
 uint64_t adjusted=(requested|(bits&UINT64_C(0xffffffff)))&(bits>>32);
 if((adjusted&requested)!=requested){fprintf(stderr,"Unsupported VMX controls field=%x requested=%llx adjusted=%llx\n",field,(unsigned long long)requested,(unsigned long long)adjusted);return false;}
 V(field,adjusted);return true;
}
/* Reuse the established Noah Intel boot profile (main-intel-033e.inc,
 * mm-intel-033d.inc). Only the fixed, trusted fixture runs here; this is
 * not permission to run arbitrary guest code at CPL0. The donor WSLX
 * register bridge and Sequoia readback policy remain unchanged. */
/* Diagnostic profiles: 0 = exact d3, 1 = defer FPU write, 2 = explicit guest state.
 * Each run uses a fresh host process and fixed code; no arbitrary guest execution. */
static const unsigned profile=2;
static bool init_hvf(hv_vcpuid_t v,bool user){
 uint64_t cr0=0,cr4=0,efer=0,xcr0=0;
 if(!cap_controls(v,VMCS_CTRL_PIN_BASED,HV_VMX_CAP_PINBASED,0)||
    !cap_controls(v,VMCS_CTRL_CPU_BASED,HV_VMX_CAP_PROCBASED,CPU_BASED_HLT|CPU_BASED_CR8_LOAD|CPU_BASED_CR8_STORE)||
    !cap_controls(v,VMCS_CTRL_CPU_BASED2,HV_VMX_CAP_PROCBASED2,0)||
    !cap_controls(v,VMCS_CTRL_VMENTRY_CONTROLS,HV_VMX_CAP_ENTRY,VMENTRY_LOAD_EFER|VMENTRY_GUEST_IA32E)||
    !cap_controls(v,VMCS_CTRL_VMEXIT_CONTROLS,HV_VMX_CAP_EXIT,(profile==2?0:VMEXIT_LOAD_EFER)))return false;
 V(VMCS_CTRL_EXC_BITMAP,UINT32_MAX);V(VMCS_CTRL_CR0_SHADOW,0);
 V(VMCS_CTRL_CR4_MASK,0);V(VMCS_CTRL_CR4_SHADOW,0);
 V(VMCS_GUEST_CR0,0x80000021);V(VMCS_GUEST_CR3,0x10000000);
 H(hv_vmx_vcpu_read_vmcs(v,VMCS_GUEST_CR0,&cr0));V(VMCS_GUEST_CR0,(cr0&~UINT64_C(4))|2);
 H(hv_vmx_vcpu_read_vmcs(v,VMCS_GUEST_CR4,&cr4));V(VMCS_GUEST_CR4,cr4|UINT64_C(0x42620));
 H(hv_vmx_vcpu_read_vmcs(v,VMCS_GUEST_IA32_EFER,&efer));V(VMCS_GUEST_IA32_EFER,(efer|0x500|(user?0x800:0))&~UINT64_C(1));
 V(VMCS_GUEST_GDTR_BASE,0x102000);V(VMCS_GUEST_GDTR_LIMIT,user?39:23);
 V(VMCS_GUEST_TR_BASE,0);V(VMCS_GUEST_TR_LIMIT,profile==2?0x67:0);V(VMCS_GUEST_TR_AR,0x8b);
 V(VMCS_GUEST_LDTR_BASE,0);V(VMCS_GUEST_LDTR_LIMIT,0);V(VMCS_GUEST_LDTR_AR,0x10000);
 V(VMCS_GUEST_IDTR_BASE,0x103000);V(VMCS_GUEST_IDTR_LIMIT,4095);
 const hv_x86_reg_t selectors[]={HV_X86_ES,HV_X86_CS,HV_X86_SS,HV_X86_DS,HV_X86_FS,HV_X86_GS,HV_X86_LDTR,HV_X86_TR};
 for(unsigned i=0;i<6;i++){
  V(VMCS_GUEST_ES_BASE+2*i,0);V(VMCS_GUEST_ES_LIMIT+2*i,0);
  V(VMCS_GUEST_ES_AR+2*i,user?(i==1?0x20fb:0xf3):(i==1?0x209b:0x93));
 }
 for(unsigned i=0;i<8;i++)H(hv_vcpu_write_register(v,selectors[i],i<6?(user?(i==1?0x1b:0x23):(i==1?8:16)):0));
 if(profile==2){
  uint64_t f0=0,f1=0,g0=0,g1=0;
  H(hv_vmx_read_capability(HV_VMX_CAP_CR0_FIXED0,&f0));H(hv_vmx_read_capability(HV_VMX_CAP_CR0_FIXED1,&f1));
  H(hv_vmx_read_capability(HV_VMX_CAP_CR4_FIXED0,&g0));H(hv_vmx_read_capability(HV_VMX_CAP_CR4_FIXED1,&g1));
  H(hv_vmx_vcpu_read_vmcs(v,VMCS_GUEST_CR0,&cr0));H(hv_vmx_vcpu_read_vmcs(v,VMCS_GUEST_CR4,&cr4));
  V(VMCS_GUEST_CR0,((cr0|0x10|f0|(user?0x10000:0))&f1));V(VMCS_GUEST_CR4,((cr4|g0)&g1));
  V(VMCS_CTRL_PF_ERROR_MASK,0);V(VMCS_CTRL_PF_ERROR_MATCH,0);
  V(VMCS_GUEST_IA32_DEBUGCTL,0);V(VMCS_GUEST_DR7,0x400);
  V(VMCS_GUEST_ACTIVITY_STATE,0);V(VMCS_GUEST_INTERRUPTIBILITY,0);V(VMCS_GUEST_DEBUG_EXC,0);
  V(VMCS_GUEST_SYSENTER_ESP,0);V(VMCS_GUEST_SYSENTER_EIP,0);V(VMCS_GUEST_IA32_SYSENTER_CS,0);
  /* VM-entry interruption-information field, no pending event. */
  V(0x4016,0);
  H(hv_vcpu_enable_native_msr(v,0x10,true));
  H(hv_vcpu_enable_native_msr(v,0xc0000103,true));
  H(hv_vcpu_enable_native_msr(v,0xc0000102,true));
 }
 if(!vmcs_link_default(v))return false;
 H(hv_vcpu_write_register(v,HV_X86_RFLAGS,2));
 H(hv_vcpu_read_register(v,HV_X86_XCR0,&xcr0));
 unsigned eax,ebx,ecx,edx;
 if(__get_cpuid_count(0x0d,0,&eax,&ebx,&ecx,&edx)&&(eax&2))H(hv_vcpu_write_register(v,HV_X86_XCR0,xcr0|2));
 if(profile==0){
  _Alignas(64) unsigned char fp[FP_BYTES]={0};H(hv_vcpu_read_fpstate(v,fp,sizeof fp));
  dw035l_put(fp,0x37f,2);dw035l_put(fp+24,0x1f80,4);H(hv_vcpu_write_fpstate(v,fp,sizeof fp));
 }
 puts("WSL036B_NOAH_BOOT_PROFILE_OK");return true;
}
/* CPUID is an unconditional VM-exit in VMX. It is not executed/emulated;
 * these fixed two-byte sentinels delimit the test's handoff, not guest ABI. */
static void vmcs_diag(hv_vcpuid_t v){
 const struct {uint32_t field;const char *name;} fields[]={
#define FIELD(x) {x,#x}
 FIELD(VMCS_RO_INSTR_ERROR),FIELD(VMCS_RO_EXIT_REASON),FIELD(VMCS_RO_EXIT_QUALIFIC),FIELD(VMCS_RO_VMEXIT_INSTR_LEN),
 FIELD(VMCS_RO_VMEXIT_IRQ_INFO),FIELD(VMCS_RO_VMEXIT_IRQ_ERROR),FIELD(VMCS_GUEST_PHYSICAL_ADDRESS),FIELD(VMCS_RO_GUEST_LIN_ADDR),
 FIELD(VMCS_GUEST_CR0),FIELD(VMCS_GUEST_CR3),FIELD(VMCS_GUEST_CR4),FIELD(VMCS_GUEST_IA32_EFER),
 FIELD(VMCS_CTRL_VMENTRY_CONTROLS),FIELD(VMCS_CTRL_VMEXIT_CONTROLS),FIELD(VMCS_CTRL_PIN_BASED),FIELD(VMCS_CTRL_CPU_BASED),FIELD(VMCS_CTRL_CPU_BASED2),
 FIELD(VMCS_GUEST_GDTR_BASE),FIELD(VMCS_GUEST_GDTR_LIMIT),FIELD(VMCS_GUEST_IDTR_BASE),FIELD(VMCS_GUEST_IDTR_LIMIT),
 FIELD(VMCS_CTRL_CR0_MASK),FIELD(VMCS_CTRL_CR4_MASK),FIELD(VMCS_GUEST_LINK_POINTER),FIELD(VMCS_GUEST_ACTIVITY_STATE),FIELD(VMCS_GUEST_INTERRUPTIBILITY),FIELD(VMCS_GUEST_ES+2),FIELD(VMCS_GUEST_ES_AR+2),FIELD(VMCS_GUEST_ES_AR+4)
#undef FIELD
 };
 for(size_t i=0;i<sizeof fields/sizeof fields[0];i++){
  uint64_t value=0;hv_return_t r=hv_vmx_vcpu_read_vmcs(v,fields[i].field,&value);
  fprintf(stderr,"WSL036B_VMCS %s rc=0x%x value=0x%llx\n",fields[i].name,(unsigned)r,(unsigned long long)value);
 }
}
/* Verify actual VMCS privilege state before and after the instruction block.
 * Do not interpret a successful ring-0 execution as a user-mode success. */
static bool dw039e_user_state(hv_vcpuid_t v){
 uint64_t cs=0,ss=0,ca=0,sa=0,cr0=0,efer=0;
 if(!hv_ok(hv_vcpu_read_register(v,HV_X86_CS,&cs),"039e CS")||
    !hv_ok(hv_vcpu_read_register(v,HV_X86_SS,&ss),"039e SS")||
    !hv_ok(hv_vmx_vcpu_read_vmcs(v,VMCS_GUEST_ES_AR+2,&ca),"039e CS AR")||
    !hv_ok(hv_vmx_vcpu_read_vmcs(v,VMCS_GUEST_ES_AR+4,&sa),"039e SS AR")||
    !hv_ok(hv_vmx_vcpu_read_vmcs(v,VMCS_GUEST_CR0,&cr0),"039e CR0")||
    !hv_ok(hv_vmx_vcpu_read_vmcs(v,VMCS_GUEST_IA32_EFER,&efer),"039e EFER"))return false;
 if(cs!=0x1b||ss!=0x23||ca!=0x20fb||sa!=0xf3||!(cr0&0x10000)||(efer&0x801)!=0x800){
  fprintf(stderr,"WSL039E_USER_REJECT cs=%llx ss=%llx ca=%llx sa=%llx cr0=%llx efer=%llx\n",(unsigned long long)cs,(unsigned long long)ss,(unsigned long long)ca,(unsigned long long)sa,(unsigned long long)cr0,(unsigned long long)efer);return false;
 }
 return true;
}
static int hv_syscall_boundary(hv_vcpuid_t v,uint64_t boundary,uint64_t fault_rip,uint64_t fault_va,uint64_t timer_rip){
 uint64_t efer=0,bitmap=0;
 if(!hv_ok(hv_vmx_vcpu_read_vmcs(v,VMCS_GUEST_IA32_EFER,&efer),"syscall EFER")||(efer&1)||
    !hv_ok(hv_vmx_vcpu_read_vmcs(v,VMCS_CTRL_EXC_BITMAP,&bitmap),"syscall bitmap")||!(bitmap&(1u<<6)))return false;
 /* One deadline for the complete slice, including any IRQ retries.
  * The negative fixture expires the second slice before VM entry;
  * it is not evidence of a real VMX timer interrupt. */
 static _Thread_local unsigned attempts;
 const char *test=getenv("DARWIN_WSL_039G_EXPIRE");
 bool expire=test&&!strcmp(test,"1")&&++attempts==2;
 mach_timebase_info_data_t tb={0};uint64_t start=mach_absolute_time(),deadline=0;
 if(mach_timebase_info(&tb)!=KERN_SUCCESS||!dw039g_deadline(start,tb.numer,tb.denom,UINT64_C(100000000),&deadline))return 0;
 if(expire)deadline=start;
 if(!expire){puts("WSL039G_BUDGET_ARMED ns=100000000");fflush(stdout);}
 for(unsigned i=0;i<64;i++){
  if(mach_absolute_time()>=deadline){puts("WSL039G_DEADLINE_EXPIRED stage=before_run");fflush(stdout);return 0;}
  if(!hv_ok(hv_vcpu_run_until(v,deadline),"syscall run_until")){vmcs_diag(v);return false;}
  uint64_t why=0,rip=0,info=0;
  if(!hv_ok(hv_vmx_vcpu_read_vmcs(v,VMCS_RO_EXIT_REASON,&why),"syscall reason")||!hv_ok(hv_vcpu_read_register(v,HV_X86_RIP,&rip),"syscall RIP"))return false;
  if(timer_rip&&!(why&UINT64_C(0x80000000))&&(why&0xffff)==52&&rip==timer_rip)return 3;
  if(mach_absolute_time()>=deadline||(!(why&UINT64_C(0x80000000))&&(why&0xffff)==52)){
   puts("WSL039G_DEADLINE_EXPIRED stage=after_run");fflush(stdout);return 0;
  }
  if(!(why&UINT64_C(0x80000000))&&(why&0xffff)==VMX_REASON_IRQ)continue;
  if(fault_rip&&!(why&UINT64_C(0x80000000))&&(why&0xffff)==48&&rip==fault_rip){
   uint64_t gpa=0,q=0,gla=0;
   if(!hv_ok(hv_vmx_vcpu_read_vmcs(v,VMCS_GUEST_PHYSICAL_ADDRESS,&gpa),"fault GPA")||!hv_ok(hv_vmx_vcpu_read_vmcs(v,VMCS_RO_EXIT_QUALIFIC,&q),"fault qualification")||!hv_ok(hv_vmx_vcpu_read_vmcs(v,VMCS_RO_GUEST_LIN_ADDR,&gla),"fault GLA"))return 0;
   if(gpa==RO_PA&&(q&7)==1&&(q&0x180)==0x180&&gla==fault_va)return 2;
   fprintf(stderr,"WSL038B_EPT_MISMATCH gpa=%llx gla=%llx q=%llx\n",(unsigned long long)gpa,(unsigned long long)gla,(unsigned long long)q);return 0;
  }
  if(!hv_ok(hv_vmx_vcpu_read_vmcs(v,VMCS_RO_VMEXIT_IRQ_INFO,&info),"syscall exception"))return false;
  if((why&UINT64_C(0x80000000))||(why&0xffff)!=0||rip!=boundary||(info&UINT64_C(0x800007ff))!=UINT64_C(0x80000306)){
   fprintf(stderr,"WSL036B_SYSCALL_EXIT_REJECT reason=%llx rip=%llx irq=%llx expected=%llx\n",(unsigned long long)why,(unsigned long long)rip,(unsigned long long)info,(unsigned long long)boundary);vmcs_diag(v);return false;
  }
  return true;
 }
 return false;
}
/* Only the authenticated single-thread fixture retains a stopped, empty
 * hardware session between requests. No borrowed host memory persists. */
static _Thread_local bool dw039a_warm;
static _Thread_local hv_vcpuid_t dw039a_vcpu;
static _Thread_local pid_t dw039a_owner;
__attribute__((visibility("default"))) void dw039a_reset(void){
 if(!dw039a_warm)return;
 if(dw039a_owner!=getpid())_exit(98);
 if(!hv_ok(hv_vcpu_destroy(dw039a_vcpu),"039a reset vcpu"))_exit(98);
 if(!hv_ok(hv_vm_destroy(),"039a reset vm"))_exit(98);
 dw039a_warm=false;dw039a_owner=0;
}
/* Return 1 only after verified execution and removal of every mapping.
 * A fault discards the hardware session before the caller rolls back RAM. */
__attribute__((visibility("default"))) int dw039a_slice(const uint64_t *in,uint64_t *out,const unsigned char *code,size_t n,const unsigned char *before,unsigned char *data,const unsigned char *ro_before,const unsigned char *ro,unsigned inject,unsigned keep){
 struct dw035l_state src={0},expected={0},got={0};
 unsigned char expected_page[4096];size_t used=0;unsigned steps=0;
 const char *io_env=getenv("DARWIN_WSL_039F_IO");const char *user_env=getenv("DARWIN_WSL_039E_CPL3");bool io=io_env&&!strcmp(io_env,"1")&&user_env&&!strcmp(user_env,"1");
 if(keep>1||(keep&&inject)||inject>1||!data||!ro||data==ro||((uintptr_t)data&4095)||((uintptr_t)ro&4095)||!dw038_model(in,expected.word,code,n,before,ro_before,expected_page,&used,&steps,io)||used!=n||memcmp(data,before,4096)||memcmp(ro,ro_before,4096)){dw039a_reset();return 0;}
 size_t fault_off=0;unsigned loads=0;
 if(inject){for(size_t i=0;i+3<=n;i++)if(!memcmp(code+i,"\x4c\x8b\x2b",3)){fault_off=i;loads++;}if(loads!=1||!fault_off){dw039a_reset();return 0;}}
 memcpy(src.word,in,sizeof src.word);
 uint64_t *tables=mmap(NULL,PT_PAGES*4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
 unsigned char *mem=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
 const char *mode=getenv("DARWIN_WSL_039E_CPL3");bool user=mode&&!strcmp(mode,"1");
 static _Thread_local unsigned timer_attempts;
 const char *timer_env=getenv("DARWIN_WSL_039H_TIMER");
 bool timer=timer_env&&!strcmp(timer_env,"1")&&++timer_attempts==2;
 bool reused=dw039a_warm,vm=reused,cpu=reused,ok=false;int fault=0;hv_vcpuid_t v=reused?dw039a_vcpu:0;
 if(reused&&dw039a_owner!=getpid())_exit(98);
 dw039a_warm=false;dw039a_owner=0;
 if(tables==MAP_FAILED||mem==MAP_FAILED)goto done;
 if(timer&&(!user||!io||!reused||inject||!keep||n<sizeof dw039h_probe))goto done;
 if(!build_tables(tables,in[16],in[14],in[1],n,user))goto done;
 memset(mem,0xcc,4096);
 if(timer)memcpy(mem+(in[16]&4095),dw039h_probe,sizeof dw039h_probe);
 else memcpy(mem+(in[16]&4095),code,n);
 if(!vm){if(!hv_ok(hv_vm_create(HV_VM_DEFAULT),"036b vm_create"))goto done;vm=true;}
 if(!hv_ok(hv_vm_map(tables,PT_BASE,PT_PAGES*4096,HV_MEMORY_READ|HV_MEMORY_WRITE),"036b tables map")||
    !hv_ok(hv_vm_map(mem,CODE_PA,4096,HV_MEMORY_READ|HV_MEMORY_EXEC),"036b code map")||
    !hv_ok(hv_vm_map(data,DATA_PA,4096,HV_MEMORY_READ|HV_MEMORY_WRITE),"037b RW map")||
    (!inject&&!hv_ok(hv_vm_map((void *)ro,RO_PA,4096,HV_MEMORY_READ),"037b RO map")))goto done;
 if(!cpu){if(!hv_ok(hv_vcpu_create(&v,HV_VCPU_DEFAULT),"036b vcpu_create"))goto done;cpu=true;}
 if(!init_hvf(v,user)||!hv_ok(hv_vcpu_invalidate_tlb(v),"036b invalidate_tlb")||!hv_write(v,&src)||!hv_read(v,&got)||memcmp(&got,&src,sizeof src)){
  fprintf(stderr,"WSL036B_HVF_PREPARE_REJECT\n");goto done;
 }
 if(user&&!dw039e_user_state(v))goto done;
 int stop=hv_syscall_boundary(v,expected.word[16],inject?in[16]+fault_off:0,in[1],timer?in[16]+4:0);
 if(timer){
  /* Never publish the probe state. Only a genuine timer exit at the loop,
   * exact partial RAM mutation, intact RO page and CPL3 count as evidence. */
  if(stop==3&&dw039e_user_state(v)&&dw039h_partial(before,data)&&!memcmp(ro,ro_before,4096)){
   puts("WSL039H_TIMER_EXIT reason=52 cpl3=1 partial_store=8 loop_rip=1");fflush(stdout);
  }
  goto done;
 }
 if(stop==2&&inject){
  unsigned char partial[4096];memcpy(partial,before,4096);memcpy(partial+8,expected_page+8,8);
  if(!memcmp(data,partial,4096)&&memcmp(data,before,4096)&&!memcmp(ro,ro_before,4096))fault=2;
  goto done;
 }
 if(stop!=1||inject||!hv_read(v,&got)||(user&&!dw039e_user_state(v)))goto done;
 uint64_t raw=got.word[17];
 if(raw!=expected.word[17]&&raw!=(expected.word[17]|UINT64_C(0x10000)))goto done;
 got.word[17]&=~UINT64_C(0x10000);
 if(memcmp(&got,&expected,sizeof got)){
  for(unsigned i=0;i<53;i++)if(got.word[i]!=expected.word[i]){fprintf(stderr,"WSL036B_HVF_STATE_MISMATCH word=%u expected=%llx actual=%llx\n",i,(unsigned long long)expected.word[i],(unsigned long long)got.word[i]);break;}
  goto done;
 }
 for(unsigned i=0;i<4096;i++){
  unsigned off=(unsigned)(in[16]&4095);
  unsigned char want=(i>=off&&i-off<n)?code[i-off]:0xcc;
  if(mem[i]!=want)goto done;
 }
 if(memcmp(data,expected_page,4096)||memcmp(ro,ro_before,4096))goto done;
 ok=true;
 done:;
 unsigned released=0;
 if(ok&&keep){
  /* On this success path all four mappings were installed. Remove them
   * before freeing private buffers or unlocking the Noah memory map. */
  if(!hv_ok(hv_vm_unmap(RO_PA,4096),"039a RO unmap")||
     !hv_ok(hv_vm_unmap(DATA_PA,4096),"039a RW unmap")||
     !hv_ok(hv_vm_unmap(CODE_PA,4096),"039a code unmap")||
     !hv_ok(hv_vm_unmap(PT_BASE,PT_PAGES*4096),"039a tables unmap"))_exit(98);
  released=4;
  dw039a_vcpu=v;dw039a_owner=getpid();dw039a_warm=true;
 }else{
  if(cpu&&!hv_ok(hv_vcpu_destroy(v),"036b vcpu_destroy"))_exit(98);
  if(vm&&!hv_ok(hv_vm_destroy(),"036b vm_destroy"))_exit(98);
 }
 if(tables!=MAP_FAILED&&munmap(tables,PT_PAGES*4096))_exit(98);
 if(mem!=MAP_FAILED&&munmap(mem,4096))_exit(98);
 printf("WSL039A_HVF_LIFETIME reused=%u kept=%u unmapped=%u result=%d\n",reused?1u:0u,dw039a_warm?1u:0u,released,ok?1:fault);fflush(stdout);
 if(!ok)return fault;
 if(user){puts("WSL039E_CPL3_COMMIT cs=1b ss=23 wp=1 nxe=1");fflush(stdout);}
 memcpy(out,got.word,sizeof got.word);return 1;
}
#endif
