/* Experimental CPU bridge, not a replacement for the production VMM. */
#include <unicorn/unicorn.h>
#include <unicorn/x86.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <limits.h>
#include "linux/signal.h"
#include <stddef.h>
#include "linux/common.h"
#include "linux/const.h"
#include "linux/time.h"
#include "linux/fs.h"
_Static_assert(sizeof(struct l_timespec)==16,"Linux x86-64 timespec ABI");
_Static_assert(sizeof(struct l_newstat)==144,"Linux x86-64 stat ABI");
_Static_assert(offsetof(struct l_newstat,st_mode)==24,"Linux stat mode offset");
_Static_assert(offsetof(struct l_newstat,st_size)==48,"Linux stat size offset");
_Static_assert(offsetof(struct l_newstat,st_atim)==72,"Linux stat time offset");

/* Resolve the public CPU API at runtime, avoiding changes to Noah link dependencies. */
#define DW_UC_API(X) X(uc_open) X(uc_close) X(uc_strerror) X(uc_reg_read) X(uc_reg_write) X(uc_mem_map) X(uc_mem_map_ptr) X(uc_mem_write) X(uc_mem_read) X(uc_mem_protect) X(uc_mem_unmap) X(uc_emu_start) X(uc_emu_stop) X(uc_hook_add) X(uc_context_alloc) X(uc_context_save) X(uc_context_restore) X(uc_context_free) X(uc_mem_regions) X(uc_free)
#define DW_UC_DECL(n) __typeof__(&n) n;
struct dw_uc_api { DW_UC_API(DW_UC_DECL) };
#undef DW_UC_DECL
struct dw_uc_probe { struct dw_uc_api *api; uint64_t trap; unsigned hits; bool failed; };
static void dw_uc_code(uc_engine *uc, uint64_t address, uint32_t size, void *opaque)
{
  struct dw_uc_probe *p=opaque;
  if(size!=2)return;
  unsigned char op[2];
  if(p->api->uc_mem_read(uc,address,op,sizeof op)!=UC_ERR_OK){p->failed=true;(void)p->api->uc_emu_stop(uc);return;}
  if(op[0]==0x0f && op[1]==0x05){p->trap=address;++p->hits;if(p->api->uc_emu_stop(uc)!=UC_ERR_OK)p->failed=true;}
}
/* Selective SYSCALL hook for normal interactive runtime only. The older
 * fixture hooks and dispatcher are kept unchanged. */
static bool dw034d_fast;
static void dw034d_insn(uc_engine *uc,void *opaque){
 struct dw_uc_probe *p=opaque;uint64_t rip=0;unsigned char op[2];
 if(p->hits || p->api->uc_reg_read(uc,UC_X86_REG_RIP,&rip)!=UC_ERR_OK ||
    rip>UINT64_MAX-2 || p->api->uc_mem_read(uc,rip,op,2)!=UC_ERR_OK ||
    op[0]!=0x0f || op[1]!=0x05){p->failed=true;}
 else {p->trap=rip;++p->hits;}
 if(p->api->uc_emu_stop(uc)!=UC_ERR_OK)p->failed=true;
}
static bool dw034d_normalize(uc_engine *uc,struct dw_uc_probe *p,uint64_t *rip){
 if(p->failed||p->hits!=1||p->trap>UINT64_MAX-2)return false;
 if(*rip!=p->trap&&*rip!=p->trap+2)return false;
 if(*rip!=p->trap && p->api->uc_reg_write(uc,UC_X86_REG_RIP,&p->trap)!=UC_ERR_OK)return false;
 *rip=p->trap;return true;
}
/* Diagnostic only: observed mutex address in the failing Xenial cc1 layout.
 * Do not change guest memory, flags, timeout or futex semantics. */
#define DW039L1_ADDR UINT64_C(0xc1566b20)
#define DW039L1_RING 64u
struct dw039l1_event {uint64_t rip,addr,value,flags;uint32_t old;int size,pcok,oldok,flagsok;};
static _Thread_local struct dw039l1_event dw039l1_ring[DW039L1_RING];
static _Thread_local uint64_t dw039l1_count;
static _Thread_local bool dw039l1_armed;
static void dw039l1_write(uc_engine *uc,uc_mem_type type,uint64_t addr,int size,int64_t value,void *opaque){
 struct dw_uc_api *a=opaque;
 if(type!=UC_MEM_WRITE||size<=0||addr>DW039L1_ADDR+3||addr>UINT64_MAX-(uint64_t)size||addr+(uint64_t)size<=DW039L1_ADDR)return;
 struct dw039l1_event *ev=&dw039l1_ring[dw039l1_count%DW039L1_RING];
 *ev=(struct dw039l1_event){.addr=addr,.value=(uint64_t)value,.size=size};
 ev->pcok=a->uc_reg_read(uc,UC_X86_REG_RIP,&ev->rip)==UC_ERR_OK;
 ev->flagsok=a->uc_reg_read(uc,UC_X86_REG_RFLAGS,&ev->flags)==UC_ERR_OK;
 ev->oldok=a->uc_mem_read(uc,DW039L1_ADDR,&ev->old,sizeof ev->old)==UC_ERR_OK;
 ++dw039l1_count;
}
static void dw039l1_flush(const char *why,uint64_t addr){
 if(!dw039l1_armed)return;
 if(!strcmp(why,"futex")&&addr!=DW039L1_ADDR){
  dw_host_trace("NOAH039L1_WATCH_OTHER addr=%llx target=%llx",(unsigned long long)addr,(unsigned long long)DW039L1_ADDR);return;
 }
 uint64_t start=dw039l1_count>DW039L1_RING?dw039l1_count-DW039L1_RING:0;
 dw_host_trace("NOAH039L1_WATCH reason=%s target=%llx total=%llu retained=%llu",why,(unsigned long long)DW039L1_ADDR,(unsigned long long)dw039l1_count,(unsigned long long)(dw039l1_count-start));
 for(uint64_t i=start;i<dw039l1_count;i++){
  const struct dw039l1_event *e=&dw039l1_ring[i%DW039L1_RING];
  dw_host_trace("NOAH039L1_STORE seq=%llu pc=%llx pcok=%d addr=%llx size=%d value=%llx old=%x oldok=%d flags=%llx flagsok=%d",(unsigned long long)(i+1),(unsigned long long)e->rip,e->pcok,(unsigned long long)e->addr,e->size,(unsigned long long)e->value,e->old,e->oldok,(unsigned long long)e->flags,e->flagsok);
 }
}
static uc_err dw039l1_hook(struct dw_uc_api *a,uc_engine *uc){
 const char *opt=getenv("DARWIN_WSL_039L1_WATCH");
 dw039l1_armed=false;dw039l1_count=0;
 if(!opt||strcmp(opt,"1"))return UC_ERR_OK;
 uc_hook hook;
 /* Unicorn filters by starting address; cover writes of at most 64 bytes
  * overlapping the 4-byte word. Callback discards nonoverlapping writes. */
 uc_err e=a->uc_hook_add(uc,&hook,UC_HOOK_MEM_WRITE,(void *)dw039l1_write,a,DW039L1_ADDR-63,DW039L1_ADDR+3);
 dw039l1_armed=e==UC_ERR_OK;
 return e;
}

static uc_err dw034d_hook(struct dw_uc_api *a,uc_engine *uc,uc_hook *hook,void *callback,void *opaque,uint64_t begin,uint64_t end){
 if(!dw034d_fast)return a->uc_hook_add(uc,hook,UC_HOOK_CODE,callback,opaque,begin,end);
 if(callback!=(void *)dw_uc_code || begin!=1 || end!=0)return UC_ERR_ARG;
 uc_err rc=a->uc_hook_add(uc,hook,UC_HOOK_INSN,(void *)dw034d_insn,opaque,1,0,UC_X86_INS_SYSCALL);
 return rc==UC_ERR_OK?dw039l1_hook(a,uc):rc;
}
/* Test the actual dynamically loaded library, including the stop boundary,
 * no execution of the next instruction, and the timeout-only CPU slice. */
static bool dw034d_selftest(struct dw_uc_api *a){
 const uint64_t base=0x100000;const unsigned char code[]={0xb8,39,0,0,0,0xbb,7,0,0,0,0xf9,0x0f,0x05,0x48,0xff,0xc3,0xb8,60,0,0,0,0x0f,0x05,0x0f,0x0b,0xeb,0xfe};
 uc_engine *u=NULL;uc_hook hook;bool ok=false;struct dw_uc_probe p={a,0,0,false};
 uint64_t rip=0,rax=0,rbx=0,flags=2,rcx=0x1234,r11=0x5678;
#define D(expr) do{if((expr)!=UC_ERR_OK)goto done;}while(0)
#define C(expr) do{if(!(expr))goto done;}while(0)
 D(a->uc_open(UC_ARCH_X86,UC_MODE_64,&u));D(a->uc_mem_map(u,base,4096,UC_PROT_ALL));D(a->uc_mem_write(u,base,code,sizeof code));
 D(a->uc_reg_write(u,UC_X86_REG_RFLAGS,&flags));D(a->uc_reg_write(u,UC_X86_REG_RCX,&rcx));D(a->uc_reg_write(u,UC_X86_REG_R11,&r11));
 D(dw034d_hook(a,u,&hook,(void *)dw_uc_code,&p,1,0));
 D(a->uc_emu_start(u,base,UINT64_MAX,1000000,0));D(a->uc_reg_read(u,UC_X86_REG_RIP,&rip));C(dw034d_normalize(u,&p,&rip)&&rip==base+11);
 D(a->uc_reg_read(u,UC_X86_REG_RAX,&rax));D(a->uc_reg_read(u,UC_X86_REG_RBX,&rbx));D(a->uc_reg_read(u,UC_X86_REG_RFLAGS,&flags));
 D(a->uc_reg_read(u,UC_X86_REG_RCX,&rcx));D(a->uc_reg_read(u,UC_X86_REG_R11,&r11));
 C(rax==39&&rbx==7&&(flags&1)&&rcx==0x1234&&r11==0x5678);
 p=(struct dw_uc_probe){a,0,0,false};
 D(a->uc_emu_start(u,base+13,UINT64_MAX,1000000,0));D(a->uc_reg_read(u,UC_X86_REG_RIP,&rip));C(dw034d_normalize(u,&p,&rip)&&rip==base+21);
 D(a->uc_reg_read(u,UC_X86_REG_RAX,&rax));D(a->uc_reg_read(u,UC_X86_REG_RBX,&rbx));C(rax==60&&rbx==8);
 p=(struct dw_uc_probe){a,0,0,false};
 D(a->uc_emu_start(u,base+25,UINT64_MAX,20000,0));D(a->uc_reg_read(u,UC_X86_REG_RIP,&rip));C(!p.failed&&!p.hits&&rip==base+25);
 ok=true;
 done: if(u&&a->uc_close(u)!=UC_ERR_OK)ok=false;return ok;
#undef C
#undef D
}

/* Share real Noah region metadata with Unicorn.  No VMM boot or rootfs. */
static int dw033g_memory_probe(struct dw_uc_api *a, uc_engine *uc,
                               struct dw_uc_probe *p, unsigned char *backing,
                               uint64_t text, uint64_t data)
{
  struct mm mm;
  struct mm *saved=proc.mm;
  struct mm_region *regions[3]={0};
  int result=1;
  unsigned passed=0;
  const uint64_t gap=data+12288, ro=data+4096, buf=data+1024, req=data+1536;
  init_mm(&mm); init_mm(&vkern_mm); proc.mm=&mm;
#define G(expr) do { uc_err e=(expr); if(e!=UC_ERR_OK){fprintf(stderr,"033g Unicorn line %d: %s\n",__LINE__,a->uc_strerror(e));goto cleanup;} } while(0)
#define V(expr) do { if(!(expr)){fprintf(stderr,"033g check line %d: %s\n",__LINE__,#expr);goto cleanup;} } while(0)
  memset(backing,0xa5,16384);
  G(a->uc_mem_protect(uc,ro,4096,UC_PROT_READ));
  G(a->uc_mem_unmap(uc,gap,4096));
  for(unsigned i=0;i<3;i++){
    int prot=LINUX_PROT_READ|(i==1?0:LINUX_PROT_WRITE);
    regions[i]=record_region(&mm,backing+i*4096,data+i*4096,4096,prot,LINUX_MAP_PRIVATE|LINUX_MAP_ANONYMOUS,-1,0);
    V(regions[i] && guest_to_host(data+i*4096)==backing+i*4096);
  }
  V(guest_to_host(gap)==NULL);
  const struct {const char *name;uint64_t nr,x,y,z;int64_t expected;} cases[]={
    {"random-rw",LSYS_getrandom,buf,32,0,32},
    {"random-zero",LSYS_getrandom,gap,0,0,0},
    {"random-flags",LSYS_getrandom,buf,8,8,-LINUX_EINVAL},
    {"random-readonly",LSYS_getrandom,ro,8,0,-LINUX_EFAULT},
    {"random-gap",LSYS_getrandom,gap,8,0,-LINUX_EFAULT},
    {"random-partial-readonly",LSYS_getrandom,ro-8,16,0,8},
    {"random-partial-gap",LSYS_getrandom,gap-8,16,0,8},
    {"clock-time",LSYS_clock_gettime,1,buf+64,0,0},
    {"clock-res",LSYS_clock_getres,1,buf+80,0,0},
    {"clock-invalid",LSYS_clock_gettime,99,buf+96,0,-LINUX_EINVAL},
    {"clock-gap",LSYS_clock_gettime,1,gap,0,-LINUX_EFAULT},
    {"gettimeofday",LSYS_gettimeofday,buf+112,0,0,0},
    {"gettimeofday-null",LSYS_gettimeofday,0,0,0,0},
    {"sleep-zero",LSYS_nanosleep,req,0,0,0},
    {"sleep-invalid",LSYS_nanosleep,req,0,0,-LINUX_EINVAL},
    {"sleep-gap",LSYS_nanosleep,gap,0,0,-LINUX_EFAULT},
  };
  const int regs[]={UC_X86_REG_RAX,UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_R10,UC_X86_REG_R8,UC_X86_REG_R9};
  for(size_t i=0;i<sizeof cases/sizeof cases[0];++i){
    if(i==13 || i==14){
      /* Actual guest stores initialize the Linux timespec input. */
      uint64_t val=i==13?0:1000000000, second=req+8, zero=0;
      uint64_t pc=text+3300+(i-13)*64;
      unsigned char stores[]={0x48,0xb8,0,0,0,0,0,0,0,0,0x48,0xa3,0,0,0,0,0,0,0,0,
                              0x48,0xb8,0,0,0,0,0,0,0,0,0x48,0xa3,0,0,0,0,0,0,0,0};
      memcpy(stores+2,&zero,8);memcpy(stores+12,&req,8);memcpy(stores+22,&val,8);memcpy(stores+32,&second,8);
      G(a->uc_mem_write(uc,pc,stores,sizeof stores));
      G(a->uc_emu_start(uc,pc,pc+sizeof stores,1000000,100));
      uint64_t ts[2];V(dw_copy_from_user(ts,req,sizeof ts)==0 && ts[0]==0 && ts[1]==val);
    }
    uint64_t pc=text+2048+i*64,dst=data+256+i*8;
    unsigned char code[]={0x48,0xb8,0,0,0,0,0,0,0,0,0x48,0xbf,0,0,0,0,0,0,0,0,
                          0x48,0xbe,0,0,0,0,0,0,0,0,0x48,0xba,0,0,0,0,0,0,0,0,
                          0x0f,0x05,0x48,0xa3,0,0,0,0,0,0,0,0};
    memcpy(code+2,&cases[i].nr,8);memcpy(code+12,&cases[i].x,8);memcpy(code+22,&cases[i].y,8);memcpy(code+32,&cases[i].z,8);memcpy(code+44,&dst,8);
    G(a->uc_mem_write(uc,pc,code,sizeof code));
    for(size_t j=0;j<7;j++){uint64_t z=0;G(a->uc_reg_write(uc,regs[j],&z));}
    p->trap=0;p->hits=0;p->failed=false;
    G(a->uc_emu_start(uc,pc,pc+sizeof code,1000000,100));
    uint64_t rip;G(a->uc_reg_read(uc,UC_X86_REG_RIP,&rip));
    V(!p->failed && p->hits==1 && rip==pc+40 && p->trap==rip);
    struct dw_abi_frame f={0};G(a->uc_reg_read(uc,regs[0],&f.number));
    for(size_t j=0;j<6;j++)G(a->uc_reg_read(uc,regs[j+1],&f.arg[j]));
    V(f.number==cases[i].nr && f.arg[0]==cases[i].x && f.arg[1]==cases[i].y && f.arg[2]==cases[i].z);
    uint64_t ret=dw_abi_dispatch(&f,sc_handler_table,NR_SYSCALLS,(uint64_t)(int64_t)-LINUX_ENOSYS);
    if((int64_t)ret!=cases[i].expected){fprintf(stderr,"033g %s: got %lld want %lld\n",cases[i].name,(long long)(int64_t)ret,(long long)cases[i].expected);goto cleanup;}
    uint64_t next=rip+2,flags;G(a->uc_reg_read(uc,UC_X86_REG_RFLAGS,&flags));
    G(a->uc_reg_write(uc,UC_X86_REG_RCX,&next));G(a->uc_reg_write(uc,UC_X86_REG_R11,&flags));G(a->uc_reg_write(uc,UC_X86_REG_RAX,&ret));
    G(a->uc_emu_start(uc,next,pc+sizeof code,1000000,100));
    uint64_t seen;V(dw_copy_from_user(&seen,dst,8)==0 && seen==ret);
    if(i==0 || i==5 || i==6 || i==7 || i==8 || i==11){
      uint64_t at=i==0?buf:i==5?ro-8:i==6?gap-8:i==7?buf+64:i==8?buf+80:buf+112;
      /* The guest loads the bytes written by the original Noah handler. */
      unsigned char load[]={0x48,0xa1,0,0,0,0,0,0,0,0};memcpy(load+2,&at,8);
      uint64_t loadpc=text+3456+i*16,host;
      G(a->uc_mem_write(uc,loadpc,load,sizeof load));G(a->uc_emu_start(uc,loadpc,loadpc+sizeof load,1000000,100));
      G(a->uc_reg_read(uc,UC_X86_REG_RAX,&seen));V(dw_copy_from_user(&host,at,8)==0 && seen==host);
      if(i==7 || i==8 || i==11){int64_t ts[2];V(dw_copy_from_user(ts,at,16)==0 && ts[0]>=0 && ts[1]>=0 && ts[1]<(i==11?1000000:1000000000));}
    }
    if(i==3 || i==5)for(unsigned j=0;j<16;j++)V(backing[4096+j]==0xa5);
    if(i==6)for(unsigned j=0;j<16;j++)V(backing[12288+j]==0xa5);
    ++passed;printf("NOAH033G_CASE_OK %s\n",cases[i].name);
  }
  printf("NOAH033G_SHARED_MEMORY_OK %u/16\n",passed);result=passed==16?0:1;
cleanup:
  /* The probe owns these records and the outer function owns the backing.
   * Never call destroy_mm here: the Intel VMM was not booted. */
  proc.mm=saved;
  for(unsigned i=0;i<3;i++)if(regions[i])free(regions[i]);
  pthread_rwlock_destroy(&mm.alloc_lock);pthread_rwlock_destroy(&vkern_mm.alloc_lock);
  return result;
#undef G
#undef V
}

/* First VMM checkpoint contract: CPU state, not the address space. */
static int dw033p_context_probe(struct dw_uc_api *a){
 uc_engine *u=NULL;uc_context *saved=NULL;int result=1;unsigned checks=0;
 const int regs[]={UC_X86_REG_RAX,UC_X86_REG_RSP,UC_X86_REG_RIP,UC_X86_REG_RFLAGS,UC_X86_REG_FS_BASE,UC_X86_REG_GS_BASE};
 const uint64_t values[]={0x123456789abcdef0ULL,0x500ff0,0x400000,0x202,0x500000,0x501000};
 const uint64_t changed[]={0x9876,0x500fe0,0x400010,0x246,0x501000,0x500000};
 const uint64_t xmm[2]={0x1122334455667788ULL,0x99aabbccddeeff00ULL},other[2]={1,2};
 uint64_t got[2]={0},mem=0xabcdef0123456789ULL,after=0x13579bdf2468ace0ULL;
#define P(expr) do{uc_err e=(expr);if(e!=UC_ERR_OK){fprintf(stderr,"033p context line %d: %s\n",__LINE__,a->uc_strerror(e));goto done;}}while(0)
#define C(expr) do{if(!(expr)){fprintf(stderr,"033p context check line %d: %s\n",__LINE__,#expr);goto done;}++checks;}while(0)
 P(a->uc_open(UC_ARCH_X86,UC_MODE_64,&u));P(a->uc_mem_map(u,0x500000,4096,UC_PROT_READ|UC_PROT_WRITE));
 P(a->uc_mem_write(u,0x500000,&mem,sizeof mem));
 for(size_t i=0;i<sizeof regs/sizeof regs[0];i++)P(a->uc_reg_write(u,regs[i],&values[i]));
 P(a->uc_reg_write(u,UC_X86_REG_XMM0,xmm));
 P(a->uc_context_alloc(u,&saved));P(a->uc_context_save(u,saved));
 for(size_t i=0;i<sizeof regs/sizeof regs[0];i++)P(a->uc_reg_write(u,regs[i],&changed[i]));
 P(a->uc_reg_write(u,UC_X86_REG_XMM0,other));P(a->uc_mem_write(u,0x500000,&after,sizeof after));
 P(a->uc_context_restore(u,saved));
 for(size_t i=0;i<sizeof regs/sizeof regs[0];i++){got[0]=0;P(a->uc_reg_read(u,regs[i],got));C(got[0]==values[i]);}
 P(a->uc_reg_read(u,UC_X86_REG_XMM0,got));C(!memcmp(got,xmm,sizeof xmm));
 P(a->uc_mem_read(u,0x500000,got,sizeof after));C(got[0]==after);
 printf("NOAH033P_CPU_CONTEXT_OK %u/8\n",checks);result=checks==8?0:1;
 done: if(saved)a->uc_context_free(saved);if(u)a->uc_close(u);return result;
#undef P
#undef C
}
static int dw033f_cpu_probe(const char *library)
{
  void *dl=dlopen(library,RTLD_NOW|RTLD_LOCAL);
  if(!dl){fprintf(stderr,"Unicorn load: %s\n",dlerror());return 1;}
  struct dw_uc_api a={0};
#define DW_UC_LOAD(n) do { a.n=(__typeof__(a.n))dlsym(dl,#n); if(!a.n){fprintf(stderr,"Missing %s\n",#n);dlclose(dl);return 1;} } while(0);
  DW_UC_API(DW_UC_LOAD)
#undef DW_UC_LOAD
  uc_engine *uc=NULL;
  void *backing=NULL;
  int result=1;
  unsigned checks=0;
  uc_err err;
#define U(expr) do { if((err=(expr))!=UC_ERR_OK){fprintf(stderr,"CPU bridge line %d: %s\n",__LINE__,a.uc_strerror(err));goto done;} } while(0)
#define CHECK(x) do { if(!(x)){fprintf(stderr,"CPU bridge check failed line %d: %s\n",__LINE__,#x);goto done;} ++checks; } while(0)
  const uint64_t text=0x100000, data=0x200000;
  if(posix_memalign(&backing,16384,16384))goto done;
  memset(backing,0,16384);
  U(a.uc_open(UC_ARCH_X86,UC_MODE_64,&uc));
  U(a.uc_mem_map(uc,text,4096,UC_PROT_READ|UC_PROT_EXEC));
  U(a.uc_mem_map_ptr(uc,data,16384,UC_PROT_READ|UC_PROT_WRITE,backing));
  struct dw_uc_probe p={&a,0,0,false}; uc_hook hook;
  U(a.uc_hook_add(uc,&hook,UC_HOOK_CODE,(void *)dw_uc_code,&p,text,text+4095));
  const struct {uint64_t nr, arg, expected;} cases[]={
    {LSYS_getpid,0,(uint64_t)getpid()}, {LSYS_getppid,0,(uint64_t)getppid()},
    {LSYS_getpgrp,0,(uint64_t)getpgrp()}, {LSYS_getpgid,0,(uint64_t)getpgid(0)},
    {LSYS_getsid,0,(uint64_t)getsid(0)}, {LSYS_sched_yield,0,0},
    {NR_SYSCALLS,0,(uint64_t)(int64_t)-LINUX_ENOSYS},
    {UINT64_MAX,0,(uint64_t)(int64_t)-LINUX_ENOSYS}
  };
  const int regs[]={UC_X86_REG_RAX,UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_R10,UC_X86_REG_R8,UC_X86_REG_R9};
  for(size_t i=0;i<sizeof cases/sizeof cases[0];++i){
    /* Separate text for each case: no reliance on self-modifying TB invalidation. */
    uint64_t pc=text+i*64;
    unsigned char code[]={0x48,0xb8,0,0,0,0,0,0,0,0,0x48,0xbf,0,0,0,0,0,0,0,0,0x0f,0x05,0x48,0xa3,0,0,0,0,0,0,0,0};
    uint64_t dst=data+i*8;
    memcpy(code+2,&cases[i].nr,8);memcpy(code+12,&cases[i].arg,8);memcpy(code+24,&dst,8);
    U(a.uc_mem_write(uc,pc,code,sizeof code));
    for(size_t j=0;j<7;++j){uint64_t z=0;U(a.uc_reg_write(uc,regs[j],&z));}
    p.hits=0;p.failed=false;p.trap=0;
    U(a.uc_emu_start(uc,pc,pc+sizeof code,1000000,100));
    uint64_t rip; U(a.uc_reg_read(uc,UC_X86_REG_RIP,&rip));
    CHECK(!p.failed && p.hits==1 && p.trap==pc+20 && rip==p.trap);
    struct dw_abi_frame f={0};
    U(a.uc_reg_read(uc,regs[0],&f.number));
    for(size_t j=0;j<6;++j)U(a.uc_reg_read(uc,regs[j+1],&f.arg[j]));
    CHECK(f.number==cases[i].nr && f.arg[0]==cases[i].arg);
    uint64_t ret=dw_abi_dispatch(&f,sc_handler_table,NR_SYSCALLS,(uint64_t)(int64_t)-LINUX_ENOSYS);
    CHECK(ret==cases[i].expected);
    uint64_t next=rip+2, flags=0; U(a.uc_reg_read(uc,UC_X86_REG_RFLAGS,&flags));
    U(a.uc_reg_write(uc,UC_X86_REG_RCX,&next));U(a.uc_reg_write(uc,UC_X86_REG_R11,&flags));
    U(a.uc_reg_write(uc,UC_X86_REG_RAX,&ret));
    U(a.uc_emu_start(uc,next,pc+sizeof code,1000000,100));
    uint64_t saved;memcpy(&saved,(char *)backing+i*8,8);
    CHECK(saved==ret);
  }
  /* CPU translation beyond syscall: FS base and shared guest backing. */
  uint64_t value=UINT64_C(0x0123456789abcdef),got=0,fs=data+4096;
  memcpy((char *)backing+4096,&value,8);
  const unsigned char tls[]={0x64,0x48,0x8b,0x04,0x25,0,0,0,0};
  U(a.uc_mem_write(uc,text+1024,tls,sizeof tls));
  U(a.uc_reg_write(uc,UC_X86_REG_FS_BASE,&fs));
  U(a.uc_emu_start(uc,text+1024,text+1024+sizeof tls,1000000,100));
  U(a.uc_reg_read(uc,UC_X86_REG_RAX,&got));CHECK(got==value);
  /* Protect one guest 4 KiB page inside the same 16 KiB host allocation. */
  U(a.uc_mem_protect(uc,data+4096,4096,UC_PROT_READ));
  unsigned char store[]={0x48,0xa3,0,0,0,0,0,0,0,0};
  memcpy(store+2,&fs,8);U(a.uc_mem_write(uc,text+1100,store,sizeof store));
  CHECK(a.uc_emu_start(uc,text+1100,text+1100+sizeof store,1000000,100)==UC_ERR_WRITE_PROT);
  uint64_t neighbor=data+8192;memcpy(store+2,&neighbor,8);U(a.uc_mem_write(uc,text+1200,store,sizeof store));
  U(a.uc_emu_start(uc,text+1200,text+1200+sizeof store,1000000,100));
  memcpy(&got,(char *)backing+8192,8);CHECK(got==value);
  U(a.uc_mem_unmap(uc,data+4096,4096));
  CHECK(a.uc_emu_start(uc,text+1024,text+1024+sizeof tls,1000000,100)==UC_ERR_READ_UNMAPPED);
  U(a.uc_mem_map_ptr(uc,data+4096,4096,UC_PROT_READ|UC_PROT_WRITE,(char *)backing+4096));
  U(a.uc_emu_start(uc,text+1024,text+1024+sizeof tls,1000000,100));
  U(a.uc_reg_read(uc,UC_X86_REG_RAX,&got));CHECK(got==value);
  printf("NOAH033F_CPU_BRIDGE_OK %u/37\n",checks);
  if(checks==37 && dw033p_context_probe(&a)==0)result=dw033g_memory_probe(&a,uc,&p,backing,text,data);
 done:
  if(uc)a.uc_close(uc);
  free(backing);dlclose(dl);
  return result;
#undef U
#undef CHECK
}
/* Probe-only selection. Production continues to use the original VT-x adapter. */
#include "guest-memory-032.h"
#include "../src/proc/elf.h"
extern int load_elf(Elf64_Ehdr *,int,char **,char **,const char *);
static _Thread_local struct dw_uc_api *h_api;
static _Thread_local uc_engine *h_uc;
static bool dw033v_frozen_maps;
/* Opt-in normal-runtime thread bridge; single additional live task.
 * 035e3e: return to single-task mode only after full quiescence. */
static _Atomic bool dw035e_threads;
static pthread_mutex_t dw035e2_admission=PTHREAD_MUTEX_INITIALIZER;
static _Thread_local struct dw_uc_probe dw033y_trap;
static void dw033y_run(void);
extern int mac_wait_single_task(void);
/* Experimental two-task mapping coordinator. A single gate serializes CPU
 * execution and entire mapping syscalls, not blocking futex operations.
 * Only the new disposable fixture activates it. */
static bool dw033w_dynamic;
static bool dw033x_pthread;
static pthread_mutex_t dw033w_gate=PTHREAD_MUTEX_INITIALIZER;
/* FIFO admission: the mutex protects ticket counters, not CPU execution. */
static pthread_cond_t dw035e3i2_turn=PTHREAD_COND_INITIALIZER;
static uint64_t dw035e3i2_next,dw035e3i2_serving;
static _Thread_local uint64_t dw035e3i2_ticket;
static _Thread_local bool dw033w_held;
enum { DW035E1_MAX_ENGINES=4 };
static uc_engine *dw033w_engines[DW035E1_MAX_ENGINES];
static unsigned dw033w_count,dw033w_maps,dw033w_protects,dw033w_unmaps;
static _Atomic uint64_t dw033w_addr;
static void dw033w_lock(void){
 if(!dw033w_dynamic)return;
 if(dw033w_held||pthread_mutex_lock(&dw033w_gate))abort();
 dw035e3i2_ticket=dw035e3i2_next++;
 while(dw035e3i2_ticket!=dw035e3i2_serving)
  if(pthread_cond_wait(&dw035e3i2_turn,&dw033w_gate))abort();
 dw033w_held=true;
 if(pthread_mutex_unlock(&dw033w_gate))abort();
}
static void dw033w_unlock(void){
 if(!dw033w_dynamic)return;
 if(!dw033w_held||pthread_mutex_lock(&dw033w_gate))abort();
 if(dw035e3i2_ticket!=dw035e3i2_serving)abort();
 dw033w_held=false;++dw035e3i2_serving;
 if(pthread_cond_broadcast(&dw035e3i2_turn)||pthread_mutex_unlock(&dw033w_gate))abort();
}
static void dw033w_register(uc_engine *uc){if(!dw033w_held||!uc||dw033w_count>=(dw035e_threads?DW035E1_MAX_ENGINES:2))abort();for(unsigned i=0;i<dw033w_count;i++)if(dw033w_engines[i]==uc)abort();dw033w_engines[dw033w_count++]=uc;if(dw035e_threads)dw_host_trace("NOAH035E1_REGISTRY_ADD active=%u",dw033w_count);}
static void dw033w_remove(uc_engine *uc){if(!dw033w_held)abort();for(unsigned i=0;i<dw033w_count;i++)if(dw033w_engines[i]==uc){dw033w_engines[i]=dw033w_engines[--dw033w_count];dw033w_engines[dw033w_count]=NULL;if(dw035e_threads)dw_host_trace("NOAH035E1_REGISTRY_REMOVE active=%u",dw033w_count);return;}abort();}
static void h_require(uc_err e){if(e!=UC_ERR_OK){fprintf(stderr,"033h Unicorn adapter: %s\n",h_api->uc_strerror(e));abort();}}
static int h_reg(enum dw_guest_reg r){switch(r){
#define HREG(n) case DW_REG_##n: return UC_X86_REG_##n;
DW_GUEST_GPRS(HREG)
#undef HREG
 default:abort();}}
void dw_cpu_read_reg(enum dw_guest_reg r,uint64_t *v){if(h_uc){bool take=dw033w_dynamic&&!dw033w_held;if(take)dw033w_lock();h_require(h_api->uc_reg_read(h_uc,h_reg(r),v));if(take)dw033w_unlock();return;}
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
 h_intel_dw_cpu_read_reg(r,v);
#else
 abort();
#endif
}
void dw_cpu_write_reg(enum dw_guest_reg r,uint64_t v){if(h_uc){bool take=dw033w_dynamic&&!dw033w_held;if(take)dw033w_lock();h_require(h_api->uc_reg_write(h_uc,h_reg(r),&v));if(take)dw033w_unlock();return;}
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
 h_intel_dw_cpu_write_reg(r,v);
#else
 abort();
#endif
}
static int dw033m_field(enum dw_guest_field f){switch(f){case DW_FIELD_RIP:return UC_X86_REG_RIP;case DW_FIELD_FS_BASE:return UC_X86_REG_FS_BASE;case DW_FIELD_GS_BASE:return UC_X86_REG_GS_BASE;default:abort();}}
void dw_cpu_read_field(enum dw_guest_field f,uint64_t *v){if(h_uc){bool take=dw033w_dynamic&&!dw033w_held;if(take)dw033w_lock();h_require(h_api->uc_reg_read(h_uc,dw033m_field(f),v));if(take)dw033w_unlock();return;}
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
 h_intel_dw_cpu_read_field(f,v);
#else
 abort();
#endif
}
void dw_cpu_write_field(enum dw_guest_field f,uint64_t v){if(h_uc){bool take=dw033w_dynamic&&!dw033w_held;if(take)dw033w_lock();h_require(h_api->uc_reg_write(h_uc,dw033m_field(f),&v));if(take)dw033w_unlock();return;}
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
 h_intel_dw_cpu_write_field(f,v);
#else
 abort();
#endif
}
static unsigned h_prot(int p){return ((p&LINUX_PROT_READ)?UC_PROT_READ:0)|((p&LINUX_PROT_WRITE)?UC_PROT_WRITE:0)|((p&LINUX_PROT_EXEC)?UC_PROT_EXEC:0);}
static void dw033w_verify(uc_engine *uc,uint64_t a,size_t n,int perm,bool absent){
 if(!dw033w_held||!n||(a&4095)||(n&4095)||n>UINT64_MAX-a)abort();
 uc_mem_region *regions=NULL;uint32_t count=0;
 h_require(h_api->uc_mem_regions(uc,&regions,&count));
 for(uint64_t page=a;page<a+n;page+=4096){unsigned found=0;
  for(uint32_t i=0;i<count;i++)if(regions[i].begin<=page&&regions[i].end>=page+4095){++found;if(!absent&&regions[i].perms!=(uint32_t)perm)abort();}
  if(found!=(absent?0u:1u))abort();
 }
 h_require(h_api->uc_free(regions));
}
void dw_guest_map(uint64_t a,size_t n,int p,void *b){
 if(dw033w_dynamic){if(!dw033w_held||!dw033w_count||(!dw033x_pthread&&!dw035e_threads&&(dw033w_count!=2||dw033w_maps||n!=8192||p!=3)))abort();
  for(unsigned i=0;i<dw033w_count;i++){h_require(h_api->uc_mem_map_ptr(dw033w_engines[i],a,n,h_prot(p),b));dw033w_verify(dw033w_engines[i],a,n,h_prot(p),false);}
  ++dw033w_maps;if(dw035e_threads)dw_host_trace("NOAH035E_MAP engines=%u",dw033w_count);fprintf(stderr,"NOAH033W_MAP_BOTH addr=%" PRIx64 " len=%zu\n",a,n);return;}
 if(dw033v_frozen_maps)abort();if(h_uc){h_require(h_api->uc_mem_map_ptr(h_uc,a,n,h_prot(p),b));return;}
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
 h_intel_dw_guest_map(a,n,p,b);
#else
 abort();
#endif
}
void dw_guest_unmap(uint64_t a,size_t n){
 if(dw033w_dynamic){if(!dw033w_held||!dw033w_count||(!dw033x_pthread&&!dw035e_threads&&(n!=4096||!dw033w_addr||((a!=dw033w_addr+4096||dw033w_count!=2||dw033w_unmaps!=0)&&(a!=dw033w_addr||dw033w_count!=1||dw033w_unmaps!=1)))))abort();
  for(unsigned i=0;i<dw033w_count;i++){h_require(h_api->uc_mem_unmap(dw033w_engines[i],a,n));dw033w_verify(dw033w_engines[i],a,n,0,true);}
  ++dw033w_unmaps;if(dw035e_threads)dw_host_trace("NOAH035E_UNMAP engines=%u",dw033w_count);fprintf(stderr,"NOAH033W_UNMAP_OK engines=%u addr=%" PRIx64 "\n",dw033w_count,a);return;}
 if(dw033v_frozen_maps)abort();if(h_uc){h_require(h_api->uc_mem_unmap(h_uc,a,n));return;}
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
 h_intel_dw_guest_unmap(a,n);
#else
 abort();
#endif
}
bool dw_guest_protect(uint64_t a,size_t n,int p){
 if(dw033w_dynamic){if(!dw033w_held||!dw033w_count||(!dw033x_pthread&&!dw035e_threads&&(dw033w_count!=2||!dw033w_addr||a!=dw033w_addr||(n!=4096&&n!=8192)||(p!=1&&p!=3))))abort();
  /* A partial Unicorn update is fatal, never resume divergent engines. */
  for(unsigned i=0;i<dw033w_count;i++){h_require(h_api->uc_mem_protect(dw033w_engines[i],a,n,h_prot(p)));dw033w_verify(dw033w_engines[i],a,n,h_prot(p),false);}
  ++dw033w_protects;if(dw035e_threads)dw_host_trace("NOAH035E_PROTECT engines=%u",dw033w_count);fprintf(stderr,"NOAH033W_PROTECT_BOTH prot=%d len=%zu\n",p,n);return true;}
 if(dw033v_frozen_maps)abort();if(h_uc)return h_api->uc_mem_protect(h_uc,a,n,h_prot(p))==UC_ERR_OK;
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
 return h_intel_dw_guest_protect(a,n,p);
#else
 abort();
#endif
}
/* VMM reentry primitive: reconstruct a stopped single-task engine from Noah
 * region metadata. Stage the new engine before closing the old one; neither
 * CPU context nor Unicorn owns the host backing pages. The caller must be
 * outside uc_emu_start and all guest handlers. No fork or thread support yet. */
static uc_err dw033q_replay_mm(struct dw_uc_api *a,uc_engine *fresh,struct mm *mm,unsigned *count){
 struct list_head *it;
 pthread_rwlock_rdlock(&mm->alloc_lock);
 list_for_each(it,&mm->mm_regions){
   struct mm_region *r=list_entry(it,struct mm_region,list);
   if(!r->haddr || !r->size || (r->gaddr&4095) || (r->size&4095)){
     pthread_rwlock_unlock(&mm->alloc_lock);return UC_ERR_ARG;
   }
   uc_err e=a->uc_mem_map_ptr(fresh,r->gaddr,r->size,h_prot(r->prot),r->haddr);
   if(e!=UC_ERR_OK){pthread_rwlock_unlock(&mm->alloc_lock);return e;}
   ++*count;
 }
 pthread_rwlock_unlock(&mm->alloc_lock);return UC_ERR_OK;
}
static int dw033q_reentry(struct dw_uc_api *a,uc_engine **active,void *callback,void *opaque,
                          uint64_t begin,uint64_t end,FILE *trace,const char *label,unsigned step){
 uc_engine *old=*active,*fresh=NULL;uc_context *saved=NULL;uc_hook hook;uc_err e=UC_ERR_OK;
 unsigned maps=0,checks=0;int result=1;
 uint64_t regs[DW_REG_COUNT]={0},actual=0,fs=0,gs=0,xmm[2][2]={{0}},got[2]={0};
 uint32_t mxcsr=0,seen_mxcsr=0;unsigned char before[2]={0},after=0;
 const int xmm_regs[]={UC_X86_REG_XMM0,UC_X86_REG_XMM15};
#define Q(expr) do{e=(expr);if(e!=UC_ERR_OK){fprintf(trace,"033q %s step=%u line=%d: %s\n",label,step,__LINE__,a->uc_strerror(e));goto done;}}while(0)
#define QC(expr) do{if(!(expr)){fprintf(trace,"033q %s step=%u check line=%d: %s\n",label,step,__LINE__,#expr);goto done;}++checks;}while(0)
 if(!old || h_uc!=old || h_api!=a || !proc.mm || proc.nr_tasks!=1){fprintf(trace,"033q not a stopped single task\n");return 1;}
 for(unsigned i=0;i<DW_REG_COUNT;i++)Q(a->uc_reg_read(old,h_reg((enum dw_guest_reg)i),&regs[i]));
 Q(a->uc_reg_read(old,UC_X86_REG_FS_BASE,&fs));Q(a->uc_reg_read(old,UC_X86_REG_GS_BASE,&gs));
 for(unsigned i=0;i<2;i++)Q(a->uc_reg_read(old,xmm_regs[i],xmm[i]));
 Q(a->uc_reg_read(old,UC_X86_REG_MXCSR,&mxcsr));
 const uint64_t addrs[]={regs[DW_REG_RIP],regs[DW_REG_RSP]};
 for(unsigned i=0;i<2;i++)Q(a->uc_mem_read(old,addrs[i],&before[i],1));
 Q(a->uc_context_alloc(old,&saved));Q(a->uc_context_save(old,saved));
 Q(a->uc_open(UC_ARCH_X86,UC_MODE_64,&fresh));
 Q(dw033q_replay_mm(a,fresh,&vkern_mm,&maps));Q(dw033q_replay_mm(a,fresh,proc.mm,&maps));
 QC(maps>0);
 Q(a->uc_context_restore(fresh,saved));
 for(unsigned i=0;i<DW_REG_COUNT;i++){actual=0;Q(a->uc_reg_read(fresh,h_reg((enum dw_guest_reg)i),&actual));QC(actual==regs[i]);}
 Q(a->uc_reg_read(fresh,UC_X86_REG_FS_BASE,&actual));QC(actual==fs);
 Q(a->uc_reg_read(fresh,UC_X86_REG_GS_BASE,&actual));QC(actual==gs);
 for(unsigned i=0;i<2;i++){Q(a->uc_reg_read(fresh,xmm_regs[i],got));QC(!memcmp(got,xmm[i],sizeof got));}
 Q(a->uc_reg_read(fresh,UC_X86_REG_MXCSR,&seen_mxcsr));QC(seen_mxcsr==mxcsr);
 for(unsigned i=0;i<2;i++){
   Q(a->uc_mem_read(fresh,addrs[i],&after,1));
   const unsigned char *host=guest_to_host(addrs[i]);QC(host && after==before[i] && *host==after);
 }
 Q(a->uc_hook_add(fresh,&hook,UC_HOOK_CODE,callback,opaque,begin,end));
 Q(a->uc_context_free(saved));saved=NULL;
 /* Commit only after the replacement has been validated. */
 Q(a->uc_close(old));*active=fresh;h_uc=fresh;fresh=NULL;
 fprintf(trace,"NOAH033Q_REENTRY_OK %s step=%u checks=%u maps=%u\n",label,step,checks,maps);
 result=0;
 done: if(saved)a->uc_context_free(saved);if(fresh)a->uc_close(fresh);return result;
#undef Q
#undef QC
}
/* Portable process-fork boundary. CPU-only context lives on the private
 * host heap and is copied by Darwin fork. Noah owns all memory and FDs. */
#include "fork-cpu-033r.h"
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <mach/mach.h>
#include <time.h>
#include "linux/errno.h"
static bool dw033r_fork_active;
static void *dw033r_callback,*dw033r_opaque;
static uint64_t dw033r_begin,dw033r_end;
static unsigned dw033r_reentries;
void dw033r_fork_snapshot(struct vmm_snapshot *intel,void **cookie){
 *cookie=NULL;
 if(h_uc){
   if(!dw033r_fork_active || !dw033r_callback || proc.nr_tasks!=1)abort();
   uc_context *ctx=NULL;
   h_require(h_api->uc_context_alloc(h_uc,&ctx));
   h_require(h_api->uc_context_save(h_uc,ctx));
   *cookie=ctx;return;
 }
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
 vmm_snapshot(intel);
#else
 abort();
#endif
}
void dw033r_fork_destroy(void *cookie){
 if(cookie){h_require(h_api->uc_close(h_uc));h_uc=NULL;return;}
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
 vmm_destroy();
#else
 abort();
#endif
}
void dw033r_fork_reentry(struct vmm_snapshot *intel,void *cookie){
 if(cookie){
   uc_engine *fresh=NULL;uc_hook hook;unsigned maps=0;
   h_require(h_api->uc_open(UC_ARCH_X86,UC_MODE_64,&fresh));
   h_require(dw033q_replay_mm(h_api,fresh,&vkern_mm,&maps));
   h_require(dw033q_replay_mm(h_api,fresh,proc.mm,&maps));
   if(!maps)abort();
   h_require(h_api->uc_context_restore(fresh,(uc_context *)cookie));
   h_require(dw034d_hook(h_api,fresh,&hook,dw033r_callback,dw033r_opaque,dw033r_begin,dw033r_end));
   h_require(h_api->uc_context_free((uc_context *)cookie));
   h_uc=fresh;++dw033r_reentries;
   if(getenv("DARWIN_WSL_034B_INTERACTIVE"))dw_host_trace("NOAH033R_NATIVE_REENTRY pid=%d maps=%u",(int)getpid(),maps);else fprintf(stderr,"NOAH033R_NATIVE_REENTRY pid=%d maps=%u\n",(int)getpid(),maps);return;
 }
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
 vmm_reentry(intel);
#else
 abort();
#endif
}

/* The fixture is embedded, not a general-purpose ELF admission path. */
static unsigned char h_elf[] __attribute__((aligned(8))) = { 127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0,2,0,62,0,1,0,0,0,0,16,64,0,0,0,0,0,64,0,0,0,0,0,0,0,72,18,0,0,0,0,0,0,0,0,0,0,64,0,56,0,3,0,64,0,6,0,5,0,1,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,64,0,0,0,0,0,232,0,0,0,0,0,0,0,232,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,5,0,0,0,0,16,0,0,0,0,0,0,0,16,64,0,0,0,0,0,0,16,64,0,0,0,0,0,241,0,0,0,0,0,0,0,241,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,6,0,0,0,0,0,0,0,0,0,0,0,0,32,64,0,0,0,0,0,0,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,72,131,60,36,2,15,133,218,0,0,0,72,247,196,15,0,0,0,15,133,205,0,0,0,72,139,68,36,16,129,56,110,111,97,104,15,133,188,0,0,0,72,131,124,36,24,0,15,133,176,0,0,0,72,139,68,36,32,129,56,84,69,83,84,15,133,159,0,0,0,72,131,124,36,40,0,15,133,147,0,0,0,72,141,116,36,48,72,139,6,72,133,192,15,132,130,0,0,0,72,131,248,6,116,6,72,131,198,16,235,232,72,129,126,8,0,16,0,0,117,108,72,131,61,127,15,0,0,0,117,98,184,39,0,0,0,15,5,72,133,192,126,86,184,62,1,0,0,72,141,61,101,15,0,0,190,32,0,0,0,49,210,15,5,72,131,248,32,117,59,184,228,0,0,0,191,1,0,0,0,72,141,53,101,15,0,0,15,5,72,133,192,117,35,72,131,61,86,15,0,0,0,124,25,72,129,61,81,15,0,0,0,202,154,59,115,12,184,60,0,0,0,191,42,0,0,0,15,5,184,60,0,0,0,191,99,0,0,0,15,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,4,0,241,255,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,0,0,1,0,229,16,64,0,0,0,0,0,0,0,0,0,0,0,0,0,13,0,0,0,0,0,1,0,87,16,64,0,0,0,0,0,0,0,0,0,0,0,0,0,17,0,0,0,0,0,1,0,111,16,64,0,0,0,0,0,0,0,0,0,0,0,0,0,26,0,0,0,0,0,2,0,0,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,35,0,0,0,16,0,1,0,0,16,64,0,0,0,0,0,0,0,0,0,0,0,0,0,30,0,0,0,16,0,2,0,0,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,42,0,0,0,16,0,2,0,0,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,49,0,0,0,16,0,2,0,64,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,0,48,51,51,104,46,111,0,102,97,105,108,0,97,117,120,0,112,97,103,101,115,105,122,101,0,98,117,102,0,95,95,98,115,115,95,115,116,97,114,116,0,95,101,100,97,116,97,0,95,101,110,100,0,0,46,115,121,109,116,97,98,0,46,115,116,114,116,97,98,0,46,115,104,115,116,114,116,97,98,0,46,116,101,120,116,0,46,98,115,115,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,27,0,0,0,1,0,0,0,6,0,0,0,0,0,0,0,0,16,64,0,0,0,0,0,0,16,0,0,0,0,0,0,241,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,33,0,0,0,8,0,0,0,3,0,0,0,0,0,0,0,0,32,64,0,0,0,0,0,0,32,0,0,0,0,0,0,64,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,248,16,0,0,0,0,0,0,240,0,0,0,0,0,0,0,4,0,0,0,6,0,0,0,8,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,9,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,232,17,0,0,0,0,0,0,54,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,17,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,30,18,0,0,0,0,0,0,38,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
static int dw033h_elf_probe(const char *library){
 void *dl=dlopen(library,RTLD_NOW|RTLD_LOCAL); if(!dl){fprintf(stderr,"%s\n",dlerror());return 1;}
 struct dw_uc_api a={0};
#define HLOAD(n) do{a.n=(__typeof__(a.n))dlsym(dl,#n);if(!a.n){dlclose(dl);return 1;}}while(0);
 DW_UC_API(HLOAD)
#undef HLOAD
 uc_engine *uc=NULL;struct mm mm;bool initialized=false;int result=1;unsigned traps=0;uint64_t rip=0,rsp=0;
 struct dw_uc_probe p={&a,0,0,false};uc_hook hook;
#define H(expr) do{uc_err e=(expr);if(e!=UC_ERR_OK){fprintf(stderr,"033h line %d: %s\n",__LINE__,a.uc_strerror(e));goto cleanup;}}while(0)
#define V(expr) do{if(!(expr)){fprintf(stderr,"033h check line %d: %s\n",__LINE__,#expr);goto cleanup;}}while(0)
 H(a.uc_open(UC_ARCH_X86,UC_MODE_64,&uc));h_api=&a;h_uc=uc;
 init_mm(&mm);init_mm(&vkern_mm);proc.mm=&mm;proc.nr_tasks=1;
 proc.cred=(struct cred){.lock=PTHREAD_RWLOCK_INITIALIZER,.uid=getuid(),.euid=geteuid(),.suid=geteuid()};initialized=true;
 char *argv[]={"fixture", "noah",NULL};char *envp[]={"TEST=yes",NULL};
 V(load_elf((Elf64_Ehdr *)h_elf,2,argv,envp,NULL)==1);
 dw_cpu_read_reg(DW_REG_RIP,&rip);dw_cpu_read_reg(DW_REG_RSP,&rsp);
 V(rip==0x401000 && (rsp&15)==0 && guest_to_host(rip)!=NULL && guest_to_host(rsp)!=NULL);
 V(guest_to_host(0x402000)!=NULL && mm.start_brk==0x403000);
 printf("NOAH033H_ORIGINAL_ELF_LOADER_OK\n");
 H(a.uc_hook_add(uc,&hook,UC_HOOK_CODE,(void *)dw_uc_code,&p,0x401000,0x401fff));
 for(unsigned i=0;i<8;i++){
   p.hits=0;p.failed=false;p.trap=0;
   H(a.uc_emu_start(uc,rip,0x402000,1000000,10000));
   dw_cpu_read_reg(DW_REG_RIP,&rip);V(!p.failed && p.hits==1 && p.trap==rip);
   struct dw_abi_frame f;dw_cpu_capture_syscall(&f);
   if(f.number==LSYS_exit){V(f.arg[0]==42 && traps==3);printf("NOAH033H_GUEST_EXIT 42\n");result=0;break;}
   /* Only the three expected handlers may be invoked in this isolated probe. */
   const uint64_t expected[]={LSYS_getpid,LSYS_getrandom,LSYS_clock_gettime};
   V(traps<3 && f.number==expected[traps]);
   uint64_t flags;dw_cpu_read_reg(DW_REG_RFLAGS,&flags);dw_cpu_write_reg(DW_REG_RCX,rip+2);dw_cpu_write_reg(DW_REG_R11,flags);
   V(dw_noah_syscall_trap()==0);uint64_t next;dw_cpu_read_reg(DW_REG_RIP,&next);V(next==rip+2);rip=next;++traps;
   if(traps==1)V(dw033q_reentry(&a,&uc,(void *)dw_uc_code,&p,0x401000,0x401fff,stdout,"ELF",traps)==0);
 }
 if(!result)printf("NOAH033H_ELF_EXECUTION_OK 3/3\n");
cleanup:
 if(initialized){destroy_mm(&mm);pthread_rwlock_destroy(&mm.alloc_lock);pthread_rwlock_destroy(&vkern_mm.alloc_lock);pthread_rwlock_destroy(&proc.cred.lock);proc.mm=NULL;}
 h_uc=NULL;h_api=NULL;if(uc)a.uc_close(uc);dlclose(dl);return result;
#undef H
#undef V
}

static unsigned char r_elf[] __attribute__((aligned(8))) = {127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0,2,0,62,0,1,0,0,0,0,16,64,0,0,0,0,0,64,0,0,0,0,0,0,0,0,34,0,0,0,0,0,0,0,0,0,0,64,0,56,0,3,0,64,0,6,0,5,0,1,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,64,0,0,0,0,0,232,0,0,0,0,0,0,0,232,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,5,0,0,0,0,16,0,0,0,0,0,0,0,16,64,0,0,0,0,0,0,16,64,0,0,0,0,0,96,1,0,0,0,0,0,0,96,1,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,6,0,0,0,0,32,0,0,0,0,0,0,0,32,64,0,0,0,0,0,0,32,64,0,0,0,0,0,21,0,0,0,0,0,0,0,21,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,184,39,0,0,0,15,5,73,137,196,72,141,61,247,15,0,0,49,246,184,37,1,0,0,15,5,72,133,192,15,133,47,1,0,0,184,57,0,0,0,15,5,72,133,192,15,136,31,1,0,0,116,75,73,137,197,65,190,23,0,0,0,232,182,0,0,0,184,56,0,0,0,191,17,0,0,0,49,246,49,210,69,49,210,69,49,192,15,5,72,133,192,15,136,240,0,0,0,116,36,73,137,197,65,190,24,0,0,0,232,135,0,0,0,191,42,0,0,0,184,231,0,0,0,15,5,15,11,65,190,23,0,0,0,235,6,65,190,24,0,0,0,184,39,0,0,0,15,5,76,57,224,15,132,180,0,0,0,184,110,0,0,0,15,5,76,57,224,15,133,164,0,0,0,72,131,61,74,15,0,0,123,15,133,150,0,0,0,72,199,5,57,15,0,0,200,1,0,0,68,136,53,70,15,0,0,139,61,56,15,0,0,72,141,53,57,15,0,0,186,1,0,0,0,184,1,0,0,0,15,5,72,131,248,1,117,101,68,137,247,184,231,0,0,0,15,5,15,11,76,137,239,72,141,53,13,15,0,0,49,210,69,49,210,184,61,0,0,0,15,5,76,57,232,117,62,68,137,240,193,224,8,59,5,240,14,0,0,117,48,72,131,61,214,14,0,0,123,117,38,139,61,214,14,0,0,72,141,53,219,14,0,0,186,1,0,0,0,49,192,15,5,72,131,248,1,117,10,68,56,53,197,14,0,0,117,1,195,191,99,0,0,0,184,231,0,0,0,15,5,15,11,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,123,0,0,0,0,0,0,0,255,255,255,255,255,255,255,255,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,4,0,241,255,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,0,0,2,0,8,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,15,0,0,0,0,0,1,0,82,17,64,0,0,0,0,0,0,0,0,0,0,0,0,0,20,0,0,0,0,0,1,0,128,16,64,0,0,0,0,0,0,0,0,0,0,0,0,0,27,0,0,0,0,0,1,0,249,16,64,0,0,0,0,0,0,0,0,0,0,0,0,0,32,0,0,0,0,0,1,0,136,16,64,0,0,0,0,0,0,0,0,0,0,0,0,0,39,0,0,0,0,0,1,0,142,16,64,0,0,0,0,0,0,0,0,0,0,0,0,0,45,0,0,0,0,0,2,0,0,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,50,0,0,0,0,0,2,0,20,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,55,0,0,0,0,0,2,0,16,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,67,0,0,0,16,0,1,0,0,16,64,0,0,0,0,0,0,0,0,0,0,0,0,0,62,0,0,0,16,0,2,0,21,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,74,0,0,0,16,0,2,0,21,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,81,0,0,0,16,0,2,0,24,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,0,48,51,51,114,46,111,0,112,105,112,101,102,100,0,102,97,105,108,0,99,104,105,108,100,49,0,114,101,97,112,0,99,104,105,108,100,50,0,99,104,105,108,100,0,119,111,114,100,0,98,121,116,101,0,115,116,97,116,117,115,0,95,95,98,115,115,95,115,116,97,114,116,0,95,101,100,97,116,97,0,95,101,110,100,0,0,46,115,121,109,116,97,98,0,46,115,116,114,116,97,98,0,46,115,104,115,116,114,116,97,98,0,46,116,101,120,116,0,46,100,97,116,97,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,27,0,0,0,1,0,0,0,6,0,0,0,0,0,0,0,0,16,64,0,0,0,0,0,0,16,0,0,0,0,0,0,96,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,33,0,0,0,1,0,0,0,3,0,0,0,0,0,0,0,0,32,64,0,0,0,0,0,0,32,0,0,0,0,0,0,21,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,24,32,0,0,0,0,0,0,104,1,0,0,0,0,0,0,4,0,0,0,11,0,0,0,8,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,9,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,128,33,0,0,0,0,0,0,86,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,17,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,214,33,0,0,0,0,0,0,39,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
static int dw033r_process_probe(const char *library){
 void *dl=dlopen(library,RTLD_NOW|RTLD_LOCAL);if(!dl){fprintf(stderr,"%s\n",dlerror());return 1;}
 struct dw_uc_api a={0};
#define HLOAD(n) do{a.n=(__typeof__(a.n))dlsym(dl,#n);if(!a.n)return 1;}while(0);
 DW_UC_API(HLOAD)
#undef HLOAD
 uc_engine *uc=NULL;struct dw_uc_probe p={&a,0,0,false};uc_hook hook;
 uint64_t rip=0;pid_t original=getpid(),child=-1;unsigned forks=0,waits=0;
#define H(expr) do{uc_err e=(expr);if(e!=UC_ERR_OK){fprintf(stderr,"033r line %d: %s\n",__LINE__,a.uc_strerror(e));goto fail;}}while(0)
#define V(expr) do{if(!(expr)){fprintf(stderr,"033r check line %d: %s\n",__LINE__,#expr);goto fail;}}while(0)
 V(getsid(0)==original && getpgrp()==original);
 H(a.uc_open(UC_ARCH_X86,UC_MODE_64,&uc));h_api=&a;h_uc=uc;
 init_mm(&vkern_mm);init_shm_malloc();init_first_proc("fork-root");
 V(proc.mm && proc.pfutex);V(pthread_rwlock_init(&proc.sig_lock,NULL)==0);
 task.sas.ss_flags=LINUX_SS_DISABLE;memcpy(task.comm,"033r-fork",10);
 char *argv[]={"033r-fork",NULL};char *envp[]={"LC_ALL=C",NULL};
 V(load_elf((Elf64_Ehdr *)r_elf,1,argv,envp,NULL)==1);
 proc.mm->current_brk=proc.mm->start_brk;
 dw_cpu_read_reg(DW_REG_RIP,&rip);V(rip==0x401000);
 dw033r_fork_active=true;dw033r_callback=(void *)dw_uc_code;dw033r_opaque=&p;dw033r_begin=0x401000;dw033r_end=0x401fff;
 H(a.uc_hook_add(uc,&hook,UC_HOOK_CODE,dw033r_callback,&p,dw033r_begin,dw033r_end));
 for(unsigned i=0;i<64;i++){
   p.hits=0;p.failed=false;p.trap=0;
   H(a.uc_emu_start(uc,rip,0x402000,1000000,10000));
   dw_cpu_read_reg(DW_REG_RIP,&rip);V(!p.failed && p.hits==1 && p.trap==rip);
   struct dw_abi_frame f;dw_cpu_capture_syscall(&f);
   bool parent=getpid()==original;
   /* This fixture has two bounded native children, one at a time. */
   switch(f.number){
     case 39:case 110:break;
     case 293:V(parent && forks==0 && f.arg[1]==0);break;
     case 57:V(parent && forks==0 && child<0);break;
     case 56:V(parent && forks==1 && waits==1 && child<0 && f.arg[0]==17 && !f.arg[1] && !f.arg[2] && !f.arg[3] && !f.arg[4]);break;
     case 61:V(parent && child>0 && f.arg[0]==(uint64_t)child && f.arg[2]==0 && f.arg[3]==0);break;
     case 0:V(parent && child<0 && f.arg[2]==1 && dw_guest_fd_registered((int)f.arg[0]));break;
     case 1:V(!parent && f.arg[2]==1 && dw_guest_fd_registered((int)f.arg[0]));break;
     case 231:
       if(parent){V(f.arg[0]==42 && forks==2 && waits==2 && dw033r_reentries==2 && child<0);fprintf(stderr,"NOAH033R_PARENT_EXIT_DISPATCH 42\n");}
       else {V(f.arg[0]==(forks==1?23:24));fprintf(stderr,"NOAH033R_CHILD_EXIT_DISPATCH %" PRIu64 " pid=%d\n",f.arg[0],(int)getpid());}
       break;
     default:fprintf(stderr,"NOAH033R_UNEXPECTED_SYSCALL %" PRIu64 "\n",f.number);goto fail;
   }
   uint64_t flags,next,ret;dw_cpu_read_reg(DW_REG_RFLAGS,&flags);dw_cpu_write_reg(DW_REG_RCX,rip+2);dw_cpu_write_reg(DW_REG_R11,flags);
   /* exit_group intentionally does not return: original Noah handler. */
   V(dw_noah_syscall_trap()==0);uc=h_uc;V(uc!=NULL);
   dw_cpu_read_reg(DW_REG_RIP,&next);dw_cpu_read_reg(DW_REG_RAX,&ret);V(next==rip+2);
   if(f.number==57 || f.number==56){
     ++forks;V((int64_t)ret>=0);
     if(getpid()==original){V(ret>0);child=(pid_t)ret;fprintf(stderr,"NOAH033R_PARENT_FORK nr=%" PRIu64 " child=%d\n",f.number,(int)child);}
     else {V(ret==0 && task.tid==(uint64_t)getpid());fprintf(stderr,"NOAH033R_CHILD_FORK nr=%" PRIu64 " pid=%d\n",f.number,(int)getpid());}
   }
   if(f.number==61){V((int64_t)ret==child);++waits;child=-1;fprintf(stderr,"NOAH033R_WAIT_OK count=%u\n",waits);}
   rip=next;
 }
 fail:
 /* A failed child must not fall through to the launcher. Parent owns at most one child. */
 if(getpid()==original && child>0){int st;pid_t w=waitpid(child,&st,WNOHANG);if(w==0){(void)kill(child,SIGKILL);(void)waitpid(child,NULL,0);}}
 _exit(99);
#undef H
#undef V
}

static unsigned char i_elf[] __attribute__((aligned(8))) = { 127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0,2,0,62,0,1,0,0,0,0,16,64,0,0,0,0,0,64,0,0,0,0,0,0,0,96,20,0,0,0,0,0,0,0,0,0,0,64,0,56,0,3,0,64,0,6,0,5,0,1,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,64,0,0,0,0,0,232,0,0,0,0,0,0,0,232,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,5,0,0,0,0,16,0,0,0,0,0,0,0,16,64,0,0,0,0,0,0,16,64,0,0,0,0,0,9,3,0,0,0,0,0,0,9,3,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,6,0,0,0,0,0,0,0,0,0,0,0,0,32,64,0,0,0,0,0,0,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,72,131,60,36,2,15,133,242,2,0,0,72,247,196,15,0,0,0,15,133,229,2,0,0,72,139,68,36,16,129,56,110,111,97,104,15,133,212,2,0,0,72,131,124,36,24,0,15,133,200,2,0,0,72,139,68,36,32,129,56,84,69,83,84,15,133,183,2,0,0,72,131,124,36,40,0,15,133,171,2,0,0,72,141,116,36,48,72,139,6,72,133,192,15,132,154,2,0,0,72,131,248,6,116,6,72,131,198,16,235,232,72,129,126,8,0,16,0,0,15,133,128,2,0,0,72,131,61,123,15,0,0,0,15,133,114,2,0,0,184,39,0,0,0,15,5,72,133,192,15,142,98,2,0,0,184,62,1,0,0,72,141,61,89,15,0,0,190,32,0,0,0,49,210,15,5,72,131,248,32,15,133,67,2,0,0,184,228,0,0,0,191,1,0,0,0,72,141,53,85,15,0,0,15,5,72,133,192,15,133,39,2,0,0,72,131,61,66,15,0,0,0,15,140,25,2,0,0,72,129,61,57,15,0,0,0,202,154,59,15,131,8,2,0,0,184,12,0,0,0,49,255,15,5,72,133,192,15,142,246,1,0,0,73,137,196,77,141,172,36,0,32,0,0,184,12,0,0,0,76,137,239,15,5,76,57,232,15,133,216,1,0,0,73,131,188,36,0,16,0,0,0,15,133,201,1,0,0,73,199,132,36,0,16,0,0,123,0,0,0,184,62,1,0,0,73,141,188,36,0,16,0,0,190,32,0,0,0,49,210,15,5,72,131,248,32,15,133,157,1,0,0,184,12,0,0,0,76,137,231,15,5,76,57,224,15,133,138,1,0,0,184,62,1,0,0,73,141,188,36,0,16,0,0,190,32,0,0,0,49,210,15,5,72,131,248,242,15,133,106,1,0,0,184,9,0,0,0,49,255,190,0,32,0,0,186,3,0,0,0,65,186,34,0,0,0,73,199,192,255,255,255,255,69,49,201,15,5,72,133,192,15,142,62,1,0,0,72,169,255,15,0,0,15,133,50,1,0,0,73,137,198,73,131,62,0,15,133,37,1,0,0,73,131,190,0,16,0,0,0,15,133,23,1,0,0,73,199,6,200,1,0,0,73,199,134,0,16,0,0,21,3,0,0,184,62,1,0,0,73,141,190,240,15,0,0,190,32,0,0,0,49,210,15,5,72,131,248,32,15,133,230,0,0,0,184,10,0,0,0,73,141,190,0,16,0,0,190,0,16,0,0,186,1,0,0,0,15,5,72,133,192,15,133,197,0,0,0,184,62,1,0,0,73,141,190,240,15,0,0,190,32,0,0,0,49,210,15,5,72,131,248,16,15,133,166,0,0,0,184,62,1,0,0,73,141,190,0,16,0,0,190,32,0,0,0,49,210,15,5,72,131,248,242,15,133,135,0,0,0,184,10,0,0,0,73,141,190,0,16,0,0,190,0,16,0,0,186,3,0,0,0,15,5,72,133,192,117,106,73,199,134,0,16,0,0,219,3,0,0,73,129,190,0,16,0,0,219,3,0,0,117,82,184,62,1,0,0,73,141,190,0,16,0,0,190,32,0,0,0,49,210,15,5,72,131,248,32,117,55,184,11,0,0,0,76,137,247,190,0,32,0,0,15,5,72,133,192,117,35,184,62,1,0,0,76,137,247,190,32,0,0,0,49,210,15,5,72,131,248,242,117,12,184,60,0,0,0,191,42,0,0,0,15,5,184,60,0,0,0,191,99,0,0,0,15,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,4,0,241,255,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,0,0,1,0,253,18,64,0,0,0,0,0,0,0,0,0,0,0,0,0,13,0,0,0,0,0,1,0,87,16,64,0,0,0,0,0,0,0,0,0,0,0,0,0,17,0,0,0,0,0,1,0,111,16,64,0,0,0,0,0,0,0,0,0,0,0,0,0,26,0,0,0,0,0,2,0,0,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,35,0,0,0,16,0,1,0,0,16,64,0,0,0,0,0,0,0,0,0,0,0,0,0,30,0,0,0,16,0,2,0,0,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,42,0,0,0,16,0,2,0,0,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,49,0,0,0,16,0,2,0,64,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,0,48,51,51,105,46,111,0,102,97,105,108,0,97,117,120,0,112,97,103,101,115,105,122,101,0,98,117,102,0,95,95,98,115,115,95,115,116,97,114,116,0,95,101,100,97,116,97,0,95,101,110,100,0,0,46,115,121,109,116,97,98,0,46,115,116,114,116,97,98,0,46,115,104,115,116,114,116,97,98,0,46,116,101,120,116,0,46,98,115,115,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,27,0,0,0,1,0,0,0,6,0,0,0,0,0,0,0,0,16,64,0,0,0,0,0,0,16,0,0,0,0,0,0,9,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,33,0,0,0,8,0,0,0,3,0,0,0,0,0,0,0,0,32,64,0,0,0,0,0,0,32,0,0,0,0,0,0,64,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,16,19,0,0,0,0,0,0,240,0,0,0,0,0,0,0,4,0,0,0,6,0,0,0,8,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,9,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,20,0,0,0,0,0,0,54,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,17,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,54,20,0,0,0,0,0,0,38,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
static int dw033i_elf_probe(const char *library){
 void *dl=dlopen(library,RTLD_NOW|RTLD_LOCAL); if(!dl){fprintf(stderr,"%s\n",dlerror());return 1;}
 struct dw_uc_api a={0};
#define HLOAD(n) do{a.n=(__typeof__(a.n))dlsym(dl,#n);if(!a.n){dlclose(dl);return 1;}}while(0);
 DW_UC_API(HLOAD)
#undef HLOAD
 uc_engine *uc=NULL;struct mm mm;bool initialized=false;int result=1;unsigned traps=0;uint64_t rip=0,rsp=0;
 struct dw_uc_probe p={&a,0,0,false};uc_hook hook;
#define H(expr) do{uc_err e=(expr);if(e!=UC_ERR_OK){fprintf(stderr,"033i line %d: %s\n",__LINE__,a.uc_strerror(e));goto cleanup;}}while(0)
#define V(expr) do{if(!(expr)){fprintf(stderr,"033i check line %d: %s\n",__LINE__,#expr);goto cleanup;}}while(0)
 H(a.uc_open(UC_ARCH_X86,UC_MODE_64,&uc));h_api=&a;h_uc=uc;
 init_mm(&mm);init_mm(&vkern_mm);proc.mm=&mm;proc.nr_tasks=1;
 proc.cred=(struct cred){.lock=PTHREAD_RWLOCK_INITIALIZER,.uid=getuid(),.euid=geteuid(),.suid=geteuid()};initialized=true;
 char *argv[]={"fixture", "noah",NULL};char *envp[]={"TEST=yes",NULL};
 V(load_elf((Elf64_Ehdr *)i_elf,2,argv,envp,NULL)==1);
 dw_cpu_read_reg(DW_REG_RIP,&rip);dw_cpu_read_reg(DW_REG_RSP,&rsp);
 V(rip==0x401000 && (rsp&15)==0 && guest_to_host(rip)!=NULL && guest_to_host(rsp)!=NULL);
 V(guest_to_host(0x402000)!=NULL && mm.start_brk==0x403000);
 /* Match the original exec path (exec.c), which initializes the break
  * after load_elf succeeds. Do not alter the original brk handler. */
 V(mm.current_brk==0);
 mm.current_brk=mm.start_brk;
 fprintf(stderr,"NOAH033I1_BRK_INIT start=0x%" PRIx64 " current=0x%" PRIx64 "\n",(uint64_t)mm.start_brk,(uint64_t)mm.current_brk);
 printf("NOAH033I_ORIGINAL_ELF_LOADER_OK\n");
 H(a.uc_hook_add(uc,&hook,UC_HOOK_CODE,(void *)dw_uc_code,&p,0x401000,0x401fff));
 for(unsigned i=0;i<32;i++){
   p.hits=0;p.failed=false;p.trap=0;
   H(a.uc_emu_start(uc,rip,0x402000,1000000,10000));
   dw_cpu_read_reg(DW_REG_RIP,&rip);V(!p.failed && p.hits==1 && p.trap==rip);
   struct dw_abi_frame f;dw_cpu_capture_syscall(&f);
   if(f.number==LSYS_exit){fprintf(stderr,"NOAH033I1_EXIT status=%" PRIu64 " completed=%u/17 rip=0x%" PRIx64 "\n",f.arg[0],traps,rip);V(f.arg[0]==42 && traps==17);printf("NOAH033I_GUEST_EXIT 42\n");result=0;break;}
   /* Only the expected handlers may be invoked in this isolated probe. */
   const uint64_t expected[]={LSYS_getpid,LSYS_getrandom,LSYS_clock_gettime,LSYS_brk,LSYS_brk,LSYS_getrandom,LSYS_brk,LSYS_getrandom,LSYS_mmap,LSYS_getrandom,LSYS_mprotect,LSYS_getrandom,LSYS_getrandom,LSYS_mprotect,LSYS_getrandom,LSYS_munmap,LSYS_getrandom};
   fprintf(stderr,"NOAH033I1_ENTER step=%u nr=%" PRIu64 " rip=0x%" PRIx64 " args=%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 "\n",traps+1,f.number,rip,f.arg[0],f.arg[1],f.arg[2],f.arg[3],f.arg[4],f.arg[5]);
    V(traps<17 && f.number==expected[traps]);
   uint64_t flags;dw_cpu_read_reg(DW_REG_RFLAGS,&flags);dw_cpu_write_reg(DW_REG_RCX,rip+2);dw_cpu_write_reg(DW_REG_R11,flags);
   V(dw_noah_syscall_trap()==0);
    uint64_t ret;dw_cpu_read_reg(DW_REG_RAX,&ret);
    fprintf(stderr,"NOAH033I1_RETURN step=%u nr=%" PRIu64 " ret=%" PRId64 " hex=0x%" PRIx64 " brk=0x%" PRIx64 "\n",traps+1,f.number,(int64_t)ret,ret,(uint64_t)mm.current_brk);
    uint64_t next;dw_cpu_read_reg(DW_REG_RIP,&next);V(next==rip+2);rip=next;++traps;
 }
 if(!result)printf("NOAH033I_DYNAMIC_MEMORY_OK 17/17\n");
cleanup:
 if(initialized){destroy_mm(&mm);pthread_rwlock_destroy(&mm.alloc_lock);pthread_rwlock_destroy(&vkern_mm.alloc_lock);pthread_rwlock_destroy(&proc.cred.lock);proc.mm=NULL;}
 h_uc=NULL;h_api=NULL;if(uc)a.uc_close(uc);dlclose(dl);return result;
#undef H
#undef V
}


static unsigned char j_elf[] __attribute__((aligned(8))) = { 127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0,2,0,62,0,1,0,0,0,0,16,64,0,0,0,0,0,64,0,0,0,0,0,0,0,88,33,0,0,0,0,0,0,0,0,0,0,64,0,56,0,3,0,64,0,7,0,6,0,1,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,64,0,0,0,0,0,232,0,0,0,0,0,0,0,232,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,5,0,0,0,0,16,0,0,0,0,0,0,0,16,64,0,0,0,0,0,0,16,64,0,0,0,0,0,109,1,0,0,0,0,0,0,109,1,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,6,0,0,0,0,32,0,0,0,0,0,0,0,32,64,0,0,0,0,0,0,32,64,0,0,0,0,0,5,0,0,0,0,0,0,0,32,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,184,37,1,0,0,72,141,61,252,15,0,0,190,0,8,8,0,15,5,72,133,192,15,133,69,1,0,0,68,139,37,229,15,0,0,68,139,45,226,15,0,0,69,57,229,15,132,46,1,0,0,184,0,0,0,0,68,137,231,72,141,53,206,15,0,0,186,5,0,0,0,15,5,72,131,248,245,15,133,14,1,0,0,184,37,1,0,0,72,141,61,169,15,0,0,190,1,0,0,0,15,5,72,131,248,234,15,133,241,0,0,0,184,1,0,0,0,68,137,239,49,246,186,5,0,0,0,15,5,72,131,248,242,15,133,214,0,0,0,184,1,0,0,0,68,137,239,72,141,53,102,15,0,0,186,5,0,0,0,15,5,72,131,248,5,15,133,182,0,0,0,184,0,0,0,0,68,137,231,49,246,186,5,0,0,0,15,5,72,131,248,242,15,133,155,0,0,0,184,0,0,0,0,68,137,231,72,141,53,59,15,0,0,186,5,0,0,0,15,5,72,131,248,5,117,127,129,61,36,15,0,0,110,111,97,104,117,115,128,61,31,15,0,0,33,117,106,128,61,23,15,0,0,0,117,97,184,3,0,0,0,68,137,239,15,5,72,133,192,117,82,184,0,0,0,0,68,137,231,72,141,53,242,14,0,0,186,5,0,0,0,15,5,72,133,192,117,55,184,3,0,0,0,68,137,231,15,5,72,133,192,117,40,184,0,0,0,0,68,137,231,72,141,53,200,14,0,0,186,5,0,0,0,15,5,72,131,248,247,117,12,184,60,0,0,0,191,42,0,0,0,15,5,184,60,0,0,0,191,99,0,0,0,15,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,110,111,97,104,33,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,4,0,241,255,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,0,0,3,0,8,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,12,0,0,0,0,0,1,0,97,17,64,0,0,0,0,0,0,0,0,0,0,0,0,0,17,0,0,0,0,0,3,0,16,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,21,0,0,0,0,0,2,0,0,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,30,0,0,0,16,0,1,0,0,16,64,0,0,0,0,0,0,0,0,0,0,0,0,0,25,0,0,0,16,0,3,0,8,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,37,0,0,0,16,0,2,0,5,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,44,0,0,0,16,0,3,0,32,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,0,48,51,51,106,46,111,0,102,100,115,0,102,97,105,108,0,98,117,102,0,109,115,103,0,95,95,98,115,115,95,115,116,97,114,116,0,95,101,100,97,116,97,0,95,101,110,100,0,0,46,115,121,109,116,97,98,0,46,115,116,114,116,97,98,0,46,115,104,115,116,114,116,97,98,0,46,116,101,120,116,0,46,100,97,116,97,0,46,98,115,115,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,27,0,0,0,1,0,0,0,6,0,0,0,0,0,0,0,0,16,64,0,0,0,0,0,0,16,0,0,0,0,0,0,109,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,33,0,0,0,1,0,0,0,3,0,0,0,0,0,0,0,0,32,64,0,0,0,0,0,0,32,0,0,0,0,0,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,39,0,0,0,8,0,0,0,3,0,0,0,0,0,0,0,8,32,64,0,0,0,0,0,5,32,0,0,0,0,0,0,24,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,32,0,0,0,0,0,0,240,0,0,0,0,0,0,0,5,0,0,0,6,0,0,0,8,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,9,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,248,32,0,0,0,0,0,0,49,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,17,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,41,33,0,0,0,0,0,0,44,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
static int dw033j_elf_probe(const char *library){
 void *dl=dlopen(library,RTLD_NOW|RTLD_LOCAL); if(!dl){fprintf(stderr,"%s\n",dlerror());return 1;}
 struct dw_uc_api a={0};
#define HLOAD(n) do{a.n=(__typeof__(a.n))dlsym(dl,#n);if(!a.n){dlclose(dl);return 1;}}while(0);
 DW_UC_API(HLOAD)
#undef HLOAD
 uc_engine *uc=NULL;struct mm mm;bool initialized=false;int result=1;unsigned traps=0;uint64_t rip=0,rsp=0;
 struct dw_uc_probe p={&a,0,0,false};uc_hook hook;
#define H(expr) do{uc_err e=(expr);if(e!=UC_ERR_OK){fprintf(stderr,"033j line %d: %s\n",__LINE__,a.uc_strerror(e));goto cleanup;}}while(0)
#define V(expr) do{if(!(expr)){fprintf(stderr,"033j check line %d: %s\n",__LINE__,#expr);goto cleanup;}}while(0)
 H(a.uc_open(UC_ARCH_X86,UC_MODE_64,&uc));h_api=&a;h_uc=uc;
 init_mm(&mm);init_mm(&vkern_mm);proc.mm=&mm;proc.nr_tasks=1;
 proc.cred=(struct cred){.lock=PTHREAD_RWLOCK_INITIALIZER,.uid=getuid(),.euid=geteuid(),.suid=geteuid()};initialized=true;
 char *argv[]={"fixture", "noah",NULL};char *envp[]={"TEST=yes",NULL};
 V(load_elf((Elf64_Ehdr *)j_elf,2,argv,envp,NULL)==1);
 dw_cpu_read_reg(DW_REG_RIP,&rip);dw_cpu_read_reg(DW_REG_RSP,&rsp);
 V(rip==0x401000 && (rsp&15)==0 && guest_to_host(rip)!=NULL && guest_to_host(rsp)!=NULL);
 V(guest_to_host(0x402000)!=NULL && mm.start_brk==0x403000);
 /* Match the original exec path (exec.c), which initializes the break
  * after load_elf succeeds. Do not alter the original brk handler. */
 V(mm.current_brk==0);
 mm.current_brk=mm.start_brk;
 /* This process is disposable; the original init_fileinfo owns its table. */
 int rootfd=open("probe-root",O_RDONLY|O_DIRECTORY);V(rootfd>=0);
 init_fileinfo(rootfd);V(close(rootfd)==0);
 printf("NOAH033J_FDTABLE_INIT_OK\n");
 fprintf(stderr,"NOAH033J_BRK_INIT start=0x%" PRIx64 " current=0x%" PRIx64 "\n",(uint64_t)mm.start_brk,(uint64_t)mm.current_brk);
 printf("NOAH033J_ORIGINAL_ELF_LOADER_OK\n");
 H(a.uc_hook_add(uc,&hook,UC_HOOK_CODE,(void *)dw_uc_code,&p,0x401000,0x401fff));
 for(unsigned i=0;i<32;i++){
   p.hits=0;p.failed=false;p.trap=0;
   H(a.uc_emu_start(uc,rip,0x402000,1000000,10000));
   dw_cpu_read_reg(DW_REG_RIP,&rip);V(!p.failed && p.hits==1 && p.trap==rip);
   struct dw_abi_frame f;dw_cpu_capture_syscall(&f);
   if(f.number==LSYS_exit){fprintf(stderr,"NOAH033J_EXIT status=%" PRIu64 " completed=%u/11 rip=0x%" PRIx64 "\n",f.arg[0],traps,rip);V(f.arg[0]==42 && traps==11);printf("NOAH033J_GUEST_EXIT 42\n");result=0;break;}
   /* Only the expected handlers may be invoked in this isolated probe. */
   const uint64_t expected[]={LSYS_pipe2,LSYS_read,LSYS_pipe2,LSYS_write,LSYS_write,LSYS_read,LSYS_read,LSYS_close,LSYS_read,LSYS_close,LSYS_read};
   fprintf(stderr,"NOAH033J_ENTER step=%u nr=%" PRIu64 " rip=0x%" PRIx64 " args=%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 "\n",traps+1,f.number,rip,f.arg[0],f.arg[1],f.arg[2],f.arg[3],f.arg[4],f.arg[5]);
    V(traps<11 && f.number==expected[traps]);
   uint64_t flags;dw_cpu_read_reg(DW_REG_RFLAGS,&flags);dw_cpu_write_reg(DW_REG_RCX,rip+2);dw_cpu_write_reg(DW_REG_R11,flags);
   V(dw_noah_syscall_trap()==0);
    uint64_t ret;dw_cpu_read_reg(DW_REG_RAX,&ret);
    fprintf(stderr,"NOAH033J_RETURN step=%u nr=%" PRIu64 " ret=%" PRId64 " hex=0x%" PRIx64 " brk=0x%" PRIx64 "\n",traps+1,f.number,(int64_t)ret,ret,(uint64_t)mm.current_brk);
    uint64_t next;dw_cpu_read_reg(DW_REG_RIP,&next);V(next==rip+2);rip=next;++traps;
 }
 if(!result)printf("NOAH033J_PIPE_IO_OK 11/11\n");
cleanup:
 if(initialized){destroy_mm(&mm);pthread_rwlock_destroy(&mm.alloc_lock);pthread_rwlock_destroy(&vkern_mm.alloc_lock);pthread_rwlock_destroy(&proc.cred.lock);proc.mm=NULL;}
 h_uc=NULL;h_api=NULL;if(uc)a.uc_close(uc);dlclose(dl);return result;
#undef H
#undef V
}



static unsigned char k_elf[] __attribute__((aligned(8))) = { 127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0,2,0,62,0,1,0,0,0,0,16,64,0,0,0,0,0,64,0,0,0,0,0,0,0,224,33,0,0,0,0,0,0,0,0,0,0,64,0,56,0,3,0,64,0,7,0,6,0,1,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,64,0,0,0,0,0,232,0,0,0,0,0,0,0,232,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,5,0,0,0,0,16,0,0,0,0,0,0,0,16,64,0,0,0,0,0,0,16,64,0,0,0,0,0,200,2,0,0,0,0,0,0,200,2,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,6,0,0,0,0,32,0,0,0,0,0,0,0,32,64,0,0,0,0,0,0,32,64,0,0,0,0,0,44,0,0,0,0,0,0,0,208,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,184,1,1,0,0,191,156,255,255,255,72,141,53,239,15,0,0,186,0,0,0,0,65,186,128,1,0,0,15,5,72,131,248,254,15,133,148,2,0,0,184,1,1,0,0,191,156,255,255,255,72,141,53,212,15,0,0,186,0,0,0,0,65,186,128,1,0,0,15,5,72,133,192,15,136,109,2,0,0,65,137,196,184,0,0,0,0,68,137,231,72,141,53,207,15,0,0,186,9,0,0,0,15,5,72,131,248,9,15,133,74,2,0,0,129,61,180,15,0,0,110,111,97,104,15,133,58,2,0,0,129,61,168,15,0,0,33,45,102,115,15,133,42,2,0,0,128,61,159,15,0,0,10,15,133,29,2,0,0,184,0,0,0,0,68,137,231,72,141,53,130,15,0,0,186,1,0,0,0,15,5,72,131,248,0,15,133,253,1,0,0,184,5,0,0,0,68,137,231,72,141,53,114,15,0,0,186,0,0,0,0,15,5,72,131,248,0,15,133,221,1,0,0,72,131,61,137,15,0,0,9,15,133,207,1,0,0,184,8,0,0,0,68,137,231,190,5,0,0,0,49,210,15,5,72,131,248,5,15,133,180,1,0,0,184,0,0,0,0,68,137,231,72,141,53,25,15,0,0,186,4,0,0,0,15,5,72,131,248,4,15,133,148,1,0,0,129,61,254,14,0,0,45,102,115,10,15,133,132,1,0,0,184,3,0,0,0,68,137,231,15,5,72,131,248,0,15,133,112,1,0,0,184,1,1,0,0,191,156,255,255,255,72,141,53,187,14,0,0,186,194,0,0,0,65,186,128,1,0,0,15,5,72,133,192,15,136,73,1,0,0,65,137,197,184,1,1,0,0,191,156,255,255,255,72,141,53,145,14,0,0,186,194,0,0,0,65,186,128,1,0,0,15,5,72,131,248,239,15,133,30,1,0,0,184,1,0,0,0,68,137,239,72,141,53,119,14,0,0,186,8,0,0,0,15,5,72,131,248,8,15,133,254,0,0,0,184,5,0,0,0,68,137,239,72,141,53,115,14,0,0,186,0,0,0,0,15,5,72,131,248,0,15,133,222,0,0,0,72,131,61,138,14,0,0,8,15,133,208,0,0,0,184,8,0,0,0,68,137,239,49,246,49,210,15,5,72,131,248,0,15,133,184,0,0,0,184,0,0,0,0,68,137,239,72,141,53,29,14,0,0,186,8,0,0,0,15,5,72,131,248,8,15,133,152,0,0,0,72,184,110,111,97,104,51,54,52,10,72,57,5,251,13,0,0,15,133,129,0,0,0,184,3,0,0,0,68,137,239,15,5,72,131,248,0,117,113,184,1,1,0,0,191,156,255,255,255,72,141,53,188,13,0,0,186,0,0,0,0,65,186,128,1,0,0,15,5,72,133,192,120,78,65,137,197,184,0,0,0,0,68,137,239,72,141,53,176,13,0,0,186,8,0,0,0,15,5,72,131,248,8,117,47,72,184,110,111,97,104,51,54,52,10,72,57,5,146,13,0,0,117,28,184,3,0,0,0,68,137,239,15,5,72,131,248,0,117,12,184,60,0,0,0,191,42,0,0,0,15,5,184,60,0,0,0,191,99,0,0,0,15,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,109,105,115,115,105,110,103,45,48,51,51,107,0,105,110,112,117,116,45,48,51,51,107,0,111,117,116,112,117,116,45,48,51,51,107,0,110,111,97,104,51,54,52,10,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,4,0,241,255,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,0,0,2,0,0,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,16,0,0,0,0,0,1,0,188,18,64,0,0,0,0,0,0,0,0,0,0,0,0,0,21,0,0,0,0,0,2,0,13,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,27,0,0,0,0,0,3,0,48,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,31,0,0,0,0,0,3,0,64,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,34,0,0,0,0,0,2,0,24,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,41,0,0,0,0,0,2,0,36,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,50,0,0,0,16,0,1,0,0,16,64,0,0,0,0,0,0,0,0,0,0,0,0,0,45,0,0,0,16,0,3,0,48,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,57,0,0,0,16,0,2,0,44,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,16,0,3,0,208,32,64,0,0,0,0,0,0,0,0,0,0,0,0,0,0,48,51,51,107,46,111,0,109,105,115,115,105,110,103,0,102,97,105,108,0,105,110,112,117,116,0,98,117,102,0,115,116,0,111,117,116,112,117,116,0,109,115,103,0,95,95,98,115,115,95,115,116,97,114,116,0,95,101,100,97,116,97,0,95,101,110,100,0,0,46,115,121,109,116,97,98,0,46,115,116,114,116,97,98,0,46,115,104,115,116,114,116,97,98,0,46,116,101,120,116,0,46,100,97,116,97,0,46,98,115,115,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,27,0,0,0,1,0,0,0,6,0,0,0,0,0,0,0,0,16,64,0,0,0,0,0,0,16,0,0,0,0,0,0,200,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,33,0,0,0,1,0,0,0,3,0,0,0,0,0,0,0,0,32,64,0,0,0,0,0,0,32,0,0,0,0,0,0,44,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,39,0,0,0,8,0,0,0,3,0,0,0,0,0,0,0,48,32,64,0,0,0,0,0,44,32,0,0,0,0,0,0,160,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,48,32,0,0,0,0,0,0,56,1,0,0,0,0,0,0,5,0,0,0,9,0,0,0,8,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,9,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,104,33,0,0,0,0,0,0,69,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,17,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,173,33,0,0,0,0,0,0,44,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
/* Provision the disposable fixture using the on-disk WSL_023B5 v2 format.
 * Do not change any original VFS or DAC handler. Darwin stat supplies the
 * exact birth-time nanoseconds, not Python floating-point timestamps. */
static int dw033k1_record(int dbfd,const struct stat *st,uint32_t mode,bool create){
 char key[96];
 int len=snprintf(key,sizeof key,"%llu-%lld-%09ld",(unsigned long long)st->st_ino,
    (long long)st->st_birthtimespec.tv_sec,(long)st->st_birthtimespec.tv_nsec);
 if(len<=0 || (size_t)len>=sizeof key)return -1;
 uint32_t expected[4]={2,(uint32_t)geteuid(),(uint32_t)getegid(),mode},actual[4];
 int fd=openat(dbfd,key,(create?(O_WRONLY|O_CREAT|O_EXCL):O_RDONLY)|O_NOFOLLOW|O_CLOEXEC,0600);
 if(fd<0)return -1;
 int rc=-1;struct stat record;
 if(create){
   if(fchmod(fd,0600)==0 && write(fd,expected,sizeof expected)==(ssize_t)sizeof expected && fsync(fd)==0)rc=0;
 }else if(fstat(fd,&record)==0 && S_ISREG(record.st_mode) && record.st_size==sizeof actual &&
      read(fd,actual,sizeof actual)==(ssize_t)sizeof actual && !memcmp(actual,expected,sizeof actual))rc=0;
 int saved=errno;if(close(fd)<0 && rc==0)return -1;errno=saved;return rc;
}
static int dw033k1_provision(int rootfd){
 char dbpath[PATH_MAX];struct stat root,input,db,lock;
 if(!realpath("file-probe-owner-db",dbpath))return -1;
 int fd=open(dbpath,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)return -1;
 int rc=-1;
 if(fstat(fd,&db)<0 || db.st_uid!=geteuid() || (db.st_mode&07777)!=0700 ||
    fstatat(fd,".lock",&lock,AT_SYMLINK_NOFOLLOW)<0 || !S_ISREG(lock.st_mode) || (lock.st_mode&07777)!=0600 ||
    fstat(rootfd,&root)<0 || !S_ISDIR(root.st_mode) || (root.st_mode&07777)!=0700 || root.st_uid!=geteuid() ||
    fstatat(rootfd,"input-033k",&input,AT_SYMLINK_NOFOLLOW)<0 || !S_ISREG(input.st_mode) || (input.st_mode&07777)!=0600 || input.st_uid!=geteuid())goto out;
 if(dw033k1_record(fd,&root,0700,true)<0 || dw033k1_record(fd,&input,0600,true)<0 ||
    dw033k1_record(fd,&root,0700,false)<0 || dw033k1_record(fd,&input,0600,false)<0)goto out;
 if(setenv("DARWIN_WSL_OWNER_DB",dbpath,1)<0 || setenv("DARWIN_WSL_OWNERSHIP","1",1)<0)goto out;
 rc=0;
 out:close(fd);return rc;
}
static int dw033k1_output_record(void){
 const char *path=getenv("DARWIN_WSL_OWNER_DB");if(!path)return -1;
 int dbfd=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(dbfd<0)return -1;
 struct stat st;int rc=-1;
 if(lstat("output-033k",&st)==0 && S_ISREG(st.st_mode) && (st.st_mode&07777)==0600 && st.st_size==8)
    rc=dw033k1_record(dbfd,&st,0600,false);
 close(dbfd);return rc;
}

int dw033k_elf_probe(const char *library){
 void *dl=dlopen(library,RTLD_NOW|RTLD_LOCAL); if(!dl){fprintf(stderr,"%s\n",dlerror());return 1;}
 struct dw_uc_api a={0};
#define HLOAD(n) do{a.n=(__typeof__(a.n))dlsym(dl,#n);if(!a.n){dlclose(dl);return 1;}}while(0);
 DW_UC_API(HLOAD)
#undef HLOAD
 uc_engine *uc=NULL;struct mm mm;bool initialized=false;int result=1;unsigned traps=0;uint64_t rip=0,rsp=0;
 struct dw_uc_probe p={&a,0,0,false};uc_hook hook;
#define H(expr) do{uc_err e=(expr);if(e!=UC_ERR_OK){fprintf(stderr,"033k line %d: %s\n",__LINE__,a.uc_strerror(e));goto cleanup;}}while(0)
#define V(expr) do{if(!(expr)){fprintf(stderr,"033k check line %d: %s\n",__LINE__,#expr);goto cleanup;}}while(0)
 H(a.uc_open(UC_ARCH_X86,UC_MODE_64,&uc));h_api=&a;h_uc=uc;
 init_mm(&mm);init_mm(&vkern_mm);proc.mm=&mm;proc.nr_tasks=1;
 proc.cred=(struct cred){.lock=PTHREAD_RWLOCK_INITIALIZER,.uid=getuid(),.euid=geteuid(),.suid=geteuid()};initialized=true;
 char *argv[]={"fixture", "noah",NULL};char *envp[]={"TEST=yes",NULL};
 V(load_elf((Elf64_Ehdr *)k_elf,2,argv,envp,NULL)==1);
 dw_cpu_read_reg(DW_REG_RIP,&rip);dw_cpu_read_reg(DW_REG_RSP,&rsp);
 V(rip==0x401000 && (rsp&15)==0 && guest_to_host(rip)!=NULL && guest_to_host(rsp)!=NULL);
 V(guest_to_host(0x402000)!=NULL && mm.start_brk==0x403000);
 /* Match the original exec path (exec.c), which initializes the break
  * after load_elf succeeds. Do not alter the original brk handler. */
 V(mm.current_brk==0);
 mm.current_brk=mm.start_brk;
 /* This process is disposable; the original init_fileinfo owns its table. */
 int rootfd=open("file-probe-root",O_RDONLY|O_DIRECTORY|O_NOFOLLOW);V(rootfd>=0);
 V(dw033k1_provision(rootfd)==0);printf("NOAH033K1_OWNER_DB_READY records=2 ownership=1\n");
 V(fchdir(rootfd)==0);umask(077);
 init_fileinfo(rootfd);V(close(rootfd)==0);
 extern void wsl_cred_init(void);wsl_cred_init();
 printf("NOAH033K_FDTABLE_INIT_OK\n");
 fprintf(stderr,"NOAH033K_BRK_INIT start=0x%" PRIx64 " current=0x%" PRIx64 "\n",(uint64_t)mm.start_brk,(uint64_t)mm.current_brk);
 printf("NOAH033K_ORIGINAL_ELF_LOADER_OK\n");
 H(a.uc_hook_add(uc,&hook,UC_HOOK_CODE,(void *)dw_uc_code,&p,0x401000,0x401fff));
 for(unsigned i=0;i<32;i++){
   p.hits=0;p.failed=false;p.trap=0;
   H(a.uc_emu_start(uc,rip,0x402000,1000000,10000));
   dw_cpu_read_reg(DW_REG_RIP,&rip);V(!p.failed && p.hits==1 && p.trap==rip);
   struct dw_abi_frame f;dw_cpu_capture_syscall(&f);
   if(f.number==LSYS_exit){fprintf(stderr,"NOAH033K_EXIT status=%" PRIu64 " completed=%u/18 rip=0x%" PRIx64 "\n",f.arg[0],traps,rip);V(f.arg[0]==42 && traps==18);printf("NOAH033K_GUEST_EXIT 42\n");result=0;break;}
   /* Only the expected handlers may be invoked in this isolated probe. */
   const uint64_t expected[]={LSYS_openat,LSYS_openat,LSYS_read,LSYS_read,LSYS_fstat,LSYS_lseek,LSYS_read,LSYS_close,LSYS_openat,LSYS_openat,LSYS_write,LSYS_fstat,LSYS_lseek,LSYS_read,LSYS_close,LSYS_openat,LSYS_read,LSYS_close};
   fprintf(stderr,"NOAH033K_ENTER step=%u nr=%" PRIu64 " rip=0x%" PRIx64 " args=%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 "\n",traps+1,f.number,rip,f.arg[0],f.arg[1],f.arg[2],f.arg[3],f.arg[4],f.arg[5]);
    V(traps<18 && f.number==expected[traps]);
   uint64_t flags;dw_cpu_read_reg(DW_REG_RFLAGS,&flags);dw_cpu_write_reg(DW_REG_RCX,rip+2);dw_cpu_write_reg(DW_REG_R11,flags);
   V(dw_noah_syscall_trap()==0);
    uint64_t ret;dw_cpu_read_reg(DW_REG_RAX,&ret);
    fprintf(stderr,"NOAH033K_RETURN step=%u nr=%" PRIu64 " ret=%" PRId64 " hex=0x%" PRIx64 " brk=0x%" PRIx64 "\n",traps+1,f.number,(int64_t)ret,ret,(uint64_t)mm.current_brk);
    uint64_t next;dw_cpu_read_reg(DW_REG_RIP,&next);V(next==rip+2);rip=next;++traps;
 }
 if(!result){
   if(dw033k1_output_record()!=0){fprintf(stderr,"033k1 output owner record mismatch\n");result=1;goto cleanup;}
   printf("NOAH033K1_OUTPUT_OWNER_RECORD_OK\n");
   printf("NOAH033K_FILE_IO_OK 18/18\n");
 }
cleanup:
 if(initialized){destroy_mm(&mm);pthread_rwlock_destroy(&mm.alloc_lock);pthread_rwlock_destroy(&vkern_mm.alloc_lock);pthread_rwlock_destroy(&proc.cred.lock);proc.mm=NULL;}
 h_uc=NULL;h_api=NULL;if(uc)a.uc_close(uc);dlclose(dl);return result;
#undef H
#undef V
}




_Alignas(8) static unsigned char l_exec_elf[] = { 127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0,2,0,62,0,1,0,0,0,0,16,64,0,0,0,0,0,64,0,0,0,0,0,0,0,40,32,0,0,0,0,0,0,0,0,0,0,64,0,56,0,6,0,64,0,6,0,5,0,6,0,0,0,4,0,0,0,64,0,0,0,0,0,0,0,64,0,64,0,0,0,0,0,64,0,64,0,0,0,0,0,80,1,0,0,0,0,0,0,80,1,0,0,0,0,0,0,8,0,0,0,0,0,0,0,3,0,0,0,4,0,0,0,144,1,0,0,0,0,0,0,144,1,64,0,0,0,0,0,144,1,64,0,0,0,0,0,21,0,0,0,0,0,0,0,21,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,1,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,64,0,0,0,0,0,165,1,0,0,0,0,0,0,165,1,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,5,0,0,0,0,16,0,0,0,0,0,0,0,16,64,0,0,0,0,0,0,16,64,0,0,0,0,0,130,0,0,0,0,0,0,0,130,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,4,0,0,0,0,32,0,0,0,0,0,0,0,32,64,0,0,0,0,0,0,32,64,0,0,0,0,0,1,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,6,0,0,0,8,0,0,0,0,0,0,0,8,48,64,0,0,0,0,0,8,48,64,0,0,0,0,0,0,0,0,0,0,0,0,0,32,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,47,116,109,112,47,48,51,51,108,45,105,110,116,101,114,112,46,101,108,102,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,72,184,80,84,78,73,72,65,79,78,73,57,199,117,103,72,131,60,36,2,117,96,72,131,61,234,31,0,0,0,117,86,184,62,1,0,0,72,141,61,220,31,0,0,190,16,0,0,0,49,210,15,5,72,131,248,16,117,59,184,228,0,0,0,191,1,0,0,0,72,141,53,204,31,0,0,15,5,72,133,192,117,35,72,131,61,189,31,0,0,0,124,25,72,129,61,184,31,0,0,0,202,154,59,115,12,184,60,0,0,0,191,42,0,0,0,15,5,184,60,0,0,0,191,99,0,0,0,15,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,66,0,46,115,104,115,116,114,116,97,98,0,46,105,110,116,101,114,112,0,46,116,101,120,116,0,46,114,111,100,97,116,97,0,46,98,115,115,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,11,0,0,0,1,0,0,0,2,0,0,0,0,0,0,0,144,1,64,0,0,0,0,0,144,1,0,0,0,0,0,0,21,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,19,0,0,0,1,0,0,0,6,0,0,0,0,0,0,0,0,16,64,0,0,0,0,0,0,16,0,0,0,0,0,0,130,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,25,0,0,0,1,0,0,0,2,0,0,0,0,0,0,0,0,32,64,0,0,0,0,0,0,32,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,33,0,0,0,8,0,0,0,3,0,0,0,0,0,0,0,8,48,64,0,0,0,0,0,8,32,0,0,0,0,0,0,32,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,32,0,0,0,0,0,0,38,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
_Alignas(8) static unsigned char l_pie_elf[] = { 127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0,3,0,62,0,1,0,0,0,0,16,0,0,0,0,0,0,64,0,0,0,0,0,0,0,88,48,0,0,0,0,0,0,0,0,0,0,64,0,56,0,8,0,64,0,11,0,10,0,6,0,0,0,4,0,0,0,64,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,192,1,0,0,0,0,0,0,192,1,0,0,0,0,0,0,8,0,0,0,0,0,0,0,3,0,0,0,4,0,0,0,0,2,0,0,0,0,0,0,0,2,0,0,0,0,0,0,0,2,0,0,0,0,0,0,21,0,0,0,0,0,0,0,21,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,1,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,81,2,0,0,0,0,0,0,81,2,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,5,0,0,0,0,16,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,16,0,0,0,0,0,0,130,0,0,0,0,0,0,0,130,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,4,0,0,0,0,32,0,0,0,0,0,0,0,32,0,0,0,0,0,0,0,32,0,0,0,0,0,0,8,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,6,0,0,0,48,47,0,0,0,0,0,0,48,63,0,0,0,0,0,0,48,63,0,0,0,0,0,0,208,0,0,0,0,0,0,0,240,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,2,0,0,0,6,0,0,0,48,47,0,0,0,0,0,0,48,63,0,0,0,0,0,0,48,63,0,0,0,0,0,0,208,0,0,0,0,0,0,0,208,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,82,229,116,100,4,0,0,0,48,47,0,0,0,0,0,0,48,63,0,0,0,0,0,0,48,63,0,0,0,0,0,0,208,0,0,0,0,0,0,0,208,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,47,116,109,112,47,48,51,51,108,45,105,110,116,101,114,112,46,101,108,102,0,0,0,0,1,0,0,0,1,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,72,184,80,84,78,73,72,65,79,78,73,57,199,117,103,72,131,60,36,2,117,96,72,131,61,226,47,0,0,0,117,86,184,62,1,0,0,72,141,61,212,47,0,0,190,16,0,0,0,49,210,15,5,72,131,248,16,117,59,184,228,0,0,0,191,1,0,0,0,72,141,53,196,47,0,0,15,5,72,133,192,117,35,72,131,61,181,47,0,0,0,124,25,72,129,61,176,47,0,0,0,202,154,59,115,12,184,60,0,0,0,191,42,0,0,0,15,5,184,60,0,0,0,191,99,0,0,0,15,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,66,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,245,254,255,111,0,0,0,0,24,2,0,0,0,0,0,0,5,0,0,0,0,0,0,0,80,2,0,0,0,0,0,0,6,0,0,0,0,0,0,0,56,2,0,0,0,0,0,0,10,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,11,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,21,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,251,255,255,111,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,46,115,104,115,116,114,116,97,98,0,46,105,110,116,101,114,112,0,46,103,110,117,46,104,97,115,104,0,46,100,121,110,115,121,109,0,46,100,121,110,115,116,114,0,46,116,101,120,116,0,46,114,111,100,97,116,97,0,46,101,104,95,102,114,97,109,101,0,46,100,121,110,97,109,105,99,0,46,98,115,115,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,11,0,0,0,1,0,0,0,2,0,0,0,0,0,0,0,0,2,0,0,0,0,0,0,0,2,0,0,0,0,0,0,21,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,19,0,0,0,246,255,255,111,2,0,0,0,0,0,0,0,24,2,0,0,0,0,0,0,24,2,0,0,0,0,0,0,28,0,0,0,0,0,0,0,3,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,29,0,0,0,11,0,0,0,2,0,0,0,0,0,0,0,56,2,0,0,0,0,0,0,56,2,0,0,0,0,0,0,24,0,0,0,0,0,0,0,4,0,0,0,1,0,0,0,8,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,37,0,0,0,3,0,0,0,2,0,0,0,0,0,0,0,80,2,0,0,0,0,0,0,80,2,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,45,0,0,0,1,0,0,0,6,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,16,0,0,0,0,0,0,130,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,51,0,0,0,1,0,0,0,2,0,0,0,0,0,0,0,0,32,0,0,0,0,0,0,0,32,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,59,0,0,0,1,0,0,0,2,0,0,0,0,0,0,0,8,32,0,0,0,0,0,0,8,32,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,69,0,0,0,6,0,0,0,3,0,0,0,0,0,0,0,48,63,0,0,0,0,0,0,48,47,0,0,0,0,0,0,208,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,78,0,0,0,8,0,0,0,3,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,48,0,0,0,0,0,0,32,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,48,0,0,0,0,0,0,83,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
_Alignas(8) static unsigned char l_interp_elf[] = { 127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0,3,0,62,0,1,0,0,0,0,16,0,0,0,0,0,0,64,0,0,0,0,0,0,0,72,48,0,0,0,0,0,0,0,0,0,0,64,0,56,0,6,0,64,0,9,0,8,0,1,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,240,1,0,0,0,0,0,0,240,1,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,5,0,0,0,0,16,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,16,0,0,0,0,0,0,239,0,0,0,0,0,0,0,239,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,4,0,0,0,0,32,0,0,0,0,0,0,0,32,0,0,0,0,0,0,0,32,0,0,0,0,0,0,8,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,6,0,0,0,48,47,0,0,0,0,0,0,48,63,0,0,0,0,0,0,48,63,0,0,0,0,0,0,208,0,0,0,0,0,0,0,208,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,2,0,0,0,6,0,0,0,48,47,0,0,0,0,0,0,48,63,0,0,0,0,0,0,48,63,0,0,0,0,0,0,208,0,0,0,0,0,0,0,208,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,82,229,116,100,4,0,0,0,48,47,0,0,0,0,0,0,48,63,0,0,0,0,0,0,48,63,0,0,0,0,0,0,208,0,0,0,0,0,0,0,208,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,2,0,0,0,1,0,0,0,1,0,0,0,6,0,0,0,0,1,0,0,0,0,4,0,1,0,0,0,0,0,0,0,51,98,219,237,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,16,0,4,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,95,115,116,97,114,116,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,72,247,196,15,0,0,0,15,133,214,0,0,0,72,131,60,36,2,15,133,203,0,0,0,72,141,116,36,24,72,131,62,0,15,133,188,0,0,0,72,131,198,8,72,131,62,0,116,6,72,131,198,8,235,244,72,131,198,8,69,49,228,69,49,237,69,49,246,49,219,49,237,72,139,6,72,139,86,8,72,133,192,116,46,72,131,248,7,76,15,68,226,72,131,248,9,76,15,68,234,72,131,248,3,76,15,68,242,72,131,248,4,72,15,68,218,72,131,248,6,72,15,68,234,72,131,198,16,235,198,77,133,228,116,92,77,133,237,116,87,77,133,246,116,82,72,131,251,56,117,76,72,129,253,0,16,0,0,117,67,65,129,60,36,127,69,76,70,117,57,65,131,62,1,116,6,65,131,62,6,117,45,73,139,68,36,24,76,1,224,72,141,21,59,255,255,255,72,57,194,117,25,184,39,0,0,0,15,5,72,133,192,126,13,73,191,80,84,78,73,72,65,79,78,65,255,229,184,60,0,0,0,191,98,0,0,0,15,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,66,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,245,254,255,111,0,0,0,0,144,1,0,0,0,0,0,0,5,0,0,0,0,0,0,0,232,1,0,0,0,0,0,0,6,0,0,0,0,0,0,0,184,1,0,0,0,0,0,0,10,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,11,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,30,0,0,0,0,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,46,115,104,115,116,114,116,97,98,0,46,103,110,117,46,104,97,115,104,0,46,100,121,110,115,121,109,0,46,100,121,110,115,116,114,0,46,116,101,120,116,0,46,114,111,100,97,116,97,0,46,101,104,95,102,114,97,109,101,0,46,100,121,110,97,109,105,99,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,11,0,0,0,246,255,255,111,2,0,0,0,0,0,0,0,144,1,0,0,0,0,0,0,144,1,0,0,0,0,0,0,36,0,0,0,0,0,0,0,2,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,21,0,0,0,11,0,0,0,2,0,0,0,0,0,0,0,184,1,0,0,0,0,0,0,184,1,0,0,0,0,0,0,48,0,0,0,0,0,0,0,3,0,0,0,1,0,0,0,8,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,29,0,0,0,3,0,0,0,2,0,0,0,0,0,0,0,232,1,0,0,0,0,0,0,232,1,0,0,0,0,0,0,8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,37,0,0,0,1,0,0,0,6,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,16,0,0,0,0,0,0,239,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,43,0,0,0,1,0,0,0,2,0,0,0,0,0,0,0,0,32,0,0,0,0,0,0,0,32,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,51,0,0,0,1,0,0,0,2,0,0,0,0,0,0,0,8,32,0,0,0,0,0,0,8,32,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,61,0,0,0,6,0,0,0,3,0,0,0,0,0,0,0,48,63,0,0,0,0,0,0,48,47,0,0,0,0,0,0,208,0,0,0,0,0,0,0,3,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,1,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,48,0,0,0,0,0,0,70,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };

/* Exercise the original PT_INTERP branch, not a second ELF loader.
 * These fixed, relocation-free fixtures are deliberately not glibc. */
int dw033l_elf_probe(const char *library,bool pie){
 void *dl=dlopen(library,RTLD_NOW|RTLD_LOCAL); if(!dl){fprintf(stderr,"%s\n",dlerror());return 1;}
 struct dw_uc_api a={0};
#define HLOAD(n) do{a.n=(__typeof__(a.n))dlsym(dl,#n);if(!a.n){dlclose(dl);return 1;}}while(0);
 DW_UC_API(HLOAD)
#undef HLOAD
 uc_engine *uc=NULL;struct mm mm;bool initialized=false;int result=1;unsigned traps=0;uint64_t rip=0,rsp=0;
 struct dw_uc_probe p={&a,0,0,false};uc_hook hook;const char *kind=pie?"PIE":"EXEC";
 const uint64_t base=pie?0x405000:0x404000,entry=0x401000,interp_entry=base+0x1000,top=base+0x4000;
#define H(expr) do{uc_err e=(expr);if(e!=UC_ERR_OK){fprintf(stderr,"033l %s line %d: %s\n",kind,__LINE__,a.uc_strerror(e));goto cleanup;}}while(0)
#define V(expr) do{if(!(expr)){fprintf(stderr,"033l %s check line %d: %s\n",kind,__LINE__,#expr);goto cleanup;}}while(0)
 H(a.uc_open(UC_ARCH_X86,UC_MODE_64,&uc));h_api=&a;h_uc=uc;
 init_mm(&mm);init_mm(&vkern_mm);proc.mm=&mm;proc.nr_tasks=1;
 proc.cred=(struct cred){.lock=PTHREAD_RWLOCK_INITIALIZER,.uid=getuid(),.euid=geteuid(),.suid=geteuid()};initialized=true;
 char *argv[]={"fixture", "noah",NULL};char *envp[]={"TEST=yes",NULL};
 V(load_elf((Elf64_Ehdr *)(pie?l_pie_elf:l_exec_elf),2,argv,envp,(const char *)l_interp_elf)==1);
 dw_cpu_read_reg(DW_REG_RIP,&rip);dw_cpu_read_reg(DW_REG_RSP,&rsp);
 V(rip==interp_entry && (rsp&15)==0 && guest_to_host(rip)!=NULL && guest_to_host(rsp)!=NULL);
 V(guest_to_host(entry)!=NULL && mm.start_brk==top && mm.current_brk==0);
 mm.current_brk=mm.start_brk;
 unsigned char magic[4];V(dw_copy_from_user(magic,base,4)==0 && !memcmp(magic,"\177ELF",4));
 printf("NOAH033L_%s_PT_INTERP_OK\n",kind);
 H(a.uc_hook_add(uc,&hook,UC_HOOK_CODE,(void *)dw_uc_code,&p,0x400000,top-1));
 for(unsigned i=0;i<8;i++){
   p.hits=0;p.failed=false;p.trap=0;
   H(a.uc_emu_start(uc,rip,top,1000000,10000));
   dw_cpu_read_reg(DW_REG_RIP,&rip);V(!p.failed && p.hits==1 && p.trap==rip);
   struct dw_abi_frame f;dw_cpu_capture_syscall(&f);
   if(f.number==LSYS_exit){fprintf(stderr,"NOAH033L_%s_EXIT status=%" PRIu64 " completed=%u/3\n",kind,f.arg[0],traps);V(f.arg[0]==42 && traps==3 && rip>=entry && rip<entry+4096);result=0;break;}
   const uint64_t expected[]={LSYS_getpid,LSYS_getrandom,LSYS_clock_gettime};
   V(traps<3 && f.number==expected[traps]);
   if(traps==0){V(rip>=interp_entry && rip<interp_entry+4096);}else{V(rip>=entry && rip<entry+4096);}
   uint64_t flags;dw_cpu_read_reg(DW_REG_RFLAGS,&flags);dw_cpu_write_reg(DW_REG_RCX,rip+2);dw_cpu_write_reg(DW_REG_R11,flags);
   V(dw_noah_syscall_trap()==0);uint64_t next,ret;dw_cpu_read_reg(DW_REG_RIP,&next);dw_cpu_read_reg(DW_REG_RAX,&ret);V(next==rip+2);
   fprintf(stderr,"NOAH033L_%s_TRAP step=%u nr=%" PRIu64 " rip=0x%" PRIx64 " ret=%" PRId64 "\n",kind,traps+1,f.number,rip,(int64_t)ret);rip=next;++traps;
 }
 if(!result)printf("NOAH033L_%s_HANDOFF_OK 3/3\n",kind);
cleanup:
 if(initialized){destroy_mm(&mm);pthread_rwlock_destroy(&mm.alloc_lock);pthread_rwlock_destroy(&vkern_mm.alloc_lock);pthread_rwlock_destroy(&proc.cred.lock);proc.mm=NULL;}
 h_uc=NULL;h_api=NULL;if(uc)a.uc_close(uc);dlclose(dl);return result;
#undef H
#undef V
}

/* Real Xenial binaries, staged into a private, read-only guest test tree. */
static unsigned char *dw033m_image(const char *path){
 FILE *fp=fopen(path,"rb");if(!fp)return NULL;
 unsigned char *p=NULL;long n;
 if(fseek(fp,0,SEEK_END)==0 && (n=ftell(fp))>=64 && n<=16*1024*1024 && fseek(fp,0,SEEK_SET)==0){
   p=malloc((size_t)n);if(p && fread(p,1,(size_t)n,fp)!=(size_t)n){free(p);p=NULL;}
 }
 fclose(fp);return p;
}
static int dw033m_owner(int rootfd,int mode){
 static const char *dbs[]={"glibc-verify-db","glibc-true-db","glibc-false-db","glibc-echo-db","glibc-uname-db","glibc-bashversion-db","glibc-bashbuiltin-db","glibc-execdirect-db","glibc-forkexec-db","glibc-bashprocess-db","glibc-bashpipeline-db","glibc-pthread-db"};
 if(mode<0 || mode>=12)return -1;
 char path[PATH_MAX];if(!realpath(dbs[mode],path))return -1;
 int dbfd=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(dbfd<0)return -1;
 const char *names[]={".","bin","lib","lib64","lib/x86_64-linux-gnu","etc","bin/true","lib64/ld-linux-x86-64.so.2","lib/x86_64-linux-gnu/libc.so.6","bin/false","bin/echo","bin/uname","bin/bash","lib/x86_64-linux-gnu/libdl.so.2","lib/x86_64-linux-gnu/libtinfo.so.5","lib/x86_64-linux-gnu/libpthread.so.0"};
 int rc=-1;struct stat st;
 for(size_t i=0;i<sizeof names/sizeof names[0]-(mode==11?0:1);i++){
   if(fstatat(rootfd,names[i],&st,AT_SYMLINK_NOFOLLOW)<0 || st.st_uid!=geteuid() || (i<6?!S_ISDIR(st.st_mode):!S_ISREG(st.st_mode)))goto out;
   /* Noah's managed backing invariant: regular files are owner-RW on
    * Darwin, while the metadata record remains authoritative for Linux DAC. */
   uint32_t guest_mode=i<6?0700:0500;
   mode_t expected=i<6?0700:((guest_mode&0111)|0600);
   if((st.st_mode&07777)!=expected){
     fprintf(stderr,"NOAH033M1_BACKING_MISMATCH %s host=%04o expected=%04o guest=%04o\n",names[i],(unsigned)(st.st_mode&07777),(unsigned)expected,guest_mode);goto out;
   }
   if(dw033k1_record(dbfd,&st,guest_mode,true)!=0 || dw033k1_record(dbfd,&st,guest_mode,false)!=0)goto out;
   fprintf(stderr,"NOAH033M1_OWNER_MODE_OK %s host=%04o guest=%04o\n",names[i],(unsigned)(st.st_mode&07777),guest_mode);
 }
 if(setenv("DARWIN_WSL_OWNER_DB",path,1)<0 || setenv("DARWIN_WSL_OWNERSHIP","1",1)<0)goto out;
 rc=0;
 out:close(dbfd);return rc;
}
struct dw033m_hook { struct dw_uc_probe trap; uint64_t entry; bool entered; FILE *trace; };
static void dw033m_code(uc_engine *uc,uint64_t addr,uint32_t size,void *opaque){
 struct dw033m_hook *h=opaque;if(addr==h->entry && !h->entered){h->entered=true;fprintf(h->trace,"NOAH033M_PROGRAM_ENTRY rip=0x%" PRIx64 "\n",addr);}
 dw_uc_code(uc,addr,size,&h->trap);
}
/* Deliberately narrow read-only test policy, not a sandbox for untrusted ELF. */
/* Read a bounded guest pathname without dereferencing a guest pointer. */
static bool dw033o2_path(uint64_t addr,char *out,size_t cap){
 if(!addr || cap<2)return false;
 for(size_t i=0;i<cap;i++){
   if(addr>UINT64_MAX-i || dw_copy_from_user(out+i,addr+i,1)!=0)return false;
   if(out[i]==0)return true;
 }
 return false;
}
static bool dw033t1_tty_open_in_session(const struct dw_abi_frame *f,int mode,pid_t leader){
 if(mode<5 || (f->number!=2 && f->number!=257))return false;
 uint64_t flags=f->arg[f->number==2?1:2];
 /* Only the observed read/write nonblocking tty probe, optionally CLOEXEC/NOCTTY/LARGEFILE. */
 if((flags&~(uint64_t)(02000000|0100000|0400))!=04002)return false;
 if(f->number==257 && (int32_t)f->arg[0]!=-100)return false;
 char path[64];
 return dw033o2_path(f->arg[f->number==2?0:1],path,sizeof path) && !strcmp(path,"/dev/tty") && leader>0 && getsid(0)==leader && getpgrp()==leader;
}
static bool dw033o2_tty_open(const struct dw_abi_frame *f,int mode){
 return dw033t1_tty_open_in_session(f,mode,getpid());
}
/* Single-task expansion: dispatch to original Noah handlers, never synthesize success.
 * Not a sandbox; process creation, signal delivery and host mutation remain gated. */
static bool dw033o3_single_task(const struct dw_abi_frame *f){
 switch(f->number){
 /* time and accounting */
 case 35: case 36: case 96: case 98: case 100: case 201: case 229: case 230: return true;
 /* identity and resource queries */
 case 99: case 118: case 120: case 125: case 140: case 146: case 147: case 309: return true;
 /* file and directory queries */
 case 19: case 78: case 137: case 138: case 191: case 192: case 193: case 194: case 195: case 196: case 217: case 295: case 332: case 439: return true;
 /* single-task memory and signal queries */
 case 24: case 27: case 127: return true;
 /* PID-sensitive queries: only this guest process. */
 case 143: case 145: case 148: case 204: case 274: return f->arg[0]==0 || f->arg[0]==(uint64_t)getpid();
 case 72: { /* fcntl: query, CLOEXEC, duplicate into unused host fd */
   if(f->arg[0]>INT_MAX)return false;
   switch(f->arg[1]){
   case 1: case 3: return true;
   case 2: return f->arg[2]<=1;
   case 0: case 1030: return f->arg[2]<=1024 && dw_guest_fd_registered((int)f->arg[0]);
   default:return false;
   }
 }
 case 16: return f->arg[0]<=2 && (f->arg[1]==0x541b || f->arg[1]==0x5401 || f->arg[1]==0x540f || f->arg[1]==0x5413);
 case 157: return f->arg[0]==3 || f->arg[0]==16 || f->arg[0]==39; /* queries */
 case 135: return (uint32_t)f->arg[0]==UINT32_MAX; /* personality query */
 default:return false;
 }
}
/* Local socket family, with a rooted, disposable NSS endpoint. */
static bool dw033p_unix_socket(const struct dw_abi_frame *f){
 uint64_t type=f->arg[1];
 return f->arg[0]==1 && f->arg[2]==0 && (type&~(uint64_t)(0x80000|0x800))>=1 && (type&~(uint64_t)(0x80000|0x800))<=2;
}
static bool dw033p_nss_connect(const struct dw_abi_frame *f){
 unsigned char raw[110]={0};uint16_t family=0;
 if(f->arg[0]>INT_MAX || !dw_guest_fd_registered((int)f->arg[0]) || f->arg[2]<3 || f->arg[2]>sizeof raw)return false;
 if(dw_copy_from_user(raw,f->arg[1],(size_t)f->arg[2]))return false;
 memcpy(&family,raw,2);if(family!=1 || !memchr(raw+2,0,(size_t)f->arg[2]-2))return false;
 return !strcmp((char *)raw+2,"/var/run/nscd/socket") || !strcmp((char *)raw+2,"/run/nscd/socket");
}
static bool dw033p_local_ipc(const struct dw_abi_frame *f){
 switch(f->number){
 case 41: case 53: return dw033p_unix_socket(f);
 case 42: return dw033p_nss_connect(f);
 case 51: case 52: case 55: return f->arg[0]<=INT_MAX && dw_guest_fd_registered((int)f->arg[0]);
 default:return false;
 }
}
static bool dw033m_allowed(const struct dw_abi_frame *f,int mode){
 if(mode>=5 && (dw033o3_single_task(f) || dw033p_local_ipc(f)))return true;
 switch(f->number){
 case 2: case 257: {uint64_t flags=f->arg[f->number==2?1:2];return !(flags&~(uint64_t)(02000000|0200000|0100000|04000|0400000|0400)) || dw033o2_tty_open(f,mode);} /* O_RDONLY plus harmless Linux flags */
 case 1: case 20: return f->arg[0]==1 || f->arg[0]==2;
 case 9: return (f->arg[3]&3)==2 && f->arg[1]<=128ULL*1024*1024; /* private mmap only */
 case 16: return f->arg[0]<=2 && (f->arg[1]==0x5401 || (mode>=5 && (f->arg[1]==0x540f || f->arg[1]==0x5413))); /* terminal queries */
 case 13: case 14: case 111: case 115: case 131: return mode>=5;
 case 121: case 124: return mode>=5 && f->arg[0]==0;
 case 72: return mode>=5 && f->arg[0]<=INT_MAX && dw_guest_fd_registered((int)f->arg[0]) && (f->arg[1]==1 || f->arg[1]==3);
 case 62: return mode>=5 && f->arg[0]==(uint64_t)getpid() && f->arg[1]==0; /* existence probe only */
 case 302: return f->arg[0]==0 && f->arg[2]==0; /* read-only prlimit */
 case 0: case 3: case 4: case 5: case 6: case 8: case 10: case 11: case 12:
 case 17: case 21: case 28: case 39: case 63: case 79: case 89: case 97:
 case 102: case 104: case 107: case 108: case 110: case 158: case 186:
 case 218: case 228: case 262: case 267: case 269: case 273: case 318:
   return true;
 default:return false;
 }
}
extern int dw033m3_load_elf_at(Elf64_Ehdr *,int,char **,char **,const char *,uint64_t);
int dw033m_glibc_probe(const char *library,int mode){
 if(mode<0 || mode>=7)return 1;
 const bool verify=mode==0;
 FILE *trace=stderr;int tracefd=-1;unsigned closed_stdio=0;bool sig_initialized=false;
 static const char *kinds[]={"VERIFY","TRUE","FALSE","ECHO","UNAME","BASHVERSION","BASHBUILTIN"};
 static const char *paths[]={"bin/true","bin/true","bin/false","bin/echo","bin/uname","bin/bash","bin/bash"};
 void *dl=dlopen(library,RTLD_NOW|RTLD_LOCAL);if(!dl){fprintf(trace,"%s\n",dlerror());return 1;}
 struct dw_uc_api a={0};
#define HLOAD(n) do{a.n=(__typeof__(a.n))dlsym(dl,#n);if(!a.n){dlclose(dl);return 1;}}while(0);
 DW_UC_API(HLOAD)
#undef HLOAD
 uc_engine *uc=NULL;struct mm mm;bool initialized=false;int result=1;unsigned traps=0,reentries=0;uint64_t rip=0,rsp=0;
 int rootfd=-1;unsigned char *ld=NULL,*exe=NULL;
 struct dw033m_hook h={.trap={&a,0,0,false},.trace=stderr};uc_hook hook;const char *kind=kinds[mode];
#define H(expr) do{uc_err e=(expr);if(e!=UC_ERR_OK){uint64_t pc=0;if(uc)a.uc_reg_read(uc,UC_X86_REG_RIP,&pc);fprintf(trace,"033m %s line %d rip=0x%" PRIx64 ": %s\n",kind,__LINE__,pc,a.uc_strerror(e));goto cleanup;}}while(0)
#define V(expr) do{if(!(expr)){fprintf(trace,"033m %s check line %d: %s\n",kind,__LINE__,#expr);goto cleanup;}}while(0)
 H(a.uc_open(UC_ARCH_X86,UC_MODE_64,&uc));h_api=&a;h_uc=uc;
 init_mm(&mm);init_mm(&vkern_mm);proc.mm=&mm;proc.nr_tasks=1;task.tid=getpid();
 proc.cred=(struct cred){.lock=PTHREAD_RWLOCK_INITIALIZER,.uid=getuid(),.euid=geteuid(),.suid=geteuid()};initialized=true;
 rootfd=open("glibc-root",O_RDONLY|O_DIRECTORY|O_NOFOLLOW);V(rootfd>=0);
 V(dw033m_owner(rootfd,mode)==0);V(fchdir(rootfd)==0);umask(077);
 ld=dw033m_image("lib64/ld-linux-x86-64.so.2");exe=dw033m_image(paths[mode]);V(ld && exe);
 init_fileinfo(rootfd);V(close(rootfd)==0);rootfd=-1;
 /* Reserve a host-only diagnostic channel AFTER the guest fd import.
  * The guest's close(1)/close(2) must remain genuine Noah operations. */
 tracefd=fcntl(STDERR_FILENO,F_DUPFD_CLOEXEC,3);V(tracefd>=3);
 V(!dw_guest_fd_registered(tracefd));
 FILE *private_trace=fdopen(tracefd,"w");V(private_trace!=NULL);
 trace=private_trace;h.trace=trace;setvbuf(trace,NULL,_IONBF,0);
 fprintf(trace,"NOAH033N1_PRIVATE_TRACE_OK fd=%d guest_registered=0\n",tracefd);
 extern void wsl_cred_init(void);wsl_cred_init();
 if(mode>=5){
   V(getsid(0)==getpid() && getpgrp()==getpid());
   V(!isatty(STDIN_FILENO) && !isatty(STDOUT_FILENO) && !isatty(STDERR_FILENO));
   fprintf(trace,"NOAH033O2_DETACHED_SESSION_OK\n");
   V(pthread_rwlock_init(&proc.sig_lock,NULL)==0);sig_initialized=true;
   init_signal();task.sas.ss_flags=LINUX_SS_DISABLE;
   fprintf(trace,"NOAH033O_SIGNAL_BOOTSTRAP_OK\n");
   fprintf(trace,"NOAH033O3_SINGLE_TASK_POLICY_OK\n");
   V(setenv("DARWIN_WSL_033P_ROOTED_NSS","1",1)==0);
 }
 char *vargv[]={"/lib64/ld-linux-x86-64.so.2","--verify","/bin/true",NULL};
 char *targv[]={"/bin/true",NULL,NULL,NULL,NULL,NULL,NULL};int targn=1;
 if(mode==2)targv[0]="/bin/false";
 if(mode==3){targv[0]="/bin/echo";targv[1]="WSL033N";targv[2]="Noah-Unicorn";targn=3;}
 if(mode==4){targv[0]="/bin/uname";targv[1]="-sm";targn=2;}
 if(mode==5){targv[0]="/bin/bash";targv[1]="--version";targn=2;}
 if(mode==6){targv[0]="/bin/bash";targv[1]="--noprofile";targv[2]="--norc";targv[3]="-c";targv[4]="x=$((6*7)); printf 'WSL033O=%s\\n' \"$x\"; exit 7";targn=5;}
 char *envp[]={"LC_ALL=C","LD_LIBRARY_PATH=/lib/x86_64-linux-gnu",mode>=5?"HOME=/":NULL,"PATH=/bin","PWD=/",NULL};
 Elf64_Ehdr *eh=(Elf64_Ehdr *)(verify?ld:exe);
 const uint64_t bias=verify?0x20000000ULL:0x400000ULL;
 V(!verify || eh->e_type==ET_DYN);
 V(dw033m3_load_elf_at(eh,verify?3:targn,verify?vargv:targv,envp,verify?NULL:(const char *)ld,bias)==1);
 mm.current_brk=mm.start_brk;
 h.entry=eh->e_entry+(eh->e_type==ET_DYN?bias:0);
 const uint64_t loader_top=mm.start_brk;
 if(verify){V(loader_top>bias && loader_top<0xc0000000ULL);fprintf(trace,"NOAH033M3_LD_BIAS base=0x%" PRIx64 " top=0x%" PRIx64 "\n",bias,loader_top);}
 dw_cpu_read_reg(DW_REG_RIP,&rip);dw_cpu_read_reg(DW_REG_RSP,&rsp);
 V(guest_to_host(rip)!=NULL && guest_to_host(rsp)!=NULL && (rsp&15)==0);
 V(verify?rip==h.entry:rip!=h.entry);
 fprintf(trace,"NOAH033M_%s_LOADER_OK rip=0x%" PRIx64 " entry=0x%" PRIx64 "\n",kind,rip,h.entry);
 H(a.uc_hook_add(uc,&hook,UC_HOOK_CODE,(void *)dw033m_code,&h,1,0));
 for(unsigned i=0;i<512;i++){
   h.trap.hits=0;h.trap.failed=false;h.trap.trap=0;
   H(a.uc_emu_start(uc,rip,UINT64_MAX,5000000,5000000));
   dw_cpu_read_reg(DW_REG_RIP,&rip);V(!h.trap.failed && h.trap.hits==1 && h.trap.trap==rip);
   struct dw_abi_frame f;dw_cpu_capture_syscall(&f);
   if(f.number==60 || f.number==231){fprintf(trace,"NOAH033M_%s_EXIT status=%" PRIu64 " traps=%u entry=%d\n",kind,f.arg[0],traps,h.entered);V(f.arg[0]==(uint64_t)(mode==2?1:mode==6?7:0) && h.entered && traps>0);
     V(fcntl(tracefd,F_GETFD)>=0 && !dw_guest_fd_registered(tracefd));
     if(mode==3)V((closed_stdio&6)==6);
     if(mode==6){V(reentries==3);fprintf(trace,"NOAH033Q_BASH_REENTRY_OK 3/3\n");}
     fprintf(trace,"NOAH033N1_TRACE_SURVIVED closed_mask=0x%x\n",closed_stdio);
     result=0;break;}
   fprintf(trace,"NOAH033M_%s_ENTER step=%u nr=%" PRIu64 " rip=0x%" PRIx64 " args=%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 "\n",kind,traps+1,f.number,rip,f.arg[0],f.arg[1],f.arg[2],f.arg[3],f.arg[4],f.arg[5]);
   if(mode>=5 && (f.number==2 || f.number==257)){
     char path[1024];uint64_t fl=f.arg[f.number==2?1:2];
     if(dw033o2_path(f.arg[f.number==2?0:1],path,sizeof path)){
       for(size_t j=0;path[j];j++)if((unsigned char)path[j]<32 || (unsigned char)path[j]>=127)path[j]='?';
       fprintf(trace,"NOAH033O2_OPEN_PATH flags=0x%" PRIx64 " path=%s\n",fl,path);
     }else fprintf(trace,"NOAH033O2_OPEN_PATH unreadable_or_long flags=0x%" PRIx64 "\n",fl);
     if(dw033o2_tty_open(&f,mode))fprintf(trace,"NOAH033O2_TTY_OPEN_ADMITTED\n");
   }
   if(mode>=5 && f.number==42 && dw033p_nss_connect(&f))fprintf(trace,"NOAH033P_NSS_CONNECT_ROOTED\n");
   if(!dw033m_allowed(&f,mode)){fprintf(trace,"NOAH033M_UNADMITTED_SYSCALL %" PRIu64 "\n",f.number);goto cleanup;}
   if(verify && f.number==9 && (f.arg[3]&0x10)){
     uint64_t lo=f.arg[0],len=f.arg[1];V(len<=UINT64_MAX-4095);len=(len+4095)&~4095ULL;
     V(lo<=UINT64_MAX-len);
     if(lo<loader_top && lo+len>bias){fprintf(trace,"NOAH033M3_FIXED_COLLISION addr=0x%" PRIx64 " len=0x%" PRIx64 "\n",lo,len);goto cleanup;}
     fprintf(trace,"NOAH033M3_FIXED_DISJOINT addr=0x%" PRIx64 " len=0x%" PRIx64 "\n",lo,len);
   }
   uint64_t flags;dw_cpu_read_reg(DW_REG_RFLAGS,&flags);dw_cpu_write_reg(DW_REG_RCX,rip+2);dw_cpu_write_reg(DW_REG_R11,flags);
   V(dw_noah_syscall_trap()==0);uint64_t next,ret;dw_cpu_read_reg(DW_REG_RIP,&next);dw_cpu_read_reg(DW_REG_RAX,&ret);V(next==rip+2);
   fprintf(trace,"NOAH033M_%s_RETURN step=%u nr=%" PRIu64 " ret=%" PRId64 "\n",kind,traps+1,f.number,(int64_t)ret);
   if(f.number==3 && f.arg[0]<=2 && (int64_t)ret==0){
     V(!dw_guest_fd_registered((int)f.arg[0]));
     V(fcntl(tracefd,F_GETFD)>=0 && !dw_guest_fd_registered(tracefd));
     closed_stdio|=1U<<(unsigned)f.arg[0];
     fprintf(trace,"NOAH033N1_GUEST_STDIO_CLOSED fd=%" PRIu64 "\n",f.arg[0]);
   }
   if(f.number==5 && (int64_t)ret==0){
     struct l_newstat guest_stat;
     V(dw_copy_from_user(&guest_stat,f.arg[1],sizeof guest_stat)==0);
     fprintf(trace,"NOAH033M1_FSTAT_OK fd=%" PRIu64 " mode=%#o size=%" PRId64 "\n",f.arg[0],(unsigned)guest_stat.st_mode,(int64_t)guest_stat.st_size);
     if(f.arg[0]>=3 && (guest_stat.st_mode&0170000)==0100000)V((guest_stat.st_mode&07777)==0500);
   }
   rip=next;++traps;
   if(mode==6 && (traps==32 || traps==65 || traps==99)){
     V(dw033q_reentry(&a,&uc,(void *)dw033m_code,&h,1,0,trace,"BASH",traps)==0);++reentries;
   }
 }

cleanup:
 if(rootfd>=0)close(rootfd);free(ld);free(exe);
 if(sig_initialized)pthread_rwlock_destroy(&proc.sig_lock);
 if(initialized){destroy_mm(&mm);pthread_rwlock_destroy(&mm.alloc_lock);pthread_rwlock_destroy(&vkern_mm.alloc_lock);pthread_rwlock_destroy(&proc.cred.lock);proc.mm=NULL;}
 h_uc=NULL;h_api=NULL;if(uc)a.uc_close(uc);dlclose(dl);
 if(!result)fprintf(trace,"NOAH033M_%s_OK\n",kind);
 if(trace!=stderr){if(fclose(trace)!=0)result=1;}else if(tracefd>=0)close(tracefd);
 return result;
#undef H
#undef V
}

/* CPU reset at the actual Noah exec commit boundary. No old context is
 * restored: exec replaces the userspace image rather than cloning it. */
static unsigned dw033s_resets;
bool dw033s_exec_reset_cpu(void){
 if(!h_uc)return false;
 if(!dw033r_fork_active || !dw033r_callback || proc.nr_tasks!=1 || !list_empty(&proc.mm->mm_regions))abort();
 uc_engine *old=h_uc,*fresh=NULL;uc_hook hook;unsigned maps=0;
 h_require(h_api->uc_open(UC_ARCH_X86,UC_MODE_64,&fresh));
 h_require(dw033q_replay_mm(h_api,fresh,&vkern_mm,&maps));
 uint64_t flags=2,zero=0;uint32_t mxcsr=0x1f80;uint16_t cw=0x037f,sw=0,tag=0xffff;
 h_require(h_api->uc_reg_write(fresh,UC_X86_REG_RFLAGS,&flags));
 h_require(h_api->uc_reg_write(fresh,UC_X86_REG_FS_BASE,&zero));
 h_require(h_api->uc_reg_write(fresh,UC_X86_REG_GS_BASE,&zero));
 h_require(h_api->uc_reg_write(fresh,UC_X86_REG_FPCW,&cw));
 h_require(h_api->uc_reg_write(fresh,UC_X86_REG_FPSW,&sw));
 h_require(h_api->uc_reg_write(fresh,UC_X86_REG_FPTAG,&tag));
 h_require(h_api->uc_reg_write(fresh,UC_X86_REG_MXCSR,&mxcsr));
 h_require(dw034d_hook(h_api,fresh,&hook,dw033r_callback,dw033r_opaque,dw033r_begin,dw033r_end));
 h_require(h_api->uc_close(old));h_uc=fresh;++dw033s_resets;
 if(getenv("DARWIN_WSL_034B_INTERACTIVE"))dw_host_trace("NOAH033S_CPU_RESET pid=%d vkern_maps=%u",(int)getpid(),maps);else fprintf(stderr,"NOAH033S_CPU_RESET pid=%d vkern_maps=%u\n",(int)getpid(),maps);return true;
}
static int dw033s_exec_probe(const char *library,bool with_fork){
 void *dl=dlopen(library,RTLD_NOW|RTLD_LOCAL);if(!dl){fprintf(stderr,"%s\n",dlerror());return 1;}
 struct dw_uc_api a={0};
#define HLOAD(n) do{a.n=(__typeof__(a.n))dlsym(dl,#n);if(!a.n)return 1;}while(0);
 DW_UC_API(HLOAD)
#undef HLOAD
 uc_engine *uc=NULL;uc_hook hook;struct dw033m_hook h={.trap={&a,0,0,false},.trace=stderr};
 uint64_t rip=0;pid_t original=getpid(),child=-1;unsigned pipes=0,missing=0,execs=0,waits=0;int fds[2][2]={{-1,-1},{-1,-1}};bool replaced=false;
 FILE *trace=stderr;int rootfd=-1;
#define H(expr) do{uc_err e=(expr);if(e!=UC_ERR_OK){fprintf(trace,"033s line %d: %s\n",__LINE__,a.uc_strerror(e));goto fail;}}while(0)
#define V(expr) do{if(!(expr)){fprintf(trace,"033s check line %d: %s\n",__LINE__,#expr);goto fail;}}while(0)
 V(getsid(0)==original && getpgrp()==original);
 unsigned char *image=dw033m_image("033s-launch.elf"),*target=dw033m_image("glibc-root/bin/echo");V(image && target);
 Elf64_Ehdr *eh=(Elf64_Ehdr *)target;V(eh->e_type==ET_EXEC);h.entry=eh->e_entry;free(target);
 rootfd=open("glibc-root",O_RDONLY|O_DIRECTORY|O_NOFOLLOW);V(rootfd>=0);
 V(dw033m_owner(rootfd,with_fork?8:7)==0);V(close(rootfd)==0);rootfd=-1;
 H(a.uc_open(UC_ARCH_X86,UC_MODE_64,&uc));h_api=&a;h_uc=uc;
 init_mm(&vkern_mm);init_shm_malloc();init_first_proc("glibc-root");V(proc.mm && proc.pfutex);V(pthread_rwlock_init(&proc.sig_lock,NULL)==0);
 V(chdir("glibc-root")==0);umask(077);
 int tf=fcntl(STDERR_FILENO,F_DUPFD_CLOEXEC,3);V(tf>=3 && !dw_guest_fd_registered(tf));
 FILE *private_trace=fdopen(tf,"w");V(private_trace);trace=private_trace;h.trace=trace;setvbuf(trace,NULL,_IONBF,0);
 task.sas.ss_flags=LINUX_SS_DISABLE;memcpy(task.comm,"033s-exec",10);
 char *argv[]={"033s-launch",with_fork?"fork":NULL,NULL};char *envp[]={"LC_ALL=C",NULL};
 V(load_elf((Elf64_Ehdr *)image,with_fork?2:1,argv,envp,NULL)==1);free(image);
 proc.mm->current_brk=proc.mm->start_brk;
 dw_cpu_read_reg(DW_REG_RIP,&rip);V(rip==0x10001000);
 dw033r_fork_active=true;dw033r_callback=(void *)dw033m_code;dw033r_opaque=&h;dw033r_begin=1;dw033r_end=0;
 H(a.uc_hook_add(uc,&hook,UC_HOOK_CODE,dw033r_callback,&h,1,0));
 for(unsigned i=0;i<256;i++){
   h.trap.hits=0;h.trap.failed=false;h.trap.trap=0;
   H(a.uc_emu_start(uc,rip,UINT64_MAX,5000000,5000000));
   dw_cpu_read_reg(DW_REG_RIP,&rip);V(!h.trap.failed && h.trap.hits==1 && h.trap.trap==rip);
   struct dw_abi_frame f;dw_cpu_capture_syscall(&f);bool parent=getpid()==original;
   fprintf(trace,"NOAH033S_TRAP pid=%d nr=%" PRIu64 " rip=0x%" PRIx64 "\n",(int)getpid(),f.number,rip);
   bool valid_exec=false;
   if(f.number==231 || f.number==60){
     if(replaced){V(f.arg[0]==0 && execs==1 && h.entered && dw033s_resets==1 && missing==1);fprintf(trace,"NOAH033S_IMAGE_EXIT pid=%d status=0\n",(int)getpid());}
     else {V(with_fork && parent && child<0 && waits==1 && f.arg[0]==42 && !dw033s_resets);fprintf(trace,"NOAH033S_PARENT_EXIT status=42\n");}
   }else if(!replaced){
     switch(f.number){
     case 293:V(parent && pipes<2 && !missing && f.arg[1]==(pipes==0?0x80000:0));break;
     case 59:{char path[64];V(pipes==2 && dw033o2_path(f.arg[0],path,sizeof path));
       if(!strcmp(path,"/bin/033s-does-not-exist")){V(parent && !missing);}
       else {V(!strcmp(path,"/bin/echo") && missing==1 && (!with_fork || !parent));valid_exec=true;}
       break;}
     case 57:V(with_fork && parent && missing==1 && child<0 && !waits);break;
     case 61:V(with_fork && parent && child>0 && f.arg[0]==(uint64_t)child && f.arg[2]==0 && f.arg[3]==0);break;
     case 158:V(missing==1 && (!with_fork || !parent) && f.arg[0]==0x1002);break;
     default:V(false);
     }
   }else V(dw033m_allowed(&f,3));
   uint64_t flags,next,ret;dw_cpu_read_reg(DW_REG_RFLAGS,&flags);dw_cpu_write_reg(DW_REG_RCX,rip+2);dw_cpu_write_reg(DW_REG_R11,flags);
   if(valid_exec){uint64_t fs=0,xmm[2]={0};H(a.uc_reg_read(uc,UC_X86_REG_FS_BASE,&fs));H(a.uc_reg_read(uc,UC_X86_REG_XMM0,xmm));V(fs && xmm[0]==UINT64_MAX && xmm[1]==UINT64_MAX);}
   V(dw_noah_syscall_trap()==0);uc=h_uc;V(uc);
   dw_cpu_read_reg(DW_REG_RIP,&next);dw_cpu_read_reg(DW_REG_RAX,&ret);
   fprintf(trace,"NOAH033S_RETURN nr=%" PRIu64 " ret=%" PRId64 " next=0x%" PRIx64 "\n",f.number,(int64_t)ret,next);
   if(valid_exec){
     V(ret==0 && next!=rip+2 && dw033s_resets==1 && !guest_to_host(0x10001000) && guest_to_host(next));
     uint64_t fs=1,gs=1,xmm[2]={1,1},rsp=0,stack[6];uint32_t mx=0;uint16_t cw=0;
     H(a.uc_reg_read(uc,UC_X86_REG_FS_BASE,&fs));H(a.uc_reg_read(uc,UC_X86_REG_GS_BASE,&gs));H(a.uc_reg_read(uc,UC_X86_REG_XMM0,xmm));H(a.uc_reg_read(uc,UC_X86_REG_MXCSR,&mx));H(a.uc_reg_read(uc,UC_X86_REG_FPCW,&cw));
     V(fs==0 && gs==0 && xmm[0]==0 && xmm[1]==0 && mx==0x1f80 && cw==0x037f);
     V(!dw_guest_fd_registered(fds[0][0]) && !dw_guest_fd_registered(fds[0][1]) && dw_guest_fd_registered(fds[1][0]) && dw_guest_fd_registered(fds[1][1]));
     dw_cpu_read_reg(DW_REG_RSP,&rsp);V((rsp&15)==0 && !dw_copy_from_user(stack,rsp,sizeof stack) && stack[0]==2 && !stack[3]);
     char str[128];V(dw033o2_path(stack[1],str,sizeof str) && !strcmp(str,"/bin/echo"));V(dw033o2_path(stack[2],str,sizeof str) && !strcmp(str,"WSL033S execve"));V(dw033o2_path(stack[4],str,sizeof str) && !strcmp(str,"LC_ALL=C"));V(dw033o2_path(stack[5],str,sizeof str) && !strcmp(str,"LD_LIBRARY_PATH=/lib/x86_64-linux-gnu"));
     V(proc.mm->current_brk==proc.mm->start_brk && task.tid==(uint64_t)getpid());
     replaced=true;++execs;fprintf(trace,"NOAH033S_EXEC_COMMIT_OK pid=%d argv_env_cloexec_cpu_mm=1\n",(int)getpid());
   }else{
     V(next==rip+2);
     if(!replaced && f.number==293){V(ret==0 && !dw_copy_from_user(fds[pipes],f.arg[0],sizeof fds[pipes]));V(dw_guest_fd_registered(fds[pipes][0]) && dw_guest_fd_registered(fds[pipes][1]));++pipes;}
     if(!replaced && f.number==59){V((int64_t)ret==-LINUX_ENOENT && dw033s_resets==0 && guest_to_host(0x10001000));++missing;fprintf(trace,"NOAH033S_EXEC_FAILURE_PRESERVES_IMAGE\n");}
     if(!replaced && f.number==57){V((int64_t)ret>=0);if(getpid()==original){V(ret>0);child=(pid_t)ret;fprintf(trace,"NOAH033S_PARENT_FORK child=%d\n",(int)child);}else V(ret==0);}
     if(!replaced && f.number==61){V((int64_t)ret==child);child=-1;++waits;V(dw_guest_fd_registered(fds[0][0]) && dw_guest_fd_registered(fds[0][1]) && guest_to_host(0x10001000));fprintf(trace,"NOAH033S_WAIT_PARENT_IMAGE_OK\n");}
   }
   rip=next;
 }
 fail:
 if(getpid()==original && child>0){int st;pid_t w=waitpid(child,&st,WNOHANG);if(w==0){(void)kill(child,SIGKILL);(void)waitpid(child,NULL,0);}}
 _exit(99);
#undef H
#undef V
}

/* Portable selector access: only unchanged selectors may be restored in this
 * flat-mode probe. Never load a segment descriptor from untrusted guest data. */
static int dw033t_selector(enum dw_guest_selector s){
 switch(s){case DW_SELECTOR_CS:return UC_X86_REG_CS;case DW_SELECTOR_GS:return UC_X86_REG_GS;case DW_SELECTOR_FS:return UC_X86_REG_FS;case DW_SELECTOR_SS:return UC_X86_REG_SS;default:abort();}
}
void dw_cpu_read_selector(enum dw_guest_selector s,uint64_t *v){
 if(h_uc){uint16_t val=0;h_require(h_api->uc_reg_read(h_uc,dw033t_selector(s),&val));*v=val;return;}
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
 h_intel_dw_cpu_read_selector(s,v);
#else
 abort();
#endif
}
void dw_cpu_write_selector(enum dw_guest_selector s,uint64_t v){
 if(h_uc){uint64_t current;dw_cpu_read_selector(s,&current);if(v!=current){fprintf(stderr,"NOAH033T_SELECTOR_CHANGE_UNSUPPORTED\n");abort();}return;}
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
 h_intel_dw_cpu_write_selector(s,v);
#else
 abort();
#endif
}
/* A known, fixed Bash workload, not an unrestricted execution entry point. */
static bool dw033t_allowed(const struct dw_abi_frame *f,pid_t leader){
 if(dw033t1_tty_open_in_session(f,6,leader))return true;
 switch(f->number){
 case 56:return (f->arg[0]&~UINT64_C(0x01200000))==17 && f->arg[1]==0;
 case 57:case 58:return true;
 case 59:{char path[128];return dw033o2_path(f->arg[0],path,sizeof path) && (!strcmp(path,"/bin/echo")||!strcmp(path,"/bin/false")||!strcmp(path,"/bin/bash"));}
 case 61:return (int32_t)f->arg[0]==-1 || (int32_t)f->arg[0]>0; /* wait only native children */
 case 22:return true;
 case 293:return !(f->arg[1]&~UINT64_C(0x80800));
 case 32:return f->arg[0]<=INT_MAX && dw_guest_fd_registered((int)f->arg[0]);
 case 33:return f->arg[0]<=INT_MAX && dw_guest_fd_registered((int)f->arg[0]) && f->arg[1]<=2;
 case 292:return f->arg[0]<=INT_MAX && dw_guest_fd_registered((int)f->arg[0]) && f->arg[1]<=2 && !(f->arg[2]&~UINT64_C(0x80000));
 case 15:return true;
 default:return dw033m_allowed(f,6);
 }
}
extern void dw_prepare_pending_signal(void);
static int dw033t_bash_process_probe(const char *library,bool pipeline){
 void *dl=dlopen(library,RTLD_NOW|RTLD_LOCAL);if(!dl){fprintf(stderr,"%s\n",dlerror());return 1;}
 struct dw_uc_api a={0};
#define HLOAD(n) do{a.n=(__typeof__(a.n))dlsym(dl,#n);if(!a.n)return 1;}while(0);
 DW_UC_API(HLOAD)
#undef HLOAD
 uc_engine *uc=NULL;uc_hook hook;FILE *trace=stderr;struct dw033m_hook h={.trap={&a,0,0,false},.trace=stderr};
 pid_t original=getpid();unsigned forks=0,waits=0,execs=0,sigreturns=0;uint64_t rip=0;int rootfd=-1;
#define H(expr) do{uc_err e=(expr);if(e!=UC_ERR_OK){fprintf(trace,"033t line %d pid=%d rip=%" PRIx64 ": %s\n",__LINE__,(int)getpid(),rip,a.uc_strerror(e));goto fail;}}while(0)
#define V(expr) do{if(!(expr)){fprintf(trace,"033t check line %d pid=%d: %s\n",__LINE__,(int)getpid(),#expr);goto fail;}}while(0)
 V(getsid(0)==original && getpgrp()==original);
 unsigned char *image=dw033m_image("glibc-root/bin/bash"),*ld=dw033m_image("glibc-root/lib64/ld-linux-x86-64.so.2");V(image && ld);
 Elf64_Ehdr *eh=(Elf64_Ehdr *)image;V(eh->e_type==ET_EXEC);h.entry=eh->e_entry;
 rootfd=open("glibc-root",O_RDONLY|O_DIRECTORY|O_NOFOLLOW);V(rootfd>=0);V(dw033m_owner(rootfd,pipeline?10:9)==0);V(close(rootfd)==0);
 H(a.uc_open(UC_ARCH_X86,UC_MODE_64,&uc));h_api=&a;h_uc=uc;
 init_mm(&vkern_mm);init_shm_malloc();init_first_proc("glibc-root");V(proc.mm && proc.pfutex);V(pthread_rwlock_init(&proc.sig_lock,NULL)==0);
 V(chdir("glibc-root")==0);umask(077);V(setenv("DARWIN_WSL_033P_ROOTED_NSS","1",1)==0);
 int tf=fcntl(STDERR_FILENO,F_DUPFD_CLOEXEC,3);V(tf>=3 && !dw_guest_fd_registered(tf));
 trace=fdopen(tf,"w");V(trace);h.trace=trace;setvbuf(trace,NULL,_IONBF,0);
 task.sas.ss_flags=LINUX_SS_DISABLE;memcpy(task.comm,"033t-bash",10);
 char *script=pipeline?"/bin/echo WSL033T-pipe | /bin/bash --noprofile --norc -c 'IFS= read -r line && printf \"%s\\n\" \"$line\"'; s=$?; printf 'PIPE=%s\\n' \"$s\"; test \"$s\" = 0 || exit 98; exit 0":"/bin/echo WSL033T-external; /bin/false; s=$?; printf 'FALSE=%s\\n' \"$s\"; test \"$s\" = 1 || exit 98; exit 0";
 char *argv[]={"/bin/bash","--noprofile","--norc","-c",script,NULL};char *envp[]={"LC_ALL=C","LD_LIBRARY_PATH=/lib/x86_64-linux-gnu","HOME=/","PATH=/bin","PWD=/",NULL};
 V(load_elf(eh,5,argv,envp,(const char *)ld)==1);free(image);free(ld);proc.mm->current_brk=proc.mm->start_brk;
 dw033r_fork_active=true;dw033r_callback=(void *)dw033m_code;dw033r_opaque=&h;dw033r_begin=1;dw033r_end=0;
 H(a.uc_hook_add(uc,&hook,UC_HOOK_CODE,dw033r_callback,&h,1,0));
 for(unsigned i=0;i<2048;i++){
   if(has_sigpending()){uint64_t before,after;dw_cpu_read_reg(DW_REG_RIP,&before);dw_prepare_pending_signal();dw_cpu_read_reg(DW_REG_RIP,&after);if(before!=after)fprintf(trace,"NOAH033T_SIGNAL_ENTER pid=%d\n",(int)getpid());}
   dw_cpu_read_reg(DW_REG_RIP,&rip);h.trap.hits=0;h.trap.failed=false;h.trap.trap=0;
   H(a.uc_emu_start(uc,rip,UINT64_MAX,5000000,5000000));
   dw_cpu_read_reg(DW_REG_RIP,&rip);V(!h.trap.failed && h.trap.hits==1 && h.trap.trap==rip);
   struct dw_abi_frame f;dw_cpu_capture_syscall(&f);bool parent=getpid()==original;
   fprintf(trace,"NOAH033T_TRAP pid=%d nr=%" PRIu64 " args=%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 "\n",(int)getpid(),f.number,f.arg[0],f.arg[1],f.arg[2],f.arg[3],f.arg[4],f.arg[5]);
   if(f.number==60 || f.number==231){
     if(parent){V(f.arg[0]==0 && forks==2 && waits==2 && execs==0);fprintf(trace,"NOAH033T_PARENT_OK forks=%u waits=%u sigreturns=%u\n",forks,waits,sigreturns);}
     else {V(execs==1 && f.arg[0]<=1);fprintf(trace,"NOAH033T_CHILD_EXIT pid=%d status=%" PRIu64 "\n",(int)getpid(),f.arg[0]);}
    }else {
     if(f.number==2 || f.number==257){
       char path[1024];uint64_t fl=f.arg[f.number==2?1:2];
       if(dw033o2_path(f.arg[f.number==2?0:1],path,sizeof path)){
         for(size_t j=0;path[j];j++)if((unsigned char)path[j]<32 || (unsigned char)path[j]>=127)path[j]='?';
         fprintf(trace,"NOAH033T1_OPEN pid=%d flags=0x%" PRIx64 " path=%s\n",(int)getpid(),fl,path);
       }
       if(dw033t1_tty_open_in_session(&f,6,original))fprintf(trace,"NOAH033T1_SESSION_TTY_OK pid=%d leader=%d child=%d\n",(int)getpid(),(int)original,!parent);
     }
     V(dw033t_allowed(&f,original));
     if(f.number==56||f.number==57||f.number==58)V(parent && forks<2);
     if(f.number==59)V(!parent && execs==0);
   }
   uint64_t flags,next,ret;dw_cpu_read_reg(DW_REG_RFLAGS,&flags);dw_cpu_write_reg(DW_REG_RCX,rip+2);dw_cpu_write_reg(DW_REG_R11,flags);
   int trap_result=dw_noah_syscall_trap();uc=h_uc;V(uc && trap_result==(f.number==15?-1:0));
   dw_cpu_read_reg(DW_REG_RIP,&next);dw_cpu_read_reg(DW_REG_RAX,&ret);
   fprintf(trace,"NOAH033T_RETURN pid=%d nr=%" PRIu64 " ret=%" PRId64 " next=%" PRIx64 "\n",(int)getpid(),f.number,(int64_t)ret,next);
   if(dw033t1_tty_open_in_session(&f,6,original)){
     V((int64_t)ret==-6); /* detached session, no controlling terminal */
     fprintf(trace,"NOAH033T1_SESSION_TTY_ENXIO pid=%d leader=%d child=%d\n",(int)getpid(),(int)original,!parent);
   }
   if(f.number==59 && ret==0){V(next!=rip+2 && dw033s_resets==1);++execs;fprintf(trace,"NOAH033T_EXEC_OK pid=%d\n",(int)getpid());}
   else if(f.number==15){++sigreturns;fprintf(trace,"NOAH033T_SIGRETURN_OK pid=%d\n",(int)getpid());}
   else {V(next==rip+2);if(f.number==56||f.number==57||f.number==58){V((int64_t)ret>=0);if(getpid()==original){V(ret>0);++forks;fprintf(trace,"NOAH033T_FORK_OK child=%" PRIu64 "\n",ret);}else V(ret==0);}
     if(f.number==61 && (int64_t)ret>0){V(parent);++waits;fprintf(trace,"NOAH033T_WAIT_OK child=%" PRIu64 "\n",ret);}}
 }
 fail:_exit(99);
#undef H
#undef V
}

/* Deliver at a CPU boundary, using Noah's Linux signal frame. */
extern void dw_prepare_pending_signal(void);
static int dw033u_signal_probe(const char *library,bool alt){
 void *dl=dlopen(library,RTLD_NOW|RTLD_LOCAL);if(!dl){fprintf(stderr,"%s\n",dlerror());return 1;}
 struct dw_uc_api a={0};
#define HLOAD(n) do{a.n=(__typeof__(a.n))dlsym(dl,#n);if(!a.n)return 1;}while(0);
 DW_UC_API(HLOAD)
#undef HLOAD
 uc_engine *uc=NULL;struct dw_uc_probe p={&a,0,0,false};uc_hook hook;
 uint64_t rip=0,saved[DW_REG_COUNT]={0},fs=0,gs=0;unsigned sent=0,delivered=0,returned=0,pending=0;bool active=false;
#define H(expr) do{uc_err e=(expr);if(e!=UC_ERR_OK){fprintf(stderr,"033u line %d: %s\n",__LINE__,a.uc_strerror(e));goto fail;}}while(0)
#define V(expr) do{if(!(expr)){fprintf(stderr,"033u check line %d: %s\n",__LINE__,#expr);goto fail;}}while(0)
 V(getsid(0)==getpid() && getpgrp()==getpid());
 unsigned char *image=dw033m_image("033u-signal.elf");V(image);
 H(a.uc_open(UC_ARCH_X86,UC_MODE_64,&uc));h_api=&a;h_uc=uc;
 init_mm(&vkern_mm);init_shm_malloc();init_first_proc("signal-root");V(proc.mm && proc.pfutex);V(pthread_rwlock_init(&proc.sig_lock,NULL)==0);
 task.sas.ss_flags=LINUX_SS_DISABLE;memcpy(task.comm,"033u-signal",12);
 char *argv[]={"033u-signal",alt?"alt":NULL,NULL};char *envp[]={"LC_ALL=C",NULL};
 V(load_elf((Elf64_Ehdr *)image,alt?2:1,argv,envp,NULL)==1);free(image);proc.mm->current_brk=proc.mm->start_brk;
 H(a.uc_hook_add(uc,&hook,UC_HOOK_CODE,(void *)dw_uc_code,&p,0x401000,0x401fff));
 for(unsigned i=0;i<32;i++){
   if(has_sigpending()){
     V(!active && sent==1 && pending==1 && delivered==0);
     for(int r=0;r<DW_REG_COUNT;r++)dw_cpu_read_reg((enum dw_guest_reg)r,&saved[r]);
     dw_cpu_read_field(DW_FIELD_FS_BASE,&fs);dw_cpu_read_field(DW_FIELD_GS_BASE,&gs);
     V(LINUX_SIGSET_TO_UI64(&task.sigmask)==0x800);
     dw_prepare_pending_signal();
     uint64_t sp,pc;dw_cpu_read_reg(DW_REG_RSP,&sp);dw_cpu_read_reg(DW_REG_RIP,&pc);
     struct l_rt_sigframe frame;V(!dw_copy_from_user(&frame,sp,sizeof frame));
     V(pc!=saved[DW_REG_RIP] && frame.sf_sc.uc_mcontext.sc_rip==saved[DW_REG_RIP] && frame.sf_sc.uc_mcontext.sc_rsp==saved[DW_REG_RSP]);
     V(frame.sf_si.lsi_signo==10 && LINUX_SIGSET_TO_UI64(&task.sigmask)==0xa00);
     if(alt)V(sp>=task.sas.ss_sp && sp-task.sas.ss_sp<task.sas.ss_size);else V(sp<saved[DW_REG_RSP]-128);
     active=true;++delivered;fprintf(stderr,"NOAH033U_DELIVERY_OK alt=%d\n",alt);
   }
   dw_cpu_read_reg(DW_REG_RIP,&rip);p.hits=0;p.failed=false;p.trap=0;
   H(a.uc_emu_start(uc,rip,0x402000,1000000,10000));dw_cpu_read_reg(DW_REG_RIP,&rip);V(!p.failed && p.hits==1 && p.trap==rip);
   struct dw_abi_frame f;dw_cpu_capture_syscall(&f);
   fprintf(stderr,"NOAH033U_TRAP nr=%" PRIu64 " rip=%" PRIx64 "\n",f.number,rip);
   switch(f.number){
   case 131:V(alt && i==0 && !f.arg[1]);break;
   case 13:V(f.arg[0]==10 && !sent && f.arg[3]==8);break;
   case 14:V(f.arg[3]==8);break;
   case 39:V(!sent);break;
   case 62:V(!sent && f.arg[0]==(uint64_t)getpid() && f.arg[1]==10);break;
   case 127:V(sent==1 && !pending && !active && f.arg[1]==8);break;
   case 15:V(active && delivered==1 && !returned);break;
   case 231:V(f.arg[0]==42 && sent==1 && pending==1 && delivered==1 && returned==1 && !active);fprintf(stderr,"NOAH033U_SIGNAL_OK alt=%d\n",alt);break;
   default:V(false);
   }
   uint64_t flags,next,ret;dw_cpu_read_reg(DW_REG_RFLAGS,&flags);dw_cpu_write_reg(DW_REG_RCX,rip+2);dw_cpu_write_reg(DW_REG_R11,flags);
   V(dw_noah_syscall_trap()==(f.number==15?-1:0));dw_cpu_read_reg(DW_REG_RIP,&next);dw_cpu_read_reg(DW_REG_RAX,&ret);
   if(f.number==15){
     for(int r=0;r<DW_REG_COUNT;r++){uint64_t value;dw_cpu_read_reg((enum dw_guest_reg)r,&value);if(value!=saved[r])fprintf(stderr,"NOAH033U_REG_MISMATCH %d got=%" PRIx64 " expected=%" PRIx64 "\n",r,value,saved[r]);V(value==saved[r]);}
     uint64_t now;dw_cpu_read_field(DW_FIELD_FS_BASE,&now);V(now==fs);dw_cpu_read_field(DW_FIELD_GS_BASE,&now);V(now==gs);
     V(LINUX_SIGSET_TO_UI64(&task.sigmask)==0x800);active=false;++returned;
     fprintf(stderr,"NOAH033U_SIGRETURN_OK alt=%d regs=%d\n",alt,DW_REG_COUNT);
   }else{
     V(next==rip+2 && (f.number==39?ret==(uint64_t)getpid():ret==0));
     if(f.number==62){V(!has_sigpending());++sent;}
     if(f.number==127){uint64_t mask;V(!dw_copy_from_user(&mask,f.arg[0],8) && (mask&0x200));++pending;fprintf(stderr,"NOAH033U_BLOCKED_PENDING_OK alt=%d\n",alt);}
   }
 }
 fail:_exit(99);
#undef H
#undef V
}

/* One Unicorn engine per native Noah task. This first fixture deliberately
 * uses immutable mapping topology. Shared host pages are owned by Noah. */
static _Thread_local bool dw033v_child;
static atomic_uint dw033v_created, dw033v_destroyed, dw033v_wakes;
struct dw033v_snapshot {struct dw_uc_api *api;uc_context *cpu;};
void *dw033v_thread_snapshot(struct vcpu_snapshot *intel){
 if(!h_uc){
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
  vmm_snapshot_vcpu(intel);return NULL;
#else
  abort();
#endif
 }
 if(!dw033v_frozen_maps || (!dw035e_threads && (dw033v_child || proc.nr_tasks!=1)))abort();
 struct dw033v_snapshot *s=calloc(1,sizeof *s);if(!s)abort();s->api=h_api;
 dw033w_lock();h_require(h_api->uc_context_alloc(h_uc,&s->cpu));h_require(h_api->uc_context_save(h_uc,s->cpu));dw033w_unlock();return s;
}
void dw033v_thread_snapshot_free(void *opaque){
 if(!opaque)return;struct dw033v_snapshot *s=opaque;dw033w_lock();h_require(s->api->uc_context_free(s->cpu));dw033w_unlock();free(s);
}
void dw033v_thread_create(struct vcpu_snapshot *intel,void *opaque){
 if(!opaque){
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
  vmm_create_vcpu(intel);return;
#else
  abort();
#endif
 }
 struct dw033v_snapshot *s=opaque;unsigned maps=0;h_api=s->api;dw033v_child=true;
 if(h_uc || !dw033v_frozen_maps)abort();
 dw033w_lock();
 h_require(h_api->uc_open(UC_ARCH_X86,UC_MODE_64,&h_uc));
 h_require(dw033q_replay_mm(h_api,h_uc,&vkern_mm,&maps));h_require(dw033q_replay_mm(h_api,h_uc,proc.mm,&maps));
 h_require(h_api->uc_context_restore(h_uc,s->cpu));if(dw033w_dynamic)dw033w_register(h_uc);dw033w_unlock();atomic_fetch_add(&dw033v_created,1);
 fprintf(stderr,"NOAH033V_THREAD_CPU_READY maps=%u\n",maps);
}
void dw033v_thread_destroy(void){
 if(h_uc){dw033w_lock();if(dw033w_dynamic)dw033w_remove(h_uc);h_require(h_api->uc_close(h_uc));h_uc=NULL;dw033w_unlock();if(dw033v_child){atomic_fetch_add(&dw033v_destroyed,1);fprintf(stderr,"NOAH033V_THREAD_CPU_DESTROYED\n");}return;}
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
 vmm_destroy_vcpu();
#else
 abort();
#endif
}
static void dw033v_run(void){
 struct dw_uc_probe p={h_api,0,0,false};uc_hook hook;uint64_t rip,flags,ret;
 dw033w_lock();h_require(h_api->uc_hook_add(h_uc,&hook,UC_HOOK_CODE,(void *)dw_uc_code,&p,0x401000,0x401fff));dw033w_unlock();
 for(unsigned i=0;i<2048;i++){
  dw_cpu_read_reg(DW_REG_RIP,&rip);p.hits=0;p.failed=false;p.trap=0;
  dw033w_lock();h_require(h_api->uc_emu_start(h_uc,rip,0x402000,1000000,100000));dw033w_unlock();dw_cpu_read_reg(DW_REG_RIP,&rip);
  if(p.failed||p.hits!=1||p.trap!=rip)_exit(98);
  struct dw_abi_frame f;dw_cpu_capture_syscall(&f);
  fprintf(stderr,"NOAH033V_TRAP child=%d nr=%" PRIu64 "\n",dw033v_child,f.number);
  switch(f.number){
  case 158:if(dw033v_child||f.arg[0]!=0x1002)_exit(98);break;
  case 186:break;
  case 56:if(dw033v_child||f.arg[0]!=0x13d0f00||atomic_load(&dw033v_created))_exit(98);break;
  case 202:if(f.arg[1]!=0&&f.arg[1]!=128&&f.arg[1]!=129)_exit(98);break;
  case 35:if(dw033v_child)_exit(98);break;
  case 9:if(!dw033w_dynamic||dw033v_child||dw033w_addr||f.arg[0]||f.arg[1]!=8192||f.arg[2]!=3||f.arg[3]!=0x22||(int32_t)f.arg[4]!=-1||f.arg[5])_exit(98);break;
  case 10:if(!dw033w_dynamic||!dw033w_addr||f.arg[0]!=dw033w_addr||(!dw033v_child?(f.arg[1]!=8192||f.arg[2]!=1):(f.arg[1]!=4096||f.arg[2]!=3)))_exit(98);break;
  case 11:if(!dw033w_dynamic||!dw033w_addr||f.arg[1]!=4096||f.arg[0]!=dw033w_addr+(dw033v_child?4096:0))_exit(98);break;
  case 60:if(!dw033v_child||f.arg[0]!=0)_exit(98);fprintf(stderr,"NOAH033V_CHILD_EXIT_DISPATCH\n");break;
  case 231:
   if(dw033v_child||f.arg[0]!=42||atomic_load(&dw033v_created)!=1||atomic_load(&dw033v_destroyed)!=1||atomic_load(&dw033v_wakes)!=1||proc.nr_tasks!=1)_exit(98);
   if(dw033w_dynamic){dw033w_lock();if(dw033w_count!=1||dw033w_maps!=1||dw033w_protects!=2||dw033w_unmaps!=2)_exit(98);dw033w_unlock();fprintf(stderr,"NOAH033W_DYNAMIC_MAPS_OK map=1 protect=2 unmap=2\n");}
   fprintf(stderr,"NOAH033V_THREAD_JOIN_OK shared=1 tls=1 tid=1 futex=1\n");break;
  default:_exit(98);
  }
  dw_cpu_read_reg(DW_REG_RFLAGS,&flags);dw_cpu_write_reg(DW_REG_RCX,rip+2);dw_cpu_write_reg(DW_REG_R11,flags);
  bool mutation=dw033w_dynamic&&(f.number==9||f.number==10||f.number==11);
  if(mutation)dw033w_lock();
  if(dw_noah_syscall_trap()!=0)_exit(98);
  dw_cpu_read_reg(DW_REG_RAX,&ret);
  if(mutation){if(f.number==9){if((int64_t)ret<=0)_exit(98);dw033w_addr=ret;}else if(ret)_exit(98);dw033w_unlock();}
  if(f.number==56){if((int64_t)ret<=0)_exit(98);fprintf(stderr,"NOAH033V_CLONE_OK tid=%" PRIu64 "\n",ret);}
  if(f.number==202&&f.arg[1]==129&&ret==1)atomic_fetch_add(&dw033v_wakes,1);
 }
 _exit(98);
}

/* One real glibc pthread pair, using original Noah clone, futex, TLS and exit.
 * Separate from the prior assembly fixtures; no fake pthread implementation. */
static void dw033x_run(void){
 struct dw_uc_probe p={h_api,0,0,false};uc_hook hook;uint64_t rip=0,flags=0,ret=0;
 dw033w_lock();h_require(h_api->uc_hook_add(h_uc,&hook,UC_HOOK_CODE,(void *)dw_uc_code,&p,1,0));dw033w_unlock();
 for(unsigned i=0;i<2048;i++){
  dw_cpu_read_reg(DW_REG_RIP,&rip);p.hits=0;p.failed=false;p.trap=0;
  dw033w_lock();uc_err e=h_api->uc_emu_start(h_uc,rip,UINT64_MAX,5000000,5000000);dw033w_unlock();
  if(e!=UC_ERR_OK){fprintf(stderr,"NOAH033X_CPU_ERROR child=%d rip=%" PRIx64 " %s\n",dw033v_child,rip,h_api->uc_strerror(e));_exit(98);}
  dw_cpu_read_reg(DW_REG_RIP,&rip);if(p.failed||p.hits!=1||p.trap!=rip){fprintf(stderr,"NOAH033X_TRAP_MISSING child=%d rip=%" PRIx64 "\n",dw033v_child,rip);_exit(98);}
  struct dw_abi_frame f;dw_cpu_capture_syscall(&f);
  fprintf(stderr,"NOAH033X_TRAP child=%d nr=%" PRIu64 " args=%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 "\n",dw033v_child,f.number,f.arg[0],f.arg[1],f.arg[2],f.arg[3],f.arg[4],f.arg[5]);
  bool permitted=false;
  switch(f.number){
  case 56:permitted=!dw033v_child&&!atomic_load(&dw033v_created)&&f.arg[0]==0x3d0f00;break;
  case 202:{uint64_t op=f.arg[1]&~(uint64_t)128;permitted=op==0||op==1||op==9||op==10||op==(9|256);break;}
  case 60:permitted=dw033v_child&&f.arg[0]==0;if(permitted)fprintf(stderr,"NOAH033X_CHILD_EXIT_DISPATCH\n");break;
  case 231:
    if(dw033v_child||f.arg[0]!=42||atomic_load(&dw033v_created)!=1||atomic_load(&dw033v_destroyed)!=1||proc.nr_tasks!=1){fprintf(stderr,"NOAH033X_EXIT_BAD status=%" PRIu64 " created=%u destroyed=%u tasks=%d\n",f.arg[0],atomic_load(&dw033v_created),atomic_load(&dw033v_destroyed),proc.nr_tasks);_exit(98);}
    dw033w_lock();if(dw033w_count!=1||!dw033w_maps||!dw033w_protects)_exit(98);dw033w_unlock();
    fprintf(stderr,"NOAH033X_PTHREAD_JOIN_OK shared=42 retval=0x1234 tls=distinct\n");permitted=true;break;
  case 158:permitted=f.arg[0]==0x1002||f.arg[0]==0x1003;break;
  default:permitted=dw033m_allowed(&f,0)||f.number==13||f.number==14||f.number==35||f.number==24;break;
  }
  if(!permitted){fprintf(stderr,"NOAH033X_POLICY_REJECT nr=%" PRIu64 "\n",f.number);_exit(98);}
  dw_cpu_read_reg(DW_REG_RFLAGS,&flags);dw_cpu_write_reg(DW_REG_RCX,rip+2);dw_cpu_write_reg(DW_REG_R11,flags);
  bool mutation=f.number==9||f.number==10||f.number==11||f.number==12||f.number==28;
  if(mutation)dw033w_lock();
  int tr=dw_noah_syscall_trap();dw_cpu_read_reg(DW_REG_RAX,&ret);
  if(mutation)dw033w_unlock();
  fprintf(stderr,"NOAH033X_RETURN child=%d nr=%" PRIu64 " ret=%" PRId64 "\n",dw033v_child,f.number,(int64_t)ret);
  if(tr!=0)_exit(98);
  if(f.number==56){if((int64_t)ret<=0)_exit(98);fprintf(stderr,"NOAH033X_CLONE_OK tid=%" PRIu64 "\n",ret);}
 }
 _exit(98);
}
static int dw033x_pthread_probe(const char *library){
 void *dl=dlopen(library,RTLD_NOW|RTLD_LOCAL);if(!dl)return 98;
 struct dw_uc_api a={0};
#define HLOAD(n) do{a.n=(__typeof__(a.n))dlsym(dl,#n);if(!a.n)return 98;}while(0);
 DW_UC_API(HLOAD)
#undef HLOAD
 if(getsid(0)!=getpid()||getpgrp()!=getpid())return 98;
 unsigned char *image=dw033m_image("033x-pthread.elf"),*ld=dw033m_image("glibc-root/lib64/ld-linux-x86-64.so.2");if(!image||!ld)return 98;
 int rootfd=open("glibc-root",O_RDONLY|O_DIRECTORY|O_NOFOLLOW);if(rootfd<0||dw033m_owner(rootfd,11)||close(rootfd))return 98;
 if(a.uc_open(UC_ARCH_X86,UC_MODE_64,&h_uc)!=UC_ERR_OK)return 98;h_api=&a;
 init_mm(&vkern_mm);init_shm_malloc();init_first_proc("glibc-root");if(!proc.mm||!proc.pfutex||pthread_rwlock_init(&proc.sig_lock,NULL)||chdir("glibc-root"))return 98;
 task.sas.ss_flags=LINUX_SS_DISABLE;memcpy(task.comm,"033x-pthread",13);
 char *argv[]={"033x-pthread",NULL},*envp[]={"LC_ALL=C","LD_LIBRARY_PATH=/lib/x86_64-linux-gnu",NULL};
 if(load_elf((Elf64_Ehdr *)image,1,argv,envp,(const char*)ld)!=1)return 98;free(image);free(ld);proc.mm->current_brk=proc.mm->start_brk;
 if(setenv("DARWIN_WSL_THREAD_ABI_EXPERIMENTAL","1",1))return 98;
 dw033x_pthread=true;dw033v_frozen_maps=true;dw033w_dynamic=true;dw033w_lock();dw033w_register(h_uc);dw033w_unlock();dw033x_run();return 98;
}

void dw033v_thread_loop(void){
 if(h_uc){task.sas.ss_flags=LINUX_SS_DISABLE;
  if(dw035e_threads){
   uc_hook hook;dw033y_trap=(struct dw_uc_probe){h_api,0,0,false};
   dw033w_lock();h_require(dw034d_hook(h_api,h_uc,&hook,(void *)dw_uc_code,&dw033y_trap,1,0));dw033w_unlock();
   dw_host_trace("NOAH035E_THREAD_LOOP_READY");dw033y_run();_exit(98);
  }
  if(dw033x_pthread)dw033x_run();else dw033v_run();_exit(98);}
#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
 main_loop(0);
#else
 abort();
#endif
}
static int dw033v_thread_probe(const char *library,bool dynamic){
 void *dl=dlopen(library,RTLD_NOW|RTLD_LOCAL);if(!dl)return 98;
 struct dw_uc_api a={0};
#define HLOAD(n) do{a.n=(__typeof__(a.n))dlsym(dl,#n);if(!a.n)return 98;}while(0);
 DW_UC_API(HLOAD)
#undef HLOAD
 if(getsid(0)!=getpid()||getpgrp()!=getpid())return 98;
 unsigned char *image=dw033m_image(dynamic?"033w-thread.elf":"033v-thread.elf");if(!image)return 98;
 if(a.uc_open(UC_ARCH_X86,UC_MODE_64,&h_uc)!=UC_ERR_OK)return 98;h_api=&a;
 init_mm(&vkern_mm);init_shm_malloc();init_first_proc("thread-root");if(!proc.mm||!proc.pfutex||pthread_rwlock_init(&proc.sig_lock,NULL))return 98;
 task.sas.ss_flags=LINUX_SS_DISABLE;memcpy(task.comm,"033v-thread",12);
 char *argv[]={"033v-thread",NULL},*envp[]={"LC_ALL=C",NULL};
 if(load_elf((Elf64_Ehdr *)image,1,argv,envp,NULL)!=1)return 98;free(image);proc.mm->current_brk=proc.mm->start_brk;
 if(setenv("DARWIN_WSL_THREAD_ABI_EXPERIMENTAL","1",1))return 98;
 dw033v_frozen_maps=true;dw033w_dynamic=dynamic;if(dynamic){dw033w_lock();dw033w_register(h_uc);dw033w_unlock();}dw033v_run();return 98;
}


/* Ordinary Noah main() bootstrap, restricted to known staged binaries.
 * Still a smoke test, not the unrestricted production engine. */
static struct dw_uc_api dw033y_api;
/* normal trap storage is thread-local above */
static pid_t dw033y_leader;
static bool dw033y_bash;
static bool dw034a_full;
static bool dw034b_interactive;
static const char dw034a_script[]="set -eu\n/bin/uname -sm\nprintf 'ID=%s\\n' \"$(/usr/bin/id -u)\"\nprintf 'HOME=%s\\n' \"$HOME\"\n. /etc/os-release\nprintf 'ID=%s\\n' \"$ID\"\n/usr/bin/dpkg-query -W -f='${Package}\\n' bash\nprintf '42\\n' > /tmp/wsl034a-probe.txt\nprintf 'WSL034A_WRITE=%s\\n' \"$(/bin/cat /tmp/wsl034a-probe.txt)\"\n/bin/rm /tmp/wsl034a-probe.txt\nprintf 'WSL034A_FULL_ROOT_OK\\n'\n";
static const char dw033y_script[]="/bin/echo WSL033Y-pipe | /bin/bash --noprofile --norc -c 'IFS= read -r line && printf \"%s\\n\" \"$line\"'; s=$?; printf 'PIPE=%s\\n' \"$s\"; exit \"$s\"";
static bool dw033y_selected(void){return getenv("DARWIN_WSL_033Y_UNICORN")!=NULL;}
/* Host-authenticated experimental session, not a guest PAM login or
 * completion of the 027c password/sudo setup. Reject malformed opt-ins.
 * Ordinary production first-run remains unchanged. */
/* WSL 0.40: explicit production entry, separate from the laboratory PTY. */
static int dw040_prod_entry(const char *root,int argc,char **argv){
 const char *opt=getenv("DARWIN_WSL_040_PRODUCTION");
 const char *full=getenv("DARWIN_WSL_034A_FULL"),*interactive=getenv("DARWIN_WSL_034B_INTERACTIVE");
 const char *own=getenv("DARWIN_WSL_OWNERSHIP"),*dev=getenv("DARWIN_WSL_DEVFS_023F2"),*vr=getenv("DARWIN_WSL_VROOT");
 const char *scope=getenv("DARWIN_WSL_GUEST_ROOT"),*db=getenv("DARWIN_WSL_OWNER_DB"),*pd=getenv("DARWIN_WSL_PROC_DIR");
 const char *lib=getenv("DARWIN_WSL_033Y_UNICORN");
 char path[PATH_MAX],expected[PATH_MAX];struct stat st;
 if(!opt||strcmp(opt,"1")||!full||strcmp(full,"1")||!interactive||strcmp(interactive,"1")||
    !own||strcmp(own,"1")||!dev||strcmp(dev,"1")||!vr||(strcmp(vr,"0")&&strcmp(vr,"1"))||
    getenv("DARWIN_WSL_035B_VROOT_TEST")||getenv("DARWIN_WSL_034B1_HOST_SESSION")||
    getuid()==0||geteuid()!=getuid()||getegid()!=getgid()||argc<1||!argv||!argv[0]||argv[0][0]!='/'||
    !scope||strcmp(scope,root)||!db||!pd||!lib||lib[0]!='/')return 0;
 if(isatty(0)){if(tcgetpgrp(0)!=getpgrp())return 0;}
 else if(getsid(0)!=getpid()||getpgrp()!=getpid())return 0;
 if(!realpath(".",path)||strcmp(path,root)||lstat(root,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=getuid())return 0;
 if(!realpath("../../owner-db",expected)||strcmp(db,expected)||lstat(db,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=getuid()||(st.st_mode&0077))return 0;
 if(!realpath("../../proc-reg",expected)||strcmp(pd,expected)||lstat(pd,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=getuid()||(st.st_mode&0077))return 0;
 if(lstat("var/lib/dpkg/status",&st)||!S_ISREG(st.st_mode))return 0;
 return 1;
}

static int dw034b1_host_session(const char *root,int argc,char **argv){
 if(getenv("DARWIN_WSL_040_PRODUCTION")){
  if(!dw040_prod_entry(root,argc,argv)){dw_host_trace("NOAH040_PROD_ENTRY_REJECTED");return -1;}
  return 0;
 }
 const char *opt=getenv("DARWIN_WSL_034B1_HOST_SESSION");
 const char *test=getenv("DARWIN_WSL_035B_VROOT_TEST");
 if(test&&strcmp(test,"1"))return -1;
 if(!opt)return 0;
 const char *full=getenv("DARWIN_WSL_034A_FULL"),*interactive=getenv("DARWIN_WSL_034B_INTERACTIVE");
 const char *vr=getenv("DARWIN_WSL_VROOT"),*own=getenv("DARWIN_WSL_OWNERSHIP"),*dev=getenv("DARWIN_WSL_DEVFS_023F2");
 const char *scope=getenv("DARWIN_WSL_GUEST_ROOT"),*db=getenv("DARWIN_WSL_OWNER_DB"),*library=getenv("DARWIN_WSL_033Y_UNICORN");
 char expected[PATH_MAX],owner[PATH_MAX];struct stat rs,ds;
 if(strcmp(opt,"1")||!full||strcmp(full,"1")||!interactive||strcmp(interactive,"1")||
    !vr||strcmp(vr,test?"1":"0")||!own||strcmp(own,"1")||!dev||strcmp(dev,"1")||
    !scope||strcmp(scope,root)||!db||!library||library[0]!='/'||
    getuid()==0||geteuid()!=getuid()||argc!=2||strcmp(argv[0],"/bin/bash")||strcmp(argv[1],"-i")||
    getsid(0)!=getpid()||getpgrp()!=getpid()||!isatty(0)||!isatty(1)||!isatty(2)||tcgetpgrp(0)!=getpgrp()||
    !realpath("full-root",expected)||strcmp(expected,root)||!realpath("owner-db",owner)||strcmp(db,owner)||
    lstat(root,&rs)||!S_ISDIR(rs.st_mode)||rs.st_uid!=getuid()||
    lstat(db,&ds)||!S_ISDIR(ds.st_mode)||ds.st_uid!=getuid()||(ds.st_mode&0077))return -1;
 return 1;
}
static int dw033y_boot(const char *root,int argc,char **argv){
 const char *library=getenv("DARWIN_WSL_033Y_UNICORN");char expected[PATH_MAX];
 const char *full=getenv("DARWIN_WSL_034A_FULL");dw034a_full=full&&!strcmp(full,"1");
 const char *interactive=getenv("DARWIN_WSL_034B_INTERACTIVE");
 dw034b_interactive=dw034a_full&&interactive&&!strcmp(interactive,"1");
 if(getenv("DARWIN_WSL_040_PRODUCTION")){
  if(!dw040_prod_entry(root,argc,argv)){dw_host_trace("NOAH040_PROD_BOOT_REJECTED");return 98;}
  dw_host_trace("NOAH040_PROD_BOOT_OK");
 }else{
 if(!library||library[0]!='/'||getuid()==0||getsid(0)!=getpid()||getpgrp()!=getpid()||!realpath(dw034a_full?"full-root":"glibc-root",expected)||strcmp(root,expected))return 98;
 if(dw034b_interactive){if(dw034b1_host_session(root,argc,argv)!=1){dw_host_trace("NOAH034B1_HOST_SESSION_REJECTED");return 98;}}
 else if(isatty(0)||isatty(1)||isatty(2))return 98;
 if(dw034a_full){
  char owner[PATH_MAX];const char *db=getenv("DARWIN_WSL_OWNER_DB"),*scope=getenv("DARWIN_WSL_GUEST_ROOT");
  if(!db||!scope||strcmp(scope,root)||!realpath("owner-db",owner)||strcmp(db,owner))return 98;
  if(dw034b_interactive){if(argc!=2||strcmp(argv[0],"/bin/bash")||strcmp(argv[1],"-i"))return 98;}
  else if(argc!=5||strcmp(argv[0],"/bin/bash")||strcmp(argv[1],"--noprofile")||strcmp(argv[2],"--norc")||strcmp(argv[3],"-c")||strcmp(argv[4],dw034a_script))return 98;
 }
 }
 dw033y_bash=argc==5&&!strcmp(argv[0],"/bin/bash")&&!strcmp(argv[1],"--noprofile")&&!strcmp(argv[2],"--norc")&&!strcmp(argv[3],"-c")&&!strcmp(argv[4],dw033y_script);
 bool known=dw033y_bash||(argc==1&&(!strcmp(argv[0],"/bin/true")||!strcmp(argv[0],"/bin/false")))||(argc==2&&((!strcmp(argv[0],"/bin/echo")&&!strcmp(argv[1],"WSL033Y-main"))||(!strcmp(argv[0],"/bin/uname")&&!strcmp(argv[1],"-sm"))));
 if(!known&&!dw034a_full)return 98;
 int rootfd=open(root,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(rootfd<0)return 98;
 int rc=dw034a_full?0:dw033m_owner(rootfd,11);if(close(rootfd)||rc||chdir(root)||setenv("DARWIN_WSL_033P_ROOTED_NSS","1",1))return 98;
 if(dw034a_full)dw_host_trace("NOAH034A_FULL_SELECTED");
 if(dw034b_interactive)dw_host_trace("NOAH034B_INTERACTIVE_SELECTED");
 void *dl=dlopen(library,RTLD_NOW|RTLD_LOCAL);if(!dl){fprintf(stderr,"033y dlopen: %s\n",dlerror());return 98;}
#define YLOAD(n) do{dw033y_api.n=(__typeof__(dw033y_api.n))dlsym(dl,#n);if(!dw033y_api.n){fprintf(stderr,"033y missing %s\n",#n);return 98;}}while(0);
 DW_UC_API(YLOAD)
#undef YLOAD
 h_api=&dw033y_api;
 const char *fast=getenv("DARWIN_WSL_034D_SELECTIVE");
 if(fast){
  if(strcmp(fast,"1")||!dw034b_interactive)return 98;
  dw034d_fast=true;
  if(!dw034d_selftest(h_api)){dw_host_trace("NOAH034D_INSN_SELFTEST_FAILED");return 98;}
  dw_host_trace("NOAH034D_INSN_SELFTEST_OK traps=2 timeout=1");
 }
 if(h_api->uc_open(UC_ARCH_X86,UC_MODE_64,&h_uc)!=UC_ERR_OK)return 98;
 dw033y_leader=getpid();dw033y_trap=(struct dw_uc_probe){h_api,0,0,false};
 dw033r_fork_active=true;dw033r_callback=(void *)dw_uc_code;dw033r_opaque=&dw033y_trap;dw033r_begin=1;dw033r_end=0;
 dw_host_trace("NOAH033Y_UNICORN_SELECTED");return 0;
}
/* 035e3e: only the sole surviving leader may reenter the existing native
 * fork/exec path. Linux join can precede native pthread_exit; do not copy
 * an address space with a still-live host worker. This deliberately
 * conservative host count may refuse profiles with internal host workers.
 * Never hold a CPU/map mutex across drain or native fork. */
static bool dw035e3e_host_single(void){
 struct timespec start,now;
 if(clock_gettime(CLOCK_MONOTONIC,&start))return false;
 for(;;){
  thread_act_array_t threads=NULL;mach_msg_type_number_t count=0;
  kern_return_t kr=task_threads(mach_task_self(),&threads,&count);
  if(kr!=KERN_SUCCESS){dw_host_trace("NOAH035E3E_HOST_QUERY_ERROR kr=%d",(int)kr);return false;}
  bool clean=true;
  for(mach_msg_type_number_t i=0;i<count;i++)
   if(mach_port_deallocate(mach_task_self(),threads[i])!=KERN_SUCCESS)clean=false;
  if(count&&vm_deallocate(mach_task_self(),(vm_address_t)threads,(vm_size_t)count*sizeof(*threads))!=KERN_SUCCESS)clean=false;
  if(!clean)return false;
  if(count==1){dw_host_trace("NOAH035E3E_HOST_SINGLE");return true;}
  if(clock_gettime(CLOCK_MONOTONIC,&now))return false;
  int64_t elapsed=(int64_t)(now.tv_sec-start.tv_sec)*INT64_C(1000000000)+now.tv_nsec-start.tv_nsec;
  if(elapsed>=INT64_C(2000000000)){dw_host_trace("NOAH035E3E_HOST_BUSY count=%u",(unsigned)count);return false;}
  const struct timespec delay={0,1000000L};
  (void)nanosleep(&delay,NULL);
 }
 return false;
}
static int dw035e3e_quiesce(void){
 if(dw033v_child)return LINUX_EOPNOTSUPP;
 if(pthread_mutex_lock(&dw035e2_admission))abort();
 int rc=0;
 if(!dw035e_threads||!dw033w_dynamic||!dw033v_frozen_maps||!h_uc||dw033w_held||dw033x_pthread){
  rc=LINUX_EOPNOTSUPP;goto done;
 }
 /* Admission is closed, but workers can retire using the CPU/map gate. */
 /* CPython's join sentinel may fire well before guest SYS_exit.
  * Wait without the map gate so the worker can finish its guest and host
  * cleanup. The 2 s deadline also bounds genuinely live-worker refusal. */
 if(!dw035e3e_host_single()){rc=LINUX_EOPNOTSUPP;goto done;}
 int drained=mac_wait_single_task();
 if(drained){rc=drained<0?-drained:drained;goto done;}
 dw033w_lock();
 if(proc.nr_tasks!=1||dw033w_count!=1||dw033w_engines[0]!=h_uc||
    atomic_load(&dw033v_created)!=atomic_load(&dw033v_destroyed)){
  dw_host_trace("NOAH035E3E_STATE_MISMATCH tasks=%d registry=%u created=%u destroyed=%u",
    (int)proc.nr_tasks,dw033w_count,atomic_load(&dw033v_created),atomic_load(&dw033v_destroyed));
  rc=LINUX_EOPNOTSUPP;dw033w_unlock();goto done;
 }
 /* No worker can read these fields after the host-thread check. Remove
  * the only engine from the registry BEFORE the native fork recreates it.
  * The engine itself remains valid until the regular snapshot/destroy. */
 dw033w_remove(h_uc);
 dw033w_unlock();
 if(pthread_mutex_lock(&dw033w_gate))abort();
 if(dw035e3i2_next!=dw035e3i2_serving)abort();
 if(pthread_mutex_unlock(&dw033w_gate))abort();
 dw033w_dynamic=false;dw033v_frozen_maps=false;dw035e_threads=false;
 dw_host_trace("NOAH035E3E_QUIESCENT registry=0 tasks=1");
 done:
 if(pthread_mutex_unlock(&dw035e2_admission))abort();
 if(rc)dw_host_trace("NOAH035E3E_REFUSED errno=%d",rc);
 return rc;
}
/* 035e3f: observe the Linux task and native pthread separately. */
static _Thread_local uint64_t dw035e3f_seq;
static void dw035e3f_event(const char *phase, const struct dw_abi_frame *f, int64_t result){
 uint64_t tid=0;
 if(pthread_threadid_np(NULL,&tid))tid=0;
 dw_host_trace("NOAH035E3F_%s hosttid=%llu guesttid=%d seq=%llu nr=%llu a0=%llx a1=%llx a2=%llx ret=%lld",
  phase,(unsigned long long)tid,(int)task.tid,(unsigned long long)dw035e3f_seq,
  (unsigned long long)f->number,(unsigned long long)f->arg[0],
  (unsigned long long)f->arg[1],(unsigned long long)f->arg[2],(long long)result);
}
/* Rehearsal only: all workers must reach a cooperative safe point.
 * No engine is closed, no guest state is fabricated and no host fork occurs. */
#include "dw_parallel.h"
bool dw035e3i_enabled(void){
 const char *v=getenv("DARWIN_WSL_035E3I_REHEARSE");
 return atomic_load(&dw035e_threads)&&v&&!strcmp(v,"1");
}
bool dw035e3i_parkable(void){return h_uc!=NULL&&!dw033w_held;}
/* Reconstruct the stopped owner while every other task is parked. The
 * original engine is released before creating the replacement: no fifth
 * engine. All checks before close are non-destructive; after close a
 * failure is fatal, never resume a partially restored task. */
/* WSL x86-64 register wire v1. Fixed little-endian layout, no pointers or
 * native structure padding. This is a partial architectural state, not a
 * full CPU migration image; opaque Unicorn state is still required. */
enum { DW035L_WORDS=53, DW035L_BYTES=8+DW035L_WORDS*8+4 };
struct dw035l_state { uint64_t word[DW035L_WORDS]; };
static void dw035l_put(unsigned char *p,uint64_t v,unsigned n){
 for(unsigned i=0;i<n;i++)p[i]=(unsigned char)(v>>(i*8));
}
static uint64_t dw035l_get(const unsigned char *p,unsigned n){
 uint64_t v=0;for(unsigned i=0;i<n;i++)v|=(uint64_t)p[i]<<(i*8);return v;
}
static uint32_t dw035l_crc(const unsigned char *p,size_t n){
 uint32_t c=UINT32_C(0xffffffff);
 for(size_t i=0;i<n;i++){c^=p[i];for(unsigned j=0;j<8;j++)c=(c>>1)^((0u-(c&1u))&UINT32_C(0xedb88320));}
 return ~c;
}
static void dw035l_encode(unsigned char out[DW035L_BYTES],const struct dw035l_state *s){
 memcpy(out,"WSLX",4);dw035l_put(out+4,1,2);dw035l_put(out+6,DW035L_WORDS,2);
 for(unsigned i=0;i<DW035L_WORDS;i++)dw035l_put(out+8+i*8,s->word[i],8);
 dw035l_put(out+DW035L_BYTES-4,dw035l_crc(out,DW035L_BYTES-4),4);
}
static bool dw035l_decode(struct dw035l_state *s,const unsigned char *in,size_t n){
 if(n!=DW035L_BYTES||memcmp(in,"WSLX",4)||dw035l_get(in+4,2)!=1||dw035l_get(in+6,2)!=DW035L_WORDS||
    dw035l_get(in+n-4,4)!=dw035l_crc(in,n-4))return false;
 /* MXCSR occupies the final 64-bit slot with high bits required to be zero. */
 if(dw035l_get(in+8+(DW035L_WORDS-1)*8,8)>UINT32_MAX)return false;
 struct dw035l_state tmp;
 for(unsigned i=0;i<DW035L_WORDS;i++)tmp.word[i]=dw035l_get(in+8+i*8,8);
 *s=tmp;return true;
}
/* Live fixture-only transfer. Never call fork() with live pthreads.
 * The receiver only understands the exact continuation below. */
#include <spawn.h>
#include <fcntl.h>
/* One-byte, bounded startup protocol. The child cannot execute guest code
 * until the parent acknowledges successful reconstruction. */
#include <sys/socket.h>
#include <poll.h>
#include <time.h>
static bool dw035r_socket(int fd){
 (void)fd;
#ifdef SO_NOSIGPIPE
 int one=1;if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof one))return false;
#endif
 return true;
}
static bool dw035r_send(int fd,unsigned char value){
 int flags=MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
 flags|=MSG_NOSIGNAL;
#endif
 ssize_t n;do{n=send(fd,&value,1,flags);}while(n<0&&errno==EINTR);
 if(n!=1){if(n>=0)errno=EIO;return false;}return true;
}
static bool dw035r_recv(int fd,unsigned char expected){
 struct timespec start,now;if(clock_gettime(CLOCK_MONOTONIC,&start))return false;
 for(;;){
  if(clock_gettime(CLOCK_MONOTONIC,&now))return false;
  int64_t elapsed=(int64_t)(now.tv_sec-start.tv_sec)*1000+(now.tv_nsec-start.tv_nsec)/1000000;
  if(elapsed>=15000){errno=ETIMEDOUT;return false;}
  struct pollfd p={.fd=fd,.events=POLLIN};int r=poll(&p,1,(int)(15000-elapsed));
  if(r<0&&errno==EINTR)continue;
  if(r<0)return false;
  if(r==0){errno=ETIMEDOUT;return false;}
  if(!(p.revents&POLLIN)){errno=(p.revents&POLLNVAL)?EBADF:ECONNRESET;return false;}
  unsigned char byte=0;ssize_t n=recv(fd,&byte,1,MSG_DONTWAIT);
  if(n<0&&(errno==EINTR||errno==EAGAIN))continue;
  if(n<0)return false;
  if(n==0){errno=ECONNRESET;return false;}
  if(n!=1||byte!=expected){errno=EPROTO;return false;}return true;
 }
}
static bool dw035r_reap_uncommitted(pid_t child){
 int st=0;pid_t w;
 do{w=waitpid(child,&st,WNOHANG);}while(w<0&&errno==EINTR);
 if(w==child){dw_host_trace("NOAH035E3R1_REAP_STATUS child=%d raw=%d",(int)child,st);return true;}
 if(w!=0)return false;
 if(kill(child,SIGKILL)&&errno!=ESRCH)return false;
 do{w=waitpid(child,&st,0);}while(w<0&&errno==EINTR);
 if(w==child)dw_host_trace("NOAH035E3R1_REAP_STATUS child=%d raw=%d",(int)child,st);
 return w==child;
}
/* WSLF v1: sorted user VMAs, bounded to 128 MiB / 512 regions.
 * Header and metadata have CRCs; readable data has a CRC per 64 KiB chunk.
 * PROT_NONE is represented as an inaccessible mapping, without hidden bytes. */
enum { DW035U_MAX_REGIONS=512, DW035U_MAX_BYTES=128*1024*1024, DW035U_CHUNK=65536, DW035U_HEADER=32, DW035U_RECORD=24 };
struct dw035u_region { uint64_t base,len; uint32_t perm; };
static uint32_t dw035u_crc(const unsigned char *p,size_t n){
 static const uint32_t t[16]={0x00000000,0x1db71064,0x3b6e20c8,0x26d930ac,0x76dc4190,0x6b6b51f4,0x4db26158,0x5005713c,0xedb88320,0xf00f9344,0xd6d6a3e8,0xcb61b38c,0x9b64c2b0,0x86d3d2d4,0xa00ae278,0xbdbdf21c};
 uint32_t c=UINT32_C(0xffffffff);for(size_t i=0;i<n;i++){c^=p[i];c=(c>>4)^t[c&15];c=(c>>4)^t[c&15];}return ~c;
}
static bool dw035u_valid(struct dw035u_region r,uint64_t last){
 return r.base>=4096&&r.base>=last&&!(r.base&4095)&&r.len&&!(r.len&4095)&&r.len<=DW035U_MAX_BYTES&&r.base<UINT64_C(0x800000000000)&&r.len<=UINT64_C(0x800000000000)-r.base&&r.perm<=7&&(r.perm==0||(r.perm&1));
}
/* Check a region's exact permission coverage even if Unicorn merges or splits
 * adjacent VMAs. Overlap or a hole is rejected. */
static bool dw035u_covered(const uc_mem_region *maps,uint32_t n,struct dw035u_region r){
 uint64_t at=r.base,end=r.base+r.len;
 while(at<end){unsigned found=0;uint64_t next=0;
  for(uint32_t k=0;k<n;k++)if(maps[k].begin<=at&&maps[k].end>=at){if(maps[k].perms!=r.perm||maps[k].end==UINT64_MAX)return false;found++;next=maps[k].end+1;}
  if(found!=1||next<=at)return false;
  at=next<end?next:end;
 }
 return true;
}
static bool dw035u_write(int fd,const void *data,size_t len){
 const unsigned char *p=data;while(len){ssize_t n=write(fd,p,len);if(n<0&&errno==EINTR)continue;if(n<=0)return false;p+=n;len-=(size_t)n;}return true;
}
static bool dw035u_capture(struct dw_uc_api *a,uc_engine *u,int fd){
 struct dw035u_region list[DW035U_MAX_REGIONS];unsigned count=0,guards=0;
 uint64_t mapped=0,copied=0,last=0;bool ok=false;const char *why="inventory";
 uc_mem_region *maps=NULL;uint32_t nr=0;unsigned char *chunk=NULL;
 if(!proc.mm||a->uc_mem_regions(u,&maps,&nr)!=UC_ERR_OK)return false;
 if(pthread_rwlock_rdlock(&proc.mm->alloc_lock)){a->uc_free(maps);return false;}
 struct list_head *it;
 list_for_each(it,&proc.mm->mm_regions){
  struct mm_region *r=list_entry(it,struct mm_region,list);
  struct dw035u_region v={r->gaddr,r->size,h_prot(r->prot)};
  if(count>=DW035U_MAX_REGIONS||!dw035u_valid(v,last)||v.len>DW035U_MAX_BYTES-mapped||!dw035u_covered(maps,nr,v))goto done;
  if((r->mm_flags&LINUX_MAP_SHARED)||r->sysv_shm){why="shared-mapping";goto done;}
  list[count++]=v;last=v.base+v.len;mapped+=v.len;if(v.perm)copied+=v.len;else guards++;
 }
 if(!count||!copied)goto done;
 why="allocation";chunk=malloc(DW035U_CHUNK);if(!chunk)goto done;
 unsigned char header[DW035U_HEADER]={0};memcpy(header,"WSLF",4);dw035l_put(header+4,count,4);dw035l_put(header+8,mapped,8);dw035l_put(header+16,copied,8);dw035l_put(header+24,guards,4);dw035l_put(header+28,dw035u_crc(header,28),4);
 why="header-write";if(!dw035u_write(fd,header,sizeof header))goto done;
 for(unsigned j=0;j<count;j++){
  struct dw035u_region v=list[j];unsigned char rec[DW035U_RECORD];dw035l_put(rec,v.base,8);dw035l_put(rec+8,v.len,8);dw035l_put(rec+16,v.perm,4);dw035l_put(rec+20,dw035u_crc(rec,20),4);
  why="record-write";if(!dw035u_write(fd,rec,sizeof rec))goto done;
  if(!v.perm)continue;
  for(uint64_t off=0;off<v.len;){size_t n=(size_t)(v.len-off>DW035U_CHUNK?DW035U_CHUNK:v.len-off);unsigned char crc[4];
   why="guest-read";if(a->uc_mem_read(u,v.base+off,chunk,n)!=UC_ERR_OK)goto done;
   dw035l_put(crc,dw035u_crc(chunk,n),4);why="payload-write";if(!dw035u_write(fd,chunk,n)||!dw035u_write(fd,crc,4))goto done;off+=n;
  }
 }
 ok=true;
 done: free(chunk);pthread_rwlock_unlock(&proc.mm->alloc_lock);if(a->uc_free(maps)!=UC_ERR_OK){ok=false;why="map-free";}
 if(ok)dw_host_trace("NOAH035E4B_FULL_CAPTURE regions=%u mapped=%llu copied=%llu guards=%u",count,(unsigned long long)mapped,(unsigned long long)copied,guards);
 else dw_host_trace("NOAH035E4B_FULL_REJECT stage=%s regions=%u mapped=%llu",why,count,(unsigned long long)mapped);
 return ok;
}
#include <sys/stat.h>
static int dw035w_pin_pipe(uint64_t guest,int access){
 if(guest<3||guest>INT_MAX||!dw_guest_fd_registered((int)guest))return -1;
 int fd=(int)guest,pin=-1;struct stat st;
 if(pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock))return -1;
 int fl=fcntl(fd,F_GETFL);
 if(!dw_bg_native_id_locked(fd)&&fl>=0&&(fl&O_ACCMODE)==access&&(fl&O_NONBLOCK)&&!fstat(fd,&st)&&S_ISFIFO(st.st_mode))pin=fcntl(fd,F_DUPFD_CLOEXEC,3);
 pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
 return pin;
}
static int dw035y_pin_file(uint64_t guest){
 if(guest<3||guest>INT_MAX||!dw_guest_fd_registered((int)guest))return -1;
 int fd=(int)guest,pin=-1;struct stat st;
 if(pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock))return -1;
 int fl=fcntl(fd,F_GETFL);
 if(!dw_bg_native_id_locked(fd)&&fl>=0&&(fl&O_ACCMODE)==O_RDWR&&!(fl&O_APPEND)&&!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_nlink==0&&st.st_size==16&&lseek(fd,0,SEEK_CUR)==8)pin=fcntl(fd,F_DUPFD_CLOEXEC,3);
 pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
 return pin;
}
enum { DW035Z_FD_MAX=16 };
struct dw035z_fd {uint64_t guest;int kind,pin,target;};
static void dw035z_release(struct dw035z_fd *items,unsigned n){
 for(unsigned i=0;i<n;i++)if(items[i].pin>=0){close(items[i].pin);items[i].pin=-1;}
}
static bool dw035z_pin(struct dw035z_fd *items,unsigned n){
 if(!n||n>DW035Z_FD_MAX)return false;
 for(unsigned i=0;i<n;i++){
  if(items[i].guest<3||items[i].guest>INT_MAX||items[i].kind<1||items[i].kind>3)goto fail;
  for(unsigned j=0;j<i;j++)if(items[j].guest==items[i].guest)goto fail;
  items[i].pin=items[i].kind==3?dw035y_pin_file(items[i].guest):dw035w_pin_pipe(items[i].guest,items[i].kind==1?O_WRONLY:O_RDONLY);
  if(items[i].pin<0)goto fail;
 }
 return true;
 fail:dw035z_release(items,n);return false;
}
/* Targets are child-side descriptors already closed by earlier actions.
 * Sources remain distinct and live until their own dup2. */
static int dw035z_actions(posix_spawn_file_actions_t *actions,struct dw035z_fd *items,unsigned n,int first,int second){
 if(!n||n>DW035Z_FD_MAX||first<3||second<3||first==second)return EINVAL;
 for(unsigned i=0;i<n;i++){
  items[i].target=i==0?first:i==1?second:items[i-2].pin;
  if(items[i].pin<3||items[i].target==items[i].pin)return EINVAL;
  int rc=posix_spawn_file_actions_adddup2(actions,items[i].pin,items[i].target);
  if(!rc)rc=posix_spawn_file_actions_addclose(actions,items[i].pin);
  if(rc)return rc;
 }
 return 0;
}
static pid_t dw035q_spawn(struct dw_uc_api *a,uc_engine *u,const unsigned char wire[DW035L_BYTES],const struct dw035l_state *state){
 const char *exe=getenv("DARWIN_WSL_035E3Q_RECEIVER"),*lib=getenv("DARWIN_WSL_033Y_UNICORN");
 if(!exe||exe[0]!='/'||!lib||lib[0]!='/')return -1;
 enum { PAGE=4096, RECORD=16+PAGE, MAX_PAGES=35, MAX_TOTAL=8+DW035L_BYTES+MAX_PAGES*RECORD+4 };
 static const unsigned char expected[]={0x0f,0x05,0x48,0x8b,0x14,0x24,0x64,0x4c,0x8b,0x04,0x25,0x00,0x00,0x00,0x00,0x48,0x89,0x04,0x24,0x41,0x59,0x48,0x81,0xfa,0x78,0x56,0x34,0x12,0x0f,0x85,0x1d,0x01,0x00,0x00,0x49,0x39,0xc1,0x0f,0x85,0x14,0x01,0x00,0x00,0x48,0x85,0xc0,0x0f,0x85,0x05,0x01,0x00,0x00,0x48,0x8b,0x16,0x48,0x89,0x17,0x48,0x3b,0x17,0x0f,0x85,0xfc,0x00,0x00,0x00,0x4a,0x8b,0x14,0x16,0x4a,0x89,0x14,0x17,0x4a,0x3b,0x14,0x17,0x0f,0x85,0xea,0x00,0x00,0x00,0xb8,0x27,0x00,0x00,0x00,0x0f,0x05,0x49,0x89,0xc4,0x48,0x85,0xc0,0x0f,0x8e,0xd7,0x00,0x00,0x00,0xb8,0x6e,0x00,0x00,0x00,0x0f,0x05,0x49,0x89,0xc5,0x48,0x85,0xc0,0x0f,0x8e,0xc4,0x00,0x00,0x00,0x48,0x8d,0x77,0x08,0x4c,0x89,0xf7,0xba,0x08,0x00,0x00,0x00,0x31,0xc0,0x0f,0x05,0x48,0x83,0xf8,0x08,0x0f,0x85,0xaa,0x00,0x00,0x00,0x4c,0x89,0xff,0xba,0x08,0x00,0x00,0x00,0xb8,0x01,0x00,0x00,0x00,0x0f,0x05,0x48,0x83,0xf8,0x08,0x0f,0x85,0x91,0x00,0x00,0x00,0x48,0x89,0xdf,0xba,0x08,0x00,0x00,0x00,0xb8,0x01,0x00,0x00,0x00,0x0f,0x05,0x48,0x83,0xf8,0x08,0x75,0x7c,0x48,0x89,0xdf,0xbe,0x40,0x00,0x00,0x00,0xb8,0x21,0x00,0x00,0x00,0x0f,0x05,0x48,0x83,0xf8,0x40,0x75,0x67,0x48,0x89,0xdf,0xb8,0x03,0x00,0x00,0x00,0x0f,0x05,0x48,0x85,0xc0,0x75,0x58,0xba,0x08,0x00,0x00,0x00,0xb8,0x01,0x00,0x00,0x00,0x0f,0x05,0x48,0x83,0xf8,0xf7,0x75,0x46,0xb8,0x03,0x00,0x00,0x00,0x0f,0x05,0x48,0x83,0xf8,0xf7,0x75,0x39,0xbf,0x40,0x00,0x00,0x00,0x31,0xf6,0xba,0x01,0x00,0x00,0x00,0xb8,0x08,0x00,0x00,0x00,0x0f,0x05,0x48,0x83,0xf8,0x10,0x75,0x20,0xb8,0x03,0x00,0x00,0x00,0x0f,0x05,0x48,0x85,0xc0,0x75,0x14,0xbf,0x17,0x00,0x00,0x00,0xb8,0x3c,0x00,0x00,0x00,0x0f,0x05,0x0f,0x0b,0x41,0x5f,0x41,0x5e,0x5b,0xc3,0x0f,0x0b};
 unsigned char frame[MAX_TOTAL];uint64_t ptr[5]={state->word[16],state->word[7],state->word[18],state->word[5],state->word[4]},addr[MAX_PAGES];
 if(state->word[0]!=57|| (ptr[0]&4095)>PAGE-sizeof expected || (ptr[1]&4095)>PAGE-8 || (ptr[2]&4095)>PAGE-8)return -1;
 if((ptr[3]&4095)||(ptr[4]&4095))return -1;
 /* Discover the extents of the selected data regions from Unicorn's map
  * inventory, not from a guessed fixed page list. The guest register R10
  * carries the last accessible qword offset for the controlled fixture. */
 uc_mem_region *regions=NULL;uint32_t count=0;bool valid=true;
 if(a->uc_mem_regions(u,&regions,&count)!=UC_ERR_OK)return -1;
 uint64_t extent[2]={0,0};
 for(unsigned j=0;j<2;j++){
  unsigned found=0;
  for(uint32_t k=0;k<count;k++)if(regions[k].begin==ptr[3+j]&&regions[k].end>=regions[k].begin&&regions[k].end<UINT64_C(0x800000000000)){
   found++;extent[j]=regions[k].end-regions[k].begin+1;
   if(regions[k].perms!=(j?1u:3u))valid=false;
  }
  if(found!=1||extent[j]<PAGE||extent[j]>16*PAGE||(extent[j]%PAGE))valid=false;
 }
 if(!valid||extent[0]!=extent[1]||state->word[10]!=extent[0]-8){a->uc_free(regions);dw_host_trace("NOAH035E4B_REGION_REJECT");return -1;}
 unsigned data_pages=(unsigned)(extent[0]/PAGE),page_count=3+2*data_pages;
 size_t total=8+DW035L_BYTES+page_count*RECORD+4;
 memcpy(frame,"WSLV",4);dw035l_put(frame+4,page_count,4);memcpy(frame+8,wire,DW035L_BYTES);
 for(unsigned j=0;j<page_count;j++){
  addr[j]=j<3?ptr[j]&~UINT64_C(4095):j<3+data_pages?ptr[3]+(uint64_t)(j-3)*PAGE:ptr[4]+(uint64_t)(j-3-data_pages)*PAGE;
  unsigned found=0,perm=0;
  if(!addr[j]||addr[j]>=UINT64_C(0x800000000000))valid=false;
  for(unsigned k=0;k<j;k++)if(addr[j]==addr[k])valid=false;
  for(uint32_t k=0;k<count;k++)if(regions[k].begin<=addr[j]&&regions[k].end>=addr[j]+PAGE-1){found++;perm=regions[k].perms;}
  unsigned char *r=frame+8+DW035L_BYTES+j*RECORD;
  if(!valid||found!=1||perm>7||!(perm&UC_PROT_READ)||(j==0&&!(perm&UC_PROT_EXEC))||(j==1&&!(perm&UC_PROT_WRITE))||(j>=3&&perm!=(j<3+data_pages?3u:1u))||a->uc_mem_read(u,addr[j],r+16,PAGE)!=UC_ERR_OK){valid=false;break;}
  if((j==0&&memcmp(r+16+(ptr[j]&4095),expected,sizeof expected))||(j==1&&dw035l_get(r+16+(ptr[j]&4095),8)!=UINT64_C(0x12345678))){valid=false;break;}
  if(j>=3){unsigned q=(j-3)%data_pages;uint64_t seed=j<3+data_pages?UINT64_C(0x1122334455667788):UINT64_C(0x8877665544332211);
   for(unsigned k=0;k<PAGE/8;k++)if(dw035l_get(r+16+k*8,8)!=(seed^((uint64_t)q*512+k))){valid=false;break;}
   if(!valid)break;
  }
  dw035l_put(r,addr[j],8);dw035l_put(r+8,perm,4);dw035l_put(r+12,dw035l_crc(r+16,PAGE),4);
 }
 if(a->uc_free(regions)!=UC_ERR_OK||!valid)return -1;
 dw035l_put(frame+total-4,dw035l_crc(frame,total-4),4);
 dw_host_trace("NOAH035E4B_REGION_CAPTURE data_pages=%u pages=%u bytes=%u",data_pages,page_count,(unsigned)total);
 /* Private, unlinked file in the candidate directory; no raw trace or pipe
  * backpressure while all other guest threads are parked. */
 char path[PATH_MAX];int len=snprintf(path,sizeof path,"%s.snapshot.XXXXXX",exe);
 if(len<0||(size_t)len>=sizeof path)return -1;
 int fd=mkstemp(path);if(fd<0)return -1;
 if(unlink(path)||fd<3||fcntl(fd,F_SETFD,FD_CLOEXEC)<0){close(fd);return -1;}
 size_t pos=0;while(pos<total){ssize_t n=write(fd,frame+pos,total-pos);if(n<0&&errno==EINTR)continue;if(n<=0){close(fd);return -1;}pos+=(size_t)n;}
 if(!dw035u_capture(a,u,fd)||lseek(fd,0,SEEK_SET)!=0){close(fd);return -1;}
 int ctl[2];if(socketpair(AF_UNIX,SOCK_STREAM,0,ctl)){close(fd);return -1;}
 if(ctl[0]<3||ctl[1]<3||fcntl(ctl[0],F_SETFD,FD_CLOEXEC)<0||fcntl(ctl[1],F_SETFD,FD_CLOEXEC)<0||!dw035r_socket(ctl[0])||!dw035r_socket(ctl[1])){close(ctl[0]);close(ctl[1]);close(fd);return -1;}
 struct dw035z_fd items[3]={{state->word[15],1,-1,-1},{state->word[14],2,-1,-1},{state->word[1],3,-1,-1}};
 const unsigned nf=sizeof items/sizeof items[0];
 /* Rotate manifest order for the middle case; lookup must use guest IDs. */
 if(data_pages==4){struct dw035z_fd t=items[0];items[0]=items[2];items[2]=t;}
 if(!dw035z_pin(items,nf)){close(ctl[0]);close(ctl[1]);close(fd);dw_host_trace("NOAH035E4B_PIPE_REJECT");return -1;}
 posix_spawn_file_actions_t actions;posix_spawnattr_t attr;pid_t child=-1;
 int rc=posix_spawn_file_actions_init(&actions);if(rc){dw035z_release(items,nf);close(ctl[0]);close(ctl[1]);close(fd);return -1;}
 rc=posix_spawnattr_init(&attr);if(rc){posix_spawn_file_actions_destroy(&actions);dw035z_release(items,nf);close(ctl[0]);close(ctl[1]);close(fd);return -1;}
 rc=posix_spawnattr_setflags(&attr,POSIX_SPAWN_CLOEXEC_DEFAULT);
 if(!rc)rc=posix_spawn_file_actions_adddup2(&actions,fd,0);
 if(!rc)rc=posix_spawn_file_actions_adddup2(&actions,1,1);
 if(!rc)rc=posix_spawn_file_actions_adddup2(&actions,2,2);
 if(!rc)rc=posix_spawn_file_actions_addclose(&actions,fd);
 if(!rc)rc=posix_spawn_file_actions_adddup2(&actions,ctl[1],fd);
 if(!rc)rc=posix_spawn_file_actions_addclose(&actions,ctl[1]);
 if(!rc)rc=posix_spawn_file_actions_addclose(&actions,ctl[0]);
 if(!rc)rc=dw035z_actions(&actions,items,nf,ctl[1],ctl[0]);
 char ctl_arg[32],entry[DW035Z_FD_MAX][64];snprintf(ctl_arg,sizeof ctl_arg,"%d",fd);
 const char *inject=getenv("DARWIN_WSL_035E3R_REJECT");
 char *args[6+DW035Z_FD_MAX]={(char *)exe,(char *)lib,(char *)"child",ctl_arg,(char *)(inject&&!strcmp(inject,"1")?"reject":"ready")};
 for(unsigned i=0;i<nf;i++){
  int n=snprintf(entry[i],sizeof entry[i],"%llu:%d:%d",(unsigned long long)items[i].guest,items[i].target,items[i].kind);
  if(n<0||(size_t)n>=sizeof entry[i])rc=EINVAL;
  args[5+i]=entry[i];
 }
 args[5+nf]=NULL;
 char *envp[]={(char *)"PATH=/usr/bin:/bin",(char *)"LC_ALL=C",NULL};
 if(!rc)rc=posix_spawn(&child,exe,&actions,&attr,args,envp);
 posix_spawnattr_destroy(&attr);posix_spawn_file_actions_destroy(&actions);dw035z_release(items,nf);close(fd);close(ctl[1]);
 if(rc||child<=0){close(ctl[0]);dw_host_trace("NOAH035E3Q_SPAWN_FAIL rc=%d",rc);return -1;}
 for(unsigned i=0;i<nf;i++){
  dw_host_trace("NOAH035E4B_FD_ENTRY child=%d guest=%llu host=%d kind=%d",(int)child,(unsigned long long)items[i].guest,items[i].target,items[i].kind);
  dw_host_trace("NOAH035E4B_%s_PIN child=%d guestfd=%llu",items[i].kind==1?"PIPE":items[i].kind==2?"READ":"FILE",(int)child,(unsigned long long)items[i].guest);
 }
 dw_host_trace("NOAH035E3R_PREPARE child=%d",(int)child);
 bool ready=dw035r_recv(ctl[0],'R');int ready_errno=ready?0:errno;
 if(ready)dw_host_trace("NOAH035E3R_READY child=%d",(int)child);
 bool commit=ready&&dw035r_send(ctl[0],'G');int commit_errno=commit||!ready?0:errno;close(ctl[0]);
 if(!commit)dw_host_trace("NOAH035E3R1_PROTOCOL_FAIL child=%d ready_errno=%d commit_errno=%d",(int)child,ready_errno,commit_errno);
 if(!commit){bool reaped=dw035r_reap_uncommitted(child);dw_host_trace("NOAH035E3R_ABORT child=%d reaped=%d",(int)child,(int)reaped);if(!reaped)abort();return -1;}
 dw_host_trace("NOAH035E3R_COMMIT child=%d",(int)child);
 dw_host_trace("NOAH035E3Q_SPAWN child=%d bytes=%u",(int)child,(unsigned)total);
 return child;
}
static bool dw035e3j_rebuild(bool inject,bool live,pid_t *child){
 struct dw_uc_api *a=h_api;
 uc_engine *old=h_uc,*fresh=NULL;
 uc_context *ctx=NULL;uc_hook hook;unsigned maps=0,slot=dw033w_count;
 _Static_assert(DW_REG_COUNT==18,"wire v1 register order");
 struct dw035l_state captured={0},decoded={0};unsigned char wire[DW035L_BYTES];
 uint64_t regs[DW_REG_COUNT]={0},actual=0,fs=0,gs=0,xmm[16][2]={{0}},got[2];
 uint32_t mxcsr=0,mxgot=0;unsigned char code[2],stack=0,check[2];
 uint64_t rip=0,rsp=0;
 if(!dw033w_held||!old||!a||!dw033r_fork_active)return false;
 for(unsigned i=0;i<dw033w_count;i++)if(dw033w_engines[i]==old)slot=i;
 if(slot==dw033w_count)return false;
#define JPRE(expr) do{if((expr)!=UC_ERR_OK)goto pre_abort;}while(0)
#define JPOST(expr) do{if((expr)!=UC_ERR_OK)goto fatal;}while(0)
#define JCHECK(expr) do{if(!(expr))goto fatal;}while(0)
 for(unsigned i=0;i<DW_REG_COUNT;i++)JPRE(a->uc_reg_read(old,h_reg((enum dw_guest_reg)i),&regs[i]));
 JPRE(a->uc_reg_read(old,UC_X86_REG_FS_BASE,&fs));JPRE(a->uc_reg_read(old,UC_X86_REG_GS_BASE,&gs));
 for(unsigned i=0;i<16;i++)JPRE(a->uc_reg_read(old,UC_X86_REG_XMM0+i,xmm[i]));
 JPRE(a->uc_reg_read(old,UC_X86_REG_MXCSR,&mxcsr));
 JPRE(a->uc_reg_read(old,UC_X86_REG_RIP,&rip));JPRE(a->uc_reg_read(old,UC_X86_REG_RSP,&rsp));
 JPRE(a->uc_mem_read(old,rip,code,sizeof code));JPRE(a->uc_mem_read(old,rsp,&stack,1));
 /* Order: RAX,RBX,RCX,RDX,RSI,RDI,RBP,RSP,R8..R15,RIP,RFLAGS,
  * FS_BASE,GS_BASE,XMM0..15 low/high 64-bit words,MXCSR. */
 for(unsigned i=0;i<18;i++)captured.word[i]=regs[i];
 captured.word[18]=fs;captured.word[19]=gs;
 for(unsigned i=0;i<16;i++){captured.word[20+2*i]=xmm[i][0];captured.word[21+2*i]=xmm[i][1];}
 captured.word[52]=mxcsr;dw035l_encode(wire,&captured);
 const char *fault=getenv("DARWIN_WSL_035E3L_CORRUPT");
 bool corrupt=fault&&!strcmp(fault,"1");
 if(corrupt)wire[9]^=1;
 if(!dw035l_decode(&decoded,wire,sizeof wire)){
  if(corrupt){dw_host_trace("NOAH035E3L_WIRE_REJECT bytes=%u",(unsigned)sizeof wire);return true;}
  goto pre_abort;
 }
 if(corrupt||memcmp(captured.word,decoded.word,sizeof captured.word))goto pre_abort;
 JPRE(a->uc_context_alloc(old,&ctx));JPRE(a->uc_context_save(old,ctx));
 if(inject){JPRE(a->uc_context_free(ctx));ctx=NULL;dw_host_trace("NOAH035E3J_PRECOMMIT_ABORT");return true;}
 /* Irreversible boundary. Worker engines stay untouched. */
 JPOST(a->uc_close(old));h_uc=NULL;dw033w_engines[slot]=NULL;
 JPOST(a->uc_open(UC_ARCH_X86,UC_MODE_64,&fresh));
 JPOST(dw033q_replay_mm(a,fresh,&vkern_mm,&maps));JPOST(dw033q_replay_mm(a,fresh,proc.mm,&maps));JCHECK(maps>0);
 JPOST(a->uc_context_restore(fresh,ctx));
 /* Keep opaque context for uncovered state, but independently reconstruct
  * the wire subset through register writes. The engine is stopped here. */
 uint64_t test=decoded.word[15]^UINT64_C(0x55aa55aa55aa55aa);
 JPOST(a->uc_reg_write(fresh,UC_X86_REG_R15,&test));
 JPOST(a->uc_reg_read(fresh,UC_X86_REG_R15,&actual));JCHECK(actual==test);
 uint64_t vtest[2]={decoded.word[50]^UINT64_C(0x123456789abcdef0),decoded.word[51]^UINT64_C(0xfedcba9876543210)};
 JPOST(a->uc_reg_write(fresh,UC_X86_REG_XMM15,vtest));
 JPOST(a->uc_reg_read(fresh,UC_X86_REG_XMM15,got));JCHECK(!memcmp(vtest,got,sizeof got));
 for(unsigned i=0;i<18;i++)JPOST(a->uc_reg_write(fresh,h_reg((enum dw_guest_reg)i),&decoded.word[i]));
 JPOST(a->uc_reg_write(fresh,UC_X86_REG_FS_BASE,&decoded.word[18]));
 JPOST(a->uc_reg_write(fresh,UC_X86_REG_GS_BASE,&decoded.word[19]));
 for(unsigned i=0;i<16;i++)JPOST(a->uc_reg_write(fresh,UC_X86_REG_XMM0+i,&decoded.word[20+2*i]));
 uint32_t wire_mxcsr=(uint32_t)decoded.word[52];JPOST(a->uc_reg_write(fresh,UC_X86_REG_MXCSR,&wire_mxcsr));
 for(unsigned i=0;i<DW_REG_COUNT;i++){JPOST(a->uc_reg_read(fresh,h_reg((enum dw_guest_reg)i),&actual));JCHECK(actual==regs[i]);}
 JPOST(a->uc_reg_read(fresh,UC_X86_REG_FS_BASE,&actual));JCHECK(actual==fs);
 JPOST(a->uc_reg_read(fresh,UC_X86_REG_GS_BASE,&actual));JCHECK(actual==gs);
 for(unsigned i=0;i<16;i++){JPOST(a->uc_reg_read(fresh,UC_X86_REG_XMM0+i,got));JCHECK(!memcmp(got,xmm[i],sizeof got));}
 JPOST(a->uc_reg_read(fresh,UC_X86_REG_MXCSR,&mxgot));JCHECK(mxgot==mxcsr);
 JPOST(a->uc_mem_read(fresh,rip,check,2));JCHECK(!memcmp(check,code,2));
 JPOST(a->uc_mem_read(fresh,rsp,check,1));JCHECK(check[0]==stack);
 JPOST(dw034d_hook(a,fresh,&hook,(void *)dw_uc_code,&dw033y_trap,1,0));
 JPOST(a->uc_context_free(ctx));
 h_uc=fresh;dw033w_engines[slot]=fresh;
 dw_host_trace("NOAH035E3L_WIRE_OK bytes=%u words=%u perturb=2",(unsigned)sizeof wire,(unsigned)DW035L_WORDS);
 /* Host-only transport test, fixed-size chunks in private trace. No opaque
  * Unicorn state and no guest memory leave this rehearsal. */
 const char *export_wire=getenv("DARWIN_WSL_035E3M_EXPORT");
 if(export_wire&&!strcmp(export_wire,"1")){
  const char hex[]="0123456789abcdef";
  for(unsigned j=0;j<4;j++){
   char line[219];
   for(unsigned k=0;k<109;k++){unsigned char v=wire[j*109+k];line[2*k]=hex[v>>4];line[2*k+1]=hex[v&15];}
   line[218]=0;dw_host_trace("NOAH035E3M_PACKET part=%u hex=%s",j,line);
  }
 }
 const char *mem=getenv("DARWIN_WSL_035E3N_MEMORY");
 if(mem&&!strcmp(mem,"1")){
  const uint64_t addresses[3]={rip&~UINT64_C(4095),rsp&~UINT64_C(4095),fs&~UINT64_C(4095)};
  uc_mem_region *regions=NULL;uint32_t count=0;
  unsigned char page[4096];bool valid=true;
  JPOST(a->uc_mem_regions(fresh,&regions,&count));
  for(unsigned j=0;j<3;j++){
   unsigned found=0,perm=0;
   if(!addresses[j]||addresses[j]>=UINT64_C(0x800000000000))valid=false;
   for(unsigned k=0;k<j;k++)if(addresses[k]==addresses[j])valid=false;
   for(uint32_t k=0;k<count;k++)if(regions[k].begin<=addresses[j]&&regions[k].end>=addresses[j]+4095){found++;perm=regions[k].perms;}
   if(!valid||found!=1||!(perm&UC_PROT_READ)||(j==0&&!(perm&UC_PROT_EXEC))||(j==1&&!(perm&UC_PROT_WRITE))||a->uc_mem_read(fresh,addresses[j],page,sizeof page)!=UC_ERR_OK){valid=false;break;}
   dw_host_trace("NOAH035E3N_PAGE index=%u addr=%llx perm=%u crc=%08x",j,(unsigned long long)addresses[j],perm,(unsigned)dw035l_crc(page,sizeof page));
   const char hex[]="0123456789abcdef";
   for(unsigned part=0;part<8;part++){
    char line[1025];for(unsigned k=0;k<512;k++){unsigned char v=page[part*512+k];line[2*k]=hex[v>>4];line[2*k+1]=hex[v&15];}
    line[1024]=0;dw_host_trace("NOAH035E3N_BYTES index=%u part=%u hex=%s",j,part,line);
   }
  }
  JPOST(a->uc_free(regions));
  dw_host_trace("NOAH035E3N_MEMORY_END valid=%d",valid);
 }
 dw_host_trace("NOAH035E3J_REENTRY_OK engines=%u maps=%u regs=%u xmm=16",dw033w_count,maps,(unsigned)DW_REG_COUNT);
 if(live){*child=dw035q_spawn(a,fresh,wire,&decoded);if(*child<=0)dw_host_trace("NOAH035E3Q_LIVE_REFUSED");}
 return true;
 pre_abort:
 if(ctx)h_require(a->uc_context_free(ctx));
 dw_host_trace("NOAH035E3J_PRECHECK_FAILED");return false;
 fatal:
 dw_host_trace("NOAH035E3J_REENTRY_FATAL");_exit(98);
#undef JPRE
#undef JPOST
#undef JCHECK
}
static int dw035e3i_rehearse(bool raw_fork,pid_t *child){
 if(!h_uc||dw033w_held)return LINUX_EOPNOTSUPP;
 /* Do not hold admission: an in-flight clone may need to finish. dw9
  * accounts for starts and exits and rejects new thread admission. */
 int rc=dw9_fork_begin();
 if(rc!=1){dw_host_trace("NOAH035E3I_ROLLBACK rc=%d",rc);return LINUX_EOPNOTSUPP;}
 dw033w_lock();
 unsigned tasks=(unsigned)atomic_load(&proc.nr_tasks),engines=dw033w_count;
 bool ok=tasks>=2&&tasks<=4&&engines==tasks;
 unsigned found=0;
 for(unsigned i=0;i<engines;i++){
  if(!dw033w_engines[i])ok=false;
  if(dw033w_engines[i]==h_uc)found++;
 }
 ok=ok&&found==1;
 if(ok){const char *v=getenv("DARWIN_WSL_035E3J_ABORT");ok=dw035e3j_rebuild(v&&!strcmp(v,"1"),raw_fork&&getenv("DARWIN_WSL_035E3Q_RECEIVER")!=NULL,child);}
 if(ok)dw_host_trace("NOAH035E3K_OWNER worker=%d tid=%d",(int)dw033v_child,(int)task.tid);
 dw033w_unlock();
 dw_host_trace("NOAH035E3I_PARKED tasks=%u engines=%u valid=%d",tasks,engines,ok);
 dw9_fork_parent();
 dw_host_trace("NOAH035E3I_RESUMED valid=%d",ok);
 return LINUX_EOPNOTSUPP;
}
/* 0.36a: transactional preparation in the real Noah syscall loop.
 * Limited to the opt-in single-task write fixture; no HVF selection yet.
 * WSLX is partial, so preserve opaque Unicorn context on same-engine reentry.
 * Never run the prepared engine or dispatch a syscall before commit. */
#define DW036A_TAG UINT64_C(0x5733364154583031)
#define DW036A_TAG2 UINT64_C(0x5733364154583032)
static _Thread_local unsigned dw036a_seq;
static bool dw036a_capture(struct dw_uc_api *a,uc_engine *u,struct dw035l_state *s){
 _Static_assert(DW_REG_COUNT==18,"WSLX register count");
 memset(s,0,sizeof *s);
 for(unsigned i=0;i<18;i++)if(a->uc_reg_read(u,h_reg((enum dw_guest_reg)i),&s->word[i])!=UC_ERR_OK)return false;
 if(a->uc_reg_read(u,UC_X86_REG_FS_BASE,&s->word[18])!=UC_ERR_OK||a->uc_reg_read(u,UC_X86_REG_GS_BASE,&s->word[19])!=UC_ERR_OK)return false;
 for(unsigned i=0;i<16;i++)if(a->uc_reg_read(u,UC_X86_REG_XMM0+i,&s->word[20+2*i])!=UC_ERR_OK)return false;
 uint32_t mx=0;if(a->uc_reg_read(u,UC_X86_REG_MXCSR,&mx)!=UC_ERR_OK)return false;s->word[52]=mx;return true;
}
static bool dw036a_restore(struct dw_uc_api *a,uc_engine *u,const struct dw035l_state *s){
 for(unsigned i=0;i<18;i++)if(a->uc_reg_write(u,h_reg((enum dw_guest_reg)i),&s->word[i])!=UC_ERR_OK)return false;
 if(a->uc_reg_write(u,UC_X86_REG_FS_BASE,&s->word[18])!=UC_ERR_OK||a->uc_reg_write(u,UC_X86_REG_GS_BASE,&s->word[19])!=UC_ERR_OK)return false;
 for(unsigned i=0;i<16;i++)if(a->uc_reg_write(u,UC_X86_REG_XMM0+i,&s->word[20+2*i])!=UC_ERR_OK)return false;
 uint32_t mx=(uint32_t)s->word[52];return a->uc_reg_write(u,UC_X86_REG_MXCSR,&mx)==UC_ERR_OK;
}
static bool dw036a_match(const struct dw_abi_frame *f){
 const char *opt=getenv("DARWIN_WSL_036A_TRANSACTION");
 return opt&&!strcmp(opt,"1")&&f->number==1&&f->arg[3]==DW036A_TAG&&f->arg[5]==DW036A_TAG2;
}
static bool dw036a_prepare(const struct dw_abi_frame *f,uint64_t rip){
 struct dw_uc_api *a=h_api;uc_engine *old=h_uc,*fresh=NULL;uc_context *ctx=NULL;uc_hook hook;
 struct dw035l_state src={0},wirestate={0},got={0},source_after={0};
 unsigned char wire[DW035L_BYTES],code[2],data[8],stack=0,check[8];unsigned maps=0;
 unsigned req=(unsigned)f->arg[4];const char *why="unexpected";bool commit=false,expected=false;
 if(!dw034a_full||!dw034b_interactive||!old||!a||!proc.mm||proc.nr_tasks!=1||dw033v_child||dw033w_dynamic||dw033w_held||dw033w_count||dw035e_threads||!dw033r_fork_active||dw033r_opaque!=&dw033y_trap||f->arg[2]!=8||f->arg[4]!=dw036a_seq+1||req<1||req>4)return false;
#define T36(x) do{if((x)!=UC_ERR_OK){why=#x;goto done;}}while(0)
#define C36(x) do{if(!(x)){why=#x;goto done;}}while(0)
 C36(dw036a_capture(a,old,&src)&&src.word[16]==rip);
 T36(a->uc_mem_read(old,rip,code,2));C36(code[0]==0x0f&&code[1]==0x05);
 T36(a->uc_mem_read(old,f->arg[1],data,8));T36(a->uc_mem_read(old,src.word[7],&stack,1));
 dw035l_encode(wire,&src);
 if(req==2){
  wire[9]^=1;wirestate=src;
  C36(!dw035l_decode(&wirestate,wire,sizeof wire)&&!memcmp(&wirestate,&src,sizeof src));
  why="wire";expected=true;goto verify_source;
 }
 C36(dw035l_decode(&wirestate,wire,sizeof wire)&&!memcmp(&wirestate,&src,sizeof src));
 T36(a->uc_context_alloc(old,&ctx));T36(a->uc_context_save(old,ctx));
 T36(a->uc_open(UC_ARCH_X86,UC_MODE_64,&fresh));
 T36(dw033q_replay_mm(a,fresh,&vkern_mm,&maps));T36(dw033q_replay_mm(a,fresh,proc.mm,&maps));C36(maps>0);
 T36(a->uc_context_restore(fresh,ctx));C36(dw036a_restore(a,fresh,&wirestate));
 T36(a->uc_mem_read(fresh,rip,check,2));C36(!memcmp(check,code,2));
 T36(a->uc_mem_read(fresh,f->arg[1],check,8));C36(!memcmp(check,data,8));
 T36(a->uc_mem_read(fresh,src.word[7],check,1));C36(check[0]==stack);
 if(req==3){uint64_t bad=src.word[15]^1;T36(a->uc_reg_write(fresh,UC_X86_REG_R15,&bad));}
 C36(dw036a_capture(a,fresh,&got));
 if(req==3){struct dw035l_state bad=src;bad.word[15]^=1;C36(!memcmp(&got,&bad,sizeof bad));why="readback";expected=true;goto verify_source;}
 C36(!memcmp(&got,&src,sizeof src));
 T36(dw034d_hook(a,fresh,&hook,(void *)dw_uc_code,&dw033y_trap,1,0));
 commit=true;expected=true;why="none";
verify_source:
 C36(dw036a_capture(a,old,&source_after)&&!memcmp(&source_after,&src,sizeof src));
 T36(a->uc_mem_read(old,rip,check,2));C36(!memcmp(check,code,2));
 T36(a->uc_mem_read(old,f->arg[1],check,8));C36(!memcmp(check,data,8));
 T36(a->uc_mem_read(old,src.word[7],check,1));C36(check[0]==stack);
 if(ctx){T36(a->uc_context_free(ctx));ctx=NULL;}
 if(commit){
  /* Irreversible ownership change only after all preparation checks. */
  if(a->uc_close(old)!=UC_ERR_OK){dw_host_trace("NOAH036A_FATAL close_source");_exit(98);}
  h_uc=fresh;fresh=NULL;
 }else if(fresh){T36(a->uc_close(fresh));fresh=NULL;}
 ++dw036a_seq;
 dw_host_trace("NOAH036A_TX req=%u action=%s reason=%s maps=%u words=53 source_intact=1 destination_executed=0",req,commit?"commit":"rollback",why,maps);
 return true;
done:
 if(ctx&&a->uc_context_free(ctx)!=UC_ERR_OK)_exit(98);
 if(fresh&&a->uc_close(fresh)!=UC_ERR_OK)_exit(98);
 dw_host_trace("NOAH036A_PREPARE_ERROR req=%u expected=%d reason=%s",req,expected,why);return false;
#undef T36
#undef C36
}

/* 0.37b: borrow real private anonymous RW and RO data pages under the MM lock.
 * A full-page undo image is retained, but HVF maps the same host backing.
 * No guest execution or syscall dispatch while the page is borrowed. */
/* Host exec establishes a fresh Objective-C runtime. A native fork does not. */
static pid_t dw036ba_birth_pid;
__attribute__((constructor)) static void dw036ba_birth(void){dw036ba_birth_pid=getpid();}
static _Thread_local unsigned dw036b_pending;
static _Thread_local void *dw039a_dl;
static _Thread_local bool dw039b_unavailable;
/* Keep only an empty stopped VM; retire before any non-admitted syscall. */
static void dw039b_retire(uint64_t nr){
 if(!dw039a_dl)return;
 if(dw036ba_birth_pid!=getpid())_exit(98);
 void (*reset)(void)=(void (*)(void))dlsym(dw039a_dl,"dw039a_reset");
 if(!reset)_exit(98);
 reset();if(dlclose(dw039a_dl))_exit(98);dw039a_dl=NULL;
 dw_host_trace("NOAH039B_RETIRE nr=%llu empty=1",(unsigned long long)nr);
}
static bool dw039b_keep_syscall(uint64_t nr,bool tagged){
 return nr==39||nr==102||nr==104||nr==107||(nr==1&&tagged);
}
static _Thread_local struct dw035l_state dw036b_expected;
static _Thread_local unsigned char dw036c_expected_page[4096];
static _Thread_local uint64_t dw036c_addr,dw037b_ro_addr;
static _Thread_local unsigned char dw037b_ro_expected[4096];
static bool dw037b_page_perm(struct dw_uc_api *a,uc_engine *u,uint64_t p,unsigned perm){
 if(!p||(p&4095)||p>=UINT64_C(0x800000000000))return false;
 uc_mem_region *regions=NULL;uint32_t count=0;unsigned found=0;
 if(a->uc_mem_regions(u,&regions,&count)!=UC_ERR_OK)return false;
 for(uint32_t k=0;k<count;k++)if(regions[k].begin<=p&&regions[k].end>=p+4095&&regions[k].perms==perm)found++;
 return a->uc_free(regions)==UC_ERR_OK&&found==1;
}
/* Caller holds proc.mm->alloc_lock. Reject shared/file/global/non-RW pages. */
static unsigned char *dw037b_backing(uint64_t p,unsigned perm){
 struct list_head *it;unsigned char *host=NULL;unsigned found=0;
 if(!proc.mm||!p||(p&4095)||p>=UINT64_C(0x800000000000))return NULL;
 list_for_each(it,&proc.mm->mm_regions){
  struct mm_region *r=list_entry(it,struct mm_region,list);
  if(p<r->gaddr||r->size<4096||p-r->gaddr>r->size-4096)continue;
  if(++found!=1||!r->haddr||(unsigned)h_prot(r->prot)!=perm||r->sysv_shm||r->is_global||r->mm_fd!=-1||
    (r->mm_flags&(LINUX_MAP_PRIVATE|LINUX_MAP_SHARED|LINUX_MAP_ANONYMOUS))!=(LINUX_MAP_PRIVATE|LINUX_MAP_ANONYMOUS))return NULL;
  uintptr_t a=(uintptr_t)r->haddr;uint64_t off=p-r->gaddr;
  if(off>UINTPTR_MAX-a||((a+off)&4095)||a+off>UINTPTR_MAX-4095)return NULL;
  host=(unsigned char *)(a+off);
 }
 return found==1?host:NULL;
}
/* Bounded x86 subset: no privileged opcodes, indirect branches, stack,
 * arbitrary addresses or flags modifications. LOOP may only repeat the
 * immediately preceding LEA, after explicit bounded ECX initialization. */
#define DW038_MAX_CODE 128u
/* WSLX indices, not x86 encoding or syscall argument positions. */
enum { DW039F_RSI=4, DW039F_RDI=5 };
_Static_assert((int)DW_REG_RSI==DW039F_RSI && (int)DW_REG_RDI==DW039F_RDI,"WSLX register ordering mismatch");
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
static bool dw036b_after_write(void){
 const char *path=getenv("DARWIN_WSL_036B_HVF_MODULE");
 if(!path||!*path||dw036b_pending||!h_uc||!h_api||proc.nr_tasks!=1||dw033w_dynamic||dw033w_count||dw035e_threads||dw033v_child||dw033w_held)return false;
 struct dw035l_state src={0},input={0},output={0},got={0},decoded={0};
 size_t used=0,avail=0;unsigned steps=0;
 unsigned char bytes[DW038_MAX_CODE],wire[DW035L_BYTES],before[4096],check[4096];
 struct dw_uc_api *a=h_api;uc_engine *u=h_uc;
 if(!dw036a_capture(a,u,&src)||src.word[0]!=8||src.word[15]!=UINT64_C(0x123456789abc0000)+dw036a_seq)return false;
 avail=4096-(src.word[16]&4095);if(avail>sizeof bytes)avail=sizeof bytes;
 if(!dw037b_page_perm(a,u,src.word[16]&~UINT64_C(4095),5)||a->uc_mem_read(u,src.word[16],bytes,avail)!=UC_ERR_OK)return false;
 dw036c_addr=src.word[14];dw037b_ro_addr=src.word[1];
 if(dw036c_addr==(src.word[16]&~UINT64_C(4095))||!dw037b_page_perm(a,u,dw036c_addr,3)||a->uc_mem_read(u,dw036c_addr,before,4096)!=UC_ERR_OK)return false;
 if(dw037b_ro_addr==dw036c_addr||dw037b_ro_addr==(src.word[16]&~UINT64_C(4095))||!dw037b_page_perm(a,u,dw037b_ro_addr,1)||a->uc_mem_read(u,dw037b_ro_addr,dw037b_ro_expected,4096)!=UC_ERR_OK)return false;
 memset(check,0x5a,4096);dw035l_put(check,UINT64_C(0x13579bdf2468ace0),8);
 if(memcmp(check,dw037b_ro_expected,4096))return false;
 /* This fixture owns two anonymous pages; verify every byte before lending them. */
 memset(check,0xa5,4096);dw035l_put(check,UINT64_C(0x76543210fedc0000)+dw036a_seq,8);
 if(memcmp(check,before,4096))return false;
 if(!dw038_model(src.word,dw036b_expected.word,bytes,avail,before,dw037b_ro_expected,dw036c_expected_page,&used,&steps,false))return false;
 dw_host_trace("NOAH038A_DECODE req=%u bytes=%zu instructions=%u",dw036a_seq,used,steps);
 if(steps>=12){
  dw035l_encode(wire,&src);if(!dw035l_decode(&input,wire,sizeof wire)||memcmp(&input,&src,sizeof src))return false;
  if(dw039b_unavailable){
   dw_host_trace("NOAH039B_PORTABLE req=%u reason=disabled",dw036a_seq);goto portable;
  }
  if(dw036ba_birth_pid<=0||getpid()!=dw036ba_birth_pid){
   if(dw039a_dl)_exit(98);
   dw039b_unavailable=true;
   dw_host_trace("NOAH039B_PORTABLE req=%u reason=postfork",dw036a_seq);goto portable;
  }
  dw_host_trace("NOAH036BA_FRESH_HOST_OK pid=%ld",(long)getpid());
  bool reused=dw039a_dl!=NULL;
  void *dl=reused?dw039a_dl:dlopen(path,RTLD_NOW|RTLD_LOCAL);
  if(!dl){dw039b_unavailable=true;dw_host_trace("NOAH039B_PORTABLE req=%u reason=load",dw036a_seq);goto portable;}
  dw039a_dl=NULL;
  typedef int (*slice_fn)(const uint64_t *,uint64_t *,const unsigned char *,size_t,const unsigned char *,unsigned char *,const unsigned char *,const unsigned char *,unsigned,unsigned);
  slice_fn run=(slice_fn)dlsym(dl,"dw039a_slice");
  void (*reset)(void)=(void (*)(void))dlsym(dl,"dw039a_reset");
  if(!run||!reset||!proc.mm)_exit(98);
  if(pthread_rwlock_wrlock(&proc.mm->alloc_lock)){reset();if(dlclose(dl))_exit(98);return false;}
  unsigned char *host=dw037b_backing(dw036c_addr,3),*ro=dw037b_backing(dw037b_ro_addr,1);
  if(!host||!ro||host==ro||memcmp(host,before,4096)||memcmp(ro,dw037b_ro_expected,4096)){
   pthread_rwlock_unlock(&proc.mm->alloc_lock);reset();if(dlclose(dl))_exit(98);return false;
  }
  /* HVF must release every borrowed mapping before returning; a successful
   * first request may keep only an empty, stopped VM/vCPU. */
  bool keep=dw036a_seq!=2;
  int result=run(input.word,output.word,bytes,used,before,host,dw037b_ro_expected,ro,dw036a_seq==2,keep);
  if(result==1&&keep)dw039a_dl=dl;
  else{reset();if(dlclose(dl))_exit(98);}
  dw_host_trace("NOAH039A_MODULE req=%u reused=%u retained=%u rc=%d",dw036a_seq,reused?1u:0u,dw039a_dl?1u:0u,result);
  if(memcmp(ro,dw037b_ro_expected,4096)||a->uc_mem_read(u,dw037b_ro_addr,check,4096)!=UC_ERR_OK||memcmp(check,dw037b_ro_expected,4096))_exit(98);
  bool valid=result==1&&dw036a_capture(a,u,&got)&&!memcmp(&got,&src,sizeof src)&&
   !memcmp(&output,&dw036b_expected,sizeof output)&&!memcmp(host,dw036c_expected_page,4096)&&
   a->uc_mem_read(u,dw036c_addr,check,4096)==UC_ERR_OK&&!memcmp(check,dw036c_expected_page,4096);
  if(valid){dw035l_encode(wire,&output);valid=dw035l_decode(&decoded,wire,sizeof wire)&&!memcmp(&decoded,&dw036b_expected,sizeof decoded);}
  if(!valid){
   if(dw039a_dl){reset();if(dlclose(dw039a_dl))_exit(98);dw039a_dl=NULL;}
   bool fault=result==2&&dw036a_seq==2;
   if(fault){memcpy(check,before,4096);memcpy(check+8,dw036c_expected_page+8,8);if(memcmp(host,check,4096))_exit(98);}
   /* This is private RW data, never code. Restore while all guest execution
    * is stopped, after the hardware mapping has been destroyed. */
   memcpy(host,before,4096);
   if(a->uc_mem_read(u,dw036c_addr,check,4096)!=UC_ERR_OK||memcmp(check,before,4096)||
      !dw036a_capture(a,u,&got)||memcmp(&got,&src,sizeof src))_exit(98);
   if(pthread_rwlock_unlock(&proc.mm->alloc_lock))_exit(98);
   if(!fault){dw_host_trace("NOAH038B_HVF_FALLBACK req=%u rc=%d restored=1",dw036a_seq,result);}
   else dw_host_trace("NOAH038B_EPT_UNDO req=%u restored=1 partial_store=1 words=53 memory=8192 dispatch=0",dw036a_seq);
  }else{
   if(dw036a_seq==2)_exit(98);
   const unsigned ids[]={0,2,12,13,15,16,17};
   for(unsigned i=0;i<sizeof ids/sizeof ids[0];i++)if(a->uc_reg_write(u,h_reg((enum dw_guest_reg)ids[i]),&decoded.word[ids[i]])!=UC_ERR_OK)_exit(98);
   if(!dw036a_capture(a,u,&got)||memcmp(&got,&decoded,sizeof got))_exit(98);
   if(pthread_rwlock_unlock(&proc.mm->alloc_lock))_exit(98);
   dw_host_trace("NOAH036B_HVF_COMMIT req=%u instructions=%u handoffs=2 words=53 source_intact=1 dispatch=0 memory=8192 delta=16 alias=2 ro=1",dw036a_seq,steps);
  }
 }else{
  dw_host_trace("NOAH036B_UNICORN_RETAIN req=%u steps=%u threshold=12",dw036a_seq,steps);
 }
 portable:
 dw036b_pending=dw036a_seq;return true;
}
static bool dw036b_next_trap(const struct dw_abi_frame *f,uint64_t rip){
 if(!dw036b_pending)return true;
 struct dw035l_state got={0};unsigned char check[4096];
 if(h_api->uc_mem_read(h_uc,dw037b_ro_addr,check,4096)!=UC_ERR_OK||memcmp(check,dw037b_ro_expected,4096)||h_api->uc_mem_read(h_uc,dw036c_addr,check,4096)!=UC_ERR_OK||memcmp(check,dw036c_expected_page,4096)||f->number!=dw036b_expected.word[0]||rip!=dw036b_expected.word[16]||!dw036a_capture(h_api,h_uc,&got)||memcmp(&got,&dw036b_expected,sizeof got)){
  dw_host_trace("NOAH036B_NEXT_TRAP_ERROR req=%u nr=%llu",dw036b_pending,(unsigned long long)f->number);return false;
 }
 dw_host_trace("NOAH036B_NEXT_TRAP req=%u nr=%llu words=53 memory=8192",dw036b_pending,(unsigned long long)f->number);return true;
}

static _Thread_local unsigned dw039c_seq;
static bool dw039c_after_write(bool loop_entry){
 const char *path=getenv("DARWIN_WSL_036B_HVF_MODULE");
 if(dw039b_unavailable||has_sigpending()||!dw034a_full||!dw034b_interactive||!path||!*path||dw036b_pending||!h_uc||!h_api||proc.nr_tasks!=1||dw033w_dynamic||dw033w_count||dw035e_threads||dw033v_child||dw033w_held)return false;
 struct dw035l_state src={0},input={0},output={0},got={0},decoded={0};
 size_t used=0,avail=0;unsigned steps=0;
 unsigned char bytes[DW038_MAX_CODE],wire[DW035L_BYTES],before[4096],check[4096];
 struct dw_uc_api *a=h_api;uc_engine *u=h_uc;
 if(!dw036a_capture(a,u,&src)||(!loop_entry&&src.word[0]!=8))return false;
 avail=4096-(src.word[16]&4095);if(avail>sizeof bytes)avail=sizeof bytes;
 if(!dw037b_page_perm(a,u,src.word[16]&~UINT64_C(4095),5)||a->uc_mem_read(u,src.word[16],bytes,avail)!=UC_ERR_OK)return false;
 if(loop_entry){
  const char *generic=getenv("DARWIN_WSL_039I_GENERIC");unsigned dst=0,src_reg=0;
  if(generic&&!strcmp(generic,"1")){
   if(!avail||(bytes[0]!=0x90&&!dw039i_mov(bytes,avail,&dst,&src_reg)))return false;
  }else if(avail<3||memcmp(bytes,"\x49\x89\xc4",3))return false;
 }
 dw036c_addr=src.word[14];dw037b_ro_addr=src.word[1];
 if(dw036c_addr==(src.word[16]&~UINT64_C(4095))||!dw037b_page_perm(a,u,dw036c_addr,3)||a->uc_mem_read(u,dw036c_addr,before,4096)!=UC_ERR_OK)return false;
 if(dw037b_ro_addr==dw036c_addr||dw037b_ro_addr==(src.word[16]&~UINT64_C(4095))||!dw037b_page_perm(a,u,dw037b_ro_addr,1)||a->uc_mem_read(u,dw037b_ro_addr,dw037b_ro_expected,4096)!=UC_ERR_OK)return false;
 if(!dw038_model(src.word,dw036b_expected.word,bytes,avail,before,dw037b_ro_expected,dw036c_expected_page,&used,&steps,loop_entry&&getenv("DARWIN_WSL_039F_IO")&&!strcmp(getenv("DARWIN_WSL_039F_IO"),"1")&&getenv("DARWIN_WSL_039E_CPL3")&&!strcmp(getenv("DARWIN_WSL_039E_CPL3"),"1")))return false;
 unsigned req=++dw039c_seq;
 if(loop_entry)dw_host_trace("NOAH039D_ENTRY req=%u rax=%llx rip=%llx",req,(unsigned long long)src.word[0],(unsigned long long)src.word[16]);
 dw_host_trace("NOAH039C_ADMIT req=%u bytes=%zu instructions=%u",req,used,steps);
 if(steps>=12){
  dw035l_encode(wire,&src);if(!dw035l_decode(&input,wire,sizeof wire)||memcmp(&input,&src,sizeof src))return false;
  if(dw039b_unavailable){
   dw_host_trace("NOAH039C_PORTABLE req=%u reason=disabled",req);goto portable;
  }
  if(dw036ba_birth_pid<=0||getpid()!=dw036ba_birth_pid){
   if(dw039a_dl)_exit(98);
   dw039b_unavailable=true;
   dw_host_trace("NOAH039C_PORTABLE req=%u reason=postfork",req);goto portable;
  }
  dw_host_trace("NOAH036BA_FRESH_HOST_OK pid=%ld",(long)getpid());
  bool reused=dw039a_dl!=NULL;
  void *dl=reused?dw039a_dl:dlopen(path,RTLD_NOW|RTLD_LOCAL);
  if(!dl){dw039b_unavailable=true;dw_host_trace("NOAH039C_PORTABLE req=%u reason=load",req);goto portable;}
  dw039a_dl=NULL;
  typedef int (*slice_fn)(const uint64_t *,uint64_t *,const unsigned char *,size_t,const unsigned char *,unsigned char *,const unsigned char *,const unsigned char *,unsigned,unsigned);
  slice_fn run=(slice_fn)dlsym(dl,"dw039a_slice");
  void (*reset)(void)=(void (*)(void))dlsym(dl,"dw039a_reset");
  if(!run||!reset||!proc.mm)_exit(98);
  if(pthread_rwlock_wrlock(&proc.mm->alloc_lock)){reset();if(dlclose(dl))_exit(98);return false;}
  unsigned char *host=dw037b_backing(dw036c_addr,3),*ro=dw037b_backing(dw037b_ro_addr,1);
  if(!host||!ro||host==ro||memcmp(host,before,4096)||memcmp(ro,dw037b_ro_expected,4096)){
   pthread_rwlock_unlock(&proc.mm->alloc_lock);reset();if(dlclose(dl))_exit(98);return false;
  }
  /* HVF must release every borrowed mapping before returning; a successful
   * first request may keep only an empty, stopped VM/vCPU. */
  bool keep=true;
  int result=run(input.word,output.word,bytes,used,before,host,dw037b_ro_expected,ro,0,keep);
  if(result==1&&keep)dw039a_dl=dl;
  else{reset();if(dlclose(dl))_exit(98);}
  dw_host_trace("NOAH039C_MODULE req=%u reused=%u retained=%u rc=%d",req,reused?1u:0u,dw039a_dl?1u:0u,result);
  if(memcmp(ro,dw037b_ro_expected,4096)||a->uc_mem_read(u,dw037b_ro_addr,check,4096)!=UC_ERR_OK||memcmp(check,dw037b_ro_expected,4096))_exit(98);
  bool valid=result==1&&dw036a_capture(a,u,&got)&&!memcmp(&got,&src,sizeof src)&&
   !memcmp(&output,&dw036b_expected,sizeof output)&&!memcmp(host,dw036c_expected_page,4096)&&
   a->uc_mem_read(u,dw036c_addr,check,4096)==UC_ERR_OK&&!memcmp(check,dw036c_expected_page,4096);
  if(valid){dw035l_encode(wire,&output);valid=dw035l_decode(&decoded,wire,sizeof wire)&&!memcmp(&decoded,&dw036b_expected,sizeof decoded);}
  if(!valid){
   if(dw039a_dl){reset();if(dlclose(dw039a_dl))_exit(98);dw039a_dl=NULL;}
   if(result==2)_exit(98);
   /* This is private RW data, never code. Restore while all guest execution
    * is stopped, after the hardware mapping has been destroyed. */
   memcpy(host,before,4096);
   if(a->uc_mem_read(u,dw036c_addr,check,4096)!=UC_ERR_OK||memcmp(check,before,4096)||
      !dw036a_capture(a,u,&got)||memcmp(&got,&src,sizeof src))_exit(98);
   if(pthread_rwlock_unlock(&proc.mm->alloc_lock))_exit(98);
   dw039b_unavailable=true;
   dw_host_trace("NOAH039C_FALLBACK req=%u rc=%d restored=1",req,result);
  }else{
   const unsigned ids[]={DW_REG_RAX,DW_REG_RCX,DW_REG_RSI,DW_REG_R12,DW_REG_R13,DW_REG_R15,DW_REG_RIP,DW_REG_RFLAGS};
   for(unsigned i=0;i<sizeof ids/sizeof ids[0];i++)if(a->uc_reg_write(u,h_reg((enum dw_guest_reg)ids[i]),&decoded.word[ids[i]])!=UC_ERR_OK)_exit(98);
   if(!dw036a_capture(a,u,&got)||memcmp(&got,&decoded,sizeof got))_exit(98);
   if(pthread_rwlock_unlock(&proc.mm->alloc_lock))_exit(98);
   dw_host_trace("NOAH039C_COMMIT req=%u instructions=%u words=53 memory=8192",req,steps);
  }
 }else{
  dw_host_trace("NOAH039C_SHORT req=%u steps=%u threshold=12",req,steps);
 }
 portable:
 return true;
}

/* 0.39f2: read-only diagnostics in the isolated compiler regression.
 * Do not change wait semantics, guest memory, registers or scheduling policy. */
static void dw039c1_futex_diag(const struct dw_abi_frame *f,uint64_t rip){
 const char *opt=getenv("DARWIN_WSL_039C1_FUTEX_DIAG");
 if(!opt||strcmp(opt,"1")||f->number!=202||f->arg[1]!=128||f->arg[2]!=2||
    !h_uc||!h_api||proc.nr_tasks!=1||dw033w_dynamic)return;
 uint64_t sp=0,bp=0,fs=0;uint32_t val=0;
 int sr=h_api->uc_reg_read(h_uc,UC_X86_REG_RSP,&sp),br=h_api->uc_reg_read(h_uc,UC_X86_REG_RBP,&bp),fr=h_api->uc_reg_read(h_uc,UC_X86_REG_FS_BASE,&fs);
 uc_mem_region *regions=NULL;uint32_t n=0;
 uc_err mr=h_api->uc_mem_regions(h_uc,&regions,&n);
 uint64_t lo=0,hi=0,code=0;unsigned perm=0;bool found=false,pcfound=false;
 if(mr==UC_ERR_OK){
  for(uint32_t i=0;i<n;i++){
   if(regions[i].begin<=f->arg[0]&&regions[i].end>=f->arg[0]&&regions[i].end-f->arg[0]>=3){lo=regions[i].begin;hi=regions[i].end;perm=regions[i].perms;found=true;}
   if(regions[i].begin<=rip&&regions[i].end>=rip){code=regions[i].begin;pcfound=true;}
  }
  if(regions)h_api->uc_free(regions);
 }
 bool readok=found&&(perm&UC_PROT_READ)&&!(f->arg[0]&3)&&h_api->uc_mem_read(h_uc,f->arg[0],&val,sizeof val)==UC_ERR_OK;
 /* Compare the private anonymous backing against the engine view. Do not
  * change the futex word or synthesize a wake. No host pointers logged. */
 uint32_t hostword=0;bool hostok=false;uint64_t brk=0,start_brk=0;
 if(proc.mm && pthread_rwlock_rdlock(&proc.mm->alloc_lock)==0){
  brk=proc.mm->current_brk;start_brk=proc.mm->start_brk;
  if(readok){unsigned char *host=dw037b_backing(f->arg[0]&~UINT64_C(4095),3);
   if(host){memcpy(&hostword,host+(f->arg[0]&4095),sizeof hostword);hostok=true;}}
  pthread_rwlock_unlock(&proc.mm->alloc_lock);
 }
 uint64_t stack[4]={0};bool stackok=false;
 if(sr==UC_ERR_OK&&sp<=UINT64_MAX-sizeof stack){
  uc_mem_region *r=NULL;uint32_t count=0;
  if(h_api->uc_mem_regions(h_uc,&r,&count)==UC_ERR_OK){
   for(uint32_t j=0;j<count;j++)if(r[j].begin<=sp&&r[j].end>=sp+sizeof stack-1&&(r[j].perms&UC_PROT_READ)){
    stackok=h_api->uc_mem_read(h_uc,sp,stack,sizeof stack)==UC_ERR_OK;break;}
   if(r)h_api->uc_free(r);
  }
 }
 uint32_t abiword=0;bool abiok=dw_copy_from_user(&abiword,f->arg[0],sizeof abiword)==0;
 dw_host_trace("NOAH039L1_ABI_WORD addr=%llx uc_ok=%u uc_word=%u abi_ok=%u abi_word=%u equal=%u",(unsigned long long)f->arg[0],readok?1u:0u,val,abiok?1u:0u,abiword,(readok&&abiok&&val==abiword)?1u:0u);
 dw039l1_flush("futex",f->arg[0]);
 dw_host_trace("NOAH039F2_FUTEX_BACKING addr=%llx uc_ok=%u uc_word=%u host_ok=%u host_word=%u brk_start=%llx brk=%llx timeout=%llx stack_ok=%u stack=%llx,%llx,%llx,%llx",
  (unsigned long long)f->arg[0],readok?1u:0u,val,hostok?1u:0u,hostword,
  (unsigned long long)start_brk,(unsigned long long)brk,(unsigned long long)f->arg[3],stackok?1u:0u,
  (unsigned long long)stack[0],(unsigned long long)stack[1],(unsigned long long)stack[2],(unsigned long long)stack[3]);
 dw_host_trace("NOAH039C1_FUTEX seq=%llu rip=%llx pcmap=%llx pcfound=%u sp=%llx bp=%llx fs=%llx regs=%d/%d/%d addr=%llx expected=2 read=%u word=%u map=%llx-%llx perm=%u tasks=%u hvf=%u",
  (unsigned long long)(dw035e3f_seq+1),(unsigned long long)rip,(unsigned long long)code,pcfound?1u:0u,
  (unsigned long long)sp,(unsigned long long)bp,(unsigned long long)fs,sr,br,fr,(unsigned long long)f->arg[0],readok?1u:0u,val,
  (unsigned long long)lo,(unsigned long long)hi,perm,(unsigned)proc.nr_tasks,dw039a_dl?1u:0u);
}

static void dw033y_run(void){
 unsigned forks=0,waits=0,execs=0;
 for(unsigned i=0;dw034b_interactive||i<(dw034a_full?200000u:4096u);i++){
  uint64_t rip=0,flags=0,ret=0;bool parent=getpid()==dw033y_leader;
  if(dw035e3i_enabled())dw9_checkpoint();
  dw033w_lock();
  if(has_sigpending())dw_prepare_pending_signal();
  else if(getenv("DARWIN_WSL_039D_AUTO")) (void)dw039c_after_write(true);
  dw_cpu_read_reg(DW_REG_RIP,&rip);dw033y_trap.hits=0;dw033y_trap.failed=false;dw033y_trap.trap=0;
  /* Count-bounded cooperative turns in rehearsal; retain the time watchdog.
   * The original single-task and non-rehearsal execution paths are unchanged. */
  bool rv_slice=dw035e3i_enabled()&&dw034d_fast;
  /* 039l3: single-task fast CPU slices retire a bounded number of
   * instructions instead of arming an asynchronous Unicorn timer.
   * Multi-task, rendezvous and slow-path execution remain unchanged.
   * The original loop still handles traps, errors and signal delivery. */
  bool dw039l3_counted=dw034d_fast&&!rv_slice&&!dw033w_dynamic&&proc.nr_tasks==1;
  uint64_t dw039l3_timeout=dw039l3_counted?0:(dw034d_fast?100000:5000000);
  size_t dw039l3_budget=dw039l3_counted?50000:(rv_slice?50000:(dw034d_fast?0:5000000));
  if(dw039l3_counted){
   static _Thread_local pid_t dw039l3_last_pid;
   pid_t dw039l3_pid=getpid();
   if(dw039l3_last_pid!=dw039l3_pid){
    dw039l3_last_pid=dw039l3_pid;
    dw_host_trace("NOAH039L3_CPU_SLICE count=50000 timeout_us=0");
   }
  }
  uc_err e=h_api->uc_emu_start(h_uc,rip,UINT64_MAX,dw039l3_timeout,dw039l3_budget);
  dw_cpu_read_reg(DW_REG_RIP,&rip);
  if(dw034a_full&&e==UC_ERR_OK&&!dw033y_trap.failed&&!dw033y_trap.hits){dw033w_unlock();continue;}
  if(dw034d_fast && e==UC_ERR_OK && !dw034d_normalize(h_uc,&dw033y_trap,&rip)){
   dw_host_trace("NOAH034D_TRAP_BOUNDARY_ERROR");_exit(98);
  }
  if(e!=UC_ERR_OK||dw033y_trap.failed||dw033y_trap.hits!=1||dw033y_trap.trap!=rip){dw_host_trace("NOAH033Y_CPU_ERROR rip=%llx err=%d",(unsigned long long)rip,(int)e);_exit(98);}
  struct dw_abi_frame f;dw_cpu_capture_syscall(&f);
  dw039c1_futex_diag(&f,rip);
  if(f.number==60||f.number==231)dw039l1_flush("exit",0);
  bool follow36=dw036b_pending!=0;
  if(follow36&&!dw036b_next_trap(&f,rip))_exit(98);
  bool tx36=dw036a_match(&f);
  if(dw039a_dl&&!dw039b_keep_syscall(f.number,tx36||((getenv("DARWIN_WSL_039C_AUTO")||getenv("DARWIN_WSL_039D_AUTO"))&&f.number==1)))dw039b_retire(f.number);
  if(tx36&&!dw036a_prepare(&f,rip))_exit(98);
  dw033w_unlock();
  dw_host_trace("NOAH033Y_TRAP nr=%llu",(unsigned long long)f.number);
  bool watch=dw034a_full && ((dw035e3i_enabled()&&f.number==24)||f.number==56||f.number==57||f.number==58||f.number==59||f.number==60||f.number==202||f.number==218||f.number==231||f.number==273||f.number==322);
  if(watch){++dw035e3f_seq;dw035e3f_event("ENTER",&f,0);}
  bool clone_gate=false;
  if(dw034a_full){
   /* The fixed full-root workload uses the original dispatcher, not the probe allowlist.
    * Keep the unintegrated normal-runtime thread path disabled; no security sandbox. */
   const char *opt=getenv("DARWIN_WSL_035E_THREADS");
   bool enabled=opt&&!strcmp(opt,"1");
   int reject=0;pid_t live_pid=0;
   if(enabled && f.number==435)reject=38; /* clone3: explicit legacy fallback */
    if(dw035e_threads && (f.number==57||f.number==58||f.number==59||f.number==322||
       (f.number==56 && !(f.arg[0]&UINT64_C(0x10000))))){
     /* Preserve the legacy clone flag allowlist and do not leave thread
      * mode on an unsupported process-clone request. */
     if(f.number==56 && (f.arg[0]&~UINT64_C(0x01300000))!=17)reject=95;
     else if(dw035e3i_enabled())reject=dw035e3i_rehearse(f.number==57,&live_pid);
     else reject=dw035e3e_quiesce();
    }
   if(f.number==56){
    if(enabled && (f.arg[0]&UINT64_C(0x10000))){
     if(getenv("DARWIN_WSL_040_PRODUCTION") && !getenv("DARWIN_WSL_040_THREAD_PROFILE")){
      reject=95;dw_host_trace("NOAH040_BROKER_THREAD_REFUSED_BEFORE_ADMISSION");
     }else if(f.arg[0]!=UINT64_C(0x3d0f00)&&f.arg[0]!=UINT64_C(0x13d0f00))reject=95;
     else {
      /* Separate admission gate: do NOT hold the CPU/map gate across clone.
       * Child bootstrap needs the map gate before publishing readiness. */
      if(pthread_mutex_lock(&dw035e2_admission))abort();clone_gate=true;
      if(dw035e_threads){
       dw033w_lock();bool full=dw033w_count>=DW035E1_MAX_ENGINES;dw033w_unlock();
       if(full){reject=11;dw_host_trace("NOAH035E1_CAPACITY_EAGAIN");}
      }else if(dw033v_child||mac_wait_single_task()!=0)reject=11;
      else {
       dw035e_threads=true;dw033v_frozen_maps=true;dw033w_dynamic=true;
       dw033w_lock();dw033w_register(h_uc);dw033w_unlock();
       dw_host_trace("NOAH035E_THREAD_MODE_ACTIVE");
      }
      if(!reject)dw_host_trace("NOAH035E2_CLONE_ADMIT worker=%d",dw033v_child);
     }
     }else if(reject||dw035e_threads){if(!reject)reject=95;}
     else if((f.arg[0]&~UINT64_C(0x01300000))!=17){dw_host_trace("NOAH034A_UNSUPPORTED_CLONE flags=%llx",(unsigned long long)f.arg[0]);_exit(98);}
   }
   if(reject){
    if(clone_gate&&pthread_mutex_unlock(&dw035e2_admission))abort();
    dw_cpu_read_reg(DW_REG_RFLAGS,&flags);dw_cpu_write_reg(DW_REG_RCX,rip+2);dw_cpu_write_reg(DW_REG_R11,flags);
    int result=live_pid>0?(int)live_pid:-reject;
    dw_cpu_write_reg(DW_REG_RAX,(uint64_t)(int64_t)result);dw_cpu_write_reg(DW_REG_RIP,rip+2);
    if(watch)dw035e3f_event(live_pid>0?"RETURN":"REJECT",&f,result);
    dw_host_trace("NOAH033Y_RETURN nr=%llu ret=%d",(unsigned long long)f.number,result);continue;
   }
   if(f.number==60||f.number==231)dw_host_trace("NOAH034A_EXIT status=%llu parent=%d",(unsigned long long)f.arg[0],parent);
  }else if(f.number==60||f.number==231){
   if(f.arg[0]>1||(dw033y_bash&&parent&&(forks!=2||waits!=2||execs!=0))||(dw033y_bash&&!parent&&execs!=1))_exit(98);
   dw_host_trace("NOAH033Y_EXIT status=%llu parent=%d forks=%u waits=%u execs=%u",(unsigned long long)f.arg[0],parent,forks,waits,execs);
  }else if(!(dw033y_bash?dw033t_allowed(&f,dw033y_leader):dw033m_allowed(&f,0))){dw_host_trace("NOAH033Y_POLICY_REJECT nr=%llu",(unsigned long long)f.number);_exit(98);}
  if(dw033y_bash&&(f.number==56||f.number==57||f.number==58)&&(!parent||forks>=2))_exit(98);
  if(dw033y_bash&&f.number==59&&(parent||execs))_exit(98);
  dw_cpu_read_reg(DW_REG_RFLAGS,&flags);dw_cpu_write_reg(DW_REG_RCX,rip+2);dw_cpu_write_reg(DW_REG_R11,flags);
  bool mutation=dw035e_threads&&(f.number==9||f.number==10||f.number==11||f.number==12||f.number==25||f.number==28||f.number==30||f.number==67||f.number==216||f.number==329);
  if(mutation)dw033w_lock();
  int tr=dw_noah_syscall_trap();dw_cpu_read_reg(DW_REG_RAX,&ret);
  const char *memdiag=getenv("DARWIN_WSL_039C1_FUTEX_DIAG");
  if(memdiag&&!strcmp(memdiag,"1")&&proc.nr_tasks==1&&proc.mm&&
     (f.number==9||f.number==10||f.number==11||f.number==12||f.number==25)){
   dw_host_trace("NOAH039F2_MM nr=%llu a0=%llx a1=%llx a2=%llx ret=%llx brk=%llx",
    (unsigned long long)f.number,(unsigned long long)f.arg[0],(unsigned long long)f.arg[1],
    (unsigned long long)f.arg[2],(unsigned long long)ret,(unsigned long long)proc.mm->current_brk);
  }
  if(tx36){uint64_t next;dw_cpu_read_reg(DW_REG_RIP,&next);if(tr||ret!=8||next!=rip+2)_exit(98);dw_host_trace("NOAH036A_DISPATCH req=%u ret=8 rip_advanced=1",dw036a_seq);}
  if(follow36){uint64_t next;dw_cpu_read_reg(DW_REG_RIP,&next);if(tr||(int64_t)ret<0||next!=rip+2)_exit(98);dw_host_trace("NOAH038B_QUERY_DISPATCH req=%u nr=%llu ret=%llu rip_advanced=1",dw036b_pending,(unsigned long long)f.number,(unsigned long long)ret);dw036b_pending=0;}
  if(tx36&&getenv("DARWIN_WSL_036B_HVF_MODULE")&&!dw036b_after_write()){dw_host_trace("NOAH036B_SLICE_ERROR req=%u",dw036a_seq);_exit(98);}
  if(!tx36&&!follow36&&!tr&&f.number==1&&ret==8&&getenv("DARWIN_WSL_039C_AUTO")){uint64_t next;dw_cpu_read_reg(DW_REG_RIP,&next);if(next==rip+2)(void)dw039c_after_write(false);}
  if(mutation)dw033w_unlock();
  if(clone_gate&&pthread_mutex_unlock(&dw035e2_admission))abort();
  if(watch)dw035e3f_event("RETURN",&f,(int64_t)ret);
  dw_host_trace("NOAH033Y_RETURN nr=%llu ret=%lld",(unsigned long long)f.number,(long long)(int64_t)ret);
  if(tr!=(f.number==15?-1:0))_exit(98);
  if(!dw034a_full&&(f.number==56||f.number==57||f.number==58)){if((int64_t)ret<0)_exit(98);if(getpid()==dw033y_leader){if(!ret)_exit(98);++forks;}else if(ret)_exit(98);}
  if(f.number==59&&!ret)++execs;
  if(f.number==61&&(int64_t)ret>0)++waits;
 }
 dw_host_trace("NOAH033Y_TRAP_LIMIT");_exit(98);
}

/* Link boundary: never pretend an unsupported legacy operation succeeded.
 * Normal boot, fork, exec and thread probes use the existing Unicorn paths.
 * Nested signal execution from a blocking host syscall still needs a portable loop. */
#if defined(DW_UNICORN_ONLY)
static void dw033z_unavailable(const char *where) __attribute__((__noreturn__));
static void dw033z_unavailable(const char *where){
 dw_host_trace("NOAH033Z_UNSUPPORTED_BOUNDARY %s",where);
 fprintf(stderr,"NOAH033Z_UNSUPPORTED_BOUNDARY %s\n",where);_exit(98);
}
void init_fpu(void){dw033z_unavailable("legacy init_fpu without Unicorn exec reset");}
void main_loop(int return_on_sigret){
 if(!return_on_sigret && h_uc && dw033y_selected())dw033y_run();
 dw033z_unavailable(return_on_sigret?"nested signal loop":"legacy CPU loop");
}
#endif
#undef DW_UC_API
