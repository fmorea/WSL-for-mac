#include "common.h"
#include "dw_threadstage.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <errno.h>

/* DARWIN_WSL_ASSERT_HOOK_015F4 */

extern void dw_assert_rtn(
    const char *, const char *,
    int, const char *)
    __attribute__((noreturn));

extern void dw_host_trace(
    const char *, ...);

#define __assert_rtn dw_assert_rtn

#include <ctype.h>

#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/resource.h>

#include "noah.h"

#include "guest-cpu-032.h"
#include "mm.h"
#include "x86/vm.h"
#include "guest-memory-032.h"
#include "elf.h"

#include "linux/common.h"
#include "linux/mman.h"
#include "linux/misc.h"
#include "linux/time.h"
#include "linux/fs.h"

void init_userstack(int argc, char *argv[], char **envp, uint64_t exe_base, const Elf64_Ehdr *ehdr, uint64_t global_offset, uint64_t interp_base);

static int
load_elf_interp(const char *data, ulong load_addr)
{
  const Elf64_Ehdr *h=(const Elf64_Ehdr *)data;
  uint64_t map_top=0;

  const Elf64_Phdr *p = (const Elf64_Phdr *)(data + h->e_phoff);

  for (int i = 0; i < h->e_phnum; i++) {
    if (p[i].p_type != PT_LOAD) {
      continue;
    }

    ulong p_vaddr = p[i].p_vaddr + load_addr;

    ulong mask = DW_GUEST_PAGE_SIZE - 1;
    ulong vaddr = p_vaddr & ~mask;
    ulong offset = p_vaddr & mask;
    ulong size = roundup(p[i].p_memsz + offset, DW_GUEST_PAGE_SIZE);

    int prot = 0;
    if (p[i].p_flags & PF_X) prot |= LINUX_PROT_EXEC;
    if (p[i].p_flags & PF_W) prot |= LINUX_PROT_WRITE;
    if (p[i].p_flags & PF_R) prot |= LINUX_PROT_READ;

    assert(vaddr != 0);
    do_mmap(vaddr, size, PROT_READ | PROT_WRITE, prot, LINUX_MAP_PRIVATE | LINUX_MAP_FIXED | LINUX_MAP_ANONYMOUS, -1, 0);

    copy_to_user(vaddr + offset, data + p[i].p_offset, p[i].p_filesz);

    map_top = MAX(map_top, roundup(vaddr + size, DW_GUEST_PAGE_SIZE));
  }

  dw_cpu_write_field(DW_FIELD_RIP, load_addr + h->e_entry);
  proc.mm->start_brk = map_top;

  return 0;
}

int
dw033m3_load_elf_at(Elf64_Ehdr *ehdr, int argc, char *argv[], char **envp, const char *interp_image, uint64_t dyn_bias)
{
  uint64_t map_top = 0;

  assert(IS_ELF(*ehdr));

  if (ehdr->e_type != ET_EXEC && ehdr->e_type != ET_DYN) {
    fprintf(stderr, "not an executable file");
    fflush(stderr);
    return -LINUX_ENOEXEC;
  }
  if (ehdr->e_machine != EM_X86_64) {
    fprintf(stderr, "not an x64 executable");
    fflush(stderr);
    return -LINUX_ENOEXEC;
  }

  Elf64_Phdr *p = (Elf64_Phdr *)((char *)ehdr + ehdr->e_phoff);

  uint64_t load_base = 0;
  bool load_base_set = false;

  ulong global_offset = 0;
  if (ehdr->e_type == ET_DYN) {
    /* NB: Program headers in elf files of ET_DYN can have 0 as their own p_vaddr. */
    if (!dyn_bias || (dyn_bias & 4095) || dyn_bias >= user_addr_max) return -LINUX_EINVAL;
    global_offset = dyn_bias;
  }

  for (int i = 0; i < ehdr->e_phnum; i++) {
    if (p[i].p_type != PT_LOAD) {
      continue;
    }

    ulong p_vaddr = p[i].p_vaddr + global_offset;

    ulong mask = DW_GUEST_PAGE_SIZE - 1;
    ulong vaddr = p_vaddr & ~mask;
    ulong offset = p_vaddr & mask;
    ulong size = roundup(p[i].p_memsz + offset, DW_GUEST_PAGE_SIZE);

    int prot = 0;
    if (p[i].p_flags & PF_X) prot |= LINUX_PROT_EXEC;
    if (p[i].p_flags & PF_W) prot |= LINUX_PROT_WRITE;
    if (p[i].p_flags & PF_R) prot |= LINUX_PROT_READ;

    assert(vaddr != 0);
    do_mmap(vaddr, size, PROT_READ | PROT_WRITE, prot, LINUX_MAP_PRIVATE | LINUX_MAP_FIXED | LINUX_MAP_ANONYMOUS, -1, 0);

    copy_to_user(vaddr + offset, (char *)ehdr + p[i].p_offset, p[i].p_filesz);

    if (! load_base_set) {
      load_base = p[i].p_vaddr - p[i].p_offset + global_offset;
      load_base_set = true;
    }
    map_top = MAX(map_top, roundup(vaddr + size, DW_GUEST_PAGE_SIZE));
  }

  assert(load_base_set);

  int i;
  bool interp = false;
  for (i = 0; i < ehdr->e_phnum; i++) {
    if (p[i].p_type == PT_INTERP) {
      interp = true;
      break;
    }
  }
  if (interp) {
    if(!interp_image)return -LINUX_ELIBBAD;
    int rc=load_elf_interp(interp_image,map_top);
    if(rc<0)return rc;
  }
  else {
    dw_cpu_write_field(DW_FIELD_RIP, ehdr->e_entry + global_offset);
    proc.mm->start_brk = map_top;
  }

  init_userstack(argc, argv, envp, load_base, ehdr, global_offset, interp ? map_top : 0);

  return 1;
}

int
load_elf(Elf64_Ehdr *ehdr, int argc, char *argv[], char **envp, const char *interp_image)
{
  return dw033m3_load_elf_at(ehdr, argc, argv, envp, interp_image, 0x400000);
}

/* WSL_023C3_ARGV: reserve three quarters of Noah's fixed guest stack. */
#define WSL023C3_ARG_MAX ((size_t)STACK_SIZE/4)
static int wsl023c3_budget(int argc,char **argv,char **envp)
{
  size_t remaining=WSL023C3_ARG_MAX;
  if(argc<0)return -LINUX_EINVAL;
  for(int kind=0;kind<2;kind++){
    char **v=kind?envp:argv;
    for(size_t i=0;kind?v[i]!=NULL:i<(size_t)argc;i++){
      size_t n=strnlen(v[i],LINUX_MAX_ARG_STRLEN);
      if(n==LINUX_MAX_ARG_STRLEN||n+1+sizeof(char *)>remaining)return -LINUX_E2BIG;
      remaining-=n+1+sizeof(char *);
    }
  }
  return 0;
}
static bool wsl023c3_blank(char c){return c==' '||c=='\t';}
static int wsl030ah_parse_script(const char *script,size_t len,char line[257],char **interpreter,char **option)
{
  /* Linux 5.1+ binfmt_script examines at most 256 bytes. One optional
     argument includes all internal whitespace, rather than shell splitting. */
  if(len<2)return -LINUX_ENOEXEC;
  size_t n=len<256?len:256;
  memcpy(line,script,n);line[n]=0;
  size_t end=2;while(end<n&&line[end]&&line[end]!='\n')end++;
  bool full=(end==256&&len>=256);
  while(end>2&&wsl023c3_blank(line[end-1]))end--;
  line[end]=0;
  char *interp=line+2;while(wsl023c3_blank(*interp))interp++;
  if(!*interp)return -LINUX_ENOEXEC;
  char *arg=interp;while(*arg&&!wsl023c3_blank(*arg))arg++;
  if(!*arg&&full&&end==256)return -LINUX_ENOEXEC;
  if(*arg){*arg++=0;while(wsl023c3_blank(*arg))arg++;}
  *interpreter=interp;*option=arg;return 0;
}
int
load_script(const char *script,size_t len,const char *elf_path,int argc,char *argv[],char **envp)
{
  char line[257],*interp,*arg;
  int parsed=wsl030ah_parse_script(script,len,line,&interp,&arg);
  if(parsed<0)return parsed;
  size_t tail=argc>0?(size_t)argc-1:0;
  size_t newargc=tail+2+(*arg!=0);
  char **v=calloc(newargc+1,sizeof *v);if(!v)return -LINUX_ENOMEM;
  size_t i=0;v[i++]=interp;if(*arg)v[i++]=arg;v[i++]=(char *)elf_path;
  if(tail)memcpy(v+i,argv+1,tail*sizeof *v);
  int rc=do_exec(v[0],(int)newargc,v,envp);free(v);return rc;
}

uint64_t
push(const void *data, size_t n)
{
  uint64_t size = roundup(n, 8);
  uint64_t rsp;

  assert(data != 0);

  dw_cpu_read_reg(DW_REG_RSP, &rsp);
  rsp -= size;
  dw_cpu_write_reg(DW_REG_RSP, rsp);

  if(copy_to_user(rsp,data,n))_exit(127);

  return rsp;
}

void
init_userstack(int argc, char *argv[], char **envp, uint64_t exe_base, const Elf64_Ehdr *ehdr, uint64_t global_offset, uint64_t interp_base)
{
  static const uint64_t zero = 0;

  do_mmap(STACK_TOP - STACK_SIZE, STACK_SIZE, PROT_READ | PROT_WRITE, LINUX_PROT_READ | LINUX_PROT_WRITE, LINUX_MAP_PRIVATE | LINUX_MAP_FIXED | LINUX_MAP_ANONYMOUS, -1, 0);

  dw_cpu_write_reg(DW_REG_RSP, STACK_TOP);
  dw_cpu_write_reg(DW_REG_RBP, STACK_TOP);

  /* DARWIN_WSL_ELF_STACK_015F4 */
  char random[16];

  /*
   * AT_RANDOM must contain initialized,
   * unpredictable bytes.
   */
  arc4random_buf(random, sizeof random);

  uint64_t rand_ptr = push(random, sizeof random);

  char **renvp;
  for (renvp = envp; *renvp; ++renvp)
    ;

  uint64_t total = 0, args_total = 0;

  for (int i = 0; i < argc; ++i) {
    total += strlen(argv[i]) + 1;
  }
  args_total = total;
  for (char **e = envp; *e; ++e) {
    total += strlen(*e) + 1;
  }

  /* Direct bounded copies to guest stack: no host VLA. */
  uint64_t args_start;
  dw_cpu_read_reg(DW_REG_RSP,&args_start);
  args_start-=roundup(total,8);
  dw_cpu_write_reg(DW_REG_RSP,args_start);
  uint64_t off=0;
  for(int i=0;i<argc;i++){
    size_t n=strlen(argv[i])+1;
    if(copy_to_user(args_start+off,argv[i],n))_exit(127);
    off+=n;
  }
  for(char **e=envp;*e;e++){
    size_t n=strlen(*e)+1;
    if(copy_to_user(args_start+off,*e,n))_exit(127);
    off+=n;
  }
  uint64_t args_end=args_start+args_total,env_end=args_start+total;

  uint32_t ids[4];
  extern void wsl023c_auxids(uint32_t *);
  wsl023c_auxids(ids);
  Elf64_Auxv aux[] = {
    { 11, ids[0] }, /* AT_UID */
    { 12, ids[1] }, /* AT_EUID */
    { 13, ids[2] }, /* AT_GID */
    { 14, ids[3] }, /* AT_EGID */
    { 23, ids[0]!=ids[1] || ids[2]!=ids[3] }, /* AT_SECURE: ID mismatch only */
    { AT_BASE, interp_base },
    { AT_ENTRY, ehdr->e_entry + global_offset },
    { AT_PHDR, exe_base + ehdr->e_phoff },
    { AT_PHENT, ehdr->e_phentsize },
    { AT_PHNUM, ehdr->e_phnum },
    { AT_PAGESZ, DW_GUEST_PAGE_SIZE },
    { AT_RANDOM, rand_ptr },
    { AT_NULL, 0 },
  };

  
  /*
   * The initial process stack, unlike a
   * function-entry stack, must be aligned
   * to a 16-byte boundary.
   *
   * Account for argc, argv, envp, both
   * NULL terminators and the aux vector.
   */

  uint64_t current_rsp;

  dw_cpu_read_reg(
      DW_REG_RSP, &current_rsp);

  uint64_t stack_words =
      1 + (uint64_t)argc + 1 +
      (uint64_t)(renvp - envp) + 1;

  uint64_t table_bytes =
      stack_words * sizeof(uint64_t)
      + sizeof aux;

  if ((current_rsp - table_bytes) & 15)
    push(&zero, sizeof zero);


  push(aux, sizeof aux);

  push(&zero, sizeof zero);

  uint64_t ptr = env_end;
  for(char **e=renvp;e!=envp;){
    --e;ptr-=strlen(*e)+1;push(&ptr,sizeof ptr);
  }

  push(&zero, sizeof zero);

  ptr = args_end;
  for (int i = argc - 1; i >= 0; --i) {
    ptr -= strlen(argv[i]) + 1;
    push(&ptr, sizeof ptr);
  }

  uint64_t argc64 = argc;
  push(&argc64, sizeof argc64);

  uint64_t final_rsp;

  dw_cpu_read_reg(
      DW_REG_RSP, &final_rsp);

  assert((final_rsp & 15) == 0);

}

static void
init_reg_state(void)
{
  dw_cpu_write_reg(DW_REG_RAX, 0);
  dw_cpu_write_reg(DW_REG_RBX, 0);
  dw_cpu_write_reg(DW_REG_RCX, 0);
  dw_cpu_write_reg(DW_REG_RDX, 0);
  dw_cpu_write_reg(DW_REG_RSI, 0);
  dw_cpu_write_reg(DW_REG_RDI, 0);
  dw_cpu_write_reg(DW_REG_R8, 0);
  dw_cpu_write_reg(DW_REG_R9, 0);
  dw_cpu_write_reg(DW_REG_R10, 0);
  dw_cpu_write_reg(DW_REG_R11, 0);
  dw_cpu_write_reg(DW_REG_R12, 0);
  dw_cpu_write_reg(DW_REG_R13, 0);
  dw_cpu_write_reg(DW_REG_R14, 0);
  dw_cpu_write_reg(DW_REG_R15, 0);

  dw_cpu_write_field(DW_FIELD_FS, 0);
  dw_cpu_write_field(DW_FIELD_ES, 0);
  dw_cpu_write_field(DW_FIELD_GS, 0);
  dw_cpu_write_field(DW_FIELD_DS, 0);
  dw_cpu_write_field(DW_FIELD_CS, GSEL(SEG_CODE, 0));
  dw_cpu_write_field(DW_FIELD_DS, GSEL(SEG_DATA, 0));

  dw_cpu_write_field(DW_FIELD_FS_BASE, 0);
  dw_cpu_write_field(DW_FIELD_GS_BASE, 0);

  dw_cpu_write_field(DW_FIELD_LDTR, 0);

  init_fpu();
}

static void
prepare_newproc(void)
{
  /* Reinitialize proc and task structures */
  /* Not handling locks seriously now because multi-thread execve is not implemented yet */
  if(dw_threadstage_enabled())dw_robust_exit();
  extern void dw_e2_exec_reset(void);
  dw_e2_exec_reset();
  extern void dw4_barrier_exec(void);dw4_barrier_exec();
  proc.nr_tasks = 1;
  destroy_mm(proc.mm); // munlock is also done by unmapping mm
  init_mm(proc.mm);
  extern bool dw033s_exec_reset_cpu(void);
  if(!dw033s_exec_reset_cpu())init_reg_state();
  reset_signal_state();
  // TODO: destroy LDT if it is implemented

  /* task.tid = getpid(); */
  task.clear_child_tid = task.set_child_tid = 0;
  task.robust_list = 0;
  close_cloexec();
}

extern void wsl_record_exec(const char *, int, char **);
extern int wsl023c_exec_open(const char *,int *);
/* Validate basic ELF shape before destroying the old address space.
 * Not a full ELF verifier; interpreter and map failures can still be fatal. */
static int wsl023c_elf_ok(const char *data,size_t size)
{
  if(size<sizeof(Elf64_Ehdr))return -LINUX_ENOEXEC;
  const Elf64_Ehdr *h=(const Elf64_Ehdr *)data;
  if(h->e_ident[4]!=2||h->e_ident[5]!=1||h->e_machine!=EM_X86_64||
      (h->e_type!=ET_EXEC&&h->e_type!=ET_DYN)||h->e_phentsize!=sizeof(Elf64_Phdr)||
      !h->e_phnum||h->e_phoff>size||h->e_phnum>(size-h->e_phoff)/sizeof(Elf64_Phdr))return -LINUX_ENOEXEC;
  const Elf64_Phdr *p=(const Elf64_Phdr *)(data+h->e_phoff);bool load=false;
  for(unsigned i=0;i<h->e_phnum;i++){
    if(p[i].p_type!=PT_LOAD&&p[i].p_type!=PT_INTERP)continue;
    if(p[i].p_offset>size||p[i].p_filesz>size-p[i].p_offset)return -LINUX_ENOEXEC;
    if(p[i].p_type==PT_LOAD){if(p[i].p_filesz>p[i].p_memsz||p[i].p_vaddr>UINT64_MAX-p[i].p_memsz)return -LINUX_ENOEXEC;load=true;}
    else if(!p[i].p_filesz||p[i].p_filesz>LINUX_PATH_MAX||data[p[i].p_offset+p[i].p_filesz-1])return -LINUX_ENOEXEC;
  }
  return load?0:-LINUX_ENOEXEC;
}
/* WSL_023C2_PREFLIGHT: bounded private image copies, not a live mmap. */
#define WSL023C2_IMAGE_MAX (128ULL*1024*1024)
static int wsl023c2_image(int fd,const struct stat *st,char **out)
{
  *out=NULL;
  if(st->st_size<2)return -LINUX_ENOEXEC;
  if((uint64_t)st->st_size>WSL023C2_IMAGE_MAX)return -LINUX_E2BIG;
  size_t size=(size_t)st->st_size,off=0;
  char *data=malloc(size);if(!data)return -LINUX_ENOMEM;
  while(off<size){
    ssize_t n=pread(fd,data+off,size-off,(off_t)off);
    if(n<0&&errno==EINTR)continue;
    if(n<=0){int rc=n<0?-darwin_to_linux_errno(errno):-LINUX_EIO;free(data);return rc;}
    off+=(size_t)n;
  }
  *out=data;return 0;
}
/* Snapshot both the main image and PT_INTERP using the same metadata lease. */
extern int wsl023e3_snapshot_begin(int,int *,struct stat *,int *,int *,uint32_t *);
extern int wsl023e3_snapshot_end(int,const struct stat *,int);
static int wsl023e3_image(int fd,int *managed,struct stat *st,char **out,int *token,uint32_t attr[3])
{
  int lease=-1;*out=NULL;
  int rc=wsl023e3_snapshot_begin(fd,managed,st,&lease,token,attr);
  if(rc<0)return rc;
  rc=wsl023c2_image(fd,st,out);
  int check=wsl023e3_snapshot_end(fd,st,lease);
  if(rc>=0&&check<0){free(*out);*out=NULL;rc=check;}
  if(rc<0&&*token>=0){close(*token);*token=-1;}
  return rc;
}
/* Bound the mapping arithmetic to the address space already used by Noah. */
static int wsl023c2_layout(const char *data,uint64_t base,uint64_t *top)
{
  const Elf64_Ehdr *h=(const Elf64_Ehdr *)data;
  const Elf64_Phdr *p=(const Elf64_Phdr *)(data+h->e_phoff);
  uint64_t hi=0,limit=STACK_TOP-STACK_SIZE,mask=DW_GUEST_PAGE_SIZE-1;
  for(unsigned i=0;i<h->e_phnum;i++){
    if(p[i].p_type!=PT_LOAD)continue;
    if(p[i].p_vaddr>limit||base>limit-p[i].p_vaddr)return -LINUX_ENOEXEC;
    uint64_t va=base+p[i].p_vaddr;
    if(!(va&~mask)||p[i].p_memsz>limit-va)return -LINUX_ENOEXEC;
    uint64_t end=(va+p[i].p_memsz+mask)&~mask;
    if(end>limit||end<=(va&~mask))return -LINUX_ENOEXEC;
    if(end>hi)hi=end;
  }
  if(!hi)return -LINUX_ENOEXEC;
  *top=hi;return 0;
}
/* 030af: bounded dynamic descriptor images. All arithmetic is checked
 * before prepare_newproc; the existing ELF loader owns the actual mapping. */
static bool wsl030af_enabled(void)
{
  const char *v=getenv("DARWIN_WSL_MEMFD_DYNAMIC_030AF");return v&&!strcmp(v,"1");
}
static int wsl030af_layout(const char *data,uint64_t base,bool interpreter,uint64_t *mapped)
{
  const Elf64_Ehdr *h=(const Elf64_Ehdr *)data;
  const Elf64_Phdr *p=(const Elf64_Phdr *)(data+h->e_phoff);
  uint64_t top=0,total=0,mask=DW_GUEST_PAGE_SIZE-1;
  if(h->e_phnum>128)return -LINUX_EOPNOTSUPP;
  if(interpreter&&h->e_type!=ET_DYN)return -LINUX_ELIBBAD;
  int rc=wsl023c2_layout(data,base,&top);if(rc<0)return rc;
  bool entry=false,first=true,headers=false;unsigned interps=0;
  uint64_t phend=h->e_phoff+(uint64_t)h->e_phnum*sizeof(Elf64_Phdr);
  for(unsigned i=0;i<h->e_phnum;i++){
    if(p[i].p_type==PT_INTERP){
      if(interpreter||++interps>1)return -LINUX_ENOEXEC;
      if(p[i].p_filesz<2||data[p[i].p_offset]!='/'||
         memchr(data+p[i].p_offset,0,p[i].p_filesz-1))return -LINUX_EOPNOTSUPP;
    }
    if(p[i].p_type!=PT_LOAD)continue;
    uint64_t va=base+p[i].p_vaddr,start=va&~mask,end=(va+p[i].p_memsz+mask)&~mask;
    if((p[i].p_vaddr&mask)!=(p[i].p_offset&mask))return -LINUX_ENOEXEC;
    if(first){
      /* load_elf computes AT_PHDR from the first LOAD. */
      if(p[i].p_offset!=0)return -LINUX_EOPNOTSUPP;
      headers=p[i].p_filesz>=phend;first=false;
    }
    if(end-start>WSL023C2_IMAGE_MAX-total)return -LINUX_E2BIG;
    total+=end-start;
    for(unsigned j=0;j<i;j++)if(p[j].p_type==PT_LOAD){
      uint64_t a=(base+p[j].p_vaddr)&~mask,b=(base+p[j].p_vaddr+p[j].p_memsz+mask)&~mask;
      if(start<b&&a<end)return -LINUX_EOPNOTSUPP;
    }
    if((p[i].p_flags&PF_X)&&h->e_entry>=p[i].p_vaddr&&h->e_entry-p[i].p_vaddr<p[i].p_filesz)entry=true;
  }
  if(!entry||(!interpreter&&interps&&!headers))return -LINUX_ENOEXEC;
  *mapped=total;return 0;
}

static int wsl023c2_interp(const char *data,char **image,int *token,bool bounded,uint64_t main_mapped)
{
  *image=NULL;*token=-1;
  const Elf64_Ehdr *h=(const Elf64_Ehdr *)data;
  const Elf64_Phdr *p=(const Elf64_Phdr *)(data+h->e_phoff);
  uint64_t top=0,unused=0;
  int rc=wsl023c2_layout(data,h->e_type==ET_DYN?0x400000:0,&top);
  if(rc<0)return rc;
  const Elf64_Phdr *interp=NULL;
  for(unsigned i=0;i<h->e_phnum;i++)if(p[i].p_type==PT_INTERP){
    if(interp||p[i].p_filesz<2)return -LINUX_ENOEXEC;
    interp=&p[i];
  }
  if(!interp)return 0;
  int managed=0,fd=wsl023c_exec_open(data+interp->p_offset,&managed);
  if(fd<0)return fd;
  struct stat st;char *loaded=NULL;uint32_t ignored[3];
  rc=wsl023e3_image(fd,&managed,&st,&loaded,token,ignored);
  vkern_close(fd);
  if(rc<0)return rc==-LINUX_ENOEXEC?-LINUX_EIO:rc;
  if((size_t)st.st_size<sizeof(Elf64_Ehdr)){free(loaded);if(*token>=0)close(*token);*token=-1;return -LINUX_EIO;}
  if(st.st_size<4||memcmp(loaded,ELFMAG,4)||wsl023c_elf_ok(loaded,(size_t)st.st_size)<0||
     wsl023c2_layout(loaded,top,&unused)<0){free(loaded);if(*token>=0)close(*token);*token=-1;return -LINUX_ELIBBAD;}
  if(bounded){
    uint64_t bytes=0;
    rc=wsl030af_layout(loaded,top,true,&bytes);
    if(rc<0||bytes>WSL023C2_IMAGE_MAX-main_mapped){
      free(loaded);if(*token>=0)close(*token);*token=-1;
      return rc<0?rc:-LINUX_E2BIG;
    }
  }
  *image=loaded;return 0;
}
static _Thread_local unsigned wsl023c_script_depth;
/* Native OFD lease inherited by fork; release on next successful exec. */
static int e5_executable=-1;
/* E6: derive virtual set-ID changes from the locked image snapshot.
 * SGID without group execute is not a credential transition on Linux. */
static unsigned wsl023e6_mask(uint32_t mode,int nnp)
{
  if(nnp)return 0;
  return ((mode&04000)?1u:0u)|(((mode&02010)==02010)?2u:0u);
}



/* 030ab: bounded static ELF snapshot through a borrowed guest FD. */
static bool wsl030ab_enabled(void)
{
  const char *v=getenv("DARWIN_WSL_MEMFD_ELF_030AB");return v&&!strcmp(v,"1");
}
extern int wsl030ab_exec_begin(int,struct stat *,int *,bool *);
extern void wsl030ab_exec_unpin(void);
static int wsl030ab_image(int guest,struct stat *st,char **out,bool *cloexec)
{
  int lease=-1;*out=NULL;
  int host=wsl030ab_exec_begin(guest,st,&lease,cloexec);if(host<0)return host;
  int rc=wsl023c2_image(host,st,out);
  int check=wsl023e3_snapshot_end(host,st,lease);
  wsl030ab_exec_unpin();
  if(rc>=0&&check<0){free(*out);*out=NULL;rc=check;}
  return rc;
}
/* The legacy loader accepts broad ELF layouts. Keep this new descriptor
 * entry point bounded until dynamic images and overlapping LOADs are
 * supported and audited. Validate before destroying the old guest mm. */
static int wsl030ab_static(const char *data)
{
  const Elf64_Ehdr *h=(const Elf64_Ehdr *)data;
  const Elf64_Phdr *p=(const Elf64_Phdr *)(data+h->e_phoff);
  if(h->e_type!=ET_EXEC)return -LINUX_EOPNOTSUPP;
  if(h->e_phnum>128)return -LINUX_EOPNOTSUPP;
  uint64_t top=0,total=0,mask=DW_GUEST_PAGE_SIZE-1;
  int rc=wsl023c2_layout(data,0,&top);if(rc<0)return rc;
  bool entry=false;
  for(unsigned i=0;i<h->e_phnum;i++){
    if(p[i].p_type==PT_INTERP)return -LINUX_EOPNOTSUPP;
    if(p[i].p_type!=PT_LOAD)continue;
    uint64_t start=p[i].p_vaddr&~mask,end=(p[i].p_vaddr+p[i].p_memsz+mask)&~mask;
    if((p[i].p_vaddr&mask)!=(p[i].p_offset&mask))return -LINUX_ENOEXEC;
    if(end-start>WSL023C2_IMAGE_MAX-total)return -LINUX_E2BIG;
    total+=end-start;
    for(unsigned j=0;j<i;j++)if(p[j].p_type==PT_LOAD){
      uint64_t a=p[j].p_vaddr&~mask,b=(p[j].p_vaddr+p[j].p_memsz+mask)&~mask;
      if(start<b&&a<end)return -LINUX_EOPNOTSUPP;
    }
    if((p[i].p_flags&PF_X)&&h->e_entry>=p[i].p_vaddr&&h->e_entry-p[i].p_vaddr<p[i].p_filesz)entry=true;
  }
  return entry?0:-LINUX_ENOEXEC;
}

/* 030ah: script admission only. Do not start an interpreter while the
 * independent same-inode read-only reopen is unavailable. The generated
 * /dev/fd path is specific to AT_EMPTY_PATH; proc pathname execution has
 * different CLOEXEC behavior and remains unsupported here. */
static int wsl030ah_script_admit(const char *data,size_t size,const char *path,bool cloexec)
{
  const char *gate=getenv("DARWIN_WSL_MEMFD_SCRIPT_030AH");
  if(!gate||strcmp(gate,"1"))return -LINUX_EOPNOTSUPP;
  char line[257],*interp,*arg;
  int rc=wsl030ah_parse_script(data,size,line,&interp,&arg);if(rc<0)return rc;
  if(cloexec&&!strncmp(path,"/dev/fd/",8))return -LINUX_ENOENT;
  if(interp[0]!='/')return -LINUX_EOPNOTSUPP;
  int managed=0,fd=wsl023c_exec_open(interp,&managed);
  if(fd<0)return fd;
  vkern_close(fd);
  /* No fake reopen, no native exec and no copy substituted for the inode. */
  return -LINUX_EOPNOTSUPP;
}

static int
wsl030ab_exec_source(const char *elf_path, int argc, char *argv[], char **envp, bool descriptor,int guestfd)
{
  int err;
  int fd;
  struct stat st;
  char *data=NULL,*interp_image=NULL;
  int main_token=-1,interp_token=-1;
  uint32_t attr[3]={0};unsigned change=0;
  const char *e6=getenv("DARWIN_WSL_SETID_EXEC_023E6");
  bool setid_profile=e6&&!strcmp(e6,"1");
  
  int managed=0;bool descriptor_cloexec=false;
  if(proc.nr_tasks>1)return -LINUX_EINVAL;
  err=wsl023c3_budget(argc,argv,envp);if(err<0)return err;
  fd=-1;
  if(descriptor){
    err=wsl030ab_image(guestfd,&st,&data,&descriptor_cloexec);if(err<0)return err;
    /* Preserve guest identity, never use backing inode set-ID/caps. */
    managed=1;
  } else {
    fd=wsl023c_exec_open(elf_path,&managed);
    if(fd<0)return fd;
    err=wsl023e3_image(fd,&managed,&st,&data,&main_token,attr);
    if(err<0){vkern_close(fd);return err;}
  }
  if(data[0]=='#'&&data[1]=='!'){
    if(descriptor){err=wsl030ah_script_admit(data,(size_t)st.st_size,elf_path,descriptor_cloexec);goto reject;}
    if(main_token>=0)close(main_token);
    vkern_close(fd);
    if(wsl023c_script_depth>=4)err=-LINUX_ELOOP;
    else {++wsl023c_script_depth;err=load_script(data,st.st_size,elf_path,argc,argv,envp);--wsl023c_script_depth;}
    free(data);return err;
  }
  if(st.st_size<4||memcmp(data,ELFMAG,4)){err=-LINUX_ENOEXEC;goto reject;}
  err=wsl023c_elf_ok(data,st.st_size);if(err<0)goto reject;
  bool dynamic=descriptor&&wsl030af_enabled();
  uint64_t main_mapped=0;
  if(descriptor){
    const Elf64_Ehdr *h=(const Elf64_Ehdr *)data;
    err=dynamic?wsl030af_layout(data,h->e_type==ET_DYN?0x400000:0,false,&main_mapped):wsl030ab_static(data);
    if(err<0)goto reject;
  }
  /* Default remains the earlier fail-closed profile. The opt-in profile
   * permits only virtual changes from a managed, leased ELF, never native
   * set-ID. Scripts already recursed using the interpreter credentials. */
  extern int wsl023c2_nnp(void);
  extern int wsl023e6_exec_policy(void);
  if((managed&2)&&!wsl023c2_nnp()){
    if(!setid_profile){err=-LINUX_EOPNOTSUPP;goto reject;}
    change=wsl023e6_mask(attr[2],0);
    if(change){
      if(main_token<0){err=-LINUX_EOPNOTSUPP;goto reject;}
      err=wsl023e6_exec_policy();if(err<0)goto reject;
    }
  }
  if(setid_profile&&!managed&&(st.st_mode&06000)){err=-LINUX_EOPNOTSUPP;goto reject;}
  err=wsl023c2_interp(data,&interp_image,&interp_token,dynamic,main_mapped);if(err<0)goto reject;
  unsigned cap_plan[3]={0};
  extern int mac_exec_prepare(int,unsigned *);
  extern void mac_exec_commit(const unsigned *);
  if(!descriptor){err=mac_exec_prepare(fd,cap_plan);if(err<0)goto reject;}
  if(change&&cap_plan[0]){err=-LINUX_EOPNOTSUPP;goto reject;}
  if(fd>=0)vkern_close(fd);
  dw_host_trace("EXEC_BEGIN path=%s argc=%d",elf_path,argc);
  prepare_newproc();
  dw_host_trace("EXEC_PREPARE_COMPLETE path=%s",elf_path);
  /* Managed ordinary exec preserves virtual real/effective IDs. No host
     set-ID is derived from the backing inode. Legacy host path unchanged. */
  if(!managed)drop_privilege();
  else {
    /* The old image is gone: install the complete virtual identity before
       load_elf builds AT_UID/EUID/GID/EGID/SECURE in the new user stack. */
    extern void wsl023e6_cred_commit(unsigned,uint32_t,uint32_t);
    wsl023e6_cred_commit(change,attr[0],attr[1]);
  }
  if((err=load_elf((Elf64_Ehdr *)data,argc,argv,envp,interp_image))<0){free(interp_image);free(data);_exit(127);}
  free(interp_image);
  if(interp_token>=0)close(interp_token);
  if(e5_executable>=0)close(e5_executable);
  e5_executable=main_token;
  mac_exec_commit(cap_plan);
  wsl_record_exec(elf_path,argc,argv);
  extern int wsl023c2_nnp(void);
  if(!managed&&(st.st_mode&04000)&&!wsl023c2_nnp())elevate_privilege();
  free(data);
  proc.mm->current_brk = proc.mm->start_brk;

  uint64_t entry_rip;
  uint64_t entry_rsp;

  dw_cpu_read_reg(
      DW_REG_RIP, &entry_rip);

  dw_cpu_read_reg(
      DW_REG_RSP, &entry_rsp);

  dw_host_trace(
      "EXEC_READY path=%s "
      "rip=0x%llx rsp=0x%llx",
      elf_path,
      (unsigned long long)entry_rip,
      (unsigned long long)entry_rsp);

  extern void wsl_cred_exec(void);
  wsl_cred_exec();

  return 0;
 reject:
  if(main_token>=0)close(main_token);if(interp_token>=0)close(interp_token);
  free(interp_image);free(data);if(fd>=0)vkern_close(fd);return err;
}

int do_exec(const char *elf_path,int argc,char *argv[],char **envp)
{
  const char prefix[]="/proc/self/fd/";
  if(wsl030ab_enabled()&&!strncmp(elf_path,prefix,sizeof prefix-1)){
    const char *q=elf_path+sizeof prefix-1;unsigned n=0;
    if(*q){
      const char *r=q;
      for(;*r>='0'&&*r<='9';r++){
        unsigned digit=(unsigned)(*r-'0');
        if(n>(2147483647u-digit)/10u)return -LINUX_ENOENT;
        n=n*10u+digit;
      }
      if(!*r){
        int rc=wsl030ab_exec_source(elf_path,argc,argv,envp,true,(int)n);
        return rc==-LINUX_EBADF?-LINUX_ENOENT:rc;
      }
    }
  }
  return wsl030ab_exec_source(elf_path,argc,argv,envp,false,-1);
}

static void wsl023c3_free(char **v,size_t n)
{
  if(v){for(size_t i=0;i<n;i++)free(v[i]);free(v);}
}
static int wsl023c3_copyvec(gaddr_t guest,char ***out,size_t *count,size_t *remaining)
{
  size_t cap=16,n=0;int rc=0;
  char **v=calloc(cap,sizeof *v);if(!v)return -LINUX_ENOMEM;
  if(guest)for(;;){
    gaddr_t addr;
    if(n>(UINT64_MAX-guest)/sizeof(gaddr_t)||copy_from_user(&addr,guest+n*sizeof(gaddr_t),sizeof addr)){rc=-LINUX_EFAULT;goto fail;}
    if(!addr)break;
    ssize_t len=strnlen_user(addr,LINUX_MAX_ARG_STRLEN);
    if(len<=0){rc=-LINUX_EFAULT;goto fail;}
    if((size_t)len>LINUX_MAX_ARG_STRLEN||(size_t)len+sizeof(char *)>*remaining){rc=-LINUX_E2BIG;goto fail;}
    if(n+1==cap){
      size_t next=cap*2;char **tmp=realloc(v,next*sizeof *v);
      if(!tmp){rc=-LINUX_ENOMEM;goto fail;}v=tmp;cap=next;
    }
    char *str=malloc((size_t)len);if(!str){rc=-LINUX_ENOMEM;goto fail;}
    if(copy_from_user(str,addr,len)){free(str);rc=-LINUX_EFAULT;goto fail;}
    if(str[len-1]!=0){free(str);rc=-LINUX_E2BIG;goto fail;}
    v[n++]=str;*remaining-=(size_t)len+sizeof(char *);
  }
  v[n]=NULL;*out=v;*count=n;return 0;
 fail:wsl023c3_free(v,n);return rc;
}
static int wsl030ab_exec_user(const char *elf_path,gaddr_t gargv,gaddr_t genvp,bool descriptor,int fd)
{
  char **argv=NULL,**envp=NULL;size_t argc=0,envc=0,remaining=WSL023C3_ARG_MAX;
  int err=wsl023c3_copyvec(gargv,&argv,&argc,&remaining);if(err<0)goto done;
  err=wsl023c3_copyvec(genvp,&envp,&envc,&remaining);if(err<0)goto done;
  /* Current Linux supplies an empty argv[0] for an empty vector. */
  if(!argc){argv[0]=strdup("");if(!argv[0]){err=-LINUX_ENOMEM;goto done;}argc=1;argv[1]=NULL;}
  err=descriptor?wsl030ab_exec_source(elf_path,(int)argc,argv,envp,true,fd):do_exec(elf_path,(int)argc,argv,envp);
  if(err>=0){uint64_t entry;dw_cpu_read_reg(DW_REG_RIP,&entry);dw_cpu_write_reg(DW_REG_RIP,entry-2);}
 done:wsl023c3_free(envp,envc);wsl023c3_free(argv,argc);return err;
}

DEFINE_SYSCALL(execve,gstr_t,gelf_path,gaddr_t,gargv,gaddr_t,genvp)
{
  char elf_path[LINUX_PATH_MAX];
  ssize_t pathlen=strncpy_from_user(elf_path,gelf_path,sizeof elf_path);
  if(pathlen<0)return -LINUX_EFAULT;
  if((size_t)pathlen>=sizeof elf_path)return -LINUX_ENAMETOOLONG;
  return wsl030ab_exec_user(elf_path,gargv,genvp,false,-1);
}

/* Reuse the existing guest ELF loader. Never fall back to host exec. */
DEFINE_SYSCALL(execveat,int,fd,gstr_t,path,gaddr_t,argv,gaddr_t,envp,int,flags){
 const char *v=getenv("DARWIN_WSL_EXECAT_EXPERIMENTAL");
 if(!v||strcmp(v,"1"))return -LINUX_ENOSYS;
 if(flags&~(0x1000|0x100))return -LINUX_EINVAL;
 if(flags&0x100)return -LINUX_EOPNOTSUPP;
 char p[LINUX_PATH_MAX];ssize_t n=strncpy_from_user(p,path,sizeof p);
 if(n<0)return -LINUX_EFAULT;
 if(n>=sizeof p)return -LINUX_ENAMETOOLONG;
 if(!n){
   if(!(flags&0x1000))return -LINUX_ENOENT;
   if(!wsl030ab_enabled())return -LINUX_EOPNOTSUPP;
   char name[64];snprintf(name,sizeof name,"/dev/fd/%d",fd);
   return wsl030ab_exec_user(name,argv,envp,true,fd);
 }
 if(p[0]!='/'&&fd!=-100)return -LINUX_EOPNOTSUPP;
 if(!argv||!envp)return -LINUX_EFAULT;
 return sys_execve(path,argv,envp);
}
