#ifndef WSL_AMD64_H
#define WSL_AMD64_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error This wire decoder requires a little-endian host
#endif
typedef struct {
 unsigned char ident[16]; uint16_t type,machine; uint32_t version;
 uint64_t entry,phoff,shoff; uint32_t flags;
 uint16_t ehsize,phsize,count,shsize,shcount,shstr;
} ws_eh;
typedef struct {uint32_t type,flags;uint64_t off,va,pa,filesz,memsz,align;} ws_ph;
_Static_assert(sizeof(ws_eh)==64 && sizeof(ws_ph)==56,"AMD64 ABI");
#define ELF_PHDR_TABLE_MAX 65536
#include "checked.h"
#undef ELF_PHDR_TABLE_MAX
#define WS_PLATFORM "x86_64"
typedef struct {
 ws_eh e; ws_ph *segments; unsigned count;
 uint64_t bias,entry,phdr,top;
 char interp[4096];
} ws_plan;
static void ws_free(ws_plan *p){free(p->segments);memset(p,0,sizeof *p);}
/* Caller supplies a fresh plan and frees even after failure. Linux errno. */
static int ws_plan_elf(ws_plan *p,const void *mem,size_t len,bool loader,
                       uint64_t base,uint64_t ceiling){
 const uint8_t *b=mem;size_t bytes=0;bool executable=false;
 if(len<64)return -8;
 memcpy(&p->e,b,64);ws_eh e=p->e;
 if(memcmp(e.ident,"\177ELF\002\001\001",7)||e.machine!=62||e.version!=1||
    (e.type!=2&&e.type!=3)||e.ehsize!=64||e.phsize!=56||
    !elf_phdr_table_bytes(e.count,e.phsize,&bytes)||e.phoff>len||bytes>len-e.phoff)return -8;
 if(loader&&e.type!=3)return -8;
 p->bias=loader?base:(e.type==3?base:0);
 if(!elf_add_no_wrap(e.entry,p->bias,&p->entry))return -8;
 p->segments=calloc(e.count,sizeof(ws_ph));if(!p->segments)return -12;
 for(unsigned i=0;i<e.count;i++){
  ws_ph h;
  if(!elf_phdr_fetch(b+e.phoff,bytes,i,e.phsize,&h))return -8;
  if(h.type!=1&&h.type!=3)continue;
  if(h.off>len||h.filesz>len-h.off)return -8;
  if(h.type==3){
   if(loader||p->interp[0]||h.filesz<2||h.filesz>sizeof p->interp)return -8;
   memcpy(p->interp,b+h.off,h.filesz);
   if(p->interp[0]!='/'||p->interp[h.filesz-1]||memchr(p->interp,0,h.filesz-1))return -8;
   continue;
  }
  if(h.filesz>h.memsz||((h.off^h.va)&4095))return -8;
  if(!h.memsz)continue;
  uint64_t end;
  if(!elf_add_no_wrap(h.va,p->bias,&h.va)||h.va<4096||
     !elf_add_no_wrap(h.va,h.memsz,&end)||end>ceiling||end>UINT64_MAX-4095)return -8;
  if(h.align>1&&((h.align&(h.align-1))||((h.off^h.va)&(h.align-1))))return -8;
  /* The anonymous-copy mapper cannot preserve overlapping pages. */
  if((h.va&~UINT64_C(4095))<p->top)return -8;
  p->top=(end+4095)&~UINT64_C(4095);
  if((h.flags&1)&&p->entry>=h.va&&p->entry<end)executable=true;
  if(!p->phdr)elf_phdr_gpa_in_segment(e.phoff,bytes,h.off,h.filesz,h.va,&p->phdr);
  p->segments[p->count++]=h;
 }
 return executable&&(loader||p->phdr)?0:-8;
}
#endif
