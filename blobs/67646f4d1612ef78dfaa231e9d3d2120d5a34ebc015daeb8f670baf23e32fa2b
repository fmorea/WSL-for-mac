#include "sealcore.h"
#include <errno.h>
#include <limits.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <fcntl.h>
void dw_seal_init(struct dw_seal_core *s,int fd,int allow){memset(s,0,sizeof *s);s->fd=fd;s->seals=allow?0:DW_SEAL_SEAL;}
int dw_seal_add(struct dw_seal_core *s,unsigned mask,int writable){
 if(mask&~63u)return -EINVAL;
 if(!writable||(s->seals&DW_SEAL_SEAL))return -EPERM;
 if(mask&32u)return -EOPNOTSUPP; /* EXEC seal needs separate mode policy */
 if((mask&DW_SEAL_WRITE)&&!(s->seals&DW_SEAL_WRITE))for(unsigned i=0;i<DW_SEAL_SLOTS;i++)if(s->maps[i].id&&s->maps[i].maywrite)return -EBUSY;
 s->seals|=mask;return 0;
}
static int size_of(struct dw_seal_core *s,off_t *sz){struct stat st;if(fstat(s->fd,&st)<0)return -errno;if(!S_ISREG(st.st_mode))return -EINVAL;*sz=st.st_size;return 0;}
int dw_seal_resize(struct dw_seal_core *s,off_t len){
 off_t sz;int r;if(len<0)return -EINVAL;if((r=size_of(s,&sz)))return r;
 if((len<sz&&(s->seals&DW_SEAL_SHRINK))||(len>sz&&(s->seals&DW_SEAL_GROW)))return -EPERM;
 return ftruncate(s->fd,len)<0?-errno:0;
}
ssize_t dw_seal_pwrite(struct dw_seal_core *s,const void *buf,size_t n,off_t off){
 if(off<0||n>SSIZE_MAX)return -EINVAL;
 if(!n)return 0;
 if(s->seals&(DW_SEAL_WRITE|DW_SEAL_FUTURE_WRITE))return -EPERM;
 int fl=fcntl(s->fd,F_GETFL);if(fl<0)return -errno;if(fl&O_APPEND)return -EOPNOTSUPP; /* explicit offset only */
 off_t sz;int r;if((r=size_of(s,&sz)))return r;
 if(s->seals&DW_SEAL_GROW){if(off>=sz)return -EPERM;if((uint64_t)n>(uint64_t)(sz-off))n=(size_t)(sz-off);}
 if((uint64_t)n>(uint64_t)INT64_MAX-(uint64_t)off)return -EFBIG;
 ssize_t w=pwrite(s->fd,buf,n,off);return w<0?-errno:w;
}
int dw_seal_map_acquire(struct dw_seal_core *s,int shared,int fd_writable,int prot_write,uint64_t *id,int *maywrite){
 if(!id||!maywrite)return -EINVAL;
 int sealed=!!(s->seals&(DW_SEAL_WRITE|DW_SEAL_FUTURE_WRITE));
 if(shared&&prot_write){if(!fd_writable)return -EACCES;if(sealed)return -EPERM;}
 int allowed=shared&&fd_writable&&!sealed;
 for(unsigned i=0;i<DW_SEAL_SLOTS;i++)if(!s->maps[i].id){if(s->serial==UINT64_MAX)return -EOVERFLOW;s->maps[i].id=++s->serial;s->maps[i].maywrite=allowed;*id=s->serial;*maywrite=allowed;return 0;}
 return -ENOSPC;
}
int dw_seal_map_release(struct dw_seal_core *s,uint64_t id){if(!id)return -EINVAL;for(unsigned i=0;i<DW_SEAL_SLOTS;i++)if(s->maps[i].id==id){memset(&s->maps[i],0,sizeof s->maps[i]);return 0;}return -ESTALE;}
/* Policy only, never claims an allocation has occurred. */
int dw_seal_alloc_check(struct dw_seal_core *s,off_t off,off_t len,int keep){
 if(off<0||len<=0||off>INT64_MAX-len||(keep!=0&&keep!=1))return -EINVAL;
 off_t sz;int r;if((r=size_of(s,&sz)))return r;
 if((s->seals&DW_SEAL_GROW)&&off+len>sz)return -EPERM;
 return 0;
}
