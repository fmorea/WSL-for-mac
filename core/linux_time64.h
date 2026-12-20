#ifndef WSL_LINUX_TIME64_H
#define WSL_LINUX_TIME64_H
#include <stdint.h>
#include <stddef.h>
/* Both Linux LP64 ABIs use two signed 64-bit timeval fields.
   Guest legacy timezone defaults to UTC independently of libc TZ. */
typedef int (*wsl_copy_fn)(void *,uint64_t,void *,size_t);
static inline int wsl_time64_out(void *ctx,wsl_copy_fn put,uint64_t tv,
                                uint64_t tz,int64_t sec,int64_t usec){
    int64_t value[2]={sec,usec};
    int32_t zone[2]={0,0};
    if(tv && put(ctx,tv,value,sizeof value))return -14;
    if(tz && put(ctx,tz,zone,sizeof zone))return -14;
    return 0;
}

/* Linux LP64 clock results. Only getres permits a null destination. */
static inline int wsl_clock_out(void *ctx,wsl_copy_fn put,uint64_t dst,
                               int64_t sec,int64_t ns,int optional){
    if(!dst)return optional?0:-14;
    int64_t pair[2]={sec,ns};
    return put(ctx,dst,pair,sizeof pair)?-14:0;
}

typedef struct { int64_t sec,ns; } wsl_duration64;
_Static_assert(sizeof(wsl_duration64)==16,"Linux LP64 timespec");
_Static_assert(offsetof(wsl_duration64,ns)==8,"Linux LP64 nanoseconds");
static inline int wsl_sleep_read(void *ctx,wsl_copy_fn get,uint64_t addr,wsl_duration64 *v){
    if(!addr || get(ctx,addr,v,sizeof *v))return -14;
    return (v->sec<0 || v->ns<0 || v->ns>=1000000000LL)?-22:0;
}
/* rc is already translated to Linux errno before any guest memory access. */
static inline int wsl_sleep_finish(void *ctx,wsl_copy_fn put,uint64_t addr,
                                  int rc,int64_t sec,int64_t ns){
    if(rc!=-4 || !addr)return rc;
    wsl_duration64 rem={sec,ns};
    return put(ctx,addr,&rem,sizeof rem)?-14:rc;
}
#endif
