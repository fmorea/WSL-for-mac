#include "common.h"
#include "dw_modern.h"
#include "mm.h"
#include "noah.h"
#include "dw_blockwait.h"

#include "linux/common.h"
#include "linux/misc.h"
#include "linux/time.h"
#include "linux/fs.h"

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

#include <fcntl.h>
#include <ctype.h>

#include <utime.h>
#include <time.h>
#include <sys/time.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <mach/clock.h>
#include <mach/mach.h>


#include "dw_mega5.h"
extern int dw_f2_root(void);
static int64_t f2offset;
static int f2clock(void){
 const char *s=getenv("DARWIN_WSL_CLOCK_EXPERIMENTAL");
 return s&&!strcmp(s,"1")&&dw5_enabled();
}
static int f2now(clockid_t id,struct timespec *ts){
 if(clock_gettime(id,ts))return -1;
 if(id==CLOCK_REALTIME){
  int64_t v=__atomic_load_n(&f2offset,__ATOMIC_RELAXED);
  ts->tv_sec+=v/1000000000;
  ts->tv_nsec+=v%1000000000;
  if(ts->tv_nsec<0){ts->tv_sec--;ts->tv_nsec+=1000000000;}
  if(ts->tv_nsec>=1000000000){ts->tv_sec++;ts->tv_nsec-=1000000000;}
 }
 return 0;
}
static int f2set(int64_t sec,int64_t sub,int nano,int add){
 if(!dw_f2_root())return -LINUX_EPERM;
 if(sub<0||sub>=(nano?1000000000:1000000))return -LINUX_EINVAL;
 struct timespec t;if(clock_gettime(CLOCK_REALTIME,&t))return -LINUX_EIO;
 __int128 now=(__int128)t.tv_sec*1000000000+t.tv_nsec;
 __int128 v=(__int128)sec*1000000000+sub*(nano?1:1000);
 int64_t old=__atomic_load_n(&f2offset,__ATOMIC_RELAXED);
 do{
  __int128 delta=add?v+old:v-now;
  if(delta<INT64_MIN||delta>INT64_MAX||now+delta<0||now+delta>INT64_MAX)return -LINUX_EINVAL;
  if(__atomic_compare_exchange_n(&f2offset,&old,(int64_t)delta,0,__ATOMIC_RELAXED,__ATOMIC_RELAXED))return 0;
 }while(1);
}
static int f2absolute(gaddr_t p,int nano){
 int64_t a[2];if(!p||copy_from_user(a,p,sizeof a))return -LINUX_EFAULT;
 return f2set(a[0],a[1],nano,0);
}
DEFINE_SYSCALL(clock_settime,int,id,gaddr_t,p){
 if(!f2clock())return -LINUX_ENOSYS;
 return id?-LINUX_EINVAL:f2absolute(p,1);
}
DEFINE_SYSCALL(settimeofday,gaddr_t,p,gaddr_t,z){
 if(!f2clock())return -LINUX_ENOSYS;
 return z?-LINUX_EOPNOTSUPP:f2absolute(p,0);
}
/* Linux amd64 timex. No frequency discipline. Report TIME_ERROR (unsynchronised). */
static int f2adj(int id,gaddr_t p){
 if(!f2clock())return -LINUX_ENOSYS;
 if(id)return -LINUX_EINVAL;
 int64_t a[26];if(!p||copy_from_user(a,p,sizeof a))return -LINUX_EFAULT;
 unsigned m=(unsigned)a[0];int nano=!!(m&8192);
 if(m&&m!=256&&m!=4352&&m!=8448)return -LINUX_EOPNOTSUPP;
 if(m){int r=f2set(a[9],a[10],nano,1);if(r)return r;}
 struct timespec t;if(f2now(CLOCK_REALTIME,&t))return -LINUX_EIO;
 memset(a,0,sizeof a);a[5]=64|(nano?8192:0);a[9]=t.tv_sec;a[10]=nano?t.tv_nsec:t.tv_nsec/1000;
 return copy_to_user(p,a,sizeof a)?-LINUX_EFAULT:5;
}
DEFINE_SYSCALL(adjtimex,gaddr_t,p){return f2adj(0,p);}
DEFINE_SYSCALL(clock_adjtime,int,id,gaddr_t,p){return f2adj(id,p);}
DEFINE_SYSCALL(time, gaddr_t, tloc_ptr)
{
  struct timespec ft;if(f2now(CLOCK_REALTIME,&ft))return -LINUX_EIO;
  l_time_t r=ft.tv_sec,lt=r;
  if (tloc_ptr != 0 && copy_to_user(tloc_ptr, &lt, sizeof lt))
    return -LINUX_EFAULT;
  return r;
}

#include "../../core/linux_time64.h"
static int wsl_intel_put(void *ctx,uint64_t addr,void *data,size_t n){
  (void)ctx;
  return copy_to_user(addr,data,n)!=0;
}
DEFINE_SYSCALL(gettimeofday, gaddr_t, tp_ptr, gaddr_t, tzp_ptr)
{
  struct timespec ft={0};
  if(tp_ptr && f2now(CLOCK_REALTIME,&ft))return -LINUX_EIO;
  return wsl_time64_out(NULL,wsl_intel_put,tp_ptr,tzp_ptr,ft.tv_sec,ft.tv_nsec/1000);
}

static int wsl_intel_get(void *ctx,uint64_t addr,void *data,size_t n){
  (void)ctx;
  return copy_from_user(data,addr,n)!=0;
}
DEFINE_SYSCALL(nanosleep, gaddr_t, rqtp_ptr, gaddr_t, rmtp_ptr)
{
  wsl_duration64 v;
  int rc=wsl_sleep_read(NULL,wsl_intel_get,rqtp_ptr,&v);
  if(rc)return rc;
  struct timespec rq={.tv_sec=v.sec,.tv_nsec=v.ns},rm={0};
  rc=syswrap(dw10_sleep(&rq,&rm));
  return wsl_sleep_finish(NULL,wsl_intel_put,rmtp_ptr,rc,rm.tv_sec,rm.tv_nsec);
}

extern int wsl023g1e_utimens(int,const char *,const struct l_timespec *,int);
int do_utimensat(int dirfd,const char *name,const struct l_timespec *times,int flags)
{return wsl023g1e_utimens(dirfd,name,times,flags);}

DEFINE_SYSCALL(utimensat, int, dirfd, gaddr_t, filename, gaddr_t, times_ptr, int, flags)
{
  char name[LINUX_PATH_MAX];
  if (filename != 0) {
    ssize_t n=strncpy_from_user(name,filename,sizeof name);
    if(n<0)return -LINUX_EFAULT;
    if((size_t)n>=sizeof name)return -LINUX_ENAMETOOLONG;
  }
  
  struct l_timespec l_times[2];
  if (times_ptr != 0) {
    if (copy_from_user(l_times, times_ptr, sizeof l_times)) {
      return -LINUX_EFAULT;
    }
  }
  
  return do_utimensat(dirfd, filename == 0 ? NULL : name, times_ptr == 0 ? NULL : l_times, flags);
}

DEFINE_SYSCALL(utimes, gaddr_t, filename, gaddr_t, times_ptr)
{
  char name[LINUX_PATH_MAX];ssize_t n=strncpy_from_user(name,filename,sizeof name);
  if(n<0)return -LINUX_EFAULT;if((size_t)n>=sizeof name)return -LINUX_ENAMETOOLONG;
  struct l_timeval tv[2];struct l_timespec ts[2];
  if(times_ptr){if(copy_from_user(tv,times_ptr,sizeof tv))return -LINUX_EFAULT;
    for(int i=0;i<2;i++){if(tv[i].tv_usec<0||tv[i].tv_usec>=1000000)return -LINUX_EINVAL;
      ts[i].tv_sec=tv[i].tv_sec;ts[i].tv_nsec=tv[i].tv_usec*1000;}}
  return do_utimensat(LINUX_AT_FDCWD,name,times_ptr?ts:NULL,0);
}

DEFINE_SYSCALL(utime, gaddr_t, path, gaddr_t, times)
{
  char name[LINUX_PATH_MAX];
  ssize_t n=strncpy_from_user(name,path,sizeof name);
  if(n<0)return -LINUX_EFAULT;if((size_t)n>=sizeof name)return -LINUX_ENAMETOOLONG;
  
  struct l_timespec l_time[2];
  struct utimbuf buf;
  if (times != 0) {
    if (copy_from_user(&buf, times, sizeof buf)) {
      return -LINUX_EFAULT;
    }
    l_time[0].tv_sec = buf.actime;
    l_time[0].tv_nsec = 0;
    l_time[1].tv_sec = buf.modtime;
    l_time[1].tv_nsec = 0;
  }
  return do_utimensat(LINUX_AT_FDCWD, name, times == 0 ? NULL : l_time, 0);
}

clockid_t
linux_to_darwin_clockid(l_clockid_t id)
{
  switch (id) {
  case LINUX_CLOCK_REALTIME:
    return CLOCK_REALTIME;
  case LINUX_CLOCK_MONOTONIC:
    return CLOCK_MONOTONIC;
  case 4: return CLOCK_MONOTONIC_RAW;
  case 5: return CLOCK_REALTIME;
  case 6: return CLOCK_MONOTONIC;
  case 7: return CLOCK_MONOTONIC;
  case LINUX_CLOCK_PROCESS_CPUTIME_ID:
    return CLOCK_PROCESS_CPUTIME_ID;
  case LINUX_CLOCK_THREAD_CPUTIME_ID:
    return CLOCK_THREAD_CPUTIME_ID;
  default:
    return (clockid_t)-1;
  }
}

DEFINE_SYSCALL(clock_gettime, l_clockid_t, id, gaddr_t, spec_ptr)
{
  struct timespec ts;
  clockid_t clock=linux_to_darwin_clockid(id);
  if(clock==(clockid_t)-1)return -LINUX_EINVAL;
  int r=syswrap(f2now(clock,&ts));
  if (r < 0) {
    return r;
  }
  return wsl_clock_out(NULL,wsl_intel_put,spec_ptr,ts.tv_sec,ts.tv_nsec,0);
}

DEFINE_SYSCALL(clock_getres, l_clockid_t, id, gaddr_t, res_ptr)
{
  struct timespec ts;
  clockid_t clock=linux_to_darwin_clockid(id);
  if(clock==(clockid_t)-1)return -LINUX_EINVAL;
  int r=syswrap(clock_getres(clock,&ts));
  if (r < 0) {
    return r;
  }
  return wsl_clock_out(NULL,wsl_intel_put,res_ptr,ts.tv_sec,ts.tv_nsec,1);
}

DEFINE_SYSCALL(fdatasync, int, fildes)
{
  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(fildes))
    return -LINUX_EBADF;

  return syswrap(fsync(fildes));
}

DEFINE_SYSCALL(clock_nanosleep,l_clockid_t,id,int,flags,gaddr_t,req,gaddr_t,rem)
{
  if(!dw_modern_enabled())return -LINUX_ENOSYS;
  if(flags&~1)return -LINUX_EINVAL;
  if(id!=0&&id!=1&&id!=7)return -LINUX_EOPNOTSUPP;
  clockid_t clock=linux_to_darwin_clockid(id);
  struct l_timespec l;
  if(dw_copy_from_user(&l,req,sizeof l))return -LINUX_EFAULT;
  if(l.tv_sec<0||l.tv_nsec<0||l.tv_nsec>=1000000000)return -LINUX_EINVAL;
  struct timespec t={l.tv_sec,l.tv_nsec},left={0,0};
  if(!flags){
    if(dw10_sleep(&t,&left)==0)return 0;
    int e=errno;if(e==EINTR&&rem){struct l_timespec w={left.tv_sec,left.tv_nsec};if(dw_copy_to_user(rem,&w,sizeof w))return -LINUX_EFAULT;}
    return -darwin_to_linux_errno(e);
  }
  for(;;){
    struct timespec now;if(f2now(clock,&now)<0)return -darwin_to_linux_errno(errno);
    if(t.tv_sec<now.tv_sec||(t.tv_sec==now.tv_sec&&t.tv_nsec<=now.tv_nsec))return 0;
    struct timespec delta={t.tv_sec-now.tv_sec,t.tv_nsec-now.tv_nsec};if(delta.tv_nsec<0){delta.tv_sec--;delta.tv_nsec+=1000000000;}
    /* Absolute realtime deadlines may move when the wall clock changes. */
    if(id==0&&(delta.tv_sec||delta.tv_nsec>100000000)){delta.tv_sec=0;delta.tv_nsec=100000000;}
    if(dw10_sleep(&delta,NULL)<0)return -darwin_to_linux_errno(errno);
  }
}


#include "dw_mega5.h"
DEFINE_SYSCALL(futimesat,int,dirfd,gaddr_t,path,gaddr_t,times)
{
    if(!dw5_enabled())return -LINUX_ENOSYS;
    if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    char name[LINUX_PATH_MAX];
    if(path){
        ssize_t n=strncpy_from_user(name,path,sizeof name);
        if(n<0)return -LINUX_EFAULT;
        if((size_t)n>=sizeof name)return -LINUX_ENAMETOOLONG;
    }else if(!dw_guest_fd_registered(dirfd))return -LINUX_EBADF;
    struct l_timespec ts[2];
    if(times){
        int64_t tv[4];
        if(dw_copy_from_user(tv,times,sizeof tv))return -LINUX_EFAULT;
        for(int i=0;i<2;i++){
            if(tv[2*i+1]<0 || tv[2*i+1]>=1000000)return -LINUX_EINVAL;
            ts[i].tv_sec=tv[2*i];ts[i].tv_nsec=tv[2*i+1]*1000;
        }
    }
    return do_utimensat(dirfd,path?name:NULL,times?ts:NULL,0);
}


int dw9mq_now(struct timespec *t){return f2now(CLOCK_REALTIME,t);}
