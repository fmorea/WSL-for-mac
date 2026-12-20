extern void dw7_file_owner(unsigned int *,unsigned int *);
static void n9forget(int);
static int g3nsopen(int);
static void g4forget(int);
static void g4event(int,int);
struct g5counter;
static struct g5counter *g5find(int);
static void g9forget(int);
static void g8forget(int);
static void g5forget(int);
static int g5allowed(unsigned);
static void f2forget(int);
#include <sys/types.h>
#include <sys/uio.h>
extern int dw_host_msgcred_managed(int);
extern ssize_t dw_host_msgcred_writev(int, const struct iovec *, size_t);
#include <sys/types.h>
#include <sys/uio.h>
extern int dw_host_is_unix_socket(int fd);
extern ssize_t dw_host_unix_readv(int, const struct iovec *, size_t);
/* DARWIN_WSL_ANCILLARY_DISCARD_019B5A2 */
#include <sys/file.h>
#include <sys/socket.h>
extern void dw_reg_forget_locked(int fd);
#include <dlfcn.h>
#include "linux/signal.h"
#include "mm.h"
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <stdint.h>
#include <limits.h>
/*-
 * Copyright (c) 2016 Yuichi Nishiwaki and Takaya Saeki
 * Copyright (c) 1994-1995 Søren Schmidt
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer
 *    in this position and unchanged.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "common.h"
#include "dw_mega5.h"
#include "dw_memstage.h"
static pthread_mutex_t dw_d3_record_lock_gate=PTHREAD_MUTEX_INITIALIZER;
static bool dw_d3_record_lock_seen;
static int dw_d3_memfd_mark(int,unsigned);
static int dw_d3_seals_get(int);
static int wsl030q_kind(int);
static int wsl030z_chmod(int,unsigned int);
struct stat;
static int wsl030ac_overlay(int,struct stat *);
static bool wsl030z_enabled(void){
  const char *v=getenv("DARWIN_WSL_MEMFD_EXEC_030Z");return v&&!strcmp(v,"1");
}
static int wsl030q_memfd_lease(int,int *);
static int wsl030q_shrink_check(int,off_t);
static int wsl030r_limit(int,off_t *,size_t *,bool);
static ssize_t wsl030r_write(int,const void *,size_t,off_t,bool);
static int wsl030r_resize_check(int,off_t);
static bool wsl030r_enabled(void){
  const char *v=getenv("DARWIN_WSL_MEMFD_GROW_030R");return v&&!strcmp(v,"1");
}
static bool wsl030q_enabled(void){
  const char *v=getenv("DARWIN_WSL_MEMFD_SHRINK_030Q");return v&&!strcmp(v,"1");
}
static int dw_d3_seal_fcntl(unsigned,unsigned,unsigned long);
#include "dw_modern.h"
#include <stddef.h>
#include "../net/seqbroker.h"
#include <stdbool.h>
static void dw_bg_init(int rootfd);
static bool dw_bg_internal(int fd);
static bool dw_bg_mode;
static bool dw_bg_readiness(void);
static bool dw_bg_dynamic;
static int dw_bg_rpc(uint32_t,uint64_t,uint64_t,uint32_t,int,const void *,void *,size_t,struct dw_broker_reply *);
static int dw_bg_close(uint64_t);
static int dw_bg_native_track_029f63(int fd);
static bool dw_bg_stream_029f682_enabled(void);
static int dw_bg_call_request(const struct dw_broker_request *,const void *,struct dw_broker_reply *,void *,size_t);
static int dw_bg_flags(int fd,bool set,bool nonblock);
static int dw_bg_inq(int fd,gaddr_t addr);
#include "noah.h"
#include "dw_blockwait.h"
#include "dw_parallel.h"
#include "dw_elfuse_timespec.h"

#include "linux/common.h"
#include "linux/time.h"
#include "linux/fs.h"
#include "linux/misc.h"
#include "linux/errno.h"
#include "linux/ioctl.h"
#include "linux/termios.h"
#include "linux/socket.h"
#undef ifr_name
#undef ifr_hwaddr
#undef ifc_buf
#undef ifc_req


#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <assert.h>

/* DARWIN_WSL_ASSERT_HOOK_015F4 */

extern void dw_assert_rtn(
    const char *, const char *,
    int, const char *)
    __attribute__((noreturn));

extern void dw_host_trace(
    const char *, ...);

#define __assert_rtn dw_assert_rtn

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/uio.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <mach/mach.h>
#include <mach/host_info.h>
#include <mach/mach_host.h>
#include <mach/processor_info.h>
#include <libproc.h>
#include <sys/proc_info.h>
#include <mach/mach_time.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <stdarg.h>

#include <sys/xattr.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <sys/select.h>
#include <sys/poll.h>
#include <sys/mount.h>
#include <sys/syslimits.h>
#include <dirent.h>
#include <termios.h>
#include <sys/ttydefaults.h>
#include <sys/ioctl.h>
#include <sys/ttycom.h>
#include <sys/mman.h>

#include <mach-o/dyld.h>

static int dw_epoll_host_close(int fd);


static bool dw_event_active(void);

static ssize_t dw_event_host_read(
    int fd, void *buf, size_t count);

static ssize_t dw_event_host_write(
    int fd, const void *buf, size_t count);

static int dw_event_host_poll(
    struct pollfd *fds,
    nfds_t count,
    int timeout);

static int dw_event_host_getfl(int fd);

static int dw_event_host_setfl(
    int fd, int flags);

#include "../proc/wsl028g3b_shared.h"
#include "../proc/wsl028g6b1_abi.h"
struct file {
  struct file_operations *ops;
  int fd;
  /* A typed guest alias of a private process lifetime channel. The
   * native read-end OFD, not this label, is the stable reference. */
  pid_t wsl028g2_target;
  pid_t wsl028g3_owner;
  struct wsl028g3b_ref *wsl028g3b_ref;
  uint64_t wsl028g3c_ofd;
  uint64_t wsl028g6_export; /* pipe inode or exact native OFD tag; 0=private */
  uint64_t wsl029f63_native_id; /* one broker ref per process and OFD */
  unsigned char wsl029f699b_pipe_role; /* 1 read, 2 write; copied with OFD */
};
struct file *get_file(int fd);
int dw_close_registered_locked(int fd);
struct file *do_get_file(struct fdtable *table,int fd);
/* This function is called only with fdtable_lock held and valid bounds. */
static uint64_t wsl028g3c_next_ofd;
/* Status is immutable in this pilot. The OFD token is already copied by
 * dup/fork; its reserved high bit carries the per-open nonblock state. */
#define WSL030D_PIDFD_NONBLOCK (UINT64_C(1)<<63)
static bool wsl030d_enabled(void){
 const char *v=getenv("DARWIN_WSL_PIDFD_SELF_030D");return v&&!strcmp(v,"1");
}
/* Caller holds fdtable_lock, or is the single-task fork path after the
 * PIDFD responder has stopped. No native descriptor numbers cross RPC. */
uint64_t dw_bg_native_id_locked(int fd)
{
    struct fdtable *t=&proc.fileinfo.fdtable;
    if(fd<t->start||fd-t->start>=t->size)return 0;
    struct file *f=do_get_file(t,fd);
    return f?f->wsl029f63_native_id:0;
}
/* Only the isolated guest profile may opt into broker-mediated writes. */
static bool wsl029f699b_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_PIPE_GUEST_029F699B");
    return v&&!strcmp(v,"1");
}
/* Separately gated transfer pilot; preserve the validated 699b profile. */
static bool wsl029f699d_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_PIPE_XFER_029F699D");
    return wsl029f699b_enabled()&&v&&!strcmp(v,"1");
}
/* Fixed-mode blocking writer pilot: the host OFD remains nonblocking.
 * Role 3 is copied by the existing dup/fork machinery. */
static bool wsl029f699e_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_PIPE_BLOCK_029F699E");
    return wsl029f699b_enabled()&&v&&!strcmp(v,"1");
}
static bool wsl029f699e_fixed(int fd){
    struct file *f=get_file(fd);
    return f&&f->wsl029f699b_pipe_role==3;
}
/* The virtual-pipe pilot uses the existing per-OFD broker identity.
 * Host pipe ends are placeholders only; no data is stored there. */
static bool wsl029f699m_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_VPIPE_GUEST_029F699M");
    return v&&!strcmp(v,"1");
}
static bool wsl029f699n_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_VPIPE_BLOCK_029F699N");
    return wsl029f699m_enabled()&&v&&!strcmp(v,"1");
}
static bool wsl029f699o_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_VPIPE_FLAGS_029F699O");
    return wsl029f699n_enabled()&&v&&!strcmp(v,"1");
}
static bool wsl029f699p_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_VPIPE_READY_029F699P");
    return wsl029f699o_enabled()&&v&&!strcmp(v,"1");
}
static bool wsl029f699q_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_VPIPE_XFER_029F699Q");
    return wsl029f699p_enabled()&&v&&!strcmp(v,"1");
}
static bool wsl029f699r_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_VPIPE_CALLMODE_029F699R");
    return wsl029f699q_enabled()&&v&&!strcmp(v,"1");
}
static bool wsl029f699s_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_VPIPE_READVM_029F699S");
    return wsl029f699r_enabled()&&v&&!strcmp(v,"1");
}
static bool wsl029f699u_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_VPIPE_PAIR_029F699U");
    return wsl029f699s_enabled()&&v&&!strcmp(v,"1");
}
/* The host placeholder OFD stores status only; broker owns pipe data. */
static int wsl029f699o_set_nonblock(int fd,int fl,bool enabled){
    return syswrap(fcntl(fd,F_SETFL,enabled?(fl|O_NONBLOCK):(fl&~O_NONBLOCK)));
}
static bool wsl029f699m_virtual(const struct file *f){
    return f&&(f->wsl029f699b_pipe_role==4||f->wsl029f699b_pipe_role==5);
}
static bool wsl029f699m_fd(int fd){return wsl029f699m_virtual(get_file(fd));}
static bool wsl029f699b_writer(int fd){
    struct file *f=get_file(fd);
    return f&&(f->wsl029f699b_pipe_role==2||f->wsl029f699b_pipe_role==3);
}
static void dw_bg_native_forget_locked(struct file *f)
{
    if(f)f->wsl029f699b_pipe_role=0;
    if(!f||!f->wsl029f63_native_id)return;
    uint64_t id=f->wsl029f63_native_id;f->wsl029f63_native_id=0;
    struct fdtable *t=&proc.fileinfo.fdtable;
    for(int i=t->start;i-t->start<t->size;i++)
        if(dw_bg_native_id_locked(i)==id)return;
    /* Aliases were local; the broker has only one reference for this
     * process. Child references were granted before fork. */
    if(dw_bg_close(id)<0){fprintf(stderr,"WSL029F63_NATIVE_CLOSE_FAILED\n");exit(125);}
}
static int dw_bg_native_collect_locked(uint64_t *ids,size_t *count){
    struct fdtable *t=&proc.fileinfo.fdtable;
    for(int fd=t->start;fd-t->start<t->size;fd++){
        uint64_t id=dw_bg_native_id_locked(fd);if(!id)continue;
        size_t k=0;while(k<*count&&ids[k]!=id)k++;
        if(k==*count){if(*count>=DW_BROKER_SLOTS)return -LINUX_EMFILE;ids[(*count)++]=id;}
    }
    return 0;
}
static bool wsl029f673_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_PIDFD_EPOLL_029F673");
    const char *p=getenv("DARWIN_WSL_BROKER_PIDFD_PUBLISH_029F671");
    return v&&!strcmp(v,"1")&&p&&!strcmp(p,"1")&&proc.nr_tasks==1;
}
static void wsl028g3b_clear(struct file *f)
{
    dw_bg_native_forget_locked(f);
    if(f){wsl028g3b_drop(f->wsl028g3b_ref);f->wsl028g3b_ref=NULL;f->wsl028g2_target=0;f->wsl028g3_owner=0;f->wsl028g3c_ofd=0;f->wsl028g6_export=0;}
}
/* The source is protected by fdtable_lock, or is an owned pin from the ledger. */
static int wsl028g2_alias_locked(int fd,pid_t target,pid_t owner,struct wsl028g3b_ref *ref,uint64_t ofd)
{
    struct file *f=do_get_file(&proc.fileinfo.fdtable,fd);
    if(!f||((target!=0)!=(ref!=NULL))||((target!=0)!=(ofd!=0)))return -LINUX_EIO;
    if(ref&&wsl028g3b_retain(ref)<0)return -darwin_to_linux_errno(errno);
    f->wsl028g2_target=target;f->wsl028g3_owner=owner;f->wsl028g3b_ref=ref;f->wsl028g3c_ofd=ofd;
    return 0;
}


struct file_operations {
  int (*readv)(struct file *f, struct iovec *iov, size_t iovcnt);
  int (*writev)(struct file *f, const struct iovec *iov, size_t iovcnt);
  int (*close)(struct file *f);
  int (*ioctl)(struct file *f, int cmd, uint64_t val0);
  int (*lseek)(struct file *f, l_off_t offset, int whence);
  int (*getdents)(struct file *f, char *buf, uint count, bool is64);
  int (*fcntl)(struct file *f, unsigned int cmd, unsigned long arg);
  int (*fsync)(struct file *f);
  /* inode operations */
  int (*fstat)(struct file *f, struct l_newstat *stat);
  int (*fstatfs)(struct file *f, struct l_statfs *buf);
  int (*fchown)(struct file *f, l_uid_t uid, l_gid_t gid);
  int (*fchmod)(struct file *f, l_mode_t mode);
};

static inline bool in_userfd(int fd);
static const int user_fdtable_initsize = 64;
static const int vkern_fdtable_maxsize = 64;
/* Reserve a separate top-of-table native FD band only for e5 profile. */
static int e5_floor;
/* Both fields are protected by fdtable_lock, except single-threaded init.
 * Do not change host RLIMIT_NOFILE: high descriptors belong to the engine.
 * Fork copies this state; guest exec is in-process. No CAP_SYS_RESOURCE
 * is granted by the current virtual capability profile. */
static uint64_t wsl026c_soft, wsl026c_hard;
static bool wsl026c_fd_allowed(unsigned long fd)
{
  return !dw_modern_enabled() || fd<wsl026c_soft;
}
/* Caller holds fdtable write lock. In the lowered-limit case check before
 * destructive open/truncate; register_fd rechecks the actual result. */
static bool wsl026c_fd_room(unsigned want)
{
  if(!dw_modern_enabled() || wsl026c_soft >= (uint64_t)proc.fileinfo.vkern_fdtable.start)return true;
  for(uint64_t i=0;i<wsl026c_soft;i++){
    errno=0;
    if(fcntl((int)i,F_GETFD)<0 && errno==EBADF && --want==0)return true;
  }
  return false;
}
int wsl026c_nofile(gaddr_t newlim,gaddr_t oldlim)
{
  struct l_rlimit next,old;
  if(newlim && dw_copy_from_user(&next,newlim,sizeof next))return -LINUX_EFAULT;
  if(newlim && next.rlim_cur>next.rlim_max)return -LINUX_EINVAL;
  int pe=pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  if(pe)return -darwin_to_linux_errno(pe);
  old=(struct l_rlimit){wsl026c_soft,wsl026c_hard};
  int rc=0;
  if(newlim){
    if(next.rlim_max>wsl026c_hard)rc=-LINUX_EPERM;
    else{wsl026c_soft=next.rlim_cur;wsl026c_hard=next.rlim_max;}
  }
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  if(rc)return rc;
  /* Linux commits the change before copying oldlim; aliased buffers work. */
  if(oldlim && dw_copy_to_user(oldlim,&old,sizeof old))return -LINUX_EFAULT;
  return 0;
}
static bool e5_ready;
static int e5_register(int fd);
static void e5_forget(int fd);
static void e5_abort_pending(void);
static const int fdtable_alloc_unit = 64; // must be a multiple of 64

static inline void set_fdbit(struct fdtable *table, uint64_t *fdbits, int fd);
static inline void clear_fdbit(struct fdtable *table, uint64_t *fdbits, int fd);

static inline int div_ceil(int x, int y) { return (x + y - 1) / y; }

int
alloc_fdtable(struct fdtable *fdtable, int newsize)
{

  /* DARWIN_WSL_FDTABLE_015F8 */

  /*
   * Allocate a complete replacement table.
   * Keep the original table unchanged on
   * allocation failure.
   *
   * Existing struct file blocks never move.
   */

  const int unit = fdtable_alloc_unit;

  if (newsize < 0 ||
      newsize > INT_MAX - unit + 1)
    return -LINUX_EINVAL;

  int oldsize = fdtable->size;

  if (oldsize < 0 || oldsize % unit != 0)
    return -LINUX_EINVAL;

  int capacity =
      ((newsize + unit - 1) / unit) * unit;

  if (capacity <= oldsize)
    return 0;

  size_t oldunits =
      (size_t)oldsize / unit;

  size_t newunits =
      (size_t)capacity / unit;

  size_t created = oldunits;

  struct file **files = NULL;

  uint64_t *opened = NULL;
  uint64_t *cloexec = NULL;

  /*
   * Validate the previous storage before
   * allocating the replacement.
   */

  if (oldunits &&
      (!fdtable->files ||
       !fdtable->open_fds ||
       !fdtable->cloexec_fds))
    return -LINUX_EIO;

  files = calloc(newunits, sizeof *files);

  opened = calloc(
      (size_t)capacity / 64,
      sizeof *opened);

  cloexec = calloc(
      (size_t)capacity / 64,
      sizeof *cloexec);

  if (!files || !opened || !cloexec)
    goto fail;

  if (oldunits) {

    memcpy(
        files,
        fdtable->files,
        oldunits * sizeof *files);

    memcpy(
        opened,
        fdtable->open_fds,
        (size_t)oldsize / 64 *
            sizeof *opened);

    memcpy(
        cloexec,
        fdtable->cloexec_fds,
        (size_t)oldsize / 64 *
            sizeof *cloexec);
  }

  for (size_t i = oldunits;
       i < newunits; i++) {

    files[i] = calloc(
        (size_t)unit,
        sizeof *files[i]);

    if (!files[i])
      goto fail;

    created++;
  }

  /*
   * Everything succeeded.
   * Commit the replacement atomically
   * under the caller's existing lock.
   */

  struct file **oldfiles =
      fdtable->files;

  uint64_t *oldopened =
      fdtable->open_fds;

  uint64_t *oldcloexec =
      fdtable->cloexec_fds;

  fdtable->files = files;
  fdtable->open_fds = opened;
  fdtable->cloexec_fds = cloexec;
  fdtable->size = capacity;

  free(oldfiles);
  free(oldopened);
  free(oldcloexec);

  return 0;

fail:

  /*
   * Free only newly allocated blocks.
   * Old file objects still belong to the
   * original table.
   */

  if (files) {

    for (size_t i = oldunits;
         i < created; i++)

      free(files[i]);
  }

  free(files);
  free(opened);
  free(cloexec);

  return -LINUX_ENOMEM;

}

/* Initialize exactly once, before publishing any descriptor or starting threads. */
static int dw12_init_fdtable_lock(void)
{
  int err=pthread_rwlock_init(&proc.fileinfo.fdtable_lock,NULL);
  if(err)return err;
  /* Check both lock modes, not merely the constructor's return value. */
  err=pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
  if(err)return err;
  err=pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  if(err)return err;
  err=pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  if(err)return err;
  return pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
}
void
init_fileinfo(int rootfd)
{
  struct rlimit limit;
  struct fileinfo *fileinfo = &proc.fileinfo;
  int lockerr=dw12_init_fdtable_lock();
  if(lockerr){fprintf(stderr,"DW12_FDTABLE_INIT_FAIL pthread=%d\n",lockerr);abort();}
  const char *trace=getenv("DARWIN_WSL_PRIVATE_FD_TRACE");
  if(trace&&!strcmp(trace,"1"))fprintf(stderr,"DW12_GUEST_FDTABLE_LOCK_INIT_OK\n");

  getrlimit(RLIMIT_NOFILE, &limit);
  fileinfo->vkern_fdtable = (struct fdtable) { 0, 0, NULL, NULL, NULL };
  fileinfo->vkern_fdtable.start = limit.rlim_cur - vkern_fdtable_maxsize;
  const char *e5=getenv("DARWIN_WSL_EXEC_LEASE_023E5");
  if(e5&&!strcmp(e5,"1")){
    if(limit.rlim_cur<128||limit.rlim_cur>INT_MAX){fprintf(stderr,"E5_FD_BAND_UNAVAILABLE\n");abort();}
    int reserve=(int)(limit.rlim_cur-vkern_fdtable_maxsize)/4;
    if(reserve>128)reserve=128;
    e5_floor=(int)limit.rlim_cur-reserve;
    fileinfo->vkern_fdtable.start=e5_floor-vkern_fdtable_maxsize;
  }
  wsl026c_soft=wsl026c_hard=(uint64_t)fileinfo->vkern_fdtable.start;
  alloc_fdtable(&fileinfo->vkern_fdtable, vkern_fdtable_maxsize);
  fileinfo->fdtable = (struct fdtable) { 0, 0, NULL, NULL, NULL };
  alloc_fdtable(&fileinfo->fdtable, user_fdtable_initsize);

  dw_bg_init(rootfd);
  for (int i = 0; i < (int) limit.rlim_cur; i++) {
    if(dw_bg_internal(i))continue;
    if (i == rootfd) {
      continue;
    }
    int flag = fcntl(i, F_GETFD);
    if (flag < 0) {
      continue;
    }
    if (in_userfd(i)) {
      register_fd(i, flag & FD_CLOEXEC);
    } else {
      warnk("closing a file whose fd overlaps with vkern_fdtable, fd: %d\n", i);
      fprintf(stderr, "Noah uses high file descriptor numbers as the system file descriptors. fd[%d] is closed because it overlaps with the system area.\n", i);
      dw_epoll_host_close(i);
    }
  }
  fileinfo->rootfd = vkern_dup_fd(rootfd, false);
  e5_ready=true;
}

void
darwin_to_linux_rlimit_nofile(struct rlimit *darwin_rlimit, struct l_rlimit *linux_rlimit)
{
  linux_rlimit->rlim_cur = e5_floor?(uint64_t)proc.fileinfo.vkern_fdtable.start:darwin_rlimit->rlim_cur;
  linux_rlimit->rlim_max = darwin_rlimit->rlim_max - vkern_fdtable_maxsize;
}

struct dw_seq_guest_slot;
static struct dw_seq_guest_slot *dw_seq_lookup_locked(int fd);
static int dw_seq_slot_fd(const struct dw_seq_guest_slot *s);
static bool dw_seq_slot_is_broker(const struct dw_seq_guest_slot *s);
static uint64_t dw_bg_slot_id(const struct dw_seq_guest_slot *s);
static bool dw_bg_et_enabled(void);
static int dw_bg_et_snapshot(const struct dw_seq_guest_slot *s, unsigned short requested, short *out, uint64_t *rd, uint64_t *wr);
static int dw_seq_guest_dup_cloexec(int fd,unsigned long minimum);
static int dw_seq_guest_replace_cloexec(int oldfd,int newfd);
static int dw_seq_guest_dup_flags(int fd,unsigned long minimum,bool cloexec);
static int dw_seq_guest_replace_flags(int oldfd,int newfd,bool cloexec);
static bool dw_seq_guest_inherit_enabled(void);
static int dw_seq_guest_fdflags(int fd,bool set,bool cloexec);
static bool dw_seq_ep_aliasable(int fd);
static bool dw_seq_ep_alias_enabled(void);
static int dw_seq_ep_dup(int fd,unsigned long minimum,bool cloexec);
static int dw_seq_ep_replace(int fd,int target,bool cloexec);
static int dw_seq_ep_fdflags(int fd,bool set,bool cloexec);
static bool dw_seq_exact_registered_locked(int fd);
static void dw_seq_guest_set_cloexec_locked(int fd,bool value);
static bool dw_seq_guest_get_cloexec_locked(int fd);
static void dw_seq_ep_forget_slot_locked(struct dw_seq_guest_slot *slot);
static void dw_seq_ep_forget_locked(int fd);
static bool dw_seq_ep_active(void);
static bool dw_seq_ep_native_watched(int fd);
static void dw_seq_ep_refresh_locked(int fd,uint32_t activity);
static int dw_seq_guest_poll_locked(int fd,unsigned short requested,short *out);
static void dw_seq_guest_forget_locked(int fd);
static int dw_seq_guest_iov(int fd,const struct iovec *iov,size_t count,bool sending);
static int dw_seq_guest_poll(int fd,unsigned short requested,short *out);
static bool dw10_pipe_io(int,const struct iovec *,size_t,bool,int *);
void mac_drop_filecap(int fd);
static void wsl023e2_filecap_only(int fd);
static int wsl023e2_begin(int fd,int *lease);
static void wsl023e2_end(int lease);
static bool wsl023g2a_pathfd(int fd)
{
    int fl=fcntl(fd,F_GETFL);return fl>=0&&!!(fl&O_EVTONLY);
}
/* WSL029F699B: a single nonblocking broker write for the entire staged
 * vector. No raw fallback after RPC failure (the write may have happened).
 * Requests larger than the wire bound remain outside this pilot. */
static int wsl029f699b_writev(struct file *file,const struct iovec *iov,size_t count){
    if(!file->wsl029f63_native_id||!dw_bg_mode||proc.nr_tasks!=1)return -LINUX_EIO;
    const char *streamflag=getenv("DARWIN_WSL_BROKER_PIPE_STREAM_029F699G");
    const char *largeflag0=getenv("DARWIN_WSL_BROKER_PIPE_LARGE_029F699F");
    bool stream=file->wsl029f699b_pipe_role==3&&streamflag&&!strcmp(streamflag,"1")&&largeflag0&&!strcmp(largeflag0,"1");
    size_t limit=stream?(1024u*1024u):DW_SEQ_MAX;
    size_t total=0;
    for(size_t i=0;i<count;i++){
        if(iov[i].iov_len>limit-total)return -LINUX_EOPNOTSUPP;
        total+=iov[i].iov_len;
    }
    if(!total)return 0;
    bool blocking=file->wsl029f699b_pipe_role==3;
    /* Only the conservative POSIX atomic minimum is supported in this
     * first fixed-blocking profile. Never split a write into RPCs. */
    const char *largeflag=getenv("DARWIN_WSL_BROKER_PIPE_LARGE_029F699F");
    bool large=blocking&&total>4096&&largeflag&&!strcmp(largeflag,"1");
    /* Linux guarantees atomic writes up to 4096 bytes. Do not split
     * the unimplemented 513..4096 range, even with this pilot enabled. */
    if(blocking&&total>512&&!large)return -LINUX_EOPNOTSUPP;
    unsigned char *packed=NULL;
    const void *input=iov[0].iov_base;
    if(count!=1){
        packed=malloc(total);if(!packed)return -LINUX_ENOMEM;
        size_t at=0;
        for(size_t i=0;i<count;i++)if(iov[i].iov_len){
            memcpy(packed+at,iov[i].iov_base,iov[i].iov_len);at+=iov[i].iov_len;
        }
        input=packed;
    }
    struct dw_broker_request q={.op=DW_B_PIPE_WRITE,.handle=file->wsl029f63_native_id,.length=(uint32_t)(large?0:total)};
    struct dw_broker_reply r={0};
    int rc;
    size_t done=0;
    for(;;){
        memset(&r,0,sizeof r);
        if(large)q.length=(uint32_t)((total-done)>512?512:(total-done));
        if(blocking){
            /* Wait in the guest, not in the shared broker. One guest task
             * owns this fd; forked peers may drain or close independently. */
            struct pollfd p={.fd=file->fd,.events=POLLOUT};
            int n=dw10_poll(poll,&p,1,-1);
            if(n<0){rc=-darwin_to_linux_errno(errno);break;}
            if(p.revents&POLLNVAL){rc=-LINUX_EBADF;break;}
            if(!(p.revents&(POLLOUT|POLLERR|POLLHUP)))continue;
        }
        memset(&r,0,sizeof r);
        rc=dw_bg_call_request(&q,(const unsigned char *)input+done,&r,NULL,0);
        /* Retry only a confirmed broker EAGAIN, not a transport failure. */
        if(blocking&&rc==-LINUX_EAGAIN&&(r.error==EAGAIN||r.error==EWOULDBLOCK))continue;
        if(!large||rc<0)break;
        if(r.result<=0||(uint32_t)r.result>q.length||r.length){rc=-LINUX_EIO;break;}
        done+=(size_t)r.result;
        if(done==total){free(packed);return (int)done;}
    
    }
    free(packed);
    if(rc<0){
        /* The broker ignores SIGPIPE to survive a broken guest pipe. Only
         * a reply carrying EPIPE (not a broken transport) signals the guest. */
        if(rc==-LINUX_EPIPE&&r.error==EPIPE){
            int e=pthread_kill(pthread_self(),SIGPIPE);
            if(e)return -darwin_to_linux_errno(e);
        }
        return done?(int)done:rc;
    }
    if(r.result<0||(size_t)r.result>total||r.length)return -LINUX_EIO;
    return r.result;
}
/* No host pipe readiness: the placeholder contains no data. A bounded
 * cooperative sleep occurs only after a confirmed EAGAIN from the broker.
 * No RPC is left outstanding during the sleep. */
static int wsl029f699p_ready(int fd,unsigned short requested,short *out){
    struct file *f=get_file(fd);*out=0;
    if(!wsl029f699p_enabled()||proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    if(!wsl029f699m_virtual(f)||!f->wsl029f63_native_id)return -LINUX_EBADF;
    struct dw_broker_request q={.op=DW_B_READY,.handle=f->wsl029f63_native_id};
    struct dw_broker_reply r={0};int rc=dw_bg_call_request(&q,NULL,&r,NULL,0);
    if(rc<0)return rc;
    if(r.length||r.result<0||((uint32_t)r.result&~UINT32_C(0x15d)))return -LINUX_EIO;
    *out=(short)(r.result&(requested|0x18u));return 0;
}
static int wsl029f699n_pause(void){
    const struct timespec delay={0,5000000L};
    return dw10_sleep(&delay,NULL)<0?-darwin_to_linux_errno(errno):0;
}
/* One RPC per atomic write. The broker owns the entire buffer, so no
 * native pipe write or partial atomic commit is possible. */
static int wsl029f699r_write(struct file *file,const struct iovec *iov,size_t count,bool nonblock){
    if(file->wsl029f699b_pipe_role!=5)return -LINUX_EBADF;
    if(proc.nr_tasks!=1||!file->wsl029f63_native_id)return -LINUX_EOPNOTSUPP;
    int fl=fcntl(file->fd,F_GETFL);if(fl<0)return -darwin_to_linux_errno(errno);
    bool blocking=!nonblock&&!(fl&O_NONBLOCK);
    if(blocking&&!wsl029f699n_enabled())return -LINUX_EOPNOTSUPP;
    size_t limit=blocking?1024u*1024u:DW_SEQ_MAX;
    size_t total=0;for(size_t i=0;i<count;i++){
        if(iov[i].iov_len>limit-total)return -LINUX_EOPNOTSUPP;
        total+=iov[i].iov_len;
    }
    if(!total)return 0;
    unsigned char *buf=malloc(total);if(!buf)return -LINUX_ENOMEM;
    size_t off=0;for(size_t i=0;i<count;i++){
        if(iov[i].iov_len)memcpy(buf+off,iov[i].iov_base,iov[i].iov_len);
        off+=iov[i].iov_len;
    }
    struct dw_broker_request q={.op=DW_B_VPIPE_WRITE,.handle=file->wsl029f63_native_id};
    size_t done=0;int rc=0;
    do{
        size_t left=total-done;q.length=(uint32_t)(left>DW_SEQ_MAX?DW_SEQ_MAX:left);
        struct dw_broker_reply r={0};rc=dw_bg_call_request(&q,buf+done,&r,NULL,0);
        if(rc<0){
            if(!r.error){fprintf(stderr,"WSL029F699M_WRITE_TRANSPORT_UNKNOWN\n");exit(125);}
            if(blocking&&rc==-LINUX_EAGAIN&&(r.error==EAGAIN||r.error==EWOULDBLOCK)){
                rc=wsl029f699n_pause();if(rc<0)break;continue;
            }
            if(rc==-LINUX_EPIPE&&r.error==EPIPE){int e=pthread_kill(pthread_self(),SIGPIPE);if(e)rc=-darwin_to_linux_errno(e);}
            break;
        }
        if(r.length||r.result<=0||(uint32_t)r.result>q.length||(q.length<=4096&&(uint32_t)r.result!=q.length)){rc=-LINUX_EIO;break;}
        done+=(size_t)r.result;
        if(!blocking||done==total)break;
    }while(1);
    free(buf);return done?(int)done:rc;
}
static int wsl029f699m_write(struct file *file,const struct iovec *iov,size_t count){
    return wsl029f699r_write(file,iov,count,false);
}
/* Reserve bytes until the actual copy_to_user has completed. */
static int wsl029f699r_peek(struct file *f,void *buf,size_t len,uint64_t *token,bool nonblock){
    *token=0;if(f->wsl029f699b_pipe_role!=4)return -LINUX_EBADF;
    if(proc.nr_tasks!=1||!f->wsl029f63_native_id)return -LINUX_EOPNOTSUPP;
    if(!len)return 0;
    if(len>DW_SEQ_MAX)len=DW_SEQ_MAX;
    struct dw_broker_request q={.op=DW_B_VPIPE_PEEK,.handle=f->wsl029f63_native_id,.length=(uint32_t)len};
    int fl=fcntl(f->fd,F_GETFL);if(fl<0)return -darwin_to_linux_errno(errno);
    bool blocking=!nonblock&&!(fl&O_NONBLOCK);
    if(blocking&&!wsl029f699n_enabled())return -LINUX_EOPNOTSUPP;
    struct dw_broker_reply r;int rc;
    for(;;){
        memset(&r,0,sizeof r);rc=dw_bg_call_request(&q,NULL,&r,buf,len);
        if(rc>=0)break;
        if(!r.error){fprintf(stderr,"WSL029F699M_PEEK_TRANSPORT_UNKNOWN\n");exit(125);}
        if(!blocking||rc!=-LINUX_EAGAIN||(r.error!=EAGAIN&&r.error!=EWOULDBLOCK))return rc;
        rc=wsl029f699n_pause();if(rc<0)return rc;
    }
    if(r.result<0||(size_t)r.result>len||r.length!=(uint32_t)r.result||!!r.first!=!!r.result){fprintf(stderr,"WSL029F699M_BAD_PEEK\n");exit(125);}
    *token=r.first;return r.result;
}
static int wsl029f699m_peek(struct file *f,void *buf,size_t len,uint64_t *token){
    return wsl029f699r_peek(f,buf,len,token,false);
}
static void wsl029f699m_finish(struct file *f,uint64_t token,size_t used){
    if(!token)return;
    struct dw_broker_request q={.op=DW_B_VPIPE_FINISH,.handle=f->wsl029f63_native_id,.target=token,.flags=(uint32_t)used};
    struct dw_broker_reply r={0};int rc=dw_bg_call_request(&q,NULL,&r,NULL,0);
    if(rc<0||r.result!=(int)used||r.length){fprintf(stderr,"WSL029F699M_FINISH_FAILED\n");exit(125);}
}
int
darwinfs_writev(struct file *file, const struct iovec *iov, size_t iovcnt)
{
  if(file->wsl028g2_target)return -LINUX_EINVAL;
  if(wsl023g2a_pathfd(file->fd))return -LINUX_EBADF;
  if(wsl029f699m_virtual(file))return wsl029f699m_write(file,iov,iovcnt);
  if(file->wsl029f699b_pipe_role>=2)return wsl029f699b_writev(file,iov,iovcnt);
  if (dw_seq_guest_is(file->fd)) return dw_seq_guest_iov(file->fd,iov,iovcnt,true);
  int cooperative;if(dw10_pipe_io(file->fd,iov,iovcnt,true,&cooperative))return cooperative;

  
  
if (dw_host_msgcred_managed(file->fd))
    return syswrap(
        dw_host_msgcred_writev(
            file->fd, iov, iovcnt));

  int lease=-1,rc=0;bool nonempty=false;
  for(size_t i=0;i<iovcnt;i++)if(iov[i].iov_len){nonempty=true;break;}
  if(nonempty){rc=wsl023e2_begin(file->fd,&lease);if(rc<0)return rc;}
  int nw;
  if(nonempty){
    size_t total=0;off_t pos=-1;
    for(size_t i=0;i<iovcnt;i++){
      if(iov[i].iov_len>SIZE_MAX-total){wsl023e2_end(lease);return -LINUX_EINVAL;}
      total+=iov[i].iov_len;
    }
    int guard=wsl030r_limit(file->fd,&pos,&total,false);
    if(guard<0){wsl023e2_end(lease);return guard;}
    if(guard){
      unsigned char *buf=malloc(total?total:1);if(!buf){wsl023e2_end(lease);return -LINUX_ENOMEM;}
      size_t used=0;
      for(size_t i=0;i<iovcnt&&used<total;i++){
        size_t n=iov[i].iov_len;if(n>total-used)n=total-used;
        if(n)memcpy(buf+used,iov[i].iov_base,n);used+=n;
      }
      nw=syswrap(pwrite(file->fd,buf,total,pos));free(buf);
      if(nw>0){if(lseek(file->fd,pos+nw,SEEK_SET)<0)nw=-darwin_to_linux_errno(errno);wsl023e2_filecap_only(file->fd);}
      wsl023e2_end(lease);return nw;
    }
  }
  if(iovcnt==1&&dw_event_active())nw=syswrap(dw_event_host_write(file->fd,iov[0].iov_base,iov[0].iov_len));
  else nw=syswrap(writev(file->fd,iov,iovcnt));
  if(nw>0)wsl023e2_filecap_only(file->fd);
  wsl023e2_end(lease);return nw;
}

int
darwinfs_readv(struct file *file, struct iovec *iov, size_t iovcnt)
{
  if(file->wsl028g2_target)return -LINUX_EINVAL;
  if(wsl023g2a_pathfd(file->fd))return -LINUX_EBADF;
  if(wsl029f699m_virtual(file))return -LINUX_EOPNOTSUPP; /* use transactional syscall boundary */
  if (dw_seq_guest_is(file->fd)) return dw_seq_guest_iov(file->fd,iov,iovcnt,false);
  int cooperative;if(dw10_pipe_io(file->fd,iov,iovcnt,false,&cooperative))return cooperative;

  
  
if (dw_host_is_unix_socket(file->fd))
    return syswrap(
        dw_host_unix_readv(
            file->fd, iov, iovcnt));

  if (iovcnt == 1 && dw_event_active())

    return syswrap(
        dw_event_host_read(
            file->fd,
            iov[0].iov_base,
            iov[0].iov_len));

  return syswrap(readv(file->fd, iov, iovcnt));
}

int
darwinfs_close(struct file *file)
{
  return syswrap(dw_epoll_host_close(file->fd));
}


/* 023g2f: pending termios for a managed native master whose replica
 * has not been opened yet. Anonymous shared memory survives native fork.
 * No host terminal other than the matching native PTY is modified here.
 * A new master allocation replaces the slot; independent processes are
 * outside the existing devpts visibility domain. */
struct wsl023g2f_tty {
    unsigned busy, opened, pending;
    struct termios settings;
    unsigned winsize_pending;
    struct winsize winsize;
};
static struct wsl023g2f_tty *wsl023g2f_ttys[1000];
static struct wsl023g2f_tty *wsl023g2f_slot(int n)
{
    if(n<0||n>=1000)return NULL;
    return __atomic_load_n(&wsl023g2f_ttys[n],__ATOMIC_ACQUIRE);
}
static int wsl023g2f_new(int n)
{
    struct wsl023g2f_tty *old=wsl023g2f_slot(n);
    if(!old){
        struct wsl023g2f_tty *fresh=mmap(NULL,sizeof *fresh,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON,-1,0);
        if(fresh==MAP_FAILED)return -darwin_to_linux_errno(errno);
        if(__atomic_compare_exchange_n(&wsl023g2f_ttys[n],&old,fresh,false,__ATOMIC_RELEASE,__ATOMIC_ACQUIRE))return 0;
        munmap(fresh,sizeof *fresh);
    }
    /* Keep the mapping alive for inherited references. Native allocation
     * guarantees that a previous device of this number is no longer live. */
    unsigned expected=0;
    if(!__atomic_compare_exchange_n(&old->busy,&expected,1,false,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED))return -LINUX_EAGAIN;
    old->opened=old->pending=old->winsize_pending=0;
    memset(&old->settings,0,sizeof old->settings);
    memset(&old->winsize,0,sizeof old->winsize);
    __atomic_store_n(&old->busy,0,__ATOMIC_RELEASE);
    return 0;
}
static struct wsl023g2f_tty *wsl023g2f_master(int fd)
{
    char p[128]={0},expected[32];int n=-1,end=0;
    if(ioctl(fd,TIOCPTYGNAME,p)<0)return NULL;
    p[sizeof p-1]=0;
    if(sscanf(p,"/dev/ttys%d%n",&n,&end)!=1||n<0||n>=1000||p[end])return NULL;
    snprintf(expected,sizeof expected,"/dev/ttys%03d",n);
    return strcmp(p,expected)?NULL:wsl023g2f_slot(n);
}
/* Never wait indefinitely for a process which died holding the slot. */
static int wsl023g2f_lock(struct wsl023g2f_tty *s)
{
    unsigned expected=0;
    return __atomic_compare_exchange_n(&s->busy,&expected,1,false,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED)?0:-LINUX_EAGAIN;
}
static void wsl023g2f_unlock(struct wsl023g2f_tty *s)
{ __atomic_store_n(&s->busy,0,__ATOMIC_RELEASE); }
static int wsl023g2f_set(int fd,int action,struct termios *t)
{
    struct wsl023g2f_tty *s=wsl023g2f_master(fd);
    if(!s)return syswrap(tcsetattr(fd,action,t));
    int rc=wsl023g2f_lock(s);if(rc<0)return rc;
    rc=tcsetattr(fd,action,t);
    int err=errno;
    if(rc==0){s->pending=0;s->opened=1;}
    else if(err==ENOTTY&&!s->opened){
        /* No replica has opened, so there is no queued replica data
         * to drain or flush. Apply the requested settings before the
         * first real slave descriptor is returned to the guest. */
        s->settings=*t;s->pending=1;rc=0;
    }else rc=-darwin_to_linux_errno(err);
    wsl023g2f_unlock(s);return rc;
}
/* Linux permits setting window size before opening the slave. XNU can
 * reject that ioctl with ENOTTY until its slave is initialized. Defer
 * only for a registered, genuine master; never for an ordinary file. */
static int wsl027a_winsize(int fd,struct winsize *ws,bool set)
{
    struct wsl023g2f_tty *s=wsl023g2f_master(fd);
    if(!s){
        int rc=syswrap(ioctl(fd,set?TIOCSWINSZ:TIOCGWINSZ,ws));
        /* Darwin non-terminal character devices can return ENODEV for
         * these terminal-only requests; Linux reports ENOTTY instead.
         * Never turn a native error into a successful operation. */
        return rc==-LINUX_ENODEV?-LINUX_ENOTTY:rc;
    }
    int rc=wsl023g2f_lock(s);if(rc<0)return rc;
    if(!set&&s->winsize_pending){*ws=s->winsize;rc=0;}
    else{
        rc=ioctl(fd,set?TIOCSWINSZ:TIOCGWINSZ,ws);
        int err=errno;
        if(rc==0){if(set)s->winsize_pending=0;}
        else if(err==ENOTTY&&!s->opened){
            if(set){s->winsize=*ws;s->winsize_pending=1;}
            else memset(ws,0,sizeof *ws);
            rc=0;
        }else rc=-darwin_to_linux_errno(err);
    }
    wsl023g2f_unlock(s);return rc;
}
static int wsl023g2f_slave(int n,const char *path,int flags,const struct stat *expected)
{
    struct wsl023g2f_tty *s=wsl023g2f_slot(n);
    int rc=0;bool locked=s&&!(flags&O_EVTONLY);
    if(locked){rc=wsl023g2f_lock(s);if(rc<0)return rc;}
    int fd=open(path,flags);
    struct stat actual;
    if(fd<0)rc=-darwin_to_linux_errno(errno);
    else if(fstat(fd,&actual)<0){rc=-darwin_to_linux_errno(errno);close(fd);}
    else if(!S_ISCHR(actual.st_mode)||actual.st_dev!=expected->st_dev||actual.st_ino!=expected->st_ino||actual.st_rdev!=expected->st_rdev){rc=-LINUX_ENOENT;close(fd);}
    else if(!locked)rc=fd;
    else if(s->pending&&tcsetattr(fd,TCSANOW,&s->settings)<0){
        rc=-darwin_to_linux_errno(errno);close(fd);
    }else if(s->winsize_pending&&ioctl(fd,TIOCSWINSZ,&s->winsize)<0){
        rc=-darwin_to_linux_errno(errno);close(fd);
    }else{s->opened=1;s->pending=0;s->winsize_pending=0;rc=fd;}
    if(locked)wsl023g2f_unlock(s);return rc;
}

/* DARWIN_WSL_BOOTSTRAP_015C1 */

static int
wsl_pty_tcgetattr_native(int fd, struct termios *t)
{
    /*
     * Prefer the actual Darwin terminal state.
     */

    if (tcgetattr(fd, t) == 0)
        return 0;

    int error = errno;

    if (error != ENOTTY)
        return -darwin_to_linux_errno(error);

    /*
     * A regular file must never be treated
     * as a terminal.
     */

    char name[128] = {0};

    if (ioctl(fd, TIOCPTYGNAME, name) < 0)
        return -darwin_to_linux_errno(error);

    name[sizeof name - 1] = '\0';

    if (strncmp(name, "/dev/ttys", 9) != 0)
        return -LINUX_ENOTTY;

    const char *digits = name + 9;

    if (!*digits)
        return -LINUX_ENOTTY;

    unsigned int number = 0;

    while (*digits) {

        if (*digits < '0' || *digits > '9')
            return -LINUX_ENOTTY;

        number = number * 10 +
                 (*digits++ - '0');

        if (number > 999)
            return -LINUX_ENOTTY;
    }

    /*
     * The master is genuine, but XNU has
     * not yet initialized the slave.
     *
     * Return initial terminal parameters
     * without opening or unlocking it.
     */

    memset(t, 0, sizeof *t);

    t->c_iflag = TTYDEF_IFLAG;
    t->c_oflag = TTYDEF_OFLAG;
    t->c_cflag = TTYDEF_CFLAG;
    t->c_lflag = TTYDEF_LFLAG;

    for (size_t i = 0; i < NCCS; i++)
        t->c_cc[i] = _POSIX_VDISABLE;

    t->c_cc[VEOF]   = CEOF;
    t->c_cc[VEOL]   = CEOL;
    t->c_cc[VEOL2]  = CEOL;
    t->c_cc[VERASE] = CERASE;
    t->c_cc[VWERASE] = CWERASE;
    t->c_cc[VKILL]  = CKILL;
    t->c_cc[VREPRINT] = CREPRINT;
    t->c_cc[VINTR]  = CINTR;
    t->c_cc[VQUIT]  = CQUIT;
    t->c_cc[VSUSP]  = CSUSP;
    t->c_cc[VSTART] = CSTART;
    t->c_cc[VSTOP]  = CSTOP;
    t->c_cc[VLNEXT] = CLNEXT;
    t->c_cc[VDISCARD] = CDISCARD;
    t->c_cc[VMIN]   = CMIN;
    t->c_cc[VTIME]  = CTIME;

#ifdef VDSUSP
    t->c_cc[VDSUSP] = CDSUSP;
#endif

#ifdef VSTATUS
    t->c_cc[VSTATUS] = CSTATUS;
#endif

    cfsetispeed(t, TTYDEF_SPEED);
    cfsetospeed(t, TTYDEF_SPEED);

    return 0;
}

static int wsl_pty_tcgetattr(int fd,struct termios *t)
{
    struct wsl023g2f_tty *s=wsl023g2f_master(fd);
    if(!s){
        int rc=wsl_pty_tcgetattr_native(fd,t);
        return rc==-LINUX_ENODEV?-LINUX_ENOTTY:rc;
    }
    int rc=wsl023g2f_lock(s);if(rc<0)return rc;
    if(s->pending){*t=s->settings;rc=0;}
    else rc=wsl_pty_tcgetattr_native(fd,t);
    wsl023g2f_unlock(s);return rc;
}
int
darwinfs_ioctl(struct file *file, int cmd, uint64_t val0)
{
  if(file->wsl028g2_target)return -LINUX_ENOTTY;
  if(wsl023g2a_pathfd(file->fd))return -LINUX_EBADF;
  uint64_t sys_fcntl(unsigned int fd, unsigned int cmd, unsigned long arg);
  int fd = file->fd;
  int r;

  switch (cmd) {
  

  /* DARWIN_WSL_PTY_015B */

  /* Linux x86-64 TIOCGPTN. */
  case (int)0x80045430u: {

    char name[128] = {0};

    if (ioctl(fd, TIOCPTYGNAME, name) < 0)
      return -darwin_to_linux_errno(errno);

    name[sizeof name - 1] = '\0';

    const char prefix[] = "/dev/ttys";

    if (strncmp(name, prefix,
                sizeof prefix - 1) != 0)
      return -LINUX_ENOTTY;

    const char *digits =
        name + sizeof prefix - 1;

    if (!*digits)
      return -LINUX_ENOTTY;

    unsigned int number = 0;

    for (const char *c = digits; *c; c++) {

      if (*c < '0' || *c > '9')
        return -LINUX_ENOTTY;

      number = number * 10 + (*c - '0');

      if (number > 999)
        return -LINUX_ENOTTY;
    }

    if (copy_to_user(val0,
                     &number,
                     sizeof number))
      return -LINUX_EFAULT;

    return 0;
  }

  /* Linux x86-64 TIOCSPTLCK. */
  case 0x40045431: {

    int lock;

    if (copy_from_user(&lock,
                       val0,
                       sizeof lock))
      return -LINUX_EFAULT;

    char name[128] = {0};

    /* Validate that this is a PTY master. */

    if (ioctl(fd, TIOCPTYGNAME, name) < 0)
      return -darwin_to_linux_errno(errno);

    /*
     * Darwin supports unlocking the PTY.
     * Re-locking is deliberately unsupported
     * until virtual lock state is implemented.
     */

    if (lock != 0)
      return -LINUX_EINVAL;

    if (grantpt(fd) < 0)
      return -darwin_to_linux_errno(errno);

    return syswrap(unlockpt(fd));
  }


  case LINUX_TCGETS: {
    struct termios dios;
    struct linux_termios lios;

    if ((r = wsl_pty_tcgetattr(fd, &dios)) < 0) {
      return r;
    }
    darwin_to_linux_termios(&dios, &lios);
    if (dw_copy_to_user(val0, &lios, sizeof lios)) {
      return -LINUX_EFAULT;
    }
    return r;
  }
  case LINUX_TCSETS:
  case LINUX_TCSETSW:
  case 0x5404: { /* Linux TCSETSF */
    struct termios dios={0};
    struct linux_termios lios;
    int eligible=wsl_pty_tcgetattr(fd,&dios);
    if(eligible<0)return eligible;
    if (dw_copy_from_user(&lios, val0, sizeof lios))
      return -LINUX_EFAULT;
    memset(&dios,0,sizeof dios);
    linux_to_darwin_termios(&lios, &dios);
    int action=cmd==LINUX_TCSETS?TCSANOW:cmd==LINUX_TCSETSW?TCSADRAIN:TCSAFLUSH;
    return wsl023g2f_set(fd,action,&dios);
  }

  /* DARWIN_WSL_SESSION_015D */

  /*
   * Linux TIOCSCTTY.
   *
   * Let XNU enforce session ownership.
   * Never steal another session's terminal.
   */
  case 0x540e: {

    if (val0 == 1)
      return -LINUX_EPERM;

    if (val0 != 0)
      return -LINUX_EINVAL;

    return syswrap(
        ioctl(fd, TIOCSCTTY, 0));
  }

  /*
   * Linux TIOCGSID.
   *
   * Retrieve the session ID through the
   * native Darwin terminal API.
   */
  case 0x5429: {

    pid_t sid = tcgetsid(fd);

    if (sid < 0)
      return -darwin_to_linux_errno(errno);

    int32_t linux_sid = (int32_t)sid;

    if (copy_to_user(
            val0,
            &linux_sid,
            sizeof linux_sid))
      return -LINUX_EFAULT;

    return 0;
  }


  case LINUX_TIOCGPGRP: {
    l_pid_t pgrp;
    if ((r = syswrap(ioctl(fd, TIOCGPGRP, &pgrp))) < 0) {
      return r;
    }
    if (copy_to_user(val0, &pgrp, sizeof pgrp)) {
      return -LINUX_EFAULT;
    }
    return r;
  }
  case LINUX_TIOCSPGRP: {
    l_pid_t pgrp;
    if (copy_from_user(&pgrp, val0, sizeof pgrp)) {
      return -LINUX_EFAULT;
    }
    if ((r = syswrap(ioctl(fd, TIOCSPGRP, &pgrp))) < 0) {
      return r;
    }
    return 0;
  }
  case LINUX_TIOCGWINSZ: {
    struct winsize ws;
    if ((r = wsl027a_winsize(fd, &ws, false)) < 0) {
      return r;
    }
    struct linux_winsize lws;
    darwin_to_linux_winsize(&ws, &lws);
    if (dw_copy_to_user(val0, &lws, sizeof lws)) {
      return -LINUX_EFAULT;
    }
    return r;
  }
  case LINUX_TIOCSWINSZ: {
    struct linux_winsize lws;
    struct winsize ws;
    if (dw_copy_from_user(&lws, val0, sizeof lws)) {
      return -LINUX_EFAULT;
    }
    linux_to_darwin_winsize(&ws, &lws);
    return wsl027a_winsize(fd, &ws, true);
  }
  case LINUX_TCFLSH: {
    int sel;
    switch (val0) {
    case LINUX_TCIFLUSH: sel = TCIFLUSH; break;
    case LINUX_TCOFLUSH: sel = TCOFLUSH; break;
    case LINUX_TCIOFLUSH: sel = TCIOFLUSH; break;
    default:
      return -LINUX_EINVAL;
    }
    return syswrap(tcflush(fd, sel));
  }
  case LINUX_FIONCLEX:
  case LINUX_FIOCLEX: {
    int lockerr=pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    if(lockerr)return -darwin_to_linux_errno(lockerr);
    struct fdtable *t=&proc.fileinfo.fdtable;
    int r=-LINUX_EBADF;
    if(fd>=t->start && fd-t->start<t->size &&
       (t->open_fds[(fd-t->start)/64] & (UINT64_C(1)<<((fd-t->start)%64)))) {
      int flags=cmd==LINUX_FIOCLEX?FD_CLOEXEC:0;
      r=syswrap(fcntl(fd,F_SETFD,flags));
      if(r>=0){
        if(flags)set_fdbit(t,t->cloexec_fds,fd);
        else clear_fdbit(t,t->cloexec_fds,fd);
      }
    }
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return r;
  }
  default:
    warnk("unhandled darwinfs ioctl (fd = %08x, cmd = 0x%08x)\n", fd, cmd);
    return -LINUX_EPERM;
  }
}

int
darwinfs_lseek(struct file *file, l_off_t offset, int whence)
{
  if(file->wsl028g2_target)return -LINUX_ESPIPE;
  if(wsl023g2a_pathfd(file->fd))return -LINUX_EBADF;
  return syswrap(lseek(file->fd, offset, whence));
}


/* DARWIN_WSL_CASEFS_010G */

static bool
wsl_cs_inside(const char *path)
{
    const char *scope = getenv("DARWIN_WSL_CASEFS");

    if (!scope || scope[0] != '/')
        return false;

    size_t n = strlen(scope);

    return strncmp(path, scope, n) == 0 &&
           (path[n] == '/' || path[n] == '\0');
}

static bool
wsl_cs_fd(int fd)
{
    char path[PATH_MAX];

    if (fd == AT_FDCWD) {
        if (!getcwd(path, sizeof path))
            return false;
    } else {
        if (fcntl(fd, F_GETPATH, path) < 0)
            return false;
    }

    return wsl_cs_inside(path);
}

static bool
wsl_cs_parent(int fd, const char *prefix)
{
    if (!getenv("DARWIN_WSL_CASEFS"))
        return false;

    char base[PATH_MAX];
    char path[PATH_MAX];
    char resolved[PATH_MAX];

    if (prefix[0] == '/') {
        if (snprintf(path, sizeof path, "%s", prefix)
            >= sizeof path)
            return false;
    } else {
        if (fd == AT_FDCWD) {
            if (!getcwd(base, sizeof base))
                return false;
        } else {
            if (fcntl(fd, F_GETPATH, base) < 0)
                return false;
        }

        if (snprintf(path, sizeof path,
                     "%s/%s", base, prefix)
            >= sizeof path)
            return false;
    }

    if (!realpath(path, resolved))
        return false;

    return wsl_cs_inside(resolved);
}

static bool
wsl_cs_escape(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ||
           c == '~' || c >= 128;
}

static int
wsl_cs_hex(unsigned char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';

    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;

    return -1;
}

static void
wsl_cs_decode(char *name)
{
    char *r = name;
    char *w = name;

    while (*r) {
        if (*r == '~' && r[1] && r[2]) {

            int a = wsl_cs_hex(r[1]);
            int b = wsl_cs_hex(r[2]);

            if (a >= 0 && b >= 0) {

                unsigned char c = (a << 4) | b;

                if (wsl_cs_escape(c)) {
                    *w++ = c;
                    r += 3;
                    continue;
                }
            }
        }

        *w++ = *r++;
    }

    *w = '\0';
}

ssize_t
darwin_to_linux_dent(struct dirent *d_dent, void *l_dent, size_t buflen, int is64)
{
  unsigned reclen = roundup((is64 ? offsetof(struct l_dirent64, d_name) : offsetof(struct l_dirent, d_name)) + d_dent->d_namlen + (is64 ? 1 : 2), 8);
  if (reclen > buflen) {
    return -1;
  }
  /* WSL_023D4: initialize record padding before exporting to guest. */
  memset(l_dent,0,reclen);
  if (is64) {
    struct l_dirent64 *dp = (struct l_dirent64 *) l_dent;
    dp->d_reclen = reclen;
    dp->d_ino = d_dent->d_ino;
    dp->d_off = d_dent->d_seekoff;
    dp->d_type = d_dent->d_type;
    memcpy(dp->d_name, d_dent->d_name, d_dent->d_namlen + 1);
  } else {
    struct l_dirent *dp = (struct l_dirent *) l_dent;
    dp->d_reclen = reclen;
    dp->d_ino = d_dent->d_ino;
    dp->d_off = d_dent->d_seekoff;
    memcpy(dp->d_name, d_dent->d_name, d_dent->d_namlen + 1);
    ((char *) dp)[reclen - 1] = d_dent->d_type;
  }
  return reclen;
}

static int wsl023f2_dent(int fd,struct dirent *dent);

int
darwinfs_getdents(struct file *file, char *direntp, unsigned count, bool is64)
{
  if(wsl023g2a_pathfd(file->fd))return -LINUX_EBADF;
  int fd = dup(file->fd);
  if(fd<0)return -darwin_to_linux_errno(errno);
  DIR *dir = fdopendir(fd);
  if(!dir){int err=errno;close(fd);return -darwin_to_linux_errno(err);}
  bool casefs = wsl_cs_fd(file->fd);
  struct dirent *dent;
  size_t pos = 0;
  long loc = telldir(dir);
  int result=0;
  for(;;){
    errno=0;dent=readdir(dir);
    if(!dent){if(errno&&!pos)result=-darwin_to_linux_errno(errno);break;}

    struct dirent decoded = {0};
    struct dirent *entry = dent;

    if (casefs) {
      decoded.d_ino = dent->d_ino;
      decoded.d_seekoff = dent->d_seekoff;
      decoded.d_type = dent->d_type;

      memcpy(decoded.d_name, dent->d_name,
             dent->d_namlen + 1);

      wsl_cs_decode(decoded.d_name);

      decoded.d_namlen = strlen(decoded.d_name);
      entry = &decoded;
    }

    int mapped=wsl023f2_dent(file->fd,entry);
    if(mapped<0){seekdir(dir,loc);if(!pos)result=mapped;break;}
    ssize_t reclen = darwin_to_linux_dent(
        entry, direntp + pos, count - pos, is64);

    if (reclen < 0) {
      seekdir(dir, loc);
      if(!pos)result=-LINUX_EINVAL;
      break;
    }
    pos += reclen;
    loc = telldir(dir);
  }
  closedir(dir);
  return result<0?result:(int)pos;
}

void linux_to_darwin_flock(struct l_flock *linux_flock, struct flock *darwin_flock);

void darwin_to_linux_flock(struct flock *darwin_flock, struct l_flock *linux_flock);

int
darwinfs_fcntl(struct file *file, unsigned int cmd, unsigned long arg)
{
  int r;
  if(file->wsl028g2_target){
    if(cmd==LINUX_F_GETFL)return LINUX_O_RDWR|((file->wsl028g3c_ofd&WSL030D_PIDFD_NONBLOCK)?LINUX_O_NONBLOCK:0);
    if(cmd!=LINUX_F_DUPFD&&cmd!=LINUX_F_DUPFD_CLOEXEC&&
       cmd!=LINUX_F_GETFD&&cmd!=LINUX_F_SETFD)return -LINUX_EOPNOTSUPP;
  }
  struct l_flock lflock;
  struct flock dflock;

  if(wsl023g2a_pathfd(file->fd)&&cmd!=LINUX_F_DUPFD&&cmd!=LINUX_F_DUPFD_CLOEXEC&&
     cmd!=LINUX_F_GETFD&&cmd!=LINUX_F_SETFD&&cmd!=LINUX_F_GETFL)return -LINUX_EBADF;
  switch (cmd) {
  case LINUX_F_DUPFD: {
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    if(!wsl026c_fd_allowed(arg)){pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return -LINUX_EINVAL;}
    pid_t f_dupfd_target=file->wsl028g2_target, f_dupfd_owner=file->wsl028g3_owner;
    struct wsl028g3b_ref *ref=file->wsl028g3b_ref;
    uint64_t ofd=file->wsl028g3c_ofd;
    uint64_t export_tag=file->wsl028g6_export,native_id=file->wsl029f63_native_id;
    unsigned char pipe_role=file->wsl029f699b_pipe_role;
    r = syswrap(fcntl(file->fd, F_DUPFD, arg)); /* FIXME */
    if (r >= 0) {
      int err = register_fd(r, false);
      if(!err){int a=wsl028g2_alias_locked(r,f_dupfd_target,f_dupfd_owner,ref,ofd);if(a<0){dw_close_registered_locked(r);r=a;}else {struct file *dest=do_get_file(&proc.fileinfo.fdtable,r);dest->wsl028g6_export=export_tag;dest->wsl029f63_native_id=native_id;dest->wsl029f699b_pipe_role=pipe_role;}}
      if (err < 0) {
        dw_epoll_host_close(r);
        r = err;
      }
    }
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return r;
  }
  case LINUX_F_DUPFD_CLOEXEC: {
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    if(!wsl026c_fd_allowed(arg)){pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return -LINUX_EINVAL;}
    pid_t f_dupfd_cloexec_target=file->wsl028g2_target, f_dupfd_cloexec_owner=file->wsl028g3_owner;
    struct wsl028g3b_ref *ref=file->wsl028g3b_ref;
    uint64_t ofd=file->wsl028g3c_ofd;
    uint64_t export_tag=file->wsl028g6_export,native_id=file->wsl029f63_native_id;
    unsigned char pipe_role=file->wsl029f699b_pipe_role;
    r = syswrap(fcntl(file->fd, F_DUPFD_CLOEXEC, arg));
    if (r >= 0) {
      int err = register_fd(r, true);
      if(!err){int a=wsl028g2_alias_locked(r,f_dupfd_cloexec_target,f_dupfd_cloexec_owner,ref,ofd);if(a<0){dw_close_registered_locked(r);r=a;}else {struct file *dest=do_get_file(&proc.fileinfo.fdtable,r);dest->wsl028g6_export=export_tag;dest->wsl029f63_native_id=native_id;dest->wsl029f699b_pipe_role=pipe_role;}}
      if (err < 0) {
        dw_epoll_host_close(r);
        r = err;
      }
    }
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return r;
  }
    /* no translation required for fd flags (i.e. CLOEXEC==1 */
  case LINUX_F_GETFD:
    return syswrap(fcntl(file->fd, F_GETFD));
  case LINUX_F_SETFD:
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    r = syswrap(fcntl(file->fd, F_SETFD, arg));
    if (r >= 0) {
      if (arg & FD_CLOEXEC) {
        set_fdbit(&proc.fileinfo.fdtable, proc.fileinfo.fdtable.cloexec_fds, file->fd);
      } else {
        clear_fdbit(&proc.fileinfo.fdtable, proc.fileinfo.fdtable.cloexec_fds, file->fd);
      }
    }
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return r;
  case LINUX_F_GETFL:
    r = syswrap(dw_event_host_getfl(file->fd));
    if (r < 0)
      return r;
    if(file->wsl029f699b_pipe_role==3)r&=~O_NONBLOCK;
    return darwin_to_linux_o_flags(r);
  case LINUX_F_SETFL:
    if(wsl029f699m_virtual(file)){
      int fl=fcntl(file->fd,F_GETFL);if(fl<0)return -darwin_to_linux_errno(errno);
      if(arg&~(LINUX_O_NONBLOCK|3))return -LINUX_EOPNOTSUPP;
      if(wsl029f699o_enabled())return wsl029f699o_set_nonblock(file->fd,fl,!!(arg&LINUX_O_NONBLOCK));
      if(!!(arg&LINUX_O_NONBLOCK)!=!!(fl&O_NONBLOCK))return -LINUX_EOPNOTSUPP;
      return 0;
    }
    /* A broker write must never block the shared RPC server. Do not clear
     * O_NONBLOCK through any write alias, even in a forked process. */
    if(file->wsl029f699b_pipe_role==2&&!(arg&LINUX_O_NONBLOCK))return -LINUX_EOPNOTSUPP;
    if(file->wsl029f699b_pipe_role==3){
      if(arg&LINUX_O_NONBLOCK)return -LINUX_EOPNOTSUPP;
      return syswrap(dw_event_host_setfl(file->fd,linux_to_darwin_o_flags(arg)|O_NONBLOCK));
    }
    {
      int lease=-1,guard=wsl030q_memfd_lease(file->fd,&lease);
      if(guard<0)return guard;
      int result=syswrap(dw_event_host_setfl(file->fd,linux_to_darwin_o_flags(arg)));
      wsl023e2_end(lease);return result;
    }
  case LINUX_F_GETLK:
    if (copy_from_user(&lflock, arg, sizeof lflock)) {
      return -LINUX_EFAULT;
    }
    linux_to_darwin_flock(&lflock, &dflock);
    r = syswrap(fcntl(file->fd, F_GETLK, &dflock));
    if (r < 0) {
      return r;
    }
    darwin_to_linux_flock(&dflock, &lflock);
    if (copy_to_user(arg, &lflock, sizeof lflock)) {
      return -LINUX_EFAULT;
    }
    return 0;
  case LINUX_F_SETLK: case LINUX_F_SETLKW:
    if (copy_from_user(&lflock, arg, sizeof lflock)) {
      return -LINUX_EFAULT;
    }
    linux_to_darwin_flock(&lflock, &dflock);
    {int e=pthread_mutex_lock(&dw_d3_record_lock_gate);if(e)return -darwin_to_linux_errno(e);
    dw_d3_record_lock_seen=true;pthread_mutex_unlock(&dw_d3_record_lock_gate);}
    return syswrap(fcntl(file->fd, (cmd == LINUX_F_SETLK) ? F_SETLK : F_SETLKW, &dflock));
  default:
    warnk("unknown fcntl cmd: %d\n", cmd);
    return -LINUX_EINVAL;
  }
}

int
darwinfs_fsync(struct file *file)
{
  if(file->wsl028g2_target)return -LINUX_EINVAL;
  if(wsl023g2a_pathfd(file->fd))return -LINUX_EBADF;
  return syswrap(fsync(file->fd));
}


/* DARWIN_WSL_OWNERSHIP_014C */

#include <sys/xattr.h>

#define WSL_OWNER_ATTR "org.darwinwsl.owner"

struct wsl_owner {
    uint32_t version;
    uint32_t uid;
    uint32_t gid;
    uint32_t mode;
};

static bool
wsl_owner_enabled(void)
{
    const char *v = getenv("DARWIN_WSL_OWNERSHIP");

    return !(v && strcmp(v, "0") == 0);
}

static bool
wsl_owner_scope(int fd)
{
    char root[PATH_MAX];
    char path[PATH_MAX];

    if (fcntl(proc.fileinfo.rootfd,
              F_GETPATH, root) < 0)
        return false;

    if (fcntl(fd, F_GETPATH, path) < 0)
        return false;

    size_t n = strlen(root);

    return strncmp(root, path, n) == 0 &&
           (path[n] == '/' || path[n] == '\0');
}

static bool
wsl_owner_supported(const struct stat *st)
{
    return S_ISREG(st->st_mode) ||
           S_ISDIR(st->st_mode) ||
           S_ISLNK(st->st_mode);
}

#include <sys/file.h>
/* WSL 0.23b5: private per-root inode metadata, independent of data permissions.
 * APFS inode and birth time identify an inode across rename and remount.
 * The directory is provisioned by the trusted host launcher, not the guest.
 * WSL_023D2: managed records must exist and be valid; never report host backing metadata.
 * This is not a guest security boundary or a full Linux permission engine. */
static int wsl023b5_db(void)
{
    const char *path = getenv("DARWIN_WSL_OWNER_DB");
    if (!path || !*path) { errno = EINVAL; return -1; }
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) < 0) { int e=errno; close(fd); errno=e; return -1; }
    if (st.st_uid != geteuid() || (st.st_mode & 0777) != 0700) {
        close(fd); errno=EPERM; return -1;
    }
    return fd;
}
static void wsl023b5_key(const struct stat *st, char *key, size_t n)
{
    snprintf(key,n,"%llu-%lld-%09ld",(unsigned long long)st->st_ino,
             (long long)st->st_birthtimespec.tv_sec,st->st_birthtimespec.tv_nsec);
}
static int wsl023b5_read(const struct stat *st, struct wsl_owner *owner)
{
    owner->version=2; owner->uid=st->st_uid; owner->gid=st->st_gid; owner->mode=UINT32_MAX;
    int d=wsl023b5_db(); if(d<0) return -darwin_to_linux_errno(errno);
    char key[96]; wsl023b5_key(st,key,sizeof key);
    int fd=openat(d,key,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    int e=errno; close(d);
    if(fd<0) return e==ENOENT?-LINUX_EIO:-darwin_to_linux_errno(e);
    struct wsl_owner value; struct stat actual;
    int rc=0;
    if(fstat(fd,&actual)<0) rc=-darwin_to_linux_errno(errno);
    else if(!S_ISREG(actual.st_mode)||actual.st_size!=sizeof value) rc=-LINUX_EIO;
    else {
        ssize_t z; do { z=read(fd,&value,sizeof value); } while(z<0&&errno==EINTR);
        if(z<0) rc=-darwin_to_linux_errno(errno);
        else if(z!=sizeof value||value.version!=2 ||
                value.uid==UINT32_MAX || value.gid==UINT32_MAX ||
                (S_ISLNK(st->st_mode)?value.mode!=UINT32_MAX:
                  (value.mode==UINT32_MAX || (value.mode&~07777u)))) rc=-LINUX_EIO;
        else *owner=value;
    }
    close(fd); return rc;
}
static int wsl023b5_write(const struct stat *st,const struct wsl_owner *owner)
{
    int d=wsl023b5_db(); if(d<0)return -darwin_to_linux_errno(errno);
    char key[96],tmp[96]; wsl023b5_key(st,key,sizeof key);
    int fd=-1,rc=0;
    for(int i=0;i<16;i++) {
        snprintf(tmp,sizeof tmp,".tmp-%ld-%08x-%08x",(long)getpid(),arc4random(),arc4random());
        fd=openat(d,tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
        if(fd>=0||errno!=EEXIST)break;
    }
    if(fd<0){rc=-darwin_to_linux_errno(errno);goto done;}
    /* The guest umask may be 0777. Only the private sidecar is chmod'ed. */
    if(fchmod(fd,0600)<0){rc=-darwin_to_linux_errno(errno);goto cleanup;}
    size_t off=0; const char *b=(const char *)owner;
    while(off<sizeof *owner){ssize_t z=write(fd,b+off,sizeof *owner-off);
        if(z<0&&errno==EINTR)continue;
        if(z<=0){rc=z<0?-darwin_to_linux_errno(errno):-LINUX_EIO;goto cleanup;}off+=(size_t)z;}
    if(fsync(fd)<0){rc=-darwin_to_linux_errno(errno);goto cleanup;}
    if(renameat(d,tmp,d,key)<0)rc=-darwin_to_linux_errno(errno);
 cleanup: close(fd); if(rc<0)unlinkat(d,tmp,0);
 done: close(d); return rc;
}
/* Serialize read/modify/write for concurrent chown calls. */
static int wsl023b5_lock(void)
{
    int d=wsl023b5_db(); if(d<0)return -1;
    int fd=openat(d,".lock",O_RDWR|O_NOFOLLOW|O_CLOEXEC);int e=errno;close(d);
    if(fd<0){errno=e;return -1;}
    int r;do{r=flock(fd,LOCK_EX);}while(r<0&&errno==EINTR);
    if(r<0){e=errno;close(fd);errno=e;return -1;}return fd;
}
/* WSL_023B7_CHOWN: filesystem credentials and group membership.
 * Still the VROOT privilege model, not full Linux capability semantics. */
extern void wsl023b6_cred(int real,uint32_t group,uint32_t *uid,bool *member);
/* WSL_023E1: set-ID metadata, deliberately no privileged ELF exec yet.
 * Non-executable SGID is not a privilege-granting bit; preserve it on
 * ownership/content changes, as Linux does. */
static uint32_t wsl023e1_killmode(uint32_t mode)
{
    return mode & ~(04000u | ((mode & 0010u) ? 02000u : 0u));
}
static int wsl023b5_chown(const struct stat *st,l_uid_t uid,l_gid_t gid)
{
    int lock=wsl023b5_lock(); if(lock<0)return -darwin_to_linux_errno(errno);
    struct wsl_owner owner; int rc=wsl023b5_read(st,&owner);
    if(rc<0)goto done;
    bool noop=uid==(l_uid_t)-1 && gid==(l_gid_t)-1;
    /* Preserve prior no-op behavior for ordinary records. For privileged
     * records require owner/root even for an all-omitted request. */
    if(noop&&(!S_ISREG(st->st_mode)||!(owner.mode&06000)))goto done;
    if(uid==(l_uid_t)-1)uid=owner.uid;
    if(gid==(l_gid_t)-1)gid=owner.gid;
    uint32_t caller; bool member;
    wsl023b6_cred(0,gid,&caller,&member);
    if(caller!=0 && (caller!=owner.uid || uid!=owner.uid ||
                     (gid!=owner.gid && !member))){rc=-LINUX_EPERM;goto done;}
    uint32_t newmode=S_ISREG(st->st_mode)?wsl023e1_killmode(owner.mode):owner.mode;
    if(uid==owner.uid&&gid==owner.gid&&newmode==owner.mode)goto done;
    owner.uid=uid;owner.gid=gid;owner.mode=newmode;
    rc=wsl023b5_write(st,&owner);
 done: close(lock); return rc;
}

/* WSL_023B6_REGULAR_MODE: private regular-file DAC prototype.
 * Backing files are owner-readable/writable, never host set-ID files.
 * Linux mode is authoritative for the leaf open/access/chmod paths below.
 * Directories, execve, mount policy, ACLs and capabilities are NOT complete.
 * The root must be private; this is not a security boundary. */
extern void wsl023b6_cred(int real,uint32_t group,uint32_t *uid,bool *member);
static mode_t wsl023b6_backing(uint32_t mode)
{
    return (mode & 0111) | 0600;
}
static int wsl023b6_check(const struct wsl_owner *o,int mask,int real)
{
    if(o->mode==UINT32_MAX || (o->mode&~07777u))return -LINUX_EIO;
    uint32_t uid;bool member;wsl023b6_cred(real,o->gid,&uid,&member);
    /* The existing VROOT model treats fsuid 0 as privileged; capabilities
       are not represented independently in this prototype. */
    if(uid==0) return (mask&1)&&!(o->mode&0111)?-LINUX_EACCES:0;
    unsigned bits=uid==o->uid?(o->mode>>6):member?(o->mode>>3):o->mode;
    return (mask&~bits&7)?-LINUX_EACCES:0;
}
static int wsl023b6_regular(const struct stat *st,struct wsl_owner *o)
{
    int rc=wsl023b5_read(st,o);if(rc<0)return rc;
    if(o->mode==UINT32_MAX || (o->mode&~07777u))return -LINUX_EIO;
    return 0;
}
static bool wsl023b6_same(const struct stat *a,const struct stat *b)
{
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino &&
      a->st_birthtimespec.tv_sec==b->st_birthtimespec.tv_sec &&
      a->st_birthtimespec.tv_nsec==b->st_birthtimespec.tv_nsec && S_ISREG(b->st_mode);
}
static bool wsl023b6_fd_scope(int fd,const struct stat *st)
{
    if(wsl_owner_scope(fd))return true;
    /* A deleted inode may still have a valid open file description. The
       per-root database and backing device identify it without a pathname. */
    struct stat root;
    return S_ISREG(st->st_mode)&&st->st_nlink==0&&
        fstat(proc.fileinfo.rootfd,&root)==0&&root.st_dev==st->st_dev;
}
/* WSL_023E5: two roles per managed inode. Arbitration is serialized by
 * the existing per-root metadata flock. A native shared flock is retained
 * on exactly one role file. Never LOCK_UN a retained lease: close releases
 * only the last native OFD reference, including those inherited by fork.
 * Role files are never unlinked during runtime. Not a security boundary. */
struct wsl023e5_fd {int fd,token;struct wsl023e5_fd *next;};
static struct wsl023e5_fd *e5_fds;
static _Thread_local struct wsl023e5_fd *e5_pending;
static bool e5_enabled(void){return e5_ready&&e5_floor>0&&wsl_owner_enabled();}
static int e5_gate(const struct stat *st,int role)
{
  int d=wsl023b5_db();if(d<0)return -darwin_to_linux_errno(errno);
  char key[96],name[128];wsl023b5_key(st,key,sizeof key);
  snprintf(name,sizeof name,".e5-%c-%llu-%s",role==2?'s':role?'x':'w',(unsigned long long)st->st_dev,key);
  int fd=openat(d,name,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
  if(fd>=0){if(fchmod(fd,0600)<0){int e=errno;close(fd);unlinkat(d,name,0);close(d);return -darwin_to_linux_errno(e);}}
  else if(errno==EEXIST)fd=openat(d,name,O_RDWR|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
  int e=errno;close(d);if(fd<0)return -darwin_to_linux_errno(e);
  struct stat s;if(fstat(fd,&s)<0){e=errno;close(fd);return -darwin_to_linux_errno(e);}
  if(!S_ISREG(s.st_mode)||s.st_nlink!=1||s.st_uid!=geteuid()||(s.st_mode&07777)!=0600||s.st_size){close(fd);return -LINUX_EIO;}
  return fd;
}
static int e5_try(int fd,int role)
{
  int r;do{r=flock(fd,role|LOCK_NB);}while(r<0&&errno==EINTR);
  return r==0?0:errno==EWOULDBLOCK?-LINUX_ETXTBSY:-darwin_to_linux_errno(errno);
}
static int e5_probe_locked(const struct stat *st,bool exec_role)
{
  if(!e5_enabled())return 0;
  int fd=e5_gate(st,exec_role);if(fd<0)return fd;
  int rc=e5_try(fd,LOCK_EX);close(fd);return rc;
}
static int e5_acquire_locked(const struct stat *st,bool exec_role,int *token)
{
  *token=-1;if(!e5_enabled())return 0;
  int rc=e5_probe_locked(st,!exec_role);if(rc<0)return rc;
  int fd=e5_gate(st,exec_role);if(fd<0)return fd;
  rc=e5_try(fd,LOCK_SH);
  if(!rc){int high=fcntl(fd,F_DUPFD_CLOEXEC,e5_floor);if(high<0)rc=-darwin_to_linux_errno(errno);else *token=high;}
  close(fd);return rc;
}
static void e5_dispose(struct wsl023e5_fd *p){if(p){if(p->token>=0)close(p->token);free(p);}}
static void e5_abort_pending(void){e5_dispose(e5_pending);e5_pending=NULL;}
/* Caller holds metadata lock; prepare before O_TRUNC. */
static int e5_prepare_locked(int fd,const struct stat *st,bool writable,bool trunc,int *temporary)
{
  *temporary=-1;if(!e5_enabled()||(!writable&&!trunc))return 0;
  if(e5_pending)return -LINUX_EIO;
  struct wsl023e5_fd *p=writable?calloc(1,sizeof *p):NULL;
  if(writable&&!p)return -LINUX_ENOMEM;
  int token=-1,rc=e5_acquire_locked(st,false,&token);
  if(rc<0){free(p);return rc;}
  if(writable){p->fd=fd;p->token=token;e5_pending=p;}else *temporary=token;
  return 0;
}
static void e5_forget(int fd)
{
  struct wsl023e5_fd **p=&e5_fds;
  while(*p){if((*p)->fd==fd){struct wsl023e5_fd *old=*p;*p=old->next;e5_dispose(old);return;}p=&(*p)->next;}
}
static int e5_writer(int fd,const struct stat *expected,int *token)
{
  *token=-1;if(!e5_enabled())return 0;
  struct stat st;int f=fcntl(fd,F_GETFL);if(f<0)return -darwin_to_linux_errno(errno);
  if((f&O_EVTONLY)||(f&O_ACCMODE)==O_RDONLY)return 0;
  if(fstat(fd,&st)<0)return -darwin_to_linux_errno(errno);
  if(expected&&!wsl023b6_same(expected,&st))return -LINUX_EAGAIN;
  if(!S_ISREG(st.st_mode)||!wsl023b6_fd_scope(fd,&st))return 0;
  int lock=wsl023b5_lock();if(lock<0)return -darwin_to_linux_errno(errno);
  struct stat actual;int rc=0;
  if(fstat(fd,&actual)<0)rc=-darwin_to_linux_errno(errno);
  else if(!wsl023b6_same(&st,&actual)||!wsl023b6_fd_scope(fd,&actual))rc=-LINUX_EAGAIN;
  else rc=e5_acquire_locked(&actual,false,token);
  close(lock);return rc;
}
/* Called under fdtable write lock (except initial import before e5_ready). */
static int e5_register(int fd)
{
  if(!e5_enabled())return 0;
  struct wsl023e5_fd *p=NULL;int token=-1,rc=0;
  if(e5_pending){p=e5_pending;e5_pending=NULL;if(p->fd!=fd){e5_dispose(p);e5_forget(fd);return -LINUX_EIO;}}
  else {rc=e5_writer(fd,NULL,&token);if(!rc&&token>=0){p=calloc(1,sizeof *p);if(!p){close(token);rc=-LINUX_ENOMEM;}else{p->fd=fd;p->token=token;}}}
  e5_forget(fd);if(rc<0)return rc;
  if(p){p->next=e5_fds;e5_fds=p;}return 0;
}
/* A mapping owns a separate shared lease. VMA splits share this object in
 * one process. After native fork the heap/refcount is copied, the native
 * lock OFD is inherited. Closing the last local reference is sufficient. */
struct wsl023e5_mapref {int token,seal_token;size_t refs;};
int wsl023e5_map_new(int fd,const struct stat *st,struct wsl023e5_mapref **out)
{
  *out=NULL;int token=-1,rc=e5_writer(fd,st,&token);if(rc<0)return rc;
  if(token<0)return 0;
  struct wsl023e5_mapref *p=calloc(1,sizeof *p);if(!p){close(token);return -LINUX_ENOMEM;}
  p->token=token;p->seal_token=-1;p->refs=1;*out=p;return 0;
}
void wsl023e5_map_get(struct wsl023e5_mapref *p){if(p)++p->refs;}
void wsl023e5_map_put(struct wsl023e5_mapref *p){if(p&&!--p->refs){if(p->token>=0)close(p->token);if(p->seal_token>=0)close(p->seal_token);free(p);}}
/* Role s is independent of the exec/writer exclusion roles. The lock is
 * on its own open file description, inherited by native fork. Never unlock
 * explicitly: the last inherited descriptor must close first. Caller holds
 * the per-session mutation lock during admission or seal commit. */
static int wsl030x_map_hold(int fd,struct wsl023e5_mapref **out){
  if(!e5_ready||e5_floor<=0)return -LINUX_EOPNOTSUPP;
  struct stat st;if(fstat(fd,&st)<0)return -darwin_to_linux_errno(errno);
  int gate=e5_gate(&st,2);if(gate<0)return gate;
  int rc=e5_try(gate,LOCK_SH),token=-1;
  if(!rc){token=fcntl(gate,F_DUPFD_CLOEXEC,e5_floor);if(token<0)rc=-darwin_to_linux_errno(errno);}
  close(gate);if(rc<0)return rc;
  struct wsl023e5_mapref *p=*out;
  if(!p){p=calloc(1,sizeof *p);if(!p){close(token);return -LINUX_ENOMEM;}p->token=-1;p->seal_token=-1;p->refs=1;*out=p;}
  if(p->seal_token>=0){close(token);return -LINUX_EIO;}
  p->seal_token=token;return 0;
}
static int wsl030x_map_idle(int fd){
  if(!e5_ready||e5_floor<=0)return -LINUX_EOPNOTSUPP;
  struct stat st;if(fstat(fd,&st)<0)return -darwin_to_linux_errno(errno);
  int gate=e5_gate(&st,2);if(gate<0)return gate;
  int rc=e5_try(gate,LOCK_EX);close(gate);
  return rc==-LINUX_ETXTBSY?-LINUX_EBUSY:rc;
}

/* Successful data mutations invalidate virtual privilege bits for an
 * ordinary writer. This staging phase does not grant privileges on exec;
 * do not rely on this post-write hook as a concurrent security boundary. */
static void wsl023e1_after_write(int fd)
{
    if(!wsl_owner_enabled())return;
    uint32_t uid;bool member;wsl023b6_cred(0,0,&uid,&member);
    if(!uid)return;
    struct stat st;struct wsl_owner o;
    if(fstat(fd,&st)<0||!S_ISREG(st.st_mode)||!wsl023b6_fd_scope(fd,&st))return;
    int rc=wsl023b5_read(&st,&o);
    if(rc<0)goto failed;
    if(o.mode==wsl023e1_killmode(o.mode))return;
    int lock=wsl023b5_lock();
    if(lock<0){rc=-darwin_to_linux_errno(errno);goto failed;}
    rc=wsl023b5_read(&st,&o);
    if(rc==0){uint32_t m=wsl023e1_killmode(o.mode);
        if(m!=o.mode){o.mode=m;rc=wsl023b5_write(&st,&o);}}
    close(lock);
    if(rc==0)return;
 failed:dw_host_trace("SETID_METADATA_INVALIDATION_ERROR rc=%d",rc);
}
/* WSL_023E2: invalidate guest set-ID before a managed data mutation.
 * Hold the existing interprocess metadata lock until native IO finishes.
 * Conservatively retain cleared bits if native IO subsequently fails.
 * No claim of full atomicity across mmap, raw host access or fd reuse. */
static int wsl023e2_locked_kill(const struct stat *st,struct wsl_owner *o)
{
    if((st->st_mode&07777)!=wsl023b6_backing(o->mode))return -LINUX_EIO;
    uint32_t uid;bool member;wsl023b6_cred(0,o->gid,&uid,&member);
    if(!uid)return 0;
    uint32_t m=wsl023e1_killmode(o->mode);
    if(m==o->mode)return 0;
    struct wsl_owner next=*o;next.mode=m;
    int rc=wsl023b5_write(st,&next);if(rc<0)return rc;
    *o=next;return 0;
}
static void wsl023e2_end(int lease)
{
    if(lease>=0){int saved=errno;close(lease);errno=saved;}
}
static int wsl023e2_begin(int fd,int *lease)
{
    *lease=-1;
    /* The inode seal and all size-changing operations on experimental
     * memfd objects share the per-root metadata lock, even on a backing
     * filesystem outside the virtual ownership scope. */
    int mem=wsl030q_memfd_lease(fd,lease);
    if(mem<0)return mem;
    if(mem>0)return 0;
    if(!wsl_owner_enabled())return 0;
    struct stat st;struct wsl_owner o;
    if(fstat(fd,&st)<0)return -darwin_to_linux_errno(errno);
    if(!S_ISREG(st.st_mode)||!wsl023b6_fd_scope(fd,&st))return 0;
    int fl=fcntl(fd,F_GETFL);if(fl<0)return -darwin_to_linux_errno(errno);
    if((fl&O_EVTONLY)||(fl&O_ACCMODE)==O_RDONLY)return -LINUX_EBADF;
    int lock=wsl023b5_lock();if(lock<0)return -darwin_to_linux_errno(errno);
    int rc=0;struct stat now;
    if(fstat(fd,&now)<0)rc=-darwin_to_linux_errno(errno);
    else if(!wsl023b6_same(&st,&now)||!wsl023b6_fd_scope(fd,&now))rc=-LINUX_EAGAIN;
    else {rc=wsl023b6_regular(&now,&o);if(!rc)rc=e5_probe_locked(&now,true);if(!rc)rc=wsl023e2_locked_kill(&now,&o);}
    if(rc<0){wsl023e2_end(lock);return rc;}
    *lease=lock;return 0;
}
static int wsl023b6_chmod_fd(int fd,const struct stat *st,l_mode_t mode)
{
    int lock=wsl023b5_lock();if(lock<0)return -darwin_to_linux_errno(errno);
    struct wsl_owner o;int rc=wsl023b6_regular(st,&o);if(rc<0)goto done;
    uint32_t uid;bool member;wsl023b6_cred(0,o.gid,&uid,&member);
    if(uid&&uid!=o.uid){rc=-LINUX_EPERM;goto done;}
    /* Bits are guest metadata only: native backing never has set-ID.
     * SGID requires group membership (or existing VROOT privilege). */
    o.mode=mode&07777;
    if(uid&&!member)o.mode&=~02000u;
    if(fchmod(fd,wsl023b6_backing(o.mode))<0){rc=-darwin_to_linux_errno(errno);goto done;}
    rc=wsl023b5_write(st,&o);
    if(rc<0 && fchmod(fd,st->st_mode&07777)<0)rc=-LINUX_EIO;
 done:close(lock);return rc;
}

/* Apply only a validated managed record. Never publish host mode or IDs
 * after a metadata I/O error. Unmanaged providers retain native semantics. */
static int wsl023d2_overlay(struct stat *st)
{
    struct wsl_owner owner;
    int rc=wsl023b5_read(st,&owner);if(rc<0)return rc;
    if(S_ISDIR(st->st_mode)&&(st->st_mode&07777)!=0700)return -LINUX_EIO;
    if(S_ISREG(st->st_mode)&&(st->st_mode&07777)!=wsl023b6_backing(owner.mode))return -LINUX_EIO;
    st->st_uid=owner.uid;st->st_gid=owner.gid;
    if(!S_ISLNK(st->st_mode))st->st_mode=(st->st_mode&~07777)|(owner.mode&07777);
    return 0;
}
static int wsl_owner_stat(int fd,struct stat *st)
{
    if(!wsl_owner_enabled()||!wsl_owner_supported(st))return 0;
    if(wsl_owner_scope(fd))return wsl023d2_overlay(st);
    /* An open unlinked inode on our private image must not fall through
     * to host metadata merely because its record is missing or corrupt. */
    if(st->st_nlink==0){
        struct stat root;
        if(fstat(proc.fileinfo.rootfd,&root)<0)return -darwin_to_linux_errno(errno);
        if(root.st_dev==st->st_dev)return wsl023d2_overlay(st);
    }
    return 0;
}

static int
wsl_owner_chown(int fd, l_uid_t uid, l_gid_t gid)
{
    struct stat st;
    if(fstat(fd,&st)<0)return -darwin_to_linux_errno(errno);
    if(!wsl_owner_supported(&st))return -LINUX_EINVAL;
    if(!wsl023b6_fd_scope(fd,&st))return -LINUX_EPERM;
    return wsl023b5_chown(&st,uid,gid);
}


/* DARWIN_WSL_PATHMETA_014E4 */

extern void wsl_cred_getowner(
    uint32_t *uid, uint32_t *gid);

/*
 * Convert an already resolved Darwin VFS path
 * to a physical absolute path.
 *
 * The final component is inspected without
 * following symbolic links.
 */

static int
wsl_owner_path(int dirfd, const char *path,
               const struct stat *expected,
               char *result)
{
    char root[PATH_MAX];
    char base[PATH_MAX];
    char full[PATH_MAX];
    char parent[PATH_MAX];
    char leaf[PATH_MAX];

    if (fcntl(proc.fileinfo.rootfd,
              F_GETPATH, root) < 0)
        return -darwin_to_linux_errno(errno);

    int n;

    if (path[0] == '/') {

        n = snprintf(full, sizeof full,
                     "%s", path);

    } else {

        if (dirfd == AT_FDCWD) {

            if (!getcwd(base, sizeof base))
                return -darwin_to_linux_errno(errno);

        } else {

            if (fcntl(dirfd, F_GETPATH, base) < 0)
                return -darwin_to_linux_errno(errno);
        }

        n = snprintf(full, sizeof full,
                     "%s/%s", base,
                     path[0] ? path : ".");
    }

    if (n < 0 || (size_t)n >= sizeof full)
        return -LINUX_ENAMETOOLONG;

    size_t len = strlen(full);

    while (len > 1 && full[len - 1] == '/')
        full[--len] = '\0';

    char *slash = strrchr(full, '/');

    if (!slash)
        return -LINUX_EINVAL;

    strcpy(leaf, slash + 1);

    if (leaf[0] == '\0' ||
        strcmp(leaf, ".") == 0 ||
        strcmp(leaf, "..") == 0) {

        if (!realpath(full, result))
            return -darwin_to_linux_errno(errno);

    } else {

        if (slash == full)
            slash[1] = '\0';
        else
            *slash = '\0';

        if (!realpath(full, parent))
            return -darwin_to_linux_errno(errno);

        n = snprintf(result, PATH_MAX,
                     "%s/%s", parent, leaf);

        if (n < 0 || n >= PATH_MAX)
            return -LINUX_ENAMETOOLONG;
    }

    size_t rlen = strlen(root);

    if (strncmp(root, result, rlen) != 0 ||
        (result[rlen] != '/' &&
         result[rlen] != '\0'))
        return -LINUX_EPERM;

    struct stat actual;

    if (lstat(result, &actual) < 0)
        return -darwin_to_linux_errno(errno);

    if (actual.st_dev != expected->st_dev ||
        actual.st_ino != expected->st_ino ||
        !wsl_owner_supported(&actual))
        return -LINUX_EAGAIN;

    return 0;
}

static int wsl_owner_stat_path(int dirfd,const char *path,struct stat *st)
{
    if(!wsl_owner_enabled()||!wsl_owner_supported(st))return 0;
    char physical[PATH_MAX];
    int rc=wsl_owner_path(dirfd,path,st,physical);
    if(rc==-LINUX_EPERM)return 0; /* existing unmanaged host provider */
    if(rc<0)return rc;
    return wsl023d2_overlay(st);
}

static int
wsl_owner_chown_path(int dirfd, const char *path,
                     int flags,
                     l_uid_t uid, l_gid_t gid)
{
    struct stat st; char physical[PATH_MAX];
    if(fstatat(dirfd,path,&st,flags)<0)return -darwin_to_linux_errno(errno);
    if(!wsl_owner_supported(&st))return -LINUX_EINVAL;
    int rc=wsl_owner_path(dirfd,path,&st,physical);if(rc<0)return rc;
    return wsl023b5_chown(&st,uid,gid);
}

/* WSL_023D1: fresh-root directory backing is always private host 0700.
 * Virtual directory permissions are authoritative, including mode 0000.
 * An untracked directory must not inherit the widened backing permissions.
 * This is a compatibility profile, not a guest isolation boundary. */
static int wsl023d1_dir_record(const struct stat *st,struct wsl_owner *o)
{
    if(!S_ISDIR(st->st_mode))return -LINUX_ENOTDIR;
    if((st->st_mode&07777)!=0700)return -LINUX_EIO;
    int rc=wsl023b5_read(st,o);if(rc<0)return rc;
    return (o->mode==UINT32_MAX||(o->mode&~07777u))?-LINUX_EIO:0;
}
/* WSL_023B9_DIRECTORY_DAC: search checks and directory-entry authorization. */
static int wsl023b9_dir_info(int fd,const char *prefix,struct wsl_owner *o,bool *managed)
{
    *managed=false;
    if(!wsl_owner_enabled())return 0;
    struct stat st; char physical[PATH_MAX],dot[PATH_MAX];
    const char *q=*prefix?prefix:".";
    int n=snprintf(dot,sizeof dot,"%s%s.",q,q[strlen(q)-1]=='/'?"":"/");
    if(n<0||(size_t)n>=sizeof dot)return -LINUX_ENAMETOOLONG;
    if(fstatat(fd,q,&st,0)<0)return -darwin_to_linux_errno(errno);
    if(!S_ISDIR(st.st_mode))return -LINUX_ENOTDIR;
    int rc=wsl_owner_path(fd,q,&st,physical);
    if(rc==-LINUX_EAGAIN)rc=wsl_owner_path(fd,dot,&st,physical);
    if(rc==-LINUX_EPERM)return 0; /* existing host mount semantics */
    if(rc<0)return rc;
    rc=wsl023d1_dir_record(&st,o);if(rc<0)return rc;
    *managed=true;return 0;
}
static int wsl023b9_dir_permission(const struct wsl_owner *o,int mask,int real)
{
    uint32_t uid;bool member;wsl023b6_cred(real,o->gid,&uid,&member);
    if(uid==0)return 0; /* VROOT model, not independent capabilities */
    unsigned bits=uid==o->uid?o->mode>>6:member?o->mode>>3:o->mode;
    return (mask&~bits&7)?-LINUX_EACCES:0;
}
static int wsl023b9_dir_check(int fd,const char *p,int mask,int real)
{
    struct wsl_owner o;bool managed;
    int rc=wsl023b9_dir_info(fd,p,&o,&managed);
    return rc<0?rc:managed?wsl023b9_dir_permission(&o,mask,real):0;
}
/* WSL_023C5_ACCESS_CRED: access(2) substitutes real IDs for the
 * complete path walk as well as the final permission check. Other
 * operations and AT_EACCESS retain filesystem credentials. Thread-local
 * scope is restored on every return, including failed lookups. */
static _Thread_local int wsl023c5_access_real;
static int wsl023b9_search(int fd,const char *prefix,size_t n)
{
    if(!wsl_owner_enabled())return 0;
    char p[PATH_MAX];if(n>=sizeof p)return -LINUX_ENAMETOOLONG;
    memcpy(p,prefix,n);p[n]=0;
    return wsl023b9_dir_check(fd,p,1,wsl023c5_access_real);
}
static int wsl023b9_entry(int fd,const char *path,bool sticky)
{
    if(!wsl_owner_enabled())return 0;
    char p[PATH_MAX];size_t n=strlen(path);
    if(!n||n>=sizeof p)return -LINUX_ENAMETOOLONG;
    memcpy(p,path,n+1);while(n>1&&p[n-1]=='/')p[--n]=0;
    char *slash=strrchr(p,'/');
    if(!slash)strcpy(p,".");else if(slash==p)slash[1]=0;else *slash=0;
    struct wsl_owner parent;bool managed;
    int rc=wsl023b9_dir_info(fd,p,&parent,&managed);
    if(rc<0||!managed)return rc;
    rc=wsl023b9_dir_permission(&parent,3,0);if(rc<0)return rc;
    if(!sticky||!(parent.mode&01000))return 0;
    uint32_t uid;bool member;wsl023b6_cred(0,parent.gid,&uid,&member);
    if(!uid||uid==parent.uid)return 0;
    struct stat st;if(fstatat(fd,path,&st,AT_SYMLINK_NOFOLLOW)<0){
        if(errno==ENOENT)return 0;
        return -darwin_to_linux_errno(errno);
    }
    char physical[PATH_MAX];rc=wsl_owner_path(fd,path,&st,physical);if(rc<0)return rc;
    struct wsl_owner o;rc=wsl023b5_read(&st,&o);if(rc<0)return rc;
    return uid==o.uid?0:-LINUX_EPERM;
}

/* WSL_023B8_DIRECTORY: virtual directory mode and group inheritance. */
static int wsl023b8_parent(const char *physical,struct wsl_owner *owner,bool directory)
{
    char parent[PATH_MAX];size_t n=strlen(physical);
    if(!n||n>=sizeof parent)return -LINUX_EINVAL;
    memcpy(parent,physical,n+1);
    char *slash=strrchr(parent,'/');if(!slash)return -LINUX_EINVAL;
    if(slash==parent)slash[1]=0;else *slash=0;
    struct stat st;if(lstat(parent,&st)<0)return -darwin_to_linux_errno(errno);
    if(!S_ISDIR(st.st_mode))return -LINUX_ENOTDIR;
    struct wsl_owner po;int rc=wsl023d1_dir_record(&st,&po);if(rc<0)return rc;
    if(po.mode!=UINT32_MAX&&(po.mode&02000)){
        owner->gid=po.gid;if(directory)owner->mode|=02000;
    }
    return 0;
}
static int wsl023b8_dir_mode(const struct stat *st,l_mode_t mode,struct wsl_owner *o)
{
    int rc=wsl023d1_dir_record(st,o);if(rc<0)return rc;
    uint32_t uid;bool member;wsl023b6_cred(0,o->gid,&uid,&member);
    if(uid&&uid!=o->uid)return -LINUX_EPERM;
    o->mode=mode&07777;
    if(uid&&!member)o->mode&=~02000u;
    return 0;
}
static int wsl023b8_dir_chmod_fd(int fd,const struct stat *st,l_mode_t mode)
{
    int lock=wsl023b5_lock();if(lock<0)return -darwin_to_linux_errno(errno);
    struct wsl_owner o;int rc=wsl023b8_dir_mode(st,mode,&o);
    if(rc<0)goto done;
    /* Keep host mode fixed; native chmod also checks backing writability. */
    if(fchmod(fd,0700)<0){rc=-darwin_to_linux_errno(errno);goto done;}
    rc=wsl023b5_write(st,&o);
 done:close(lock);return rc;
}
static bool wsl023b8_same_dir(const struct stat *a,const struct stat *b)
{
    return S_ISDIR(b->st_mode)&&a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&
        a->st_birthtimespec.tv_sec==b->st_birthtimespec.tv_sec&&
        a->st_birthtimespec.tv_nsec==b->st_birthtimespec.tv_nsec;
}
static int wsl023b8_dir_chmod_at(int dirfd,const char *path,const struct stat *st,l_mode_t mode)
{
    /* Managed backing is readable by the host owner even for virtual mode 0.
     * Pin the inode, avoiding a pathname chmod after the identity check. */
    int fd=openat(dirfd,path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return -darwin_to_linux_errno(errno);
    struct stat now;int rc;
    if(fstat(fd,&now)<0)rc=-darwin_to_linux_errno(errno);
    else if(!wsl023b8_same_dir(st,&now)||!wsl_owner_scope(fd))rc=-LINUX_EAGAIN;
    else rc=wsl023b8_dir_chmod_fd(fd,&now,mode);
    close(fd);return rc;
}

static int
wsl_owner_created_path(int dirfd,
                       const char *path)
{
    struct stat st; char physical[PATH_MAX];
    if(fstatat(dirfd,path,&st,AT_SYMLINK_NOFOLLOW)<0)return -darwin_to_linux_errno(errno);
    int rc=wsl_owner_path(dirfd,path,&st,physical);if(rc<0)return rc;
    struct wsl_owner owner={.version=2,.mode=UINT32_MAX};dw7_file_owner(&owner.uid,&owner.gid);
    if(S_ISDIR(st.st_mode))owner.mode=st.st_mode&01777;
    int lock=wsl023b5_lock();if(lock<0)return -darwin_to_linux_errno(errno);
    rc=wsl023b8_parent(physical,&owner,S_ISDIR(st.st_mode));
    if(rc==0&&S_ISDIR(st.st_mode)){
        struct stat now;
        /* Capture the kernel-applied umask first, then set private backing.
         * Never change umask process-wide and never follow a final symlink. */
        if(fstatat(dirfd,path,&now,AT_SYMLINK_NOFOLLOW)<0)rc=-darwin_to_linux_errno(errno);
        else if(!wsl023b8_same_dir(&st,&now))rc=-LINUX_EAGAIN;
        else if(fchmodat(dirfd,path,0700,AT_SYMLINK_NOFOLLOW)<0)rc=-darwin_to_linux_errno(errno);
        else if(fstatat(dirfd,path,&now,AT_SYMLINK_NOFOLLOW)<0||!wsl023b8_same_dir(&st,&now)||(now.st_mode&07777)!=0700)rc=-LINUX_EAGAIN;
        else {
            rc=wsl023b5_write(&st,&owner);
            if(rc<0&&fstatat(dirfd,path,&now,AT_SYMLINK_NOFOLLOW)==0&&wsl023b8_same_dir(&st,&now))
                if(fchmodat(dirfd,path,st.st_mode&07777,AT_SYMLINK_NOFOLLOW)<0)rc=-LINUX_EIO;
        }
    }else if(rc==0)rc=wsl023b5_write(&st,&owner);
    close(lock);return rc;
}




/* DARWIN_WSL_DEVPTS_015C */

#define WSL_DEVPTS_MAGIC 0x1cd1
#define WSL_PTS_OTHER    (-1)
#define WSL_PTS_INVALID  (-2)
#define WSL_PTS_DIR      (-3)

/*
 * Strict parsing of the Linux devpts namespace.
 * No arbitrary host path may be constructed.
 */

static int
wsl_pts_number(const char *path)
{
    if (!strcmp(path, "/dev/pts") ||
        !strcmp(path, "/dev/pts/"))
        return WSL_PTS_DIR;

    const char prefix[] = "/dev/pts/";

    if (strncmp(path, prefix,
                sizeof prefix - 1) != 0)
        return WSL_PTS_OTHER;

    const char *p = path + sizeof prefix - 1;

    if (!*p)
        return WSL_PTS_INVALID;

    if (*p == '0' && p[1])
        return WSL_PTS_INVALID;

    unsigned int n = 0;

    while (*p) {

        if (*p < '0' || *p > '9')
            return WSL_PTS_INVALID;

        n = n * 10 + (*p++ - '0');

        if (n > 999)
            return WSL_PTS_INVALID;
    }

    return (int)n;
}

/*
 * Only expose slaves associated with a master
 * currently open in this Noah process.
 *
 * Darwin remains responsible for access control.
 */

static bool wsl023f2_enabled(void);
static bool
wsl_pts_master_exists(int number)
{
    char expected[128];

    snprintf(expected, sizeof expected,
             "/dev/ttys%03d", number);

    int limit = proc.fileinfo.fdtable.size;

    for (int fd = 0; fd < limit; fd++) {

        if(wsl023f2_enabled()&&!(proc.fileinfo.fdtable.open_fds[fd/64]&(1ULL<<(fd%64))))continue;
        if (fcntl(fd, F_GETFD) < 0)
            continue;

        char name[128] = {0};

        if (ioctl(fd, TIOCPTYGNAME, name) < 0)
            continue;

        name[sizeof name - 1] = '\0';

        if (!strcmp(name, expected))
            return true;
    }

    return false;
}


/* DARWIN_WSL_TTY_IDENTITY_015E3 */

static bool
wsl_pts_same_device(const struct stat *a,
                    const struct stat *b)
{
    return S_ISCHR(a->st_mode) &&
           S_ISCHR(b->st_mode) &&
           a->st_dev == b->st_dev &&
           a->st_ino == b->st_ino &&
           a->st_rdev == b->st_rdev;
}

/*
 * Recognize an existing slave held by this
 * process, even if its master is in the parent.
 *
 * The caller may already hold fdtable_lock.
 * Do not recursively acquire that lock here.
 */
static bool
wsl_pts_slave_exists(const struct stat *expected)
{
    int limit = proc.fileinfo.fdtable.size;

    for (int fd = 0; fd < limit; fd++) {

        if (!(proc.fileinfo.fdtable.open_fds[fd / 64]
              & (1ULL << (fd % 64))))
            continue;

        struct stat st;

        if (fstat(fd, &st) < 0)
            continue;

        if (wsl_pts_same_device(&st, expected))
            return true;
    }

    return false;
}

/* 023g2b: creator FSUID, not the identity of the observer. The existing
 * devpts visibility domain is process-local (inherited on native fork).
 * Do not change host device ownership or trust a guest supplied uid.
 * Entries are overwritten only after a new native master is allocated.
 * A record alone never authorizes access: a live master/slave is required. */
static uint64_t wsl023g2b_uid[1000];
/* 023g2g2: an inherited allocation record, never inferred from a host
 * pathname. Only the original creator (if still an ancestor) or a local
 * master can establish path visibility. No extra PTY fd is retained. */
struct wsl023g2g2_allocation {
    struct stat slave, master;
    pid_t creator;
    uint64_t sec,usec;
    int fd;
};
static struct wsl023g2g2_allocation wsl023g2g2_alloc[1000];
static bool wsl023g2g2_identity(int n,const struct stat *st)
{
    if(n<0||n>=1000||!__atomic_load_n(&wsl023g2b_uid[n],__ATOMIC_ACQUIRE))return false;
    const struct stat *a=&wsl023g2g2_alloc[n].slave;
    return wsl_pts_same_device(a,st)&&a->st_birthtimespec.tv_sec==st->st_birthtimespec.tv_sec&&a->st_birthtimespec.tv_nsec==st->st_birthtimespec.tv_nsec;
}
static bool wsl023g2g2_creator_alive(const struct wsl023g2g2_allocation *a)
{
    pid_t pid=getppid();
    for(int depth=0;depth<32&&pid>1;depth++){
        struct proc_bsdinfo info={0};
        if(proc_pidinfo(pid,PROC_PIDTBSDINFO,0,&info,sizeof info)!=(int)sizeof info||info.pbi_ruid!=getuid())return false;
        if(pid==a->creator)return info.pbi_start_tvsec==a->sec&&info.pbi_start_tvusec==a->usec;
        if(info.pbi_ppid==(uint32_t)pid)return false;
        pid=(pid_t)info.pbi_ppid;
    }
    return false;
}
static bool wsl023g2g2_remote_fd(const struct wsl023g2g2_allocation *a,int fd)
{
    struct vnode_fdinfo v={0};
    if(proc_pidfdinfo(a->creator,fd,PROC_PIDFDVNODEINFO,&v,sizeof v)!=(int)sizeof v)return false;
    const struct vinfo_stat *st=&v.pvi.vi_stat;
    return S_ISCHR(st->vst_mode)&&(uint32_t)st->vst_dev==(uint32_t)a->master.st_dev&&
        st->vst_ino==a->master.st_ino&&(uint32_t)st->vst_rdev==(uint32_t)a->master.st_rdev;
}
static bool wsl023g2g2_remote_master(int n,const struct stat *st)
{
    if(!wsl023g2g2_identity(n,st))return false;
    const struct wsl023g2g2_allocation *a=&wsl023g2g2_alloc[n];
    if(!wsl023g2g2_creator_alive(a))return false;
    bool found=wsl023g2g2_remote_fd(a,a->fd);
    if(!found){
        /* dup/dup2 may have moved the master's descriptor. Bound the scan
         * to the recorded creator, never enumerate arbitrary host pids. */
        struct proc_fdinfo *fds=calloc(4096,sizeof *fds);
        if(!fds)return false;
        int bytes=proc_pidinfo(a->creator,PROC_PIDLISTFDS,0,fds,4096*sizeof *fds);
        if(bytes>0&&(size_t)bytes<=4096*sizeof *fds&&bytes%(int)sizeof *fds==0){
            for(int i=0;i<bytes/(int)sizeof *fds;i++){
                if(fds[i].proc_fdtype==PROX_FDTYPE_VNODE&&wsl023g2g2_remote_fd(a,fds[i].proc_fd)){found=true;break;}
            }
        }
        free(fds);
    }
    if(!found||!wsl023g2g2_creator_alive(a))return false;
    char path[32];struct stat now;
    snprintf(path,sizeof path,"/dev/ttys%03d",n);
    return lstat(path,&now)==0&&wsl023g2g2_identity(n,&now);
}
static bool wsl023g2b_owner(int number,uint32_t *uid)
{
    if(number<0||number>=1000)return false;
    uint64_t v=__atomic_load_n(&wsl023g2b_uid[number],__ATOMIC_ACQUIRE);
    if(!v)return false;
    *uid=(uint32_t)(v-1);return true;
}
static int wsl023g2b_register(int fd)
{
    char name[128]={0};
    if(ioctl(fd,TIOCPTYGNAME,name)<0)return -darwin_to_linux_errno(errno);
    name[sizeof name-1]=0;
    int n=-1,end=0;char expected[32];
    if(sscanf(name,"/dev/ttys%d%n",&n,&end)!=1||n<0||n>=1000||name[end])return -LINUX_ENODEV;
    snprintf(expected,sizeof expected,"/dev/ttys%03d",n);
    if(strcmp(name,expected))return -LINUX_ENODEV;
    struct wsl023g2g2_allocation a={0};struct proc_bsdinfo info={0};
    if(fstat(fd,&a.master)<0||lstat(name,&a.slave)<0)return -darwin_to_linux_errno(errno);
    if(!S_ISCHR(a.master.st_mode)||!S_ISCHR(a.slave.st_mode))return -LINUX_ENODEV;
    if(proc_pidinfo(getpid(),PROC_PIDTBSDINFO,0,&info,sizeof info)!=(int)sizeof info)return -LINUX_EIO;
    a.creator=getpid();a.sec=info.pbi_start_tvsec;a.usec=info.pbi_start_tvusec;a.fd=fd;
    int rc=wsl023g2f_new(n);if(rc<0)return rc;
    uint32_t uid;bool member;wsl023b6_cred(0,5,&uid,&member);
    __atomic_store_n(&wsl023g2b_uid[n],0,__ATOMIC_RELEASE);
    wsl023g2g2_alloc[n]=a;
    __atomic_store_n(&wsl023g2b_uid[n],(uint64_t)uid+1,__ATOMIC_RELEASE);
    return 0;
}

/* XNU publishes the real controlling dev_t and foreground pgrp in BSD info.
 * Only accept a canonical dynamic PTY slave whose dev_t matches that record.
 * No descriptor numbers or terminal paths supplied by the guest are trusted. */
static int wsl027c2_tty_number(const struct proc_bsdinfo *b,struct stat *st)
{
    if(!(b->pbi_flags&PROC_FLAG_CONTROLT)||b->e_tdev==UINT32_MAX)return -1;
    unsigned n=(unsigned)minor((dev_t)b->e_tdev);
    if(n>=1000)return -1;
    char path[32];struct stat native;
    snprintf(path,sizeof path,"/dev/ttys%03u",n);
    if(lstat(path,&native)<0||!S_ISCHR(native.st_mode)||
       (uint32_t)native.st_rdev!=b->e_tdev)return -1;
    if(st)*st=native;
    return (int)n;
}
static bool wsl027c2_current_tty(int n,const struct stat *st)
{
    struct proc_bsdinfo b={0};struct stat current;
    return n>=0&&n<1000&&
        proc_pidinfo(getpid(),PROC_PIDTBSDINFO,0,&b,sizeof b)==(int)sizeof b&&
        (uint32_t)st->st_rdev==b.e_tdev&&
        wsl027c2_tty_number(&b,&current)==n&&wsl_pts_same_device(st,&current)&&
        st->st_birthtimespec.tv_sec==current.st_birthtimespec.tv_sec&&
        st->st_birthtimespec.tv_nsec==current.st_birthtimespec.tv_nsec;
}
static bool wsl027c2_pts_owner(int n,const struct stat *st,uint32_t *uid)
{
    if(wsl023g2g2_identity(n,st)&&wsl023g2b_owner(n,uid))return true;
    if(!wsl027c2_current_tty(n,st))return false;
    *uid=(uint32_t)getuid(); /* stable initial guest UID, not the current euid */
    return true;
}
static uint32_t wsl027c2_linux_dev(unsigned n)
{
    /* Linux new_encode_dev: UNIX98_PTY_SLAVE_MAJOR=136, full minor index. */
    return (136U<<8)|(n&255U)|((n&~255U)<<12);
}
static void wsl027c2_proc_tty(const struct proc_bsdinfo *b,int *tty,int *pgrp)
{
    *tty=0;*pgrp=-1;
    int n=wsl027c2_tty_number(b,NULL);
    if(n>=0){*tty=(int)wsl027c2_linux_dev((unsigned)n);*pgrp=(int32_t)b->e_tpgid;}
}
static int wsl023g2b_search(void)
{
    if(!wsl023f2_enabled())return 0;
    const char *paths[]={".","dev","dev/pts"};
    for(size_t i=0;i<sizeof paths/sizeof paths[0];i++){
        int rc=wsl023b9_dir_check(proc.fileinfo.rootfd,paths[i],1,0);
        if(rc<0)return rc;
    }
    return 0;
}
static int
wsl_pts_host_stat(int number,
                  struct stat *st)
{

    if (number < 0 || number > 999)
        return -LINUX_ENOENT;

    char path[128];

    snprintf(path, sizeof path,
             "/dev/ttys%03d", number);

    if (lstat(path, st) < 0)
        return -darwin_to_linux_errno(errno);

    if (!S_ISCHR(st->st_mode))
        return -LINUX_ENODEV;

    if(wsl023f2_enabled()){
        /* A host-inherited terminal is visible only to its actual session.
         * All other slaves still need their existing live allocation proof. */
        if(!wsl027c2_current_tty(number,st)){
            if(!wsl023g2g2_identity(number,st))return -LINUX_ENOENT;
            if(!wsl_pts_master_exists(number)&&!wsl023g2g2_remote_master(number,st))return -LINUX_ENOENT;
        }
    }else if(!wsl_pts_master_exists(number)&&!wsl_pts_slave_exists(st))return -LINUX_ENOENT;
    return 0;

}

/*
 * Linux UNIX98 slave device numbering:
 * major 136, full Unix98 slave index encoded as a Linux dev_t.
 */

static void
wsl_pts_linux_stat(int number,const struct stat *native,
                   struct l_newstat *st)
{
    st->st_rdev = wsl027c2_linux_dev((unsigned)number);

    /*
     * Ubuntu tty group: GID 5.
     * Report Linux-compatible slave metadata.
     * Actual host permissions are not changed here.
     */

    uint32_t uid;
    if(wsl023f2_enabled()&&wsl027c2_pts_owner(number,native,&uid))st->st_uid=uid;
    st->st_gid = 5;
    st->st_mode = S_IFCHR | 0620;
}

static int
wsl_pts_stat(int number,
             struct l_newstat *result)
{
    struct stat st;

    if (number == WSL_PTS_DIR) {

        memset(result, 0, sizeof *result);

        result->st_mode = S_IFDIR | 0755;
        result->st_uid = 0;
        result->st_gid = 0;
        result->st_nlink = 2;
        result->st_ino = 1;
        result->st_blksize = 4096;

        return 0;
    }

    if (number < 0)
        return -LINUX_ENOENT;

    int ret = wsl023g2b_search();
    if(ret<0)return ret;
    ret = wsl_pts_host_stat(number, &st);
    if (ret < 0)
        return ret;

    stat_darwin_to_linux(&st, result);

    wsl_pts_linux_stat(number, &st, result);

    return 0;
}

/* Translate slave fstat metadata consistently. */

static void
wsl_pts_fstat(int fd,
              const struct stat *native,
              struct l_newstat *result)
{
    if (!S_ISCHR(native->st_mode))
        return;

    /* The inherited slave is not a guest-created PTY allocation. Its
     * actual identity, rather than a ttyname lookup, suffices for fstat. */
    int inherited=(int)minor(native->st_rdev);
    if(wsl023f2_enabled()&&wsl027c2_current_tty(inherited,native)){
        wsl_pts_linux_stat(inherited,native,result);return;
    }
    char name[128] = {0};

    if (ttyname_r(fd, name, sizeof name) != 0)
        return;

    int number = -1;
    int consumed = 0;

    if (sscanf(name, "/dev/ttys%d%n",
               &number, &consumed) != 1)
        return;

    if (name[consumed] != '\0' ||
        number < 0 || number > 999)
        return;

    struct stat expected;

    if(wsl023f2_enabled()){
        if(!wsl023g2g2_identity(number,native))return;
    }else{
        if(wsl_pts_host_stat(number,&expected)<0||!wsl_pts_same_device(native,&expected))return;
    }

    wsl_pts_linux_stat(number, native, result);
}

/* WSL_023F2: managed DevFS directory, native character-device routes.
 * Private routing symlinks are namespace backing, never guest-visible links.
 * The original ptmx symlink remains an ordinary managed archive inode. */
static bool wsl023f2_enabled(void)
{
    const char *p=getenv("DARWIN_WSL_DEVFS_023F2");
    return p&&!strcmp(p,"1")&&wsl_owner_enabled();
}
static const char *wsl023f2_basic[] = {"null","zero","random","urandom","tty",NULL};
static bool wsl023f2_basic_name(const char *p,size_t n)
{
    for(int i=0;wsl023f2_basic[i];i++)
        if(strlen(wsl023f2_basic[i])==n&&!memcmp(p,wsl023f2_basic[i],n))return true;
    return false;
}
static bool wsl023f2_native_path(const char *p)
{
    return wsl023f2_enabled()&&!strncmp(p,"/dev/",5)&&
        (!strcmp(p+5,"ptmx")||wsl023f2_basic_name(p+5,strlen(p+5)));
}
/* The actual device is validated before use; no guest path concatenation
 * beyond the fixed allowlist. Native device creation and mutation forbidden. */
static int wsl023f2_native_open(const char *path,int lflags,int flags)
{
    struct stat s;
    if(lstat(path,&s)<0)return -darwin_to_linux_errno(errno);
    if(!S_ISCHR(s.st_mode))return -LINUX_ENODEV;
    if(lflags&LINUX_O_DIRECTORY)return -LINUX_ENOTDIR;
    if((lflags&(LINUX_O_CREAT|LINUX_O_EXCL))==(LINUX_O_CREAT|LINUX_O_EXCL))return -LINUX_EEXIST;
    if(lflags&LINUX_O_PATH)return -LINUX_EOPNOTSUPP;
    int fd=open(path,(flags&~(O_CREAT|O_EXCL|O_TRUNC))|O_NOFOLLOW);
    if(fd<0)return -darwin_to_linux_errno(errno);
    if(!strcmp(path,"/dev/ptmx")){
        if(grantpt(fd)<0){int e=errno;close(fd);return -darwin_to_linux_errno(e);}
        int rc=wsl023g2b_register(fd);if(rc<0){close(fd);return rc;}
    }
    return fd;
}
static void wsl023f2_master_stat(struct l_newstat *st)
{
    st->st_uid=0;st->st_gid=0;st->st_mode=S_IFCHR|0666;st->st_rdev=(5ULL<<8)|2;
}
static bool wsl023f2_master_fd(int fd,const struct stat *st)
{
    if(!wsl023f2_enabled()||!S_ISCHR(st->st_mode))return false;
    struct stat m;
    if(!lstat("/dev/ptmx",&m)&&S_ISCHR(m.st_mode)&&m.st_dev==st->st_dev&&m.st_rdev==st->st_rdev)return true;
    char slave[128]={0};
    return ioctl(fd,TIOCPTYGNAME,slave)==0&&!strncmp(slave,"/dev/ttys",9);
}
static bool wsl023f2_at(int fd,const char *prefix,const char *which)
{
    struct stat here,expected;
    return !fstatat(fd,*prefix?prefix:".",&here,0)&&S_ISDIR(here.st_mode)&&
        !fstatat(proc.fileinfo.rootfd,which,&expected,AT_SYMLINK_NOFOLLOW)&&S_ISDIR(expected.st_mode)&&
        here.st_dev==expected.st_dev&&here.st_ino==expected.st_ino;
}
/* 1: a registered native route; 0: a normal managed name. */
static int wsl023f2_lookup(int fd,const char *prefix,const char *leaf,size_t n,char *native,size_t cap)
{
    if(!wsl023f2_enabled())return 0;
    const char *base=NULL;
    if(wsl023f2_basic_name(leaf,n)&&wsl023f2_at(fd,prefix,"dev"))base="dev";
    else if(n==4&&!memcmp(leaf,"ptmx",4)&&wsl023f2_at(fd,prefix,"dev/pts"))base="dev/pts";
    if(!base)return 0;
    char physical[64],marker[64],target[64];
    int a=snprintf(physical,sizeof physical,"%s/%.*s",base,(int)n,leaf);
    int b=snprintf(marker,sizeof marker,"@WSL023F2:native/%.*s",(int)n,leaf);
    if(a<0||b<0||(size_t)a>=sizeof physical||(size_t)b>=sizeof marker)return -LINUX_EIO;
    ssize_t got=readlinkat(proc.fileinfo.rootfd,physical,target,sizeof target);
    /* /dev/tty is the calling process's controlling terminal, not an
     * archive device. Other native routes still require their markers. */
    if((n!=3||memcmp(leaf,"tty",3))&&(got!=b||memcmp(target,marker,(size_t)b)))return 0;
    int z=snprintf(native,cap,"/dev/%.*s",(int)n,leaf);
    if(z<0||(size_t)z>=cap)return -LINUX_ENAMETOOLONG;
    return 1;
}
static int wsl023f2_dent(int fd,struct dirent *dent)
{
    char p[64];int r=wsl023f2_lookup(fd,"",dent->d_name,dent->d_namlen,p,sizeof p);
    if(r<=0)return r;
    struct stat s;if(lstat(p,&s)<0)return -darwin_to_linux_errno(errno);
    if(!S_ISCHR(s.st_mode))return -LINUX_ENODEV;
    dent->d_type=DT_CHR;dent->d_ino=s.st_ino;return 0;
}

static bool wsl023g2c_boot_match(int fd,const struct stat *st);
static void wsl023g2c_boot_stat(struct l_newstat *st);
#define WSL_BOOT_PATH "/proc/sys/kernel/random/boot_id"
int
darwinfs_fstat(struct file *file, struct l_newstat *l_st)
{
  if(file->wsl028g2_target)return -LINUX_EOPNOTSUPP;
  struct stat st;
  int ret = syswrap(fstat(file->fd, &st));
  if (ret < 0) {
    return ret;
  }
  /* Anonymous v6 files have inode-owned guest metadata, not host DAC. */
  ret=wsl030ac_overlay(file->fd,&st);
  if(ret<0)return ret;
  if(!ret){ret=wsl_owner_stat(file->fd,&st);if(ret<0)return ret;}
  ret=0;
  stat_darwin_to_linux(&st, l_st);
  if(wsl023g2c_boot_match(file->fd,&st))wsl023g2c_boot_stat(l_st);
  wsl_pts_fstat(file->fd, &st, l_st);
  if(wsl023f2_master_fd(file->fd,&st))wsl023f2_master_stat(l_st);
  if(file->wsl028g6_export&&file->wsl028g6_export<G6_REGULAR&&S_ISFIFO(st.st_mode))l_st->st_ino=file->wsl028g6_export;
  return ret;
}

int
darwinfs_fchown(struct file *file, l_uid_t uid, l_gid_t gid)
{
  if(file->wsl028g2_target)return -LINUX_EOPNOTSUPP;
  struct stat st;if(fstat(file->fd,&st)==0&&wsl023g2c_boot_match(file->fd,&st))return -LINUX_EROFS;
  if(wsl030z_enabled()&&fstat(file->fd,&st)==0&&S_ISREG(st.st_mode)&&!st.st_nlink){
    int kind=wsl030q_kind(file->fd);if(kind<0)return kind;
    if(kind==5)return -LINUX_EOPNOTSUPP; /* virtual chown not yet enrolled */
  }
  if (!wsl_owner_enabled())
      return syswrap(fchown(file->fd, uid, gid));

  return wsl_owner_chown(file->fd, uid, gid);

}

int
darwinfs_fchmod(struct file *file, l_mode_t mode)
{
  if(file->wsl028g2_target)return -LINUX_EOPNOTSUPP;
    struct stat st;
    if(fstat(file->fd,&st)<0)return -darwin_to_linux_errno(errno);
    if(wsl023g2c_boot_match(file->fd,&st))return -LINUX_EROFS;
    if(wsl023f2_enabled()&&S_ISCHR(st.st_mode))return -LINUX_EOPNOTSUPP;
    if(S_ISREG(st.st_mode)&&st.st_nlink==0){int kind=wsl030q_kind(file->fd);
      if(kind<0)return kind;
      if(kind>=4)return wsl030z_chmod(file->fd,mode);
    }
    if(wsl_owner_enabled()&&S_ISREG(st.st_mode)&&wsl023b6_fd_scope(file->fd,&st))
        return wsl023b6_chmod_fd(file->fd,&st,mode);
    if(wsl_owner_enabled()&&S_ISDIR(st.st_mode)&&wsl_owner_scope(file->fd))
        return wsl023b8_dir_chmod_fd(file->fd,&st,mode);
    return syswrap(fchmod(file->fd,mode));
}

int
darwinfs_fstatfs(struct file *file, struct l_statfs *buf)
{
  struct statfs st;
  int r = syswrap(fstatfs(file->fd, &st));
  if (r < 0)
    return r;
  statfs_darwin_to_linux(&st, buf);
  return r;
}

static inline bool
in_userfd(int fd)
{
  return (fd >= 0 && fd < proc.fileinfo.vkern_fdtable.start);
}

static inline void
set_fdbit(struct fdtable *table, uint64_t *fdbits, int fd)
{
  int idx_table = (fd - table->start) / 64;
  int idx_bit = (fd - table->start) - idx_table * 64;
  fdbits[idx_table] |= (1ULL << (idx_bit));
}

static inline void
clear_fdbit(struct fdtable *table, uint64_t *fdbits, int fd)
{
  int idx_table = (fd - table->start) / 64;
  int idx_bit = (fd - table->start) - idx_table * 64;
  fdbits[idx_table] &= ~(1ULL << (idx_bit));
}

static inline bool
test_fdbit(struct fdtable *table, uint64_t *fdbits, int fd)
{
  int idx_table = (fd - table->start) / 64;
  int idx_bit = (fd - table->start) - idx_table * 64;
  return fdbits[idx_table] & (1ULL << (idx_bit));
}

static void
alloc_file(struct fdtable *table, int fd)
{
  static struct file_operations ops = {
    darwinfs_readv,
    darwinfs_writev,
    darwinfs_close,
    darwinfs_ioctl,
    darwinfs_lseek,
    darwinfs_getdents,
    darwinfs_fcntl,
    darwinfs_fsync,
    darwinfs_fstat,
    darwinfs_fstatfs,
    darwinfs_fchown,
    darwinfs_fchmod,
  };

  int offset = fd - table->start;
  struct file *file = &table->files[offset / fdtable_alloc_unit][offset % fdtable_alloc_unit];
  file->ops = &ops;
  file->fd = fd;
  file->wsl028g2_target = 0;
  file->wsl028g3_owner = 0;
  file->wsl028g3b_ref = NULL;
  file->wsl028g3c_ofd = 0;
  file->wsl028g6_export = 0;
  file->wsl029f63_native_id = 0;
  file->wsl029f699b_pipe_role = 0;
}

/*
 * The caller of register_fd and vkern_dup_fd must acquire the lock properly if necessary
 */



/* DARWIN_WSL_PEERCRED_019B3B */

struct dw_peer_record {

    struct dw_peer_record *next;

    int fd;

    dev_t device;
    ino_t inode;

    uint32_t cred[3];
    bool passcred;
};

static struct dw_peer_record *dw_peer_records;

static void
dw_peer_forget_locked(int fd)
{
    struct dw_peer_record **p =
        &dw_peer_records;

    while (*p) {

        if ((*p)->fd == fd) {

            struct dw_peer_record *old = *p;

            *p = old->next;

            free(old);

            continue;
        }

        p = &(*p)->next;
    }
}

static bool
dw_peer_matches(
    const struct dw_peer_record *r,
    const struct stat *st)
{
    return S_ISSOCK(st->st_mode) &&
           st->st_ino != 0 &&
           r->device == st->st_dev &&
           r->inode == st->st_ino;
}

/*
 * Propagate snapshots through descriptor
 * registration, including dup and F_DUPFD.
 *
 * No record is created for ordinary files.
 */

static int
dw_peer_register_locked(int fd)
{
    if (!dw_peer_records)
        return 0;

    struct stat st;

    if (fstat(fd, &st) < 0 ||
        !S_ISSOCK(st.st_mode) ||
        !st.st_ino) {

        dw_peer_forget_locked(fd);

        return 0;
    }

    uint32_t snapshot[3];
    bool passcred = false;

    bool found = false;

    for (struct dw_peer_record *r =
             dw_peer_records;
         r;
         r = r->next) {

        if (!dw_peer_matches(r, &st))
            continue;

        struct stat original;

        if (fstat(r->fd, &original) < 0)
            continue;

        if (!dw_peer_matches(r, &original))
            continue;

        if (r->fd == fd)
            return 0;

        memcpy(snapshot, r->cred,
               sizeof snapshot);
        passcred = r->passcred;

        found = true;

        break;
    }

    /*
     * A descriptor number may have been
     * overwritten by dup2 or reused.
     */

    dw_peer_forget_locked(fd);

    if (!found)
        return 0;

    struct dw_peer_record *r =
        calloc(1, sizeof *r);

    if (!r)
        return -LINUX_ENOMEM;

    r->fd = fd;
    r->device = st.st_dev;
    r->inode = st.st_ino;

    memcpy(r->cred, snapshot,
           sizeof snapshot);
    r->passcred = passcred;

    r->next = dw_peer_records;

    dw_peer_records = r;

    return 0;
}

/*
 * Called after both native socketpair
 * descriptors have been registered.
 *
 * Publish both snapshots together.
 */

int
dw_peer_pair_locked(
    const int fds[2],
    const uint32_t cred[3])
{
    struct dw_peer_record *records[2] = {
        NULL, NULL
    };

    int ret = 0;

    for (int i = 0; i < 2; i++) {

        struct stat st;

        if (fstat(fds[i], &st) < 0) {

            ret = syswrap(-1);
            goto fail;
        }

        if (!S_ISSOCK(st.st_mode) ||
            !st.st_ino) {

            ret = -LINUX_EIO;
            goto fail;
        }

        records[i] = calloc(
            1, sizeof *records[i]);

        if (!records[i]) {

            ret = -LINUX_ENOMEM;
            goto fail;
        }

        records[i]->fd = fds[i];
        records[i]->device = st.st_dev;
        records[i]->inode = st.st_ino;

        memcpy(records[i]->cred,
               cred, 3 * sizeof(uint32_t));
    }

    for (int i = 0; i < 2; i++) {

        dw_peer_forget_locked(fds[i]);

        records[i]->next =
            dw_peer_records;

        dw_peer_records = records[i];
        struct stat st;
        struct file *file=do_get_file(&proc.fileinfo.fdtable,fds[i]);
        if(wsl028g6b1_enabled()&&file&&!file->wsl028g2_target&&
           file->ops->readv==darwinfs_readv&&file->ops->writev==darwinfs_writev&&
           fstat(fds[i],&st)==0){
            if(g6_unix_stream(fds[i],&st))file->wsl028g6_export=G6_UNIX_PAIR;
            else if(g6_unix_dgram(fds[i],&st))file->wsl028g6_export=G6_UNIX_DGRAM;
        }
    }

    return 0;

fail:

    free(records[0]);
    free(records[1]);

    return ret;
}

/*
 * Read only a recorded identity.
 *
 * Never substitute the credentials of
 * the caller for those of the peer.
 */



/* DARWIN_WSL_REGISTRY_019B3F */

extern void dw_reg_forget_locked(int fd);

int
dw_peer_store_locked(
    int fd, const uint32_t cred[3])
{
    struct stat st;

    if (fstat(fd, &st) < 0)
        return syswrap(-1);

    if (!S_ISSOCK(st.st_mode) ||
        !st.st_ino)
        return -LINUX_ENOTSOCK;

    struct dw_peer_record *r =
        calloc(1, sizeof *r);

    if (!r)
        return -LINUX_ENOMEM;

    r->fd = fd;
    r->device = st.st_dev;
    r->inode = st.st_ino;

    memcpy(r->cred, cred,
           sizeof r->cred);

    dw_peer_forget_locked(fd);

    r->next = dw_peer_records;
    dw_peer_records = r;

    return 0;
}



/* DARWIN_WSL_MESSAGE_CREDENTIALS_019B5B */

int
dw_msgcred_option(int fd, int value)
{
    if (value < 0)
        pthread_rwlock_rdlock(
            &proc.fileinfo.fdtable_lock);
    else
        pthread_rwlock_wrlock(
            &proc.fileinfo.fdtable_lock);

    struct fdtable *t =
        &proc.fileinfo.fdtable;

    int ret = -LINUX_EBADF;

    if (fd < t->start ||
        fd - t->start >= t->size)
        goto done;

    unsigned int i = fd - t->start;

    if (!(t->open_fds[i / 64] &
          (UINT64_C(1) << (i % 64))))
        goto done;

    struct stat st;

    if (fstat(fd, &st) < 0) {

        ret = syswrap(-1);
        goto done;
    }

    ret = -LINUX_ENOPROTOOPT;

    for (struct dw_peer_record *r =
             dw_peer_records;
         r; r = r->next) {

        if (r->fd == fd &&
            dw_peer_matches(r, &st)) {

            ret = r->passcred ? 1 : 0;
            break;
        }
    }

    if (ret >= 0 && value >= 0) {

        for (struct dw_peer_record *r =
                 dw_peer_records;
             r; r = r->next) {

            if (dw_peer_matches(r, &st))
                r->passcred = value != 0;
        }

        ret = 0;
    }

done:

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    return ret;
}

int
dw_peer_get_snapshot(
    int fd, uint32_t cred[3])
{
    pthread_rwlock_rdlock(
        &proc.fileinfo.fdtable_lock);

    struct fdtable *t =
        &proc.fileinfo.fdtable;

    int ret = -LINUX_EBADF;

    if (fd < t->start ||
        fd - t->start >= t->size)
        goto done;

    unsigned int i = fd - t->start;

    if (!(t->open_fds[i / 64] &
          (UINT64_C(1) << (i % 64))))
        goto done;

    struct stat st;

    if (fstat(fd, &st) < 0) {

        ret = syswrap(-1);
        goto done;
    }

    if (!S_ISSOCK(st.st_mode)) {

        ret = -LINUX_ENOTSOCK;
        goto done;
    }

    /*
     * A socket without a trusted guest
     * snapshot is not supported yet.
     */

    ret = -LINUX_ENOSYS;

    for (struct dw_peer_record *r =
             dw_peer_records;
         r;
         r = r->next) {

        if (r->fd != fd ||
            !dw_peer_matches(r, &st))
            continue;

        memcpy(cred, r->cred,
               3 * sizeof(uint32_t));

        ret = 0;

        break;
    }

done:

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    return ret;
}

#include "abstract_lifetime_019b4c.inc"
/* Only native FIFO/pipe I/O. Keep the OFD alive across the rendezvous.
 * Do not change O_NONBLOCK (it belongs to the shared OFD). A readiness race
 * with another process can still block the actual I/O; the fork gate retains
 * its bounded rollback in this case. No locks are held during poll or I/O. */
static int dw10_pins[32]; /* stored as fd+1, protected by fdtable_lock */
void dw10_child_close_pins(void){
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    for(size_t i=0;i<32;i++)if(dw10_pins[i]){dw_abs_internal_close_locked(dw10_pins[i]-1);dw10_pins[i]=0;}
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
}
static bool dw10_pipe_io(int guest,const struct iovec *iov,size_t n,bool writing,int *result){
    if(!dw10_enabled()||!n||n>1024)return false;
    size_t total=0;for(size_t i=0;i<n;i++){if(__builtin_add_overflow(total,iov[i].iov_len,&total))return false;}
    /* Preserve write atomicity; do not split writes larger than POSIX PIPE_BUF. */
    if(!total||(writing&&total>512))return false;
    struct stat st;int slot=-1,fd=-1;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    if(!in_userfd(guest)||!dw_abs_guest_fd_locked(guest)){*result=-LINUX_EBADF;goto handled;}
    if(fstat(guest,&st)<0){*result=-darwin_to_linux_errno(errno);goto handled;}
    if(!S_ISFIFO(st.st_mode)){pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return false;}
    int fl=fcntl(guest,F_GETFL);if(fl<0){*result=-darwin_to_linux_errno(errno);goto handled;}
    if((writing&&(fl&O_ACCMODE)==O_RDONLY)||(!writing&&(fl&O_ACCMODE)==O_WRONLY)){*result=-LINUX_EBADF;goto handled;}
    for(int i=0;i<32;i++)if(!dw10_pins[i]){slot=i;break;}
    if(slot<0){*result=-LINUX_EAGAIN;goto handled;}
    fd=dw_abs_internal_dup_locked(guest);if(fd<0){*result=fd;goto handled;}
    dw10_pins[slot]=fd+1;
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    if(!(fl&O_NONBLOCK)){
        struct pollfd p={fd,writing?POLLOUT:POLLIN,0};
        int rc=dw10_poll(poll,&p,1,-1);
        if(rc<0){*result=-darwin_to_linux_errno(errno);goto release;}
    }
    *result=syswrap(writing?writev(fd,iov,(int)n):readv(fd,iov,(int)n));
 release:
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    dw_abs_internal_close_locked(fd);dw10_pins[slot]=0;
 handled:
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return true;
}

/* DARWIN_WSL_ABSTRACT_LIFETIME_019B4C */

int
register_fd(int fd, bool is_cloexec)
{
  if (!in_userfd(fd) || !wsl026c_fd_allowed((unsigned long)fd)) {
    e5_abort_pending();
    // Relocation of vkern_fdtable is not implemented currently
    return -LINUX_EMFILE;
  }
  struct fdtable *fdtable = &proc.fileinfo.fdtable;
  if (proc.fileinfo.fdtable.size <= fd) {
    int err = alloc_fdtable(fdtable, fd + 1);
    if (err < 0){e5_abort_pending();return err;}
  }
  wsl028g3b_clear(do_get_file(fdtable,fd));
  int e5err=e5_register(fd);
  if(e5err<0){clear_fdbit(fdtable,fdtable->open_fds,fd);clear_fdbit(fdtable,fdtable->cloexec_fds,fd);return e5err;}
  
f2forget(fd);dw_reg_forget_locked(fd);

  int peer_error =
      dw_peer_register_locked(fd);

  if (peer_error < 0){e5_forget(fd);clear_fdbit(fdtable,fdtable->open_fds,fd);clear_fdbit(fdtable,fdtable->cloexec_fds,fd);return peer_error;}

  set_fdbit(fdtable, fdtable->open_fds, fd);
  if (is_cloexec) {
    set_fdbit(fdtable, fdtable->cloexec_fds, fd);
  } else {
    clear_fdbit(fdtable, fdtable->cloexec_fds, fd);
  }
  alloc_file(fdtable, fd);
  dw_abs_reap_locked();
  return 0;
}

static inline int
find_emptyfd(struct fdtable *table)
{
  for (int i = 0; i < table->size / 64; i++) {
    int ret = __builtin_ffsll((long long)~table->open_fds[i]);
    if (ret > 0) {
      return table->start + ret - 1 + i * 64;
    }
  }
  return -1;
}

int
vkern_dup_fd(int fd, bool is_cloexec)
{
  int vkern_fd = find_emptyfd(&proc.fileinfo.vkern_fdtable);
  if (vkern_fd == -1) {
    panic("Too many files opened in the kernel space");
  }
  dup2(fd, vkern_fd);
  set_fdbit(&proc.fileinfo.vkern_fdtable, proc.fileinfo.vkern_fdtable.open_fds, vkern_fd);
  if (is_cloexec) {
    set_fdbit(&proc.fileinfo.vkern_fdtable, proc.fileinfo.vkern_fdtable.cloexec_fds, vkern_fd);
  } else {
    clear_fdbit(&proc.fileinfo.vkern_fdtable, proc.fileinfo.vkern_fdtable.cloexec_fds, vkern_fd);
  }
  alloc_file(&proc.fileinfo.vkern_fdtable, vkern_fd);
  return vkern_fd;
}

struct file *
do_get_file(struct fdtable *table, int fd)
{
  if (!test_fdbit(table, table->open_fds, fd)) {
    return NULL;
  }
  int offset = fd - table->start;
  return &table->files[offset / fdtable_alloc_unit][offset % fdtable_alloc_unit];
}

struct file *
get_file(int fd)
{
  struct file *ret = NULL;
  struct fdtable *table = &proc.fileinfo.fdtable;
  pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
  if (fd < 0 || fd >= table->size) {
    goto out;
  }
  ret = do_get_file(table, fd);

out:
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  return ret;
}

/* WSL_023D6: bounded scalar staging. Keep one backend call; never split
 * a pipe write or a record into multiple host writes. Only native regular
 * files may return a short count due solely to the staging limit. */
#define WSL023D6_IO_MAX (16u*1024u*1024u)
static int wsl023d6_scalar(int fd,gaddr_t addr,size_t size,bool writing)
{
  struct file *file=get_file(fd);
  if(!file||!file->ops||(writing?!file->ops->writev:!file->ops->readv))return -LINUX_EBADF;
  if(file->wsl028g2_target)return -LINUX_EINVAL;
  struct stat st;
  bool native=file->ops->readv==darwinfs_readv&&file->ops->writev==darwinfs_writev&&fstat(file->fd,&st)==0;
  bool regular=native&&S_ISREG(st.st_mode),pipefd=native&&S_ISFIFO(st.st_mode);
  if(regular||pipefd){
    int fl=fcntl(file->fd,F_GETFL);
    if(fl<0)return -darwin_to_linux_errno(errno);
    if((fl&O_EVTONLY)||(writing?(fl&O_ACCMODE)==O_RDONLY:(fl&O_ACCMODE)==O_WRONLY))return -LINUX_EBADF;
    if(!size)return 0;
  }
  if(size>WSL023D6_IO_MAX){
    if(!regular)return -LINUX_EINVAL;
    size=WSL023D6_IO_MAX;
  }
  if(size&&addr>UINT64_MAX-(size-1))return -LINUX_EFAULT;
  unsigned char small[8]={0};
  unsigned char *buf=size<=sizeof small?small:calloc(size,1);
  if(!buf)return -LINUX_ENOMEM;
  int rc;size_t missing=0,prepared=size;
  if(size){
    if(writing)missing=dw_copy_from_user(buf,addr,size);
    else if(regular||pipefd)missing=dw_check_user_write(addr,size);
    if(missing>size){rc=-LINUX_EIO;goto done;}
    if(missing){
      /* Do not partially stage a pipe or a provider record on fault. */
      if(!regular||missing==size){rc=-LINUX_EFAULT;goto done;}
      prepared=size-missing;
    }
  }
  struct iovec iov={buf,prepared};
  if(!writing&&wsl029f699m_virtual(file)){
    uint64_t token=0;rc=wsl029f699m_peek(file,buf,prepared,&token);
    if(rc>0){size_t miss=dw_copy_to_user(addr,buf,(size_t)rc);
      if(miss>(size_t)rc){wsl029f699m_finish(file,token,0);rc=-LINUX_EIO;}
      else{size_t copied=(size_t)rc-miss;wsl029f699m_finish(file,token,copied);rc=copied?(int)copied:-LINUX_EFAULT;}}
    goto done;
  }
  rc=writing?file->ops->writev(file,&iov,1):file->ops->readv(file,&iov,1);
  if(rc<0)goto done;
  if((size_t)rc>prepared){rc=-LINUX_EIO;goto done;}
  if(!writing&&rc){
    missing=dw_copy_to_user(addr,buf,(size_t)rc);
    if(missing>(size_t)rc)rc=-LINUX_EIO;
    else if(missing)rc=(size_t)rc>missing?rc-(int)missing:-LINUX_EFAULT;
  }
 done:if(buf!=small)free(buf);return rc;
}
DEFINE_SYSCALL(write, int, fd, gaddr_t, buf_ptr, size_t, size)
{return wsl023d6_scalar(fd,buf_ptr,size,true);}
static int g5meter(int,unsigned,gaddr_t,size_t);
static int g4small(int,size_t);
DEFINE_SYSCALL(read, int, fd, gaddr_t, buf_ptr, size_t, size)
{
  if(g5find(fd))return g5meter(fd,0,buf_ptr,size);
  if(g4small(fd,size))return -LINUX_EINVAL;
  return wsl023d6_scalar(fd,buf_ptr,size,false);
}

/* WSL_023D5: bounded guest vector import; preserve one backend operation.
 * Do not turn a single pipe/socket write into multiple writes. The 16 MiB
 * staging limit matches the existing positioned-vector profile. */
#define WSL023D5_IOV_MAX 1024
#define WSL023D5_IO_MAX (16u*1024u*1024u)
static int wsl023d5_vector(int fd,gaddr_t ptr,int count,bool writing)
{
  if(count<0||count>WSL023D5_IOV_MAX)return -LINUX_EINVAL;
  struct file *file=get_file(fd);
  if(!file||!file->ops||(writing?!file->ops->writev:!file->ops->readv))return -LINUX_EBADF;
  if(file->wsl028g2_target)return -LINUX_EINVAL;
  size_t n=(size_t)count,total=0,cursor=0,prepared=0;
  struct l_iovec *guest=calloc(n?n:1,sizeof *guest);
  struct iovec *host=calloc(n?n:1,sizeof *host);
  unsigned char *buf=NULL;
  int rc=-LINUX_ENOMEM,used=0;uint64_t token=0;
  if(!guest||!host)goto done;
  if(n&&dw_copy_from_user(guest,ptr,n*sizeof *guest)){rc=-LINUX_EFAULT;goto done;}
  for(size_t i=0;i<n;i++){
    size_t len=guest[i].iov_len;
    if(len>WSL023D5_IO_MAX-total){rc=-LINUX_EINVAL;goto done;}
    total+=len;
  }
  /* XNU rejects some empty vector arrays. For native regular files,
   * Linux checks the access mode but performs no I/O for a zero total. */
  if(!total){
    struct stat st;
    if(!n||(fstat(file->fd,&st)==0&&S_ISREG(st.st_mode))){
      int fl=fcntl(file->fd,F_GETFL);
      if(fl<0)rc=-darwin_to_linux_errno(errno);
      else if((fl&O_EVTONLY)||(writing?(fl&O_ACCMODE)==O_RDONLY:(fl&O_ACCMODE)==O_WRONLY))rc=-LINUX_EBADF;
      else rc=0;
      goto done;
    }
  }
  buf=calloc(total?total:1,1);if(!buf)goto done;
  /* Stage the accessible prefix. Zero-length vectors never dereference
   * their bases. Later inaccessible vectors cannot consume read data. */
  for(size_t i=0;i<n;i++){
    size_t len=guest[i].iov_len,missing=0;
    if(len){
      if(guest[i].iov_base>UINT64_MAX-(len-1))missing=len;
      else missing=writing?dw_copy_from_user(buf+prepared,guest[i].iov_base,len):dw_check_user_write(guest[i].iov_base,len);
      if(missing>len){rc=-LINUX_EIO;goto done;}
    }
    host[used].iov_base=buf+prepared;
    host[used].iov_len=len-missing;
    prepared+=len-missing;++used;
    if(missing){if(!prepared||(writing&&wsl029f699m_virtual(file)&&total<=4096)){rc=-LINUX_EFAULT;goto done;}break;}
  }
  rc=!writing&&wsl029f699m_virtual(file)?wsl029f699m_peek(file,buf,prepared,&token):(writing?file->ops->writev(file,host,used):file->ops->readv(file,host,used));
  if(rc<0)goto done;
  if((size_t)rc>prepared){rc=-LINUX_EIO;goto done;}
  if(!writing){
    size_t left=(size_t)rc;
    for(int i=0;i<used&&left;i++){
      size_t take=host[i].iov_len<left?host[i].iov_len:left;
      if(!take)continue;
      size_t missing=dw_copy_to_user(guest[i].iov_base,host[i].iov_base,take);
      if(missing>take){rc=-LINUX_EIO;goto done;}
      cursor+=take-missing;left-=take-missing;
      if(missing){rc=cursor?(int)cursor:-LINUX_EFAULT;goto done;}
    }
    rc=(int)cursor;
  }
 done:if(token)wsl029f699m_finish(file,token,cursor);free(buf);free(host);free(guest);return rc;
}
DEFINE_SYSCALL(writev, int, fd, gaddr_t, iov_ptr, int, iovcnt)
{return wsl023d5_vector(fd,iov_ptr,iovcnt,true);}
DEFINE_SYSCALL(readv, int, fd, gaddr_t, iov_ptr, int, iovcnt)
{return wsl023d5_vector(fd,iov_ptr,iovcnt,false);}

DEFINE_SYSCALL(fstat, int, fd, gaddr_t, st_ptr)
{
  struct file *file = get_file(fd);
  if (file == NULL)
    return -LINUX_EBADF;
  struct l_newstat st;
  int n = file->ops->fstat(file, &st);
  if (n < 0)
    return n;
  if (copy_to_user(st_ptr, &st, sizeof st)) {
    return -LINUX_EFAULT;
  }
  return n;
}

DEFINE_SYSCALL(fchown, int, fd, l_uid_t, uid, l_gid_t, gid)
{
  struct file *file = get_file(fd);
  if (file == NULL)
    return -LINUX_EBADF;
  if(file->ops->fstat==darwinfs_fstat&&wsl023g2a_pathfd(file->fd))return -LINUX_EBADF;
  return file->ops->fchown(file, uid, gid);
}

DEFINE_SYSCALL(fchmod, int, fd, l_mode_t, mode)
{
  struct file *file = get_file(fd);
  if (file == NULL)
    return -LINUX_EBADF;
  if(file->ops->fstat==darwinfs_fstat&&wsl023g2a_pathfd(file->fd))return -LINUX_EBADF;
  return file->ops->fchmod(file, mode);
}

DEFINE_SYSCALL(ioctl, int, fd, int, cmd, uint64_t, val0)
{
  if(g5find(fd))return cmd?g5meter(fd,(unsigned)cmd,val0,0):-LINUX_EINVAL;
  struct file *vp=get_file(fd);
  if(wsl029f699m_virtual(vp)){
    int32_t n;
    if(cmd==0x5421){if(dw_copy_from_user(&n,val0,sizeof n))return -LINUX_EFAULT;
      int fl=fcntl(vp->fd,F_GETFL);if(fl<0)return -darwin_to_linux_errno(errno);
      if(wsl029f699o_enabled())return wsl029f699o_set_nonblock(vp->fd,fl,!!n);
      return !!n==!!(fl&O_NONBLOCK)?0:-LINUX_EOPNOTSUPP;}
    if(cmd!=0x541b)return -LINUX_EOPNOTSUPP;
    struct dw_broker_request q={.op=DW_B_INQ,.handle=vp->wsl029f63_native_id};struct dw_broker_reply r={0};
    int rc=dw_bg_call_request(&q,NULL,&r,NULL,0);if(rc<0)return rc;n=r.result;
    return dw_copy_to_user(val0,&n,sizeof n)?-LINUX_EFAULT:0;
  }
  if (dw_seq_guest_is(fd)) {
    int32_t value;
    if (cmd==0x541b && dw_bg_mode) return dw_bg_inq(fd,val0);
    if (cmd!=0x5421) return -LINUX_EOPNOTSUPP;
    if (dw_copy_from_user(&value,val0,sizeof value)) return -LINUX_EFAULT;
    if(dw_bg_mode)return dw_bg_flags(fd,true,!!value);
    return value?0:-LINUX_EOPNOTSUPP;
  }


  /*
   * DARWIN_WSL_NONBLOCK_018C3
   *
   * Linux FIONBIO is 0x5421.
   *
   * Implement its file-status semantics
   * explicitly instead of routing it
   * through terminal-specific handlers.
   */

  if ((uint32_t)cmd == UINT32_C(0x5421)) {

    bool valid = false;

    /*
     * Check that this is a registered
     * guest file descriptor.
     */

    pthread_rwlock_rdlock(
        &proc.fileinfo.fdtable_lock);

    struct fdtable *table =
        &proc.fileinfo.fdtable;

    if (fd >= table->start &&
        fd - table->start < table->size) {

        unsigned int index =
            fd - table->start;

        valid =
            (table->open_fds[index / 64] &
             (UINT64_C(1) << (index % 64))) != 0;
    }

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    if (!valid)
        return -LINUX_EBADF;

    /*
     * Linux passes a pointer to a
     * signed 32-bit integer.
     */

    int32_t enabled;

    if (dw_copy_from_user(
            &enabled,
            val0,
            sizeof enabled))
        return -LINUX_EFAULT;

    /*
     * Keep the descriptor table stable
     * during the native flag operation.
     */

    pthread_rwlock_rdlock(
        &proc.fileinfo.fdtable_lock);

    table = &proc.fileinfo.fdtable;

    valid = false;

    if (fd >= table->start &&
        fd - table->start < table->size) {

        unsigned int index =
            fd - table->start;

        valid =
            (table->open_fds[index / 64] &
             (UINT64_C(1) << (index % 64))) != 0;
    }

    int result;

    if (!valid) {

        result = -LINUX_EBADF;

    } else {

        int flags = syswrap(
            dw_event_host_getfl(fd));

        if (flags < 0) {

            result = flags;

        } else {

            /*
             * Preserve every other
             * native file status flag.
             */

            int updated =
                enabled
                ? flags | O_NONBLOCK
                : flags & ~O_NONBLOCK;

            struct file *typed=do_get_file(table,fd);
            if(typed&&typed->wsl029f699b_pipe_role==2&&!enabled)
                result=-LINUX_EOPNOTSUPP;
            else if(typed&&typed->wsl029f699b_pipe_role==3)
                result=enabled?-LINUX_EOPNOTSUPP:0;
            else result = syswrap(dw_event_host_setfl(fd, updated));
        }
    }

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    return result;
  }


  struct file *file = get_file(fd);
  if (file == NULL)
    return -LINUX_EBADF;
  if (file->ops->ioctl == NULL) {
    return -LINUX_ENOTTY;
  }
  return file->ops->ioctl(file, cmd, val0);
}

DEFINE_SYSCALL(lseek, int, fd, off_t, offset, int, whence)
{
  struct file *file = get_file(fd);
  if (file == NULL)
    return -LINUX_EBADF;
  return file->ops->lseek(file, offset, whence);
}

/* WSL_023D4: bound allocation, reject invalid handles, export only the
 * actual initialized records. A short positive batch is legal on Linux. */
static int wsl023d4_getdents(int fd,gaddr_t ptr,unsigned count,bool is64)
{
  struct file *file=get_file(fd);
  if(!file)return -LINUX_EBADF;
  if(!file->ops||!file->ops->getdents)return -LINUX_ENOTDIR;
  unsigned cap=count>1048576u?1048576u:count;
  char *buf=calloc(cap?cap:1,1);
  if(!buf)return -LINUX_ENOMEM;
  int r=file->ops->getdents(file,buf,cap,is64);
  if(r>=0){
    if((unsigned)r>cap)r=-LINUX_EIO;
    else if(r&&dw_copy_to_user(ptr,buf,(size_t)r))r=-LINUX_EFAULT;
  }
  free(buf);return r;
}
DEFINE_SYSCALL(getdents64, unsigned int, fd, gaddr_t, dirent_ptr, unsigned int, count)
{return wsl023d4_getdents(fd,dirent_ptr,count,true);}
DEFINE_SYSCALL(getdents, unsigned int, fd, gaddr_t, dirent_ptr, unsigned int, count)
{return wsl023d4_getdents(fd,dirent_ptr,count,false);}

DEFINE_SYSCALL(fcntl, unsigned int, fd, unsigned int, cmd, unsigned long, arg)
{
  if(dw_memstage_enabled()&&(cmd==1033||cmd==1034))return dw_d3_seal_fcntl(fd,cmd,arg);
  if ((cmd==LINUX_F_DUPFD || cmd==LINUX_F_DUPFD_CLOEXEC) && dw_seq_ep_native_watched(fd)) return -LINUX_EOPNOTSUPP;

  if (dw_seq_ep_is(fd)) {
    if(dw_seq_ep_aliasable(fd)){
      if(cmd==LINUX_F_DUPFD || cmd==LINUX_F_DUPFD_CLOEXEC)return dw_seq_ep_dup(fd,arg,cmd==LINUX_F_DUPFD_CLOEXEC);
      if(cmd==LINUX_F_GETFD)return dw_seq_ep_fdflags(fd,false,false);
      if(cmd==LINUX_F_SETFD)return dw_seq_ep_fdflags(fd,true,!!(arg&FD_CLOEXEC));
    }
    if (cmd==LINUX_F_GETFD) return FD_CLOEXEC;
    if (cmd==LINUX_F_SETFD && arg==FD_CLOEXEC) return 0;
    return -LINUX_EOPNOTSUPP;
  }
  if (dw_seq_guest_is(fd)) {
    if (cmd==LINUX_F_DUPFD_CLOEXEC) return dw_seq_guest_dup_cloexec(fd,arg);
    if (cmd==LINUX_F_DUPFD && dw_seq_guest_inherit_enabled()) return dw_seq_guest_dup_flags(fd,arg,false);
    if (cmd==LINUX_F_GETFD) return dw_seq_guest_fdflags(fd,false,false);
    if (cmd==LINUX_F_SETFD && dw_seq_guest_inherit_enabled()) return dw_seq_guest_fdflags(fd,true,!!(arg&FD_CLOEXEC));
    if(dw_bg_mode && cmd==LINUX_F_GETFL)return dw_bg_flags(fd,false,false);
    if(dw_bg_mode && cmd==LINUX_F_SETFL){if(arg&~(LINUX_O_RDWR|LINUX_O_NONBLOCK))return -LINUX_EOPNOTSUPP;return dw_bg_flags(fd,true,!!(arg&LINUX_O_NONBLOCK));}
    if (cmd==LINUX_F_GETFL) return LINUX_O_RDWR|LINUX_O_NONBLOCK;
    if (cmd==LINUX_F_SETFD && arg==FD_CLOEXEC) return dw_seq_guest_fdflags(fd,true,true);
    if (cmd==LINUX_F_SETFL && (arg&LINUX_O_NONBLOCK) && !(arg&~(LINUX_O_RDWR|LINUX_O_NONBLOCK))) return 0;
    return -LINUX_EOPNOTSUPP;
  }

  struct file *file = get_file(fd);
  if (file == NULL)
    return -LINUX_EBADF;
  return file->ops->fcntl(file, cmd, arg);
}

DEFINE_SYSCALL(fstatfs, int, fd, gaddr_t, buf_ptr)
{
  struct file *file = get_file(fd);
  if (file == NULL)
    return -LINUX_EBADF;
  struct l_statfs st;
  int n = file->ops->fstatfs(file, &st);
  if (n < 0)
    return n;
  if (copy_to_user(buf_ptr, &st, sizeof st)) {
    return -LINUX_EFAULT;
  }
  return n;
}

DEFINE_SYSCALL(fsync, int, fd)
{
  struct file *file = get_file(fd);
  if (file == NULL)
    return -LINUX_EBADF;
  return file->ops->fsync(file);
}

struct dir {
  int fd;
};

struct path {
  bool bind_ro;
  struct fs *fs;
  struct dir *dir;
  char subpath[LINUX_PATH_MAX];
};

struct fs {
  struct fs_operations *ops;
};

struct fs_operations {
  int (*openat)(struct fs *fs, struct dir *dir, const char *path, int flags, int mode); /* TODO: return struct file * instaed of file descripter */
  int (*symlinkat)(struct fs *fs, const char *target, struct dir *dir, const char *name);
  int (*faccessat)(struct fs *fs, struct dir *dir, const char *path, int mode);
  int (*renameat)(struct fs *fs, struct dir *dir1, const char *from, struct dir *dir2, const char *to);
  int (*linkat)(struct fs *fs, struct dir *dir1, const char *from, struct dir *dir2, const char *to, int flags);
  int (*unlinkat)(struct fs *fs, struct dir *dir, const char *path, int flags);
  int (*readlinkat)(struct fs *fs, struct dir *dir, const char *path, char *buf, int bufsize);
  int (*mkdirat)(struct fs *fs, struct dir *dir, const char *path, int mode);
  /* inode operations */
  int (*fstatat)(struct fs *fs, struct dir *dir, const char *path, struct l_newstat *stat, int flags);
  int (*statfs)(struct fs *fs, struct dir *dir, const char *path, struct l_statfs *buf);
  int (*fchownat)(struct fs *fs, struct dir *dir, const char *path, l_uid_t uid, l_gid_t gid, int flags);
  int (*fchmodat)(struct fs *fs, struct dir *dir, const char *path, l_mode_t mode);
};


/* DARWIN_WSL_AUTOWNER_014D */

extern void wsl_cred_getowner(
    uint32_t *uid, uint32_t *gid);

/* Check the actual physical parent directory. */

static bool
wsl_creation_scope(int dirfd, const char *path)
{
    if (!wsl_owner_enabled())
        return false;

    char parent[PATH_MAX];

    size_t n = strlen(path);

    if (n == 0 || n >= sizeof parent)
        return false;

    memcpy(parent, path, n + 1);

    while (n > 1 && parent[n - 1] == '/')
        parent[--n] = '\0';

    char *slash = strrchr(parent, '/');

    if (!slash) {
        strcpy(parent, ".");
    } else if (slash == parent) {
        parent[1] = '\0';
    } else {
        *slash = '\0';
    }

    int fd = openat(dirfd,parent,O_EVTONLY|O_DIRECTORY|O_CLOEXEC);
    if(fd<0)fd=openat(dirfd,parent,O_RDONLY|O_DIRECTORY|O_CLOEXEC);

    if (fd < 0)
        return false;

    bool inside = wsl_owner_scope(fd);

    dw_epoll_host_close(fd);

    return inside;
}

/* Called only for a newly created inode. */

static int
wsl_owner_created(int fd,int requested_mode)
{
    if(!wsl_owner_enabled())return 0;
    struct stat st;if(fstat(fd,&st)<0)return -darwin_to_linux_errno(errno);
    if(!wsl_owner_supported(&st)||!wsl_owner_scope(fd))return 0;
    struct wsl_owner owner={.version=2,.mode=UINT32_MAX};dw7_file_owner(&owner.uid,&owner.gid);
    char physical[PATH_MAX];
    if(fcntl(fd,F_GETPATH,physical)<0)return -darwin_to_linux_errno(errno);
    int inherited=wsl023b8_parent(physical,&owner,false);if(inherited<0)return inherited;
    if(S_ISREG(st.st_mode)){
        /* XNU applies umask to ordinary bits. Never pass host set-ID bits
         * to open; synthesize them only in the virtual inode record. */
        owner.mode=(st.st_mode&01777)|(requested_mode&06000);
        uint32_t uid;bool member;wsl023b6_cred(0,owner.gid,&uid,&member);
        if(uid&&!member)owner.mode&=~02000u;
        if(fchmod(fd,wsl023b6_backing(owner.mode))<0)return -darwin_to_linux_errno(errno);
    }
    int rc=wsl023b5_write(&st,&owner);
    if(rc<0&&S_ISREG(st.st_mode)&&fchmod(fd,st.st_mode&07777)<0)return -LINUX_EIO;
    return rc;
}

/* WSL 023b3: XNU requires write permission for owner xattrs even
 * on a newly created, already writable descriptor. Do not chmod existing
 * inodes; the caller invokes this only after exclusive creation. */
/* WSL_023C8A: XNU rejects O_NOFOLLOW combined with O_NOFOLLOW_ANY.
 * ANY is stronger: keep it on every backing open, including truncate. */
static int wsl023c8a_nofollow(int flags)
{
    if(flags&O_NOFOLLOW_ANY)return flags&~O_NOFOLLOW;
    return flags|O_NOFOLLOW;
}
/* 023g2a: path-only descriptors for managed regular files, directories and links.
 * Path traversal DAC has already run; final read/write DAC is not required. */
static bool wsl023g2a_same(const struct stat *a,const struct stat *b)
{
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&
      (a->st_mode&S_IFMT)==(b->st_mode&S_IFMT)&&
      a->st_birthtimespec.tv_sec==b->st_birthtimespec.tv_sec&&
      a->st_birthtimespec.tv_nsec==b->st_birthtimespec.tv_nsec;
}
static int wsl023g2a_open_path(struct dir *dir,const char *path,int l_flags,int extra)
{
    struct stat before,after;char physical[PATH_MAX];
    if(fstatat(dir->fd,path,&before,AT_SYMLINK_NOFOLLOW)<0)return -darwin_to_linux_errno(errno);
    if((l_flags&LINUX_O_DIRECTORY)&&!S_ISDIR(before.st_mode))return -LINUX_ENOTDIR;
    if(!wsl_owner_supported(&before))return -LINUX_EOPNOTSUPP;
    if(!wsl_owner_enabled())return -LINUX_EOPNOTSUPP;
    int rc=wsl_owner_path(dir->fd,path,&before,physical);if(rc<0)return rc;
    int lock=wsl023b5_lock();if(lock<0)return -darwin_to_linux_errno(errno);
    struct stat overlay=before;int fd=-1;
    rc=wsl023d2_overlay(&overlay);if(rc<0)goto done;
    int flags=O_EVTONLY|((l_flags&LINUX_O_CLOEXEC)?O_CLOEXEC:0);
    if(S_ISLNK(before.st_mode)){
        if(!(l_flags&LINUX_O_NOFOLLOW)||(extra&O_NOFOLLOW_ANY)){rc=-LINUX_ELOOP;goto done;}
        flags|=O_SYMLINK;
    }else{
        flags|=(extra&O_NOFOLLOW_ANY)?O_NOFOLLOW_ANY:O_NOFOLLOW;
        if(S_ISDIR(before.st_mode))flags|=O_DIRECTORY;
    }
    fd=openat(dir->fd,path,flags);
    if(fd<0){rc=-darwin_to_linux_errno(errno);goto done;}
    if(fstat(fd,&after)<0){rc=-darwin_to_linux_errno(errno);goto done;}
    if(!wsl023g2a_same(&before,&after)||!wsl_owner_scope(fd)){rc=-LINUX_EAGAIN;goto done;}
    if(!wsl023g2a_pathfd(fd)){rc=-LINUX_EOPNOTSUPP;goto done;}
    rc=fd;fd=-1;
 done:if(fd>=0)close(fd);close(lock);return rc;
}
static int wsl023b6_open_existing(struct dir *dir,const char *path,int l_flags,int flags,int mode)
{
    struct stat st;
    if(!wsl_owner_enabled())return syswrap(openat(dir->fd,path,flags,mode));
    if(fstatat(dir->fd,path,&st,AT_SYMLINK_NOFOLLOW)<0)return -darwin_to_linux_errno(errno);
    if(S_ISDIR(st.st_mode)){
        struct wsl_owner o;bool managed;
        int rc=wsl023b9_dir_info(dir->fd,path,&o,&managed);if(rc<0)return rc;
        if(managed){
            if(!(l_flags&LINUX_O_PATH)){
                if((flags&O_ACCMODE)!=O_RDONLY||(flags&O_TRUNC))return -LINUX_EISDIR;
                rc=wsl023b9_dir_permission(&o,4,0);if(rc<0)return rc;
            }
            int fd=openat(dir->fd,path,wsl023c8a_nofollow(flags|O_DIRECTORY),mode);
            if(fd<0)return -darwin_to_linux_errno(errno);
            struct stat actual;
            if(fstat(fd,&actual)<0)rc=-darwin_to_linux_errno(errno);
            else if(!wsl023b8_same_dir(&st,&actual)||!wsl_owner_scope(fd))rc=-LINUX_EAGAIN;
            else {rc=wsl023d1_dir_record(&actual,&o);if(rc==0&&!(l_flags&LINUX_O_PATH))rc=wsl023b9_dir_permission(&o,4,0);}
            if(rc<0){close(fd);return rc;}return fd;
        }
    }
    if(!S_ISREG(st.st_mode)){
        /* VFS resolves guest symlinks before calling the backing provider.
           Never follow an unresolved final link into a managed file. */
        if(S_ISLNK(st.st_mode)&&!(flags&O_NOFOLLOW)&&!(l_flags&LINUX_O_PATH)&&wsl_creation_scope(dir->fd,path))
            return -LINUX_ELOOP;
        return syswrap(openat(dir->fd,path,flags,mode));
    }
    char physical[PATH_MAX];int scope=wsl_owner_path(dir->fd,path,&st,physical);
    if(scope==-LINUX_EPERM&&!wsl_creation_scope(dir->fd,path))return syswrap(openat(dir->fd,path,flags,mode));
    if(scope<0)return scope;
    if(flags&O_DIRECTORY)return -LINUX_ENOTDIR;
    int lock=wsl023b5_lock();if(lock<0)return -darwin_to_linux_errno(errno);
    struct wsl_owner o;int rc=wsl023b6_regular(&st,&o);int fd=-1,e5temp=-1;
    if(rc<0)goto done;
    if(!(l_flags&LINUX_O_PATH)){
        int acc=flags&O_ACCMODE;
        int mask=acc==O_RDONLY?4:acc==O_WRONLY?2:6;
        if(flags&O_TRUNC)mask|=2;
        rc=wsl023b6_check(&o,mask,0);if(rc<0)goto done;
        /* WSL_023B9C_TRUNCATION: read and write DAC was checked above. */
    }
    /* Do not truncate before checking both permissions and inode identity.
       O_NONBLOCK prevents a swapped FIFO from blocking the host thread. */
    fd=openat(dir->fd,path,wsl023c8a_nofollow((flags&~O_TRUNC)|O_NONBLOCK),mode);
    if(fd<0){rc=-darwin_to_linux_errno(errno);goto done;}
    struct stat actual;
    if(fstat(fd,&actual)<0){rc=-darwin_to_linux_errno(errno);goto done;}
    if(!wsl023b6_same(&st,&actual)||!wsl_owner_scope(fd)){rc=-LINUX_EAGAIN;goto done;}
    if(!(flags&O_NONBLOCK)&&!(l_flags&LINUX_O_PATH)){
        int f=fcntl(fd,F_GETFL);if(f<0||fcntl(fd,F_SETFL,f&~O_NONBLOCK)<0){rc=-darwin_to_linux_errno(errno);goto done;}
    }
    if(!(l_flags&LINUX_O_PATH)){
        rc=e5_prepare_locked(fd,&actual,(flags&O_ACCMODE)!=O_RDONLY,!!(flags&O_TRUNC),&e5temp);
        if(rc<0)goto done;
    }
    if((flags&O_TRUNC)&&!(l_flags&LINUX_O_PATH)){
        if((flags&O_ACCMODE)==O_RDONLY){
            int wf=openat(dir->fd,path,wsl023c8a_nofollow(O_WRONLY|O_NONBLOCK|O_CLOEXEC|(flags&O_NOFOLLOW_ANY)));
            if(wf<0){rc=-darwin_to_linux_errno(errno);goto done;}
            struct stat writable;
            if(fstat(wf,&writable)<0)rc=-darwin_to_linux_errno(errno);
            else if(!wsl023b6_same(&actual,&writable)||!wsl_owner_scope(wf))rc=-LINUX_EAGAIN;
            else {rc=wsl023e2_locked_kill(&writable,&o);
                if(!rc&&ftruncate(wf,0)<0)rc=-darwin_to_linux_errno(errno);}
            close(wf);
            if(rc<0)goto done;
        }else {rc=wsl023e2_locked_kill(&actual,&o);if(rc<0)goto done;
            if(ftruncate(fd,0)<0){rc=-darwin_to_linux_errno(errno);goto done;}}
    }
    rc=fd;fd=-1;
 done:if(fd>=0){e5_abort_pending();close(fd);}if(e5temp>=0)close(e5temp);close(lock);return rc;
}

static int
dw_d2_darwin_open(struct dir *dir,const char *path,int l_flags,int mode,int extra_flags)
{
    int flags=linux_to_darwin_o_flags(l_flags)|extra_flags;
    if(wsl023f2_native_path(path))return extra_flags?-LINUX_EOPNOTSUPP:wsl023f2_native_open(path,l_flags,flags);
    if(flags&O_NOFOLLOW_ANY)flags=wsl023c8a_nofollow(flags);
    if(!wsl_owner_enabled())return syswrap(openat(dir->fd,path,flags,mode));
    if(l_flags&LINUX_O_PATH)return wsl023g2a_open_path(dir,path,l_flags,extra_flags);
    if(!(flags&O_CREAT))return wsl023b6_open_existing(dir,path,l_flags,flags,mode);
    if(!wsl_creation_scope(dir->fd,path)){
        /* Existing files may still be inside a searchable but unreadable directory. */
        struct stat st;
        if(fstatat(dir->fd,path,&st,AT_SYMLINK_NOFOLLOW)==0){
            if(flags&O_EXCL)return -LINUX_EEXIST;
            return wsl023b6_open_existing(dir,path,l_flags,flags&~O_CREAT,mode);
        }
        return syswrap(openat(dir->fd,path,flags,mode));
    }
    int parent_rc=wsl023b9_entry(dir->fd,path,false);
    if(parent_rc<0){
        if(parent_rc!=-LINUX_EACCES)return parent_rc;
        struct stat existing;
        if(fstatat(dir->fd,path,&existing,AT_SYMLINK_NOFOLLOW)<0)
            return errno==ENOENT?parent_rc:-darwin_to_linux_errno(errno);
        if(flags&O_EXCL)return -LINUX_EEXIST;
        return wsl023b6_open_existing(dir,path,l_flags,flags&~O_CREAT,mode);
    }
    for(int attempt=0;attempt<8;attempt++){
        int lock=wsl023b5_lock();if(lock<0)return -darwin_to_linux_errno(errno);
        int fd=openat(dir->fd,path,(flags|O_EXCL)&~O_TRUNC,mode&~06000);
        int err=errno;
        if(fd>=0){int rc=wsl_owner_created(fd,mode);
            if(!rc&&e5_enabled()&&(flags&O_ACCMODE)!=O_RDONLY){struct stat st;int temporary=-1;
                if(fstat(fd,&st)<0)rc=-darwin_to_linux_errno(errno);
                else rc=e5_prepare_locked(fd,&st,true,false,&temporary);}
            close(lock);
            if(rc<0){e5_abort_pending();dw_epoll_host_close(fd);return rc;}return fd;}
        close(lock);
        if(err!=EEXIST||(flags&O_EXCL))return -darwin_to_linux_errno(err);
        int rc=wsl023b6_open_existing(dir,path,l_flags,flags&~O_CREAT,mode);
        if(rc!=-LINUX_ENOENT)return rc;
    }
    return -LINUX_EAGAIN;
}

int
darwinfs_openat(struct fs *fs,struct dir *dir,const char *path,int l_flags,int mode)
{ (void)fs;return dw_d2_darwin_open(dir,path,l_flags,mode,0); }

int
darwinfs_symlinkat(struct fs *fs, const char *target, struct dir *dir, const char *name)
{
    if(wsl023f2_native_path(name))return -LINUX_EROFS;
    int gate=wsl023b9_entry(dir->fd,name,false);if(gate<0)return gate;


    /* DARWIN_WSL_SYMLINK_014E5 */

    bool ownership = wsl_creation_scope(
        dir->fd, name);

    int ret = syswrap(
        symlinkat(target, dir->fd, name));

    if (ret < 0 || !ownership)
        return ret;

    return wsl_owner_created_path(
        dir->fd, name);

}

int
darwinfs_faccessat(struct fs *fs, struct dir *dir, const char *path, int mode)
{
    (void)fs;
    if(mode&~7)return -LINUX_EINVAL;
    if(!wsl_owner_enabled())return syswrap(faccessat(dir->fd,path,mode,0));
    struct stat st;if(fstatat(dir->fd,path,&st,0)<0)return -darwin_to_linux_errno(errno);
    if(S_ISDIR(st.st_mode)){
        struct wsl_owner o;bool managed;
        int rc=wsl023b9_dir_info(dir->fd,path,&o,&managed);if(rc<0)return rc;
        if(managed)return wsl023b9_dir_permission(&o,mode,wsl023c5_access_real);
    }
    if(!S_ISREG(st.st_mode))return syswrap(faccessat(dir->fd,path,mode,0));
    char physical[PATH_MAX];int rc=wsl_owner_path(dir->fd,path,&st,physical);
    if(rc==-LINUX_EPERM&&!wsl_creation_scope(dir->fd,path))return syswrap(faccessat(dir->fd,path,mode,0));
    if(rc<0)return rc;
    struct wsl_owner o;rc=wsl023b6_regular(&st,&o);
    return rc<0?rc:wsl023b6_check(&o,mode,wsl023c5_access_real);
}

/* WSL_023D3: Linux requires write permission on a directory being
 * moved to a different parent (its .. entry changes). Compare parent
 * inode identity, not textual paths. Exchange checks both moved dirs.
 * These checks are not atomic with the native rename operation. */
static int wsl023d3_parent_stat(int fd,const char *path,struct stat *st)
{
    char p[PATH_MAX];size_t n=strlen(path);
    if(!n)return -LINUX_ENOENT;
    if(n>=sizeof p)return -LINUX_ENAMETOOLONG;
    memcpy(p,path,n+1);while(n>1&&p[n-1]=='/')p[--n]=0;
    char *slash=strrchr(p,'/');
    if(!slash)strcpy(p,".");else if(slash==p)slash[1]=0;else *slash=0;
    return syswrap(fstatat(fd,p,st,0));
}
static int wsl023d3_moved_dir(int fd,const char *path)
{
    struct stat st;
    if(fstatat(fd,path,&st,AT_SYMLINK_NOFOLLOW)<0)return -darwin_to_linux_errno(errno);
    if(!S_ISDIR(st.st_mode))return 0;
    return wsl023b9_dir_check(fd,path,2,0);
}
static int wsl023d3_rename_dirs(struct dir *a,const char *from,struct dir *b,const char *to,unsigned flags)
{
    if(!wsl_owner_enabled())return 0;
    struct stat src,dst;
    int rc=wsl023d3_parent_stat(a->fd,from,&src);if(rc<0)return rc;
    rc=wsl023d3_parent_stat(b->fd,to,&dst);if(rc<0)return rc;
    if(src.st_dev==dst.st_dev&&src.st_ino==dst.st_ino)return 0;
    rc=wsl023d3_moved_dir(a->fd,from);if(rc<0)return rc;
    if(flags==2)return wsl023d3_moved_dir(b->fd,to);
    return 0;
}
/* WSL_023C8: all rename variants share directory write/search and sticky DAC. */
static int wsl023c8_rename(struct dir *dir1,const char *from,struct dir *dir2,const char *to,unsigned flags)
{
    if(wsl023f2_native_path(from)||wsl023f2_native_path(to))return -LINUX_EROFS;
    int gate=wsl023b9_entry(dir1->fd,from,true);if(gate<0)return gate;
    gate=wsl023b9_entry(dir2->fd,to,true);if(gate<0)return gate;
    gate=wsl023d3_rename_dirs(dir1,from,dir2,to,flags);if(gate<0)return gate;
    if(!flags)return syswrap(renameat(dir1->fd,from,dir2->fd,to));
    if(flags==1||flags==2)return syswrap(renameatx_np(dir1->fd,from,dir2->fd,to,flags==1?RENAME_EXCL:RENAME_SWAP));
    return -LINUX_EINVAL;
}
int
darwinfs_renameat(struct fs *fs, struct dir *dir1, const char *from, struct dir *dir2, const char *to)
{
    (void)fs;return wsl023c8_rename(dir1,from,dir2,to,0);
}

int
darwinfs_linkat(struct fs *fs, struct dir *dir1, const char *from, struct dir *dir2, const char *to, int l_flags)
{
    if(wsl023f2_native_path(from)||wsl023f2_native_path(to))return -LINUX_EROFS;
    int gate=wsl023b9_entry(dir2->fd,to,false);if(gate<0)return gate;

  int flags = linux_to_darwin_at_flags(l_flags);
  return syswrap(linkat(dir1->fd, from, dir2->fd, to, flags));
}

int
darwinfs_unlinkat(struct fs *fs, struct dir *dir, const char *path, int l_flags)
{
    if(wsl023f2_native_path(path))return -LINUX_EROFS;
    int gate=wsl023b9_entry(dir->fd,path,true);if(gate<0)return gate;

  int flags = linux_to_darwin_at_flags(l_flags);
  /* You must treat E_ACCESS as E_REMOVEDIR in unlinkat */
  if (flags & AT_EACCESS) {
    flags &= ~AT_EACCESS;
    flags |= AT_REMOVEDIR;
  }
  if(!(flags&AT_REMOVEDIR)){
    struct stat st;
    if(fstatat(dir->fd,path,&st,AT_SYMLINK_NOFOLLOW)==0&&S_ISDIR(st.st_mode))return -LINUX_EISDIR;
  }
  return syswrap(unlinkat(dir->fd, path, flags));
}

int
darwinfs_readlinkat(struct fs *fs, struct dir *dir, const char *path, char *buf, int bufsize)
{
  return syswrap(readlinkat(dir->fd, path, buf, bufsize));
}

int
darwinfs_mkdirat(struct fs *fs, struct dir *dir, const char *path, int mode)
{
    if(wsl023f2_native_path(path))return -LINUX_EROFS;
    int gate=wsl023b9_entry(dir->fd,path,false);if(gate<0)return gate;


    bool ownership = wsl_creation_scope(
        dir->fd, path);

    int ret = syswrap(
        mkdirat(dir->fd, path, ownership?(mode&01777):mode));

    if (ret < 0 || !ownership)
        return ret;

    return wsl_owner_created_path(
        dir->fd, path);

}

int
darwinfs_fstatat(struct fs *fs, struct dir *dir, const char *path, struct l_newstat *l_st, int l_flags)
{
  int flags = linux_to_darwin_at_flags(l_flags);
  struct stat st;
  int ret = syswrap(fstatat(dir->fd, path, &st, flags));
  if (ret < 0) {
    return ret;
  }
  
  ret=wsl_owner_stat_path(dir->fd,path,&st);
  if(ret<0)return ret;

  stat_darwin_to_linux(&st, l_st);
  if(wsl023f2_native_path(path)&&!strcmp(path,"/dev/ptmx")&&S_ISCHR(st.st_mode))wsl023f2_master_stat(l_st);
  return ret;
}


/* DARWIN_WSL_STATFS_011C */

int
darwinfs_statfs(struct fs *fs, struct dir *dir,
                const char *path, struct l_statfs *buf)
{
    int fd = openat(dir->fd, path,
                    O_EVTONLY | O_CLOEXEC);

    if (fd < 0)
        return -darwin_to_linux_errno(errno);

    struct statfs st = {0};

    int r = syswrap(fstatfs(fd, &st));

    dw_epoll_host_close(fd);

    if (r < 0)
        return r;

    statfs_darwin_to_linux(&st, buf);

    return 0;
}

int
darwinfs_fchownat(struct fs *fs, struct dir *dir, const char *path, l_uid_t uid, l_gid_t gid, int l_flags)
{

    if(wsl023f2_native_path(path))return -LINUX_EROFS;
    int flags = linux_to_darwin_at_flags(l_flags);

    if (!wsl_owner_enabled())
        return syswrap(
            fchownat(dir->fd, path, uid, gid, flags));

    return wsl_owner_chown_path(
        dir->fd, path, flags, uid, gid);

}

/* WSL_023C7_METADATA_FLAGS: one managed chmod path for both APIs. */
static int wsl023c7_chmod_managed_at(int dirfd,const char *path,const struct stat *st,l_mode_t mode)
{
    if(S_ISLNK(st->st_mode))return -LINUX_EOPNOTSUPP;
    if(S_ISDIR(st->st_mode))return wsl023b8_dir_chmod_at(dirfd,path,st,mode);
    if(!S_ISREG(st->st_mode))return -LINUX_EOPNOTSUPP;
    int fd=openat(dirfd,path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return -darwin_to_linux_errno(errno);
    struct stat actual;int rc;
    if(fstat(fd,&actual)<0)rc=-darwin_to_linux_errno(errno);
    else if(!wsl023b6_same(st,&actual)||!wsl_owner_scope(fd))rc=-LINUX_EAGAIN;
    else rc=wsl023b6_chmod_fd(fd,&actual,mode);
    close(fd);return rc;
}
int
darwinfs_fchmodat(struct fs *fs, struct dir *dir, const char *path, l_mode_t mode)
{
    (void)fs;
    if(wsl023f2_native_path(path))return -LINUX_EROFS;
    struct stat st;
    if(fstatat(dir->fd,path,&st,0)<0)return -darwin_to_linux_errno(errno);
    if(!wsl_owner_enabled()||(!S_ISREG(st.st_mode)&&!S_ISDIR(st.st_mode)))return syswrap(fchmodat(dir->fd,path,mode,0));
    char physical[PATH_MAX];int scope=wsl_owner_path(dir->fd,path,&st,physical);
    if(scope==-LINUX_EPERM)return syswrap(fchmodat(dir->fd,path,mode,0));
    if(scope<0)return scope;
    return wsl023c7_chmod_managed_at(dir->fd,path,&st,mode);
}

#define LOOKUP_NOFOLLOW   0x0001
#define LOOKUP_DIRECTORY  0x0002
#define LOOKUP_NO_SYMLINKS 0x0004
/* #define LOOKUP_CONTINUE   0x0004 */
/* #define LOOKUP_AUTOMOUNT  0x0008 */
/* #define LOOKUP_PARENT     0x0010 */
/* #define LOOKUP_REVAL      0x0020 */

#define LOOP_MAX 20

int resolve_path(const struct dir *parent, const char *name, int flags, struct path *path, int loop);
static int fguard(const char *);
static int fprivate(void);
struct dw_statx_wire;
static int fstatxid(const char *,unsigned,struct dw_statx_wire *);
/* WSL_023B9B_ROOT_BOUNDARY: keep the guest root's parent at the root.
 * Existing explicit host mounts are still permitted; no claim of chroot
 * security, atomic path walk, or mount-namespace isolation. */
static bool wsl023b9b_host_component(const char *p,const char *prefix)
{
    size_t n=strlen(prefix);
    return strncmp(p,prefix,n)==0&&(p[n]=='\0'||p[n]=='/');
}
static int wsl023b9b_at_guest_root(int fd,const char *prefix,size_t length)
{
    char path[PATH_MAX];struct stat here,root;
    if(length>=sizeof path)return -LINUX_ENAMETOOLONG;
    memcpy(path,prefix,length);path[length]='\0';
    if(fstat(proc.fileinfo.rootfd,&root)<0)return -darwin_to_linux_errno(errno);
    if(fstatat(fd,length?path:".",&here,0)<0)return -darwin_to_linux_errno(errno);
    if(!S_ISDIR(here.st_mode))return -LINUX_ENOTDIR;
    return here.st_dev==root.st_dev&&here.st_ino==root.st_ino;
}

/* WSL_023F1: route archive-backed DevFS entries into the managed tree.
 * These are ordinary archived objects, not aliases to Darwin devices.
 * Keep the existing host provider for other device names. */
static const char *wsl023f1_component(const char *p)
{
    for (;;) {
        while (*p=='/') ++p;
        if (p[0]=='.' && (p[1]=='/' || p[1]=='\0')) { ++p; continue; }
        return p;
    }
}
static bool wsl023f1_entry(const char *p)
{
    p=wsl023f1_component(p);
    return wsl023b9b_host_component(p,"shm") ||
           wsl023b9b_host_component(p,"core") ||
           wsl023b9b_host_component(p,"ram");
}
/* Return 1 with a root-relative pathname, 0 to use the old resolver,
 * or a Linux error. Never use realpath: it would follow guest symlinks. */
static int wsl023f1_route(int fd,const char *name,char *relative,size_t cap)
{
    if(wsl023f2_enabled()&&*name=='/'){
        const char *q=wsl023f1_component(name);
        if(wsl023b9b_host_component(q,"dev")){
            int z=snprintf(relative,cap,"%s",q);
            return z<0||(size_t)z>=cap?-LINUX_ENAMETOOLONG:1;
        }
    }
    const char *opt=getenv("DARWIN_WSL_DEVFS_023F1");
    if(!opt||strcmp(opt,"1")||!wsl_owner_enabled())return 0;
    const char *p=name;
    int n;
    if(*p=='/'){
        p=wsl023f1_component(p);
        if(strncmp(p,"dev/",4)||!wsl023f1_entry(p+4))return 0;
        n=snprintf(relative,cap,"%s",p);
    }else{
        if(!wsl023f1_entry(p))return 0;
        struct stat here,host;
        if(fstatat(AT_FDCWD,"/dev",&host,0)<0)return 0;
        if(fd==AT_FDCWD){if(fstatat(fd,".",&here,0)<0)return 0;}
        else if(fstat(fd,&here)<0)return 0;
        if(!S_ISDIR(here.st_mode)||here.st_dev!=host.st_dev||here.st_ino!=host.st_ino)return 0;
        n=snprintf(relative,cap,"dev/%s",p);
    }
    if(n<0||(size_t)n>=cap)return -LINUX_ENAMETOOLONG;
    return 1;
}

static int fbase_resolve_path(const struct dir *parent, const char *name, int flags, struct path *path, int loop)
{
  static struct fs_operations ops = {
    darwinfs_openat,
    darwinfs_symlinkat,
    darwinfs_faccessat,
    darwinfs_renameat,
    darwinfs_linkat,
    darwinfs_unlinkat,
    darwinfs_readlinkat,
    darwinfs_mkdirat,
    darwinfs_fstatat,
    darwinfs_statfs,
    darwinfs_fchownat,
    darwinfs_fchmodat,
  };
  static struct fs darwinfs = {
    .ops = &ops,
  };
  struct fs *fs = &darwinfs;

  if (loop > LOOP_MAX)
    return -LINUX_ELOOP;

  struct dir dir = *parent;
  char archive_dev_path[LINUX_PATH_MAX];
  int archive_dev=wsl023f1_route(dir.fd,name,archive_dev_path,sizeof archive_dev_path);
  if(archive_dev<0)return archive_dev;
  if(archive_dev){dir.fd=proc.fileinfo.rootfd;name=archive_dev_path;}

  /* resolve mountpoints */
  if (*name == '/') {
    if (name[1] == '\0') {
      dir.fd = proc.fileinfo.rootfd;
      strcpy(path->subpath, ".");
      goto out;
    }
    if (!wsl023b9b_host_component(name, "/Users") && !wsl023b9b_host_component(name, "/Volumes") && !wsl023b9b_host_component(name, "/dev") && !wsl023b9b_host_component(name, "/private")) {
      dir.fd = proc.fileinfo.rootfd;
      name++;
    }
  }


  /* Resolve Linux names into physical APFS names. */

  static const char hex[] = "0123456789abcdef";

  char *sp = path->subpath;
  char *limit = path->subpath + LINUX_PATH_MAX - 1;

  *sp = '\0';

  const char *c = name;

  while (*c) {
    if (*c != '/') {
      int wsl_dir_rc=wsl023b9_search(dir.fd,path->subpath,(size_t)(sp-path->subpath));
      if(wsl_dir_rc<0)return wsl_dir_rc;
    }


    const char *component = c;
    char *encoded_start = sp;
    if(wsl023f2_enabled()&&*c!='/'){
        size_t len=strcspn(c,"/");char native[64];
        int routed=wsl023f2_lookup(dir.fd,path->subpath,c,len,native,sizeof native);
        if(routed<0)return routed;
        if(routed){
            if(c[len]=='/')return -LINUX_ENOTDIR;
            if(flags&LOOKUP_DIRECTORY)return -LINUX_ENOTDIR;
            strcpy(path->subpath,native);dir.fd=AT_FDCWD;goto out;
        }
    }

    bool encode = wsl_cs_parent(dir.fd, path->subpath);

    while (*c && *c != '/') {

      unsigned char ch = *c++;

      if (encode && wsl_cs_escape(ch)) {

        if (limit - sp < 3)
          return -LINUX_ENAMETOOLONG;

        *sp++ = '~';
        *sp++ = hex[ch >> 4];
        *sp++ = hex[ch & 15];

      } else {

        if (sp >= limit)
          return -LINUX_ENAMETOOLONG;

        *sp++ = ch;
      }
    }

    if (sp - encoded_start > 255)
      return -LINUX_ENAMETOOLONG;

    if(c-component==2 && component[0]=='.' && component[1]=='.'){
      int atroot=wsl023b9b_at_guest_root(dir.fd,path->subpath,(size_t)(encoded_start-path->subpath));
      if(atroot<0)return atroot;
      if(atroot){encoded_start[0]='.';sp=encoded_start+1;}
    }
    *sp = '\0';

    if (sp != encoded_start &&
        ((flags & LOOKUP_NOFOLLOW) == 0 || *c == '/')) {

      char target[LINUX_PATH_MAX];

      int n = fs->ops->readlinkat(
          fs, &dir, path->subpath,
          target, sizeof target);

      if (n > 0) {
        if(flags&LOOKUP_NO_SYMLINKS)return -LINUX_ELOOP;

        if ((size_t)n + strlen(c) >= sizeof target)
          return -LINUX_ENAMETOOLONG;

        memcpy(target + n, c, strlen(c) + 1);

        if (target[0] == '/')
          return resolve_path(
              &dir, target, flags, path, loop + 1);

        /*
         * Reconstruct relative symlinks with the original
         * Linux path, not its encoded APFS representation.
         */

        char logical[LINUX_PATH_MAX];
        size_t prefix = component - name;

        if (prefix + strlen(target) >= sizeof logical)
          return -LINUX_ENAMETOOLONG;

        memcpy(logical, name, prefix);
        strcpy(logical + prefix, target);

        return resolve_path(
            &dir, logical, flags, path, loop + 1);
      }
    }

    if (*c) {

      if (sp >= limit)
        return -LINUX_ENAMETOOLONG;

      *sp++ = *c++;
    }

    *sp = '\0';
  }

 out:
  path->fs = fs;
  path->dir = malloc(sizeof(struct dir));
  if(!path->dir)return -LINUX_ENOMEM;
  path->dir->fd = dir.fd;
  return 0;
}

int
vfs_grab_dir(int dirfd, const char *name, int flags, struct path *path)
{
  struct dir dir;

  if (flags & ~(LOOKUP_NOFOLLOW | LOOKUP_DIRECTORY | LOOKUP_NO_SYMLINKS)) {
    return -LINUX_EINVAL;
  }

  if (*name == 0) {
    return -LINUX_ENOENT;
  }

  if (dirfd == LINUX_AT_FDCWD) {
    dir.fd = AT_FDCWD;
  } else {
    dir.fd = dirfd;
    if (!in_userfd(dir.fd)) {
      return -LINUX_EBADF;
    }
  }
  return resolve_path(&dir, name, flags, path, 0);
}

void
vfs_ungrab_dir(struct path *path)
{
  free(path->dir);
}


/* DARWIN_WSL_PROCFS_08A */

static int
wsl_proc_meminfo(char *buf, size_t size)
{
    uint64_t total = 0;
    size_t len = sizeof total;

    if (sysctlbyname("hw.memsize", &total,
                     &len, NULL, 0) < 0)
        return -1;

    vm_statistics64_data_t vm = {0};
    mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
    mach_port_t host = mach_host_self();

    kern_return_t kr = host_statistics64(
        host, HOST_VM_INFO64,
        (host_info64_t)&vm, &count);

    mach_port_deallocate(mach_task_self(), host);

    if (kr != KERN_SUCCESS) {
        errno = EIO;
        return -1;
    }

    uint64_t page = (uint64_t)getpagesize();
    uint64_t free_mem = (uint64_t)vm.free_count * page;
    uint64_t cache = (uint64_t)vm.external_page_count * page;
    uint64_t available = free_mem +
                        (uint64_t)vm.inactive_count * page;

    if (available > total)
        available = total;

    struct xsw_usage swap = {0};
    len = sizeof swap;

    if (sysctlbyname("vm.swapusage", &swap,
                     &len, NULL, 0) < 0)
        return -1;

    return snprintf(buf, size,
        "MemTotal:       %llu kB\n"
        "MemFree:        %llu kB\n"
        "MemAvailable:   %llu kB\n"
        "Cached:         %llu kB\n"
        "Active:         %llu kB\n"
        "Inactive:       %llu kB\n"
        "SwapTotal:      %llu kB\n"
        "SwapFree:       %llu kB\n",
        (unsigned long long)(total / 1024),
        (unsigned long long)(free_mem / 1024),
        (unsigned long long)(available / 1024),
        (unsigned long long)(cache / 1024),
        (unsigned long long)
            ((uint64_t)vm.active_count * page / 1024),
        (unsigned long long)
            ((uint64_t)vm.inactive_count * page / 1024),
        (unsigned long long)(swap.xsu_total / 1024),
        (unsigned long long)(swap.xsu_avail / 1024));
}

static int
wsl_proc_uptime(char *buf, size_t size)
{
    struct timeval boot = {0}, now = {0};
    size_t len = sizeof boot;

    if (sysctlbyname("kern.boottime", &boot,
                     &len, NULL, 0) < 0)
        return -1;

    if (gettimeofday(&now, NULL) < 0)
        return -1;

    double uptime =
        (double)(now.tv_sec - boot.tv_sec) +
        (double)(now.tv_usec - boot.tv_usec) / 1000000.0;

    host_cpu_load_info_data_t cpu = {0};
    mach_msg_type_number_t count = HOST_CPU_LOAD_INFO_COUNT;
    mach_port_t host = mach_host_self();

    kern_return_t kr = host_statistics(
        host, HOST_CPU_LOAD_INFO,
        (host_info_t)&cpu, &count);

    mach_port_deallocate(mach_task_self(), host);

    long hz = sysconf(_SC_CLK_TCK);

    if (kr != KERN_SUCCESS || hz <= 0) {
        errno = EIO;
        return -1;
    }

    double idle = (double)cpu.cpu_ticks[CPU_STATE_IDLE] / hz;

    return snprintf(buf, size, "%.2f %.2f\n", uptime, idle);
}


/* DARWIN_WSL_PROCFS_08B */

static int
wsl_proc_append(char *buf, size_t size,
                size_t *pos, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *pos, size - *pos, fmt, ap);
    va_end(ap);

    if (n < 0 || (size_t)n >= size - *pos) {
        errno = EOVERFLOW;
        return -1;
    }

    *pos += n;
    return 0;
}

static int
wsl_proc_cpuinfo(char *buf, size_t size)
{
    char brand[256] = {0};
    char vendor[64] = {0};

    int logical = 0;
    int family = 0;
    int model = 0;
    int stepping = 0;

    size_t len = sizeof brand;

    if (sysctlbyname("machdep.cpu.brand_string",
                    brand, &len, NULL, 0) < 0)
        return -1;

    len = sizeof vendor;

    if (sysctlbyname("machdep.cpu.vendor",
                    vendor, &len, NULL, 0) < 0)
        return -1;

    len = sizeof logical;

    if (sysctlbyname("hw.logicalcpu",
                    &logical, &len, NULL, 0) < 0)
        return -1;

    len = sizeof family;
    if (sysctlbyname("machdep.cpu.family",
                    &family, &len, NULL, 0) < 0)
        return -1;

    len = sizeof model;
    if (sysctlbyname("machdep.cpu.model",
                    &model, &len, NULL, 0) < 0)
        return -1;

    len = sizeof stepping;
    if (sysctlbyname("machdep.cpu.stepping",
                    &stepping, &len, NULL, 0) < 0)
        return -1;

    size_t pos = 0;

    for (int i = 0; i < logical; i++) {
        if (wsl_proc_append(buf, size, &pos,
            "processor\t: %d\n"
            "vendor_id\t: %s\n"
            "cpu family\t: %d\n"
            "model\t\t: %d\n"
            "model name\t: %s\n"
            "stepping\t: %d\n\n",
            i, vendor, family, model,
            brand, stepping) < 0)
            return -1;
    }

    return (int)pos;
}

static int
wsl_proc_stat(char *buf, size_t size)
{
    natural_t ncpu = 0;
    processor_info_array_t data = NULL;
    mach_msg_type_number_t count = 0;

    mach_port_t host = mach_host_self();

    kern_return_t kr = host_processor_info(
        host, PROCESSOR_CPU_LOAD_INFO,
        &ncpu, &data, &count);

    mach_port_deallocate(mach_task_self(), host);

    if (kr != KERN_SUCCESS) {
        errno = EIO;
        return -1;
    }

    long hz = sysconf(_SC_CLK_TCK);
    size_t pos = 0;
    int result = -1;

    uint64_t total[CPU_STATE_MAX] = {0};

    if (hz <= 0 ||
        count < ncpu * CPU_STATE_MAX) {
        errno = EIO;
        goto out;
    }

    for (natural_t i = 0; i < ncpu; i++) {
        for (int j = 0; j < CPU_STATE_MAX; j++) {
            total[j] +=
                (uint32_t)data[i * CPU_STATE_MAX + j];
        }
    }

#define WSL_TICKS(v) \
    ((unsigned long long)((uint64_t)(v) * 100 / hz))

    if (wsl_proc_append(buf, size, &pos,
        "cpu  %llu %llu %llu %llu\n",
        WSL_TICKS(total[CPU_STATE_USER]),
        WSL_TICKS(total[CPU_STATE_NICE]),
        WSL_TICKS(total[CPU_STATE_SYSTEM]),
        WSL_TICKS(total[CPU_STATE_IDLE])) < 0)
        goto out;

    for (natural_t i = 0; i < ncpu; i++) {
        integer_t *t = data + i * CPU_STATE_MAX;

        if (wsl_proc_append(buf, size, &pos,
            "cpu%u %llu %llu %llu %llu\n",
            i,
            WSL_TICKS((uint32_t)t[CPU_STATE_USER]),
            WSL_TICKS((uint32_t)t[CPU_STATE_NICE]),
            WSL_TICKS((uint32_t)t[CPU_STATE_SYSTEM]),
            WSL_TICKS((uint32_t)t[CPU_STATE_IDLE])) < 0)
            goto out;
    }

#undef WSL_TICKS

    struct timeval boot = {0};
    size_t len = sizeof boot;

    if (sysctlbyname("kern.boottime",
                    &boot, &len, NULL, 0) < 0)
        goto out;

    if (wsl_proc_append(buf, size, &pos,
        "btime %lld\n",
        (long long)boot.tv_sec) < 0)
        goto out;

    result = (int)pos;

out:
    vm_deallocate(mach_task_self(),
        (vm_address_t)data,
        count * sizeof(integer_t));

    return result;
}


/* DARWIN_WSL_PROCFS_08D */

static char leader_comm[16];
extern void wsl_proc_publish(void);
static const char *leader_snapshot(int escape){
 static _Thread_local char out[32];
 char raw[16];unsigned j=0;
 pthread_rwlock_rdlock(&proc.lock);
 memcpy(raw,leader_comm,16);
 pthread_rwlock_unlock(&proc.lock);
 for(unsigned i=0;raw[i];i++){
   if(escape && (raw[i]=='\n'||raw[i]=='\\'))out[j++]='\\';
   out[j++]=(escape && raw[i]=='\n')?'n':raw[i];
 }
 out[j]=0;return out;
}
void mac_comm_set(const char *value,int publish){
 char tmp[16]={0};
 memcpy(tmp,value,strnlen(value,15));
 int leader=task.tid==(uint64_t)getpid();
 pthread_rwlock_wrlock(&proc.lock);
 memcpy(task.comm,tmp,16);
 if(leader)memcpy(leader_comm,tmp,16);
 pthread_rwlock_unlock(&proc.lock);
 if(leader&&publish)wsl_proc_publish();
}
static int comm_path(const char *p,uint64_t *id){
 if(!strcmp(p,"/proc/thread-self/comm")){*id=task.tid;return 1;}
 char prefix[64];snprintf(prefix,sizeof prefix,"/proc/%d/task/",getpid());
 if(!strncmp(p,prefix,strlen(prefix)))p+=strlen(prefix);
 else if(!strncmp(p,"/proc/self/task/",16))p+=16;
 else return 0;
 if(*p<'0'||*p>'9')return 0;
 char *end;*id=strtoull(p,&end,10);
 return !strcmp(end,"/comm");
}
static int comm_read(uint64_t id,char *buf,size_t size){
 int n=-LINUX_ENOENT;struct list_head *p;
 if(id==task.tid)return snprintf(buf,size,"%s\n",task.comm);
 pthread_rwlock_rdlock(&proc.lock);
 list_for_each(p,&proc.tasks){
   struct task *t=container_of(p,struct task,head);
   if(t->tid==id){n=snprintf(buf,size,"%s\n",t->comm);break;}
 }
 pthread_rwlock_unlock(&proc.lock);return n;
}
#define wsl_comm leader_snapshot(0)


/* DARWIN_WSL_PROCFS_08F */

struct wsl_pid_record {
    uint64_t start_sec;
    uint64_t start_usec;
    char comm[16];
};

static int
wsl_registry_open(int *lockfd)
{
    const char *path = getenv("DARWIN_WSL_PROC_DIR");

    if (!path || geteuid() == 0) {
        errno = EACCES;
        return -1;
    }

    int root = open(path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);

    if (root < 0)
        return -1;

    *lockfd = openat(root, ".wsl-registry.lock",
        O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);

    if (*lockfd < 0) {
        dw_epoll_host_close(root);
        return -1;
    }

    if (flock(*lockfd, LOCK_EX) < 0) {
        dw_epoll_host_close(*lockfd);
        dw_epoll_host_close(root);
        return -1;
    }

    return root;
}

static void
wsl_registry_close(int root, int lockfd)
{
    dw_epoll_host_close(lockfd);
    dw_epoll_host_close(root);
}

void
wsl_proc_publish(void)
{
    struct proc_bsdinfo info = {0};

    if (proc_pidinfo(getpid(), PROC_PIDTBSDINFO,
        0, &info, sizeof info) != sizeof info)
        return;

    int lockfd;
    int root = wsl_registry_open(&lockfd);

    if (root < 0)
        return;

    char name[32];
    snprintf(name, sizeof name, "%d", getpid());

    if (mkdirat(root, name, 0700) < 0 &&
        errno != EEXIST)
        goto out;

    int dir = openat(root, name,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);

    if (dir < 0)
        goto out;

    struct wsl_pid_record record = {0};

    record.start_sec = info.pbi_start_tvsec;
    record.start_usec = info.pbi_start_tvusec;

    snprintf(record.comm, sizeof record.comm,
             "%s", wsl_comm);

    int fd = openat(dir, ".wsl-id",
        O_WRONLY | O_CREAT | O_TRUNC |
        O_NOFOLLOW | O_CLOEXEC, 0600);

    if (fd >= 0) {
        ssize_t written = write(fd, &record, sizeof record);
        dw_epoll_host_close(fd);

        if (written != sizeof record)
            unlinkat(dir, ".wsl-id", 0);
    }

    dw_epoll_host_close(dir);

out:
    wsl_registry_close(root, lockfd);
}

static int
wsl_registry_read(int dir, struct wsl_pid_record *record)
{
    int fd = openat(dir, ".wsl-id",
        O_RDONLY | O_NOFOLLOW | O_CLOEXEC);

    if (fd < 0)
        return -1;

    struct stat st;

    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
        dw_epoll_host_close(fd);
        return -1;
    }

    ssize_t n = read(fd, record, sizeof *record);
    dw_epoll_host_close(fd);

    record->comm[15] = '\0';

    return n == sizeof *record ? 0 : -1;
}

static int
wsl_registry_alive(int pid, struct wsl_pid_record *record)
{
    struct proc_bsdinfo info = {0};

    errno = 0;

    int n = proc_pidinfo(pid, PROC_PIDTBSDINFO,
        0, &info, sizeof info);

    if (n != sizeof info)
        return errno == ESRCH ? 0 : -1;

    if (info.pbi_ruid != getuid())
        return 0;

    return info.pbi_start_tvsec == record->start_sec &&
           info.pbi_start_tvusec == record->start_usec;
}

static void
wsl_registry_refresh(void)
{
    int lockfd;
    int root = wsl_registry_open(&lockfd);

    if (root < 0)
        return;

    int scanfd = dup(root);
    DIR *scan = scanfd >= 0 ? fdopendir(scanfd) : NULL;

    if (!scan) {
        if (scanfd >= 0)
            dw_epoll_host_close(scanfd);

        wsl_registry_close(root, lockfd);
        return;
    }

    struct dirent *entry;

    while ((entry = readdir(scan)) != NULL) {

        char *end;
        long pid = strtol(entry->d_name, &end, 10);

        if (*end || pid <= 0 || pid > INT_MAX)
            continue;

        int dir = openat(root, entry->d_name,
            O_RDONLY | O_DIRECTORY |
            O_NOFOLLOW | O_CLOEXEC);

        if (dir < 0)
            continue;

        struct wsl_pid_record record;

        if (wsl_registry_read(dir, &record) == 0 &&
            wsl_registry_alive((int)pid, &record) == 0) {

            unlinkat(dir, ".wsl-id", 0);
            dw_epoll_host_close(dir);

            unlinkat(root, entry->d_name, AT_REMOVEDIR);
        } else {
            dw_epoll_host_close(dir);
        }
    }

    closedir(scan);
    wsl_registry_close(root, lockfd);
}


static char wsl_cmdline[65536];
static size_t wsl_cmdline_len;
static bool wsl_cmdline_overflow;

void
wsl_record_exec(const char *path, int argc, char **argv)
{
    const char *base = strrchr(path, '/');

    mac_comm_set(base ? base+1 : path,0);
    wsl_cmdline_len = 0;
    wsl_cmdline_overflow = false;

    for (int i = 0; i < argc; i++) {
        size_t n = strlen(argv[i]) + 1;

        if (n > sizeof wsl_cmdline - wsl_cmdline_len) {
            wsl_cmdline_overflow = true;
            break;
        }

        memcpy(wsl_cmdline + wsl_cmdline_len, argv[i], n);
        wsl_cmdline_len += n;
    }

    wsl_proc_publish();
}


/* DARWIN_WSL_PROCFS_08E */

static unsigned long long
wsl_timeval_ticks(struct timeval t)
{
    return (unsigned long long)t.tv_sec * 100ULL +
           (unsigned long long)t.tv_usec / 10000ULL;
}

static int
wsl_proc_self_stats(int kind, char *buf, size_t size)
{
    struct proc_taskallinfo info = {0};

    int got = proc_pidinfo(
        getpid(), PROC_PIDTASKALLINFO, 0,
        &info, sizeof info);

    if (got != sizeof info) {
        errno = EIO;
        return -1;
    }

    struct proc_bsdinfo *b = &info.pbsd;
    struct proc_taskinfo *t = &info.ptinfo;

    unsigned long long rss =
        t->pti_resident_size / 4096ULL;

    unsigned long long vpages =
        t->pti_virtual_size / 4096ULL;

    /* Linux statm */
    if (kind == 5) {
        return snprintf(buf, size,
            "%llu %llu 0 0 0 0 0\n",
            vpages, rss);
    }

    struct rusage usage = {0};
    struct rusage children = {0};

    if (getrusage(RUSAGE_SELF, &usage) < 0 ||
        getrusage(RUSAGE_CHILDREN, &children) < 0)
        return -1;

    struct timeval boot = {0};
    size_t len = sizeof boot;

    if (sysctlbyname("kern.boottime",
                    &boot, &len, NULL, 0) < 0)
        return -1;

    int64_t start_us =
        ((int64_t)b->pbi_start_tvsec -
         (int64_t)boot.tv_sec) * 1000000LL +
        (int64_t)b->pbi_start_tvusec -
        (int64_t)boot.tv_usec;

    unsigned long long start =
        start_us > 0 ? start_us / 10000ULL : 0;

    size_t pos = 0;

    int tty_nr,tpgid;wsl027c2_proc_tty(b,&tty_nr,&tpgid);
    /* Linux stat fields 1 through 24 */
    if (wsl_proc_append(buf, size, &pos,
        "%d (%s) R %d %d %d "
        "%d %d 0 "
        "%ld %ld %ld %ld "
        "%llu %llu %llu %llu "
        "%d %d %d 0 %llu %llu %llu",
        getpid(),
        wsl_comm,
        getppid(),
        getpgrp(),
        getsid(0), tty_nr, tpgid,
        usage.ru_minflt,
        children.ru_minflt,
        usage.ru_majflt,
        children.ru_majflt,
        wsl_timeval_ticks(usage.ru_utime),
        wsl_timeval_ticks(usage.ru_stime),
        wsl_timeval_ticks(children.ru_utime),
        wsl_timeval_ticks(children.ru_stime),
        20 + b->pbi_nice,
        b->pbi_nice,
        proc.nr_tasks,
        start,
        (unsigned long long)t->pti_virtual_size,
        rss) < 0)
        return -1;

    /* Unsupported Linux-specific fields */
    for (int field = 25; field <= 52; field++) {
        if (wsl_proc_append(buf, size, &pos, " 0") < 0)
            return -1;
    }

    if (wsl_proc_append(buf, size, &pos, "\n") < 0)
        return -1;

    return (int)pos;
}

static int
wsl_proc_self_kind(const char *name)
{
    char path[128];

    const char *entries[] = {
        "status", "cmdline", "comm", "stat", "statm"
    };

    for (size_t i = 0;
         i < sizeof entries / sizeof entries[0]; i++) {
        snprintf(path, sizeof path,
                 "/proc/self/%s", entries[i]);

        if (strcmp(name, path) == 0)
            return i + 1;

        snprintf(path, sizeof path,
                 "/proc/%d/%s", getpid(), entries[i]);

        if (strcmp(name, path) == 0)
            return i + 1;
    }

    return 0;
}

static int
wsl_proc_self_read(int kind, char *buf, size_t size)
{
    switch (kind) {

    case 1:
        return snprintf(buf, size,
            "Name:\t%s\n"
            "Tgid:\t%d\n"
            "Pid:\t%d\n"
            "PPid:\t%d\n"
            "Threads:\t%d\n",
            leader_snapshot(1),
            getpid(),
            getpid(),
            getppid(),
            proc.nr_tasks);

    case 2:
        if (wsl_cmdline_overflow ||
            wsl_cmdline_len > size) {
            errno = EOVERFLOW;
            return -1;
        }

        memcpy(buf, wsl_cmdline, wsl_cmdline_len);
        return (int)wsl_cmdline_len;

    case 3:
        return snprintf(buf, size, "%s\n", wsl_comm);

    case 4:
    case 5:
        return wsl_proc_self_stats(kind, buf, size);

    default:
        errno = ENOENT;
        return -1;
    }
}


/* DARWIN_WSL_PROCFS_08G */

static int
wsl_proc_pid_kind(const char *name, int *pid)
{
    if (strncmp(name, "/proc/", 6) != 0)
        return 0;

    const char *start = name + 6;

    if (*start < '0' || *start > '9')
        return 0;

    char *end;
    errno = 0;
    long n = strtol(start, &end, 10);

    if (errno || n <= 0 || n > INT_MAX || *end != '/')
        return 0;

    *pid = (int)n;

    if (strcmp(end, "/status") == 0) return 1;
    if (strcmp(end, "/comm") == 0) return 3;
    if (strcmp(end, "/stat") == 0) return 4;
    if (strcmp(end, "/statm") == 0) return 5;

    return 0;
}

static unsigned long long
wsl_mach_ticks(uint64_t ticks)
{
    mach_timebase_info_data_t tb;

    if (mach_timebase_info(&tb) != KERN_SUCCESS ||
        tb.denom == 0)
        return 0;

    return (unsigned long long)(
        (long double)ticks * tb.numer /
        tb.denom / 10000000.0L);
}

static int
wsl_proc_remote_read(const char *name,
                     char *buf, size_t size)
{
    int pid;
    int kind = wsl_proc_pid_kind(name, &pid);

    if (!kind) {
        errno = ENOENT;
        return -1;
    }

    int lockfd;
    int root = wsl_registry_open(&lockfd);

    if (root < 0)
        return -1;

    char dirname[32];
    snprintf(dirname, sizeof dirname, "%d", pid);

    int dir = openat(root, dirname,
        O_RDONLY | O_DIRECTORY |
        O_NOFOLLOW | O_CLOEXEC);

    struct wsl_pid_record record = {0};
    struct proc_taskallinfo info = {0};

    bool valid = false;

    if (dir >= 0) {
        if (wsl_registry_read(dir, &record) == 0 &&
            proc_pidinfo(pid, PROC_PIDTASKALLINFO,
                0, &info, sizeof info) == sizeof info) {

            valid =
                info.pbsd.pbi_ruid == getuid() &&
                info.pbsd.pbi_start_tvsec ==
                    record.start_sec &&
                info.pbsd.pbi_start_tvusec ==
                    record.start_usec;
        }

        dw_epoll_host_close(dir);
    }

    wsl_registry_close(root, lockfd);

    if (!valid) {
        errno = ENOENT;
        return -1;
    }

    struct proc_bsdinfo *b = &info.pbsd;
    struct proc_taskinfo *t = &info.ptinfo;

    unsigned long long rss =
        t->pti_resident_size / 4096ULL;

    char state = t->pti_numrunning > 0 ? 'R' : 'S';

    if (kind == 3)
        return snprintf(buf, size, "%s\n", record.comm);

    if (kind == 5)
        return snprintf(buf, size,
            "%llu %llu 0 0 0 0 0\n",
            (unsigned long long)
                (t->pti_virtual_size / 4096ULL),
            rss);

    if (kind == 1)
        return snprintf(buf, size,
            "Name:\t%s\n"
            "State:\t%c\n"
            "Tgid:\t%d\n"
            "Pid:\t%d\n"
            "PPid:\t%u\n"
            "Uid:\t%u\t%u\t%u\t%u\n"
            "Gid:\t%u\t%u\t%u\t%u\n"
            "VmSize:\t%llu kB\n"
            "VmRSS:\t%llu kB\n"
            "Threads:\t%d\n",
            record.comm, state, pid, pid,
            b->pbi_ppid,
            b->pbi_ruid, b->pbi_uid,
            b->pbi_svuid, b->pbi_uid,
            b->pbi_rgid, b->pbi_gid,
            b->pbi_svgid, b->pbi_gid,
            (unsigned long long)
                (t->pti_virtual_size / 1024ULL),
            (unsigned long long)
                (t->pti_resident_size / 1024ULL),
            t->pti_threadnum);

    struct timeval boot = {0};
    size_t len = sizeof boot;

    if (sysctlbyname("kern.boottime",
                    &boot, &len, NULL, 0) < 0)
        return -1;

    int64_t start_us =
        ((int64_t)b->pbi_start_tvsec -
         (int64_t)boot.tv_sec) * 1000000LL +
        (int64_t)b->pbi_start_tvusec -
        (int64_t)boot.tv_usec;

    unsigned long long start =
        start_us > 0 ? start_us / 10000ULL : 0;

    int sid = getsid(pid);
    if (sid < 0)
        sid = 0;

    size_t pos = 0;

    int tty_nr,tpgid;wsl027c2_proc_tty(b,&tty_nr,&tpgid);
    if (wsl_proc_append(buf, size, &pos,
        "%d (%s) %c %u %u %d "
        "%d %d 0 0 0 0 0 "
        "%llu %llu 0 0 "
        "%d %d %d 0 %llu %llu %llu",
        pid, record.comm, state,
        b->pbi_ppid, b->pbi_pgid, sid, tty_nr, tpgid,
        wsl_mach_ticks(t->pti_total_user),
        wsl_mach_ticks(t->pti_total_system),
        20 + b->pbi_nice,
        b->pbi_nice,
        t->pti_threadnum,
        start,
        (unsigned long long)t->pti_virtual_size,
        rss) < 0)
        return -1;

    for (int field = 25; field <= 52; field++) {
        if (wsl_proc_append(buf, size, &pos, " 0") < 0)
            return -1;
    }

    if (wsl_proc_append(buf, size, &pos, "\n") < 0)
        return -1;

    return (int)pos;
}

static bool
wsl_proc_remote_path(const char *name)
{
    int pid;
    return wsl_proc_pid_kind(name, &pid) != 0;
}


/* DARWIN_WSL_PROCFS_08H */

static int
wsl_proc_loadavg(char *buf, size_t size)
{
    double load[3];

    if (getloadavg(load, 3) != 3) {
        errno = EIO;
        return -1;
    }

    unsigned running = 0;
    unsigned tasks = 0;
    int latest_pid = getpid();

    uint64_t latest_sec = 0;
    uint64_t latest_usec = 0;

    int lockfd;
    int root = wsl_registry_open(&lockfd);

    if (root < 0)
        return -1;

    int scanfd = dup(root);
    DIR *scan = scanfd >= 0 ? fdopendir(scanfd) : NULL;

    if (!scan) {
        if (scanfd >= 0)
            dw_epoll_host_close(scanfd);

        wsl_registry_close(root, lockfd);
        errno = EIO;
        return -1;
    }

    struct dirent *entry;

    while ((entry = readdir(scan)) != NULL) {

        char *end;
        long pid = strtol(entry->d_name, &end, 10);

        if (*end || pid <= 0 || pid > INT_MAX)
            continue;

        int dir = openat(root, entry->d_name,
            O_RDONLY | O_DIRECTORY |
            O_NOFOLLOW | O_CLOEXEC);

        if (dir < 0)
            continue;

        struct wsl_pid_record record = {0};
        struct proc_taskallinfo info = {0};

        bool valid =
            wsl_registry_read(dir, &record) == 0 &&
            proc_pidinfo((int)pid, PROC_PIDTASKALLINFO,
                0, &info, sizeof info) == sizeof info &&
            info.pbsd.pbi_ruid == getuid() &&
            info.pbsd.pbi_start_tvsec == record.start_sec &&
            info.pbsd.pbi_start_tvusec == record.start_usec;

        dw_epoll_host_close(dir);

        if (!valid)
            continue;

        tasks += info.ptinfo.pti_threadnum;
        running += info.ptinfo.pti_numrunning;

        if (record.start_sec > latest_sec ||
            (record.start_sec == latest_sec &&
             record.start_usec > latest_usec)) {

            latest_sec = record.start_sec;
            latest_usec = record.start_usec;
            latest_pid = (int)pid;
        }
    }

    closedir(scan);
    wsl_registry_close(root, lockfd);

    return snprintf(buf, size,
        "%.2f %.2f %.2f %u/%u %d\n",
        load[0], load[1], load[2],
        running, tasks, latest_pid);
}

/* 023g2c: one immutable, session-scoped proc boot ID backing. The host
 * UUID is the authority; the private registry is only a seekable backing.
 * No host-global path, no guest-controlled UUID, no reset on exec/fork. */
static int wsl023g2c_boot_value(char buf[38])
{
    char id[64]={0};size_t len=sizeof id;
    if(sysctlbyname("kern.bootsessionuuid",id,&len,NULL,0)<0)return -darwin_to_linux_errno(errno);
    if(strnlen(id,sizeof id)!=36)return -LINUX_EIO;
    for(int i=0;i<36;i++){
        char c=id[i];if(c>='A'&&c<='F')c+='a'-'A';
        if(i==8||i==13||i==18||i==23){if(c!='-')return -LINUX_EIO;}
        else if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return -LINUX_EIO;
        buf[i]=c;
    }
    buf[36]='\n';buf[37]=0;return 0;
}
static int wsl023g2c_boot_name(char name[64],char value[38])
{
    int rc=wsl023g2c_boot_value(value);if(rc<0)return rc;
    snprintf(name,64,".boot-id-%.36s",value);return 0;
}
static bool wsl023g2c_boot_match(int fd,const struct stat *st)
{
    if(!wsl023f2_enabled()||!S_ISREG(st->st_mode)||st->st_size!=37||st->st_nlink!=1||(st->st_mode&07777)!=0400)return false;
    const char *reg=getenv("DARWIN_WSL_PROC_DIR");char path[PATH_MAX],expected[PATH_MAX],name[64],value[38];
    if(!reg||reg[0]!='/'||fcntl(fd,F_GETPATH,path)<0)return false;
    size_t n=strlen(reg);if(strncmp(path,reg,n)||path[n]!='/'||strncmp(path+n+1,".boot-id-",9))return false;
    if(wsl023g2c_boot_name(name,value)<0)return false;
    int k=snprintf(expected,sizeof expected,"%s/%s",reg,name);
    return k>0&&(size_t)k<sizeof expected&&!strcmp(path,expected)&&st->st_uid==geteuid();
}
static void wsl023g2c_boot_stat(struct l_newstat *st)
{
    st->st_uid=0;st->st_gid=0;st->st_mode=S_IFREG|0444;st->st_size=0;st->st_blocks=0;
}
/* Registry lock serializes publication, including independent guest launches. */
static int wsl023g2c_boot_open(int flags)
{
    if(flags&LINUX_O_DIRECTORY)return -LINUX_ENOTDIR;
    if(!(flags&LINUX_O_PATH)){
        if((flags&(LINUX_O_CREAT|LINUX_O_EXCL))==(LINUX_O_CREAT|LINUX_O_EXCL))return -LINUX_EEXIST;
        if((flags&LINUX_O_ACCMODE)!=LINUX_O_RDONLY)return -LINUX_EACCES;
        if(flags&LINUX_O_TRUNC)return -LINUX_EROFS;
    }
    char name[64],value[38],got[38];int rc=wsl023g2c_boot_name(name,value);if(rc<0)return rc;
    int lock,root=wsl_registry_open(&lock);if(root<0)return -darwin_to_linux_errno(errno);
    int fd=-1,created=-1;struct stat st,dir;
    if(fstat(root,&dir)<0){rc=-darwin_to_linux_errno(errno);goto done;}
    if(dir.st_uid!=geteuid()||(dir.st_mode&07777)!=0700){rc=-LINUX_EACCES;goto done;}
    fd=openat(root,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0&&errno==ENOENT){
        created=openat(root,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
        if(created<0){rc=-darwin_to_linux_errno(errno);goto done;}
        size_t pos=0;while(pos<37){ssize_t n=write(created,value+pos,37-pos);if(n<0&&errno==EINTR)continue;if(n<=0){rc=n<0?-darwin_to_linux_errno(errno):-LINUX_EIO;goto rollback;}pos+=(size_t)n;}
        if(fchmod(created,0400)<0){rc=-darwin_to_linux_errno(errno);goto rollback;}
        if(fsync(created)<0){rc=-darwin_to_linux_errno(errno);goto rollback;}
        fd=openat(root,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        if(fd<0){rc=-darwin_to_linux_errno(errno);goto rollback;}
        close(created);created=-1;
    }
    if(fd<0){rc=-darwin_to_linux_errno(errno);goto done;}
    if(fstat(fd,&st)<0){rc=-darwin_to_linux_errno(errno);goto done;}
    if(!S_ISREG(st.st_mode)||st.st_uid!=geteuid()||(st.st_mode&07777)!=0400||st.st_nlink!=1||st.st_size!=37){rc=-LINUX_EIO;goto done;}
    ssize_t nr;do{nr=pread(fd,got,sizeof got,0);}while(nr<0&&errno==EINTR);
    if(nr!=37||memcmp(got,value,37)){rc=-LINUX_EIO;goto done;}
    if(flags&LINUX_O_PATH){
        int p=openat(root,name,O_EVTONLY|O_NOFOLLOW|O_CLOEXEC);struct stat now;
        if(p<0){rc=-darwin_to_linux_errno(errno);goto done;}
        if(fstat(p,&now)<0||!wsl023b6_same(&st,&now)){close(p);rc=-LINUX_EAGAIN;goto done;}
        close(fd);fd=p;
    }else if(flags&(LINUX_O_NONBLOCK|LINUX_O_APPEND)){
        int fl=fcntl(fd,F_GETFL);if(fl<0||fcntl(fd,F_SETFL,fl|((flags&LINUX_O_NONBLOCK)?O_NONBLOCK:0)|((flags&LINUX_O_APPEND)?O_APPEND:0))<0){rc=-darwin_to_linux_errno(errno);goto done;}
    }
    if(!(flags&LINUX_O_CLOEXEC)&&fcntl(fd,F_SETFD,0)<0){rc=-darwin_to_linux_errno(errno);goto done;}
    rc=fd;fd=-1;goto done;
 rollback:unlinkat(root,name,0);
 done:if(created>=0)close(created);if(fd>=0)close(fd);wsl_registry_close(root,lock);return rc;
}

/* 034c: minimal truthful mount view for the private rootfs.
 * Do not enumerate unrelated host mounts or pretend to provide mount namespaces. */
static bool dw034c_mount_path(const char *name){
    const char *opt=getenv("DARWIN_WSL_034C_MOUNTS");
    return opt && !strcmp(opt,"1") && wsl023f2_enabled() &&
      (!strcmp(name,"/proc/mounts") || !strcmp(name,"/proc/self/mounts") || !strcmp(name,"/etc/mtab"));
}
static int dw034c_mount_read(char *buf,size_t size){
    struct statfs s;
    if(fstatfs(proc.fileinfo.rootfd,&s)<0)return -1;
    /* Only the actual root backing, no fabricated Linux block device. */
    if(strcmp(s.f_fstypename,"apfs")){errno=ENOTSUP;return -1;}
    return snprintf(buf,size,"wsl-root / apfs %s 0 0\n",(s.f_flags&MNT_RDONLY)?"ro":"rw");
}

static int
wsl_proc_open(const char *name, int flags)
{
    if(wsl023f2_enabled()&&!strcmp(name,WSL_BOOT_PATH))return wsl023g2c_boot_open(flags);
    if ((flags & LINUX_O_ACCMODE) != LINUX_O_RDONLY ||
        (flags & (LINUX_O_CREAT | LINUX_O_TRUNC |
                  LINUX_O_APPEND)))
        return -LINUX_EACCES;

    if (flags & LINUX_O_DIRECTORY)
        return -LINUX_ENOTDIR;

    char buf[65536];
    int n;

    uint64_t tid;
    if(dw034c_mount_path(name))n=dw034c_mount_read(buf,sizeof buf);
    else if(comm_path(name,&tid)){n=comm_read(tid,buf,sizeof buf);if(n<0)return n;}
    else if (strcmp(name, "/proc/version") == 0)
        n = snprintf(buf, sizeof buf, "%s\n", "Linux version " LINUX_RELEASE " (" LINUX_VERSION ")");
    else if (!strcmp(name,WSL_BOOT_PATH)) {
        int rc=wsl023g2c_boot_value(buf);if(rc<0)return rc;n=37;
    }
    else     if (strcmp(name, "/proc/sys/kernel/osrelease") == 0)
        n = snprintf(buf, sizeof buf, "%s\n", LINUX_RELEASE);
    else     if (strcmp(name, "/proc/sys/kernel/version") == 0)
        n = snprintf(buf, sizeof buf, "%s\n", LINUX_VERSION);
    else     if (strcmp(name, "/proc/sys/kernel/ostype") == 0)
        n = snprintf(buf, sizeof buf, "%s\n", "Linux");
    else     if (strcmp(name, "/proc/meminfo") == 0)
        n = wsl_proc_meminfo(buf, sizeof buf);
    else if (strcmp(name, "/proc/uptime") == 0)
        n = wsl_proc_uptime(buf, sizeof buf);
    else if (strcmp(name, "/proc/cpuinfo") == 0)
        n = wsl_proc_cpuinfo(buf, sizeof buf);
    else if (strcmp(name, "/proc/stat") == 0)
        n = wsl_proc_stat(buf, sizeof buf);
    else if (strcmp(name, "/proc/loadavg") == 0)
        n = wsl_proc_loadavg(buf, sizeof buf);

    else if (wsl_proc_self_kind(name) == 1) {
        char selfpath[128];

        snprintf(selfpath, sizeof selfpath,
            "/proc/%d/status", getpid());

        n = wsl_proc_remote_read(
            selfpath, buf, sizeof buf);

        if (n < 0)
            n = wsl_proc_self_read(1, buf, sizeof buf);
    }

    else if (wsl_proc_self_kind(name))
        n = wsl_proc_self_read(
            wsl_proc_self_kind(name), buf, sizeof buf);
    else if (wsl_proc_remote_path(name))
        n = wsl_proc_remote_read(name, buf, sizeof buf);
    else
        return -LINUX_ENOENT;

    if (n < 0)
        return -darwin_to_linux_errno(errno);

    if ((size_t)n >= sizeof buf)
        return -LINUX_EIO;

    char path[PATH_MAX];
    const char *reg=wsl023f2_enabled()?getenv("DARWIN_WSL_PROC_DIR"):
       (getenv("TMPDIR")?getenv("TMPDIR"):"/tmp");
    if(!reg||reg[0]!='/')return -LINUX_EACCES;
    int length=snprintf(path,sizeof path,"%s/darwin-wsl-proc.XXXXXX",reg);
    if(length<0||(size_t)length>=sizeof path)return -LINUX_ENAMETOOLONG;
    int fd = mkstemp(path);

    if (fd < 0)
        return -darwin_to_linux_errno(errno);

    size_t pos = 0;

    while (pos < (size_t)n) {
        ssize_t written = write(fd, buf + pos, n - pos);

        if (written < 0 && errno == EINTR)
            continue;

        if (written <= 0) {
            int error = written == 0 ? EIO : errno;
            dw_epoll_host_close(fd);
            unlink(path);
            return -darwin_to_linux_errno(error);
        }

        pos += written;
    }

    int result = open(path, O_RDONLY | O_NOFOLLOW |
        ((flags & LINUX_O_CLOEXEC) ? O_CLOEXEC : 0));

    int error = errno;

    unlink(path);
    dw_epoll_host_close(fd);

    if (result < 0)
        return -darwin_to_linux_errno(error);

    return result;
}

static bool wsl023c8_open_ro_denied(bool readonly,int flags)
{
  return readonly&&!(flags&LINUX_O_PATH)&&!!(flags&(LINUX_O_ACCMODE|LINUX_O_TRUNC|LINUX_O_CREAT));
}
static int
do_openat(int dirfd, const char *name, int flags, int mode)
{
  if(flags&LINUX_O_PATH)flags&=LINUX_O_PATH|LINUX_O_DIRECTORY|LINUX_O_NOFOLLOW|LINUX_O_CLOEXEC;
  if (!wsl023f2_enabled()&&!strcmp(name, "/dev/ptmx")) {

    int host_flags = linux_to_darwin_o_flags(flags);

    int fd = open("/dev/ptmx", host_flags);

    if (fd < 0)
      return -darwin_to_linux_errno(errno);

    if (grantpt(fd) < 0) {

      int error = errno;

      dw_epoll_host_close(fd);

      return -darwin_to_linux_errno(error);
    }

    return fd;
  }

  int number = wsl023f2_enabled()&&!strcmp(name,"/dev/pts/ptmx")?WSL_PTS_OTHER:wsl_pts_number(name);

  if (number == WSL_PTS_INVALID)
    return -LINUX_ENOENT;

  if (number >= 0) {

    if (flags & LINUX_O_DIRECTORY)
      return -LINUX_ENOTDIR;

    if (flags & (LINUX_O_CREAT |
                 LINUX_O_EXCL |
                 LINUX_O_TRUNC))
      return -LINUX_EINVAL;

    struct stat st;

    int ret = wsl023g2b_search();if(ret<0)return ret;
    ret = wsl_pts_host_stat(number, &st);
    if (ret < 0)
      return ret;
    if(wsl023f2_enabled()&&!(flags&LINUX_O_PATH)){
        uint32_t uid;if(!wsl027c2_pts_owner(number,&st,&uid))return -LINUX_ENOENT;
        struct wsl_owner o={.version=2,.uid=uid,.gid=5,.mode=0620};
        int access=flags&LINUX_O_ACCMODE;
        int mask=access==LINUX_O_RDONLY?4:access==LINUX_O_WRONLY?2:6;
        ret=wsl023b6_check(&o,mask,0);if(ret<0)return ret;
    }

    char physical[128];

    snprintf(physical, sizeof physical,
             "/dev/ttys%03d", number);

    int host_flags = linux_to_darwin_o_flags(flags);

    if(wsl023f2_enabled()&&!wsl023g2g2_identity(number,&st)){
        /* Inherited terminal: do not apply pending state from a stale slot.
         * Revalidate the calling session and the opened inode before use. */
        if(!wsl027c2_current_tty(number,&st))return -LINUX_ENOENT;
        int fd=open(physical,host_flags|O_NOFOLLOW|O_NOCTTY);
        if(fd<0)return -darwin_to_linux_errno(errno);
        struct stat actual;
        if(fstat(fd,&actual)<0||!wsl_pts_same_device(&actual,&st)||
           !wsl027c2_current_tty(number,&actual)){close(fd);return -LINUX_ENOENT;}
        return fd;
    }
    return wsl023g2f_slave(number,physical,host_flags | O_NOFOLLOW,&st);
  }


    if (strcmp(name, "/proc") == 0 ||
        strcmp(name, "/proc/") == 0)
        wsl_registry_refresh();

    uint64_t comm_id;
    if (dw034c_mount_path(name) || comm_path(name,&comm_id) || strcmp(name,"/proc/version")==0 ||
        strcmp(name, "/proc/sys/kernel/random/boot_id") == 0 ||
        strcmp(name, "/proc/sys/kernel/osrelease") == 0 ||
        strcmp(name, "/proc/sys/kernel/version") == 0 ||
        strcmp(name, "/proc/sys/kernel/ostype") == 0 ||
        strcmp(name, "/proc/meminfo") == 0 ||
        strcmp(name, "/proc/uptime") == 0 ||
        strcmp(name, "/proc/cpuinfo") == 0 ||
        strcmp(name, "/proc/stat") == 0 ||
        strcmp(name, "/proc/loadavg") == 0 ||
        wsl_proc_self_kind(name) ||
        wsl_proc_remote_path(name))
        return wsl_proc_open(name, flags);


  int lkflag = 0;
  if (flags & LINUX_O_NOFOLLOW) {
    lkflag |= LOOKUP_NOFOLLOW;
  }
  if (flags & LINUX_O_DIRECTORY) {
    lkflag |= LOOKUP_DIRECTORY;
  }

  struct path path;
  int r = vfs_grab_dir(dirfd, name, lkflag, &path);
  if (r < 0) {
    return r;
  }
  if(wsl023c8_open_ro_denied(path.bind_ro,flags)){vfs_ungrab_dir(&path);return -LINUX_EROFS;}
  r = path.fs->ops->openat(path.fs, path.dir, path.subpath, flags, mode);
  if(r>=0&&(flags&LINUX_O_TRUNC)&&!(flags&LINUX_O_PATH))wsl023e2_filecap_only(r);
  vfs_ungrab_dir(&path);
  return r;
}

static int
do_open(const char *path, int l_flags, int mode)
{
  return do_openat(LINUX_AT_FDCWD, path, l_flags, mode);
}

int
vkern_openat(int atdirfd, const char *name, int flags, int mode)
{
  int ret;

  pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  int fd = do_openat(atdirfd, name, flags, mode);
  if (fd < 0) {
    ret = fd;
    goto out;
  }
  ret = vkern_dup_fd(fd, flags & LINUX_O_CLOEXEC);
  if(e5_pending){if(ret>=0){e5_pending->fd=ret;e5_pending->next=e5_fds;e5_fds=e5_pending;e5_pending=NULL;}else e5_abort_pending();}
  dw_epoll_host_close(fd);

out:
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  return ret;
}

/* E5 mmap holds fdtable read lease before mm alloc_lock. */
int wsl023e5_map_pin(int fd)
{
  if(!e5_enabled())return 0;
  int pe=pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);if(pe)return -darwin_to_linux_errno(pe);
  if(!dw_abs_guest_fd_locked(fd)){pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return -LINUX_EBADF;}
  return 1;
}
void wsl023e5_map_unpin(int held){if(held>0)pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);}
/* WSL_023E4: same-process deny-write check, independent of pathname and
 * current VMA protection. A private or read-only mapping still retains an
 * originally writable OFD on Linux. No cross-process or executable-lifetime
 * deny-write guarantee in this stage. Never nest fdtable/mm/metadata locks. */
static bool wsl023e4_exec_busy(const struct stat *st)
{
  if(!S_ISREG(st->st_mode))return false;
  bool busy=false;
  struct fdtable *t=&proc.fileinfo.fdtable;
  pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
  for(int i=0;i<t->size;i++){
    int n=t->start+i;
    if(!test_fdbit(t,t->open_fds,n))continue;
    struct file *f=do_get_file(t,n);if(!f)continue;
    int flags=fcntl(f->fd,F_GETFL);struct stat actual;
    if(flags>=0&&!(flags&O_EVTONLY)&&(flags&O_ACCMODE)!=O_RDONLY&&
       !fstat(f->fd,&actual)&&wsl023b6_same(st,&actual)){busy=true;break;}
  }
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  if(busy||!proc.mm)return busy;
  pthread_rwlock_rdlock(&proc.mm->alloc_lock);
  struct list_head *it;
  list_for_each(it,&proc.mm->mm_regions){
    struct mm_region *r=list_entry(it,struct mm_region,list);
    if(r->e4_regular&&r->e4_write_open&&r->e4_dev==(uint64_t)st->st_dev&&
       r->e4_ino==(uint64_t)st->st_ino&&r->e4_birth_sec==st->st_birthtimespec.tv_sec&&
       r->e4_birth_nsec==st->st_birthtimespec.tv_nsec){busy=true;break;}
  }
  pthread_rwlock_unlock(&proc.mm->alloc_lock);
  return busy;
}
void wsl023e4_mapping_filecap(int fd){wsl023e2_filecap_only(fd);}
/* WSL_023E3: take a coherent managed ELF data/metadata snapshot.
 * Do not hold the metadata lease while opening another executable or
 * acquiring the fdtable lock. No credential gain in this stage. */
/* E6 copies virtual ownership and mode under the same lock as the image.
 * Do not change native struct stat: snapshot_end compares physical stamps. */
static bool wsl023c6_mount_active(void);
int wsl023e6_exec_policy(void)
{
  const char *f=getenv("DARWIN_WSL_FILECAP_021D"),*c=getenv("DARWIN_WSL_EXEC_CAP_021E");
  if(!e5_enabled()||wsl023c6_mount_active()||(f&&!strcmp(f,"1"))||(c&&!strcmp(c,"1")))return -LINUX_EOPNOTSUPP;
  return 0;
}
int wsl023e3_snapshot_begin(int fd,int *managed,struct stat *st,int *lease,int *token,uint32_t attr[3])
{
  *lease=-1;*token=-1;attr[0]=attr[1]=attr[2]=0;
  if(fstat(fd,st)<0)return -darwin_to_linux_errno(errno);
  if(wsl023e4_exec_busy(st))return -LINUX_ETXTBSY;
  if(!(*managed&1))return 0;
  int lock=wsl023b5_lock();if(lock<0)return -darwin_to_linux_errno(errno);
  int rc=0;struct wsl_owner o;
  if(fstat(fd,st)<0)rc=-darwin_to_linux_errno(errno);
  else if(!S_ISREG(st->st_mode)||!wsl023b6_fd_scope(fd,st))rc=-LINUX_EIO;
  else if((rc=wsl023b6_regular(st,&o))==0){
    if((st->st_mode&07777)!=wsl023b6_backing(o.mode))rc=-LINUX_EIO;
    else rc=wsl023b6_check(&o,1,0);
  }
  if(!rc)rc=e5_acquire_locked(st,true,token);
  if(rc<0){wsl023e2_end(lock);return rc;}
  attr[0]=o.uid;attr[1]=o.gid;attr[2]=o.mode;
  *managed=1|((o.mode&06000)?2:0);*lease=lock;return 0;
}
int wsl023e3_snapshot_end(int fd,const struct stat *before,int lease)
{
  if(lease<0)return 0;
  struct stat after;int rc=0;
  if(fstat(fd,&after)<0)rc=-darwin_to_linux_errno(errno);
  else if(!wsl023b6_same(before,&after)||before->st_size!=after.st_size||
    before->st_mode!=after.st_mode||
    before->st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec||
    before->st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec||
    before->st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec||
    before->st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec)rc=-LINUX_EAGAIN;
  wsl023e2_end(lease);return rc;
}
/* WSL_023C_EXEC_DAC: internal executable handle, never exposed to guest. */
int wsl023c_exec_open(const char *name,int *managed)
{
  *managed=0;
  if(!wsl_owner_enabled())goto legacy;
  struct path p;int rc=vfs_grab_dir(LINUX_AT_FDCWD,name,0,&p);
  if(rc<0)return rc;
  struct stat st,actual;char physical[PATH_MAX];int fd=-1,lock=-1;
  if(fstatat(p.dir->fd,p.subpath,&st,AT_SYMLINK_NOFOLLOW)<0){rc=-darwin_to_linux_errno(errno);goto done;}
  if(!S_ISREG(st.st_mode)){rc=-LINUX_EACCES;goto done;}
  rc=wsl_owner_path(p.dir->fd,p.subpath,&st,physical);
  if(rc==-LINUX_EPERM&&!wsl_creation_scope(p.dir->fd,p.subpath)){vfs_ungrab_dir(&p);goto legacy;}
  if(rc<0)goto done;
  lock=wsl023b5_lock();if(lock<0){rc=-darwin_to_linux_errno(errno);goto done;}
  struct wsl_owner o;rc=wsl023b6_regular(&st,&o);if(rc<0)goto done;
  rc=wsl023b6_check(&o,1,0);if(rc<0)goto done;
  fd=openat(p.dir->fd,p.subpath,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
  if(fd<0){rc=-darwin_to_linux_errno(errno);goto done;}
  if(fstat(fd,&actual)<0){rc=-darwin_to_linux_errno(errno);goto done;}
  if(!wsl023b6_same(&st,&actual)||!wsl_owner_scope(fd)){rc=-LINUX_EAGAIN;goto done;}
  /* Do not acquire the fdtable lock while holding the metadata lock. */
  close(lock);lock=-1;
  pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  rc=vkern_dup_fd(fd,false);
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  if(rc>=0)*managed=1|((o.mode&06000)?2:0);
 done: if(fd>=0)close(fd);if(lock>=0)close(lock);vfs_ungrab_dir(&p);return rc;
 legacy:;
  int legacy_rc=do_access(name,X_OK);
  return legacy_rc<0?legacy_rc:vkern_open(name,LINUX_O_RDONLY,0);
}

int
vkern_open(const char *path, int l_flags, int mode)
{
  return vkern_openat(LINUX_AT_FDCWD, path, l_flags, mode);
}

/* Restrict native regular OFDs to the actual rootfs device and VFS scope.
 * Do not interpret F_GETPATH alone as provenance. Only user_openat below
 * can first mint a regular export tag; aliases copy the existing tag.
 * Unlinked files are eligible only after such provenance was established. */
static bool wsl028g6b2_regular(int fd,const struct stat *st,bool unlinked)
{
  struct stat root;
  if(!wsl_owner_enabled()||!S_ISREG(st->st_mode)||
     fstat(proc.fileinfo.rootfd,&root)<0||root.st_dev!=st->st_dev)return false;
  int fl=fcntl(fd,F_GETFL);
  if(fl<0||(fl&O_EVTONLY))return false;
  if(st->st_nlink==0)return unlinked;
  return wsl_owner_scope(fd);
}
static bool wsl028g6b2_record(int fd,bool unlinked)
{
  struct stat st;
  return fstat(fd,&st)==0&&wsl028g6b2_regular(fd,&st,unlinked)&&
         wsl023d2_overlay(&st)==0;
}
int
user_openat(int atdirfd, const char *name, int flags, int mode)
{
  if(!strcmp(name,"/proc/self/ns/mnt"))return g3nsopen(flags);
  int fd;
  pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  if(!wsl026c_fd_room(1)){fd=-LINUX_EMFILE;goto out;}
  fd = do_openat(atdirfd, name, flags, mode);
  if (fd < 0) {
    goto out;
  }
  /* Keep the actual descriptor until registration succeeds. */
  int err = register_fd(fd, flags & LINUX_O_CLOEXEC);
  if (err < 0) {
    dw_epoll_host_close(fd);
    fd = err;
  } else if(wsl028g6b1_enabled()&&!(flags&LINUX_O_PATH)&&wsl028g6b2_record(fd,false)){
    do_get_file(&proc.fileinfo.fdtable,fd)->wsl028g6_export=G6_REGULAR;
  }

out:
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  if(fd>=0)g4event(fd,1);
  return fd;
}

int
user_open(const char *path, int l_flags, int mode)
{
  return user_openat(LINUX_AT_FDCWD, path, l_flags, mode);
}

int
do_close(struct fdtable *table, int fd)
{
  if (fd < table->start || fd >= table->start + table->size) {
    return -LINUX_EBADF;
  }
  if (!test_fdbit(table, table->open_fds, fd)) {
    return -LINUX_EBADF;
  }
  struct file *file = do_get_file(table, fd);
  if (file == NULL)
    return -LINUX_EBADF;
  
f2forget(fd);dw_reg_forget_locked(fd);
  dw_peer_forget_locked(fd);

  if (table == &proc.fileinfo.fdtable) { dw_seq_ep_forget_locked(fd); dw_seq_guest_forget_locked(fd); }
  if(table==&proc.fileinfo.fdtable)g4event(fd,0);
  int n = file->ops->close(file);
  wsl028g3b_clear(file);
  e5_forget(fd);
  clear_fdbit(table, table->open_fds, fd);
  clear_fdbit(table, table->cloexec_fds, fd);
  if (table == &proc.fileinfo.fdtable)
    dw_abs_reap_locked();
  return n;
}

/*
 * Internal locked close.
 * The caller owns fdtable_lock.
 */

int
dw_close_registered_locked(int fd)
{
    return do_close(
        &proc.fileinfo.fdtable, fd);
}



int
user_close(int fd)
{
  pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  int ret = do_close(&proc.fileinfo.fdtable, fd);
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  return ret;
}

int
vkern_close(int fd)
{
  pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  int n = do_close(&proc.fileinfo.vkern_fdtable, fd);
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  return n;
}

void
close_cloexec()
{
  pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  struct fdtable *fdtable = &proc.fileinfo.fdtable;
  for (int i = 0; i < fdtable->size / 64; i++) {
    for (int j = 0; j < 64; j++) {
      if (fdtable->cloexec_fds[i] == 0) {
        break;
      }
      if ((fdtable->cloexec_fds[i] >> j) & 1) {
        do_close(fdtable, j + i * 64);
      }
    }
  }
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
}

static int wsl023d3_dirfd(int *fd,const char *name);
DEFINE_SYSCALL(openat, int, dirfd, gstr_t, path_ptr, int, flags, int, mode)
{
  char path[LINUX_PATH_MAX];
  ssize_t n=strncpy_from_user(path,path_ptr,sizeof path);
  if(n<0)return -LINUX_EFAULT;
  if((size_t)n>=sizeof path)return -LINUX_ENAMETOOLONG;
  if(!*path)return -LINUX_ENOENT;
  int rc=wsl023d3_dirfd(&dirfd,path);if(rc<0)return rc;
  return user_openat(dirfd,path,flags,mode);
}

DEFINE_SYSCALL(open, gstr_t, path_ptr, int, flags, int, mode)
{
  return sys_openat(LINUX_AT_FDCWD, path_ptr, flags, mode);
}

DEFINE_SYSCALL(close, int, fd)
{
  return user_close(fd);
}

DEFINE_SYSCALL(creat, gstr_t, path_ptr, int, mode)
{
  return sys_open(path_ptr, LINUX_O_CREAT | LINUX_O_TRUNC | LINUX_O_WRONLY, mode);
}

/* Guest-facing pathname mutations only. Absolute paths ignore dirfd.
 * Relative paths require a registered directory descriptor, not a native
 * descriptor number that happens to lie below the internal fd boundary.
 * No claim of close/reuse atomicity yet. */
static int wsl023d3_path_arg(gstr_t ptr,char *name,size_t cap)
{
    ssize_t n=strncpy_from_user(name,ptr,cap);
    if(n<0)return -LINUX_EFAULT;
    if((size_t)n>=cap)return -LINUX_ENAMETOOLONG;
    return *name?0:-LINUX_ENOENT;
}
static int wsl023d3_dirfd(int *fd,const char *name)
{
    if(*name=='/'){*fd=LINUX_AT_FDCWD;return 0;}
    if(*fd==LINUX_AT_FDCWD)return 0;
    if(!dw_guest_fd_registered(*fd))return -LINUX_EBADF;
    struct stat st;
    if(fstat(*fd,&st)<0)return -darwin_to_linux_errno(errno);
    return S_ISDIR(st.st_mode)?0:-LINUX_ENOTDIR;
}
DEFINE_SYSCALL(symlinkat, gstr_t, path1_ptr, int, dirfd, gstr_t, path2_ptr)
{
  char path1[LINUX_PATH_MAX], path2[LINUX_PATH_MAX];

  int rc=wsl023d3_path_arg(path1_ptr,path1,sizeof path1);if(rc<0)return rc;
  rc=wsl023d3_path_arg(path2_ptr,path2,sizeof path2);if(rc<0)return rc;
  rc=wsl023d3_dirfd(&dirfd,path2);if(rc<0)return rc;

  struct path path;
  int r = vfs_grab_dir(dirfd, path2, LOOKUP_NOFOLLOW, &path);
  if (r < 0) {
    return r;
  }
  if(path.bind_ro){vfs_ungrab_dir(&path);return -LINUX_EROFS;}
  r = path.fs->ops->symlinkat(path.fs, path1, path.dir, path.subpath);
  vfs_ungrab_dir(&path);
  return r;
}

DEFINE_SYSCALL(symlink, gstr_t, path1_ptr, gstr_t, path2_ptr)
{
  return sys_symlinkat(path1_ptr, LINUX_AT_FDCWD, path2_ptr);
}


/* Resolve only guest-visible descriptors inside this root. Keep the table
 * read lock through the operation so close/reuse cannot change the target. */
static int mac_fd_alias(const char *name,char *dest,struct l_newstat *st,int mode,int *handled){
 const char prefix[]="/proc/self/fd/";
 *handled=0;
 if(strncmp(name,prefix,sizeof(prefix)-1))return 0;
 const char *p=name+sizeof(prefix)-1;
 if(!*p||(*p=='0'&&p[1]))return 0;
 int n=0;
 for(;*p;p++){
   if(*p<'0'||*p>'9'||n>(2147483647-(*p-'0'))/10)return 0;
   n=n*10+(*p-'0');
 }
 char root[PATH_MAX],physical[PATH_MAX];
 struct stat native;
 int rc=-LINUX_ENOENT;
 struct fdtable *tab=&proc.fileinfo.fdtable;
 pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
 struct file *file=n<tab->size?do_get_file(tab,n):NULL;
 if(!file){*handled=1;goto done;}
 if(!file->ops||file->ops->fstat!=darwinfs_fstat)goto done;
 if(fstat(file->fd,&native)||(!S_ISREG(native.st_mode)&&!S_ISDIR(native.st_mode)))goto done;
 *handled=1;
 if(fcntl(proc.fileinfo.rootfd,F_GETPATH,root)<0||fcntl(file->fd,F_GETPATH,physical)<0)goto done;
 size_t k=strlen(root);
 if(!k||strncmp(root,physical,k)||(physical[k]&&physical[k]!='/'))goto done;
 if(dest){
   strcpy(dest,physical[k]?physical+k:"/");
   if(wsl_cs_inside(physical))wsl_cs_decode(dest);
   rc=(int)strlen(dest);
 }else if(st)rc=darwinfs_fstat(file,st);
 else rc=darwinfs_fchmod(file,mode&07777);
done:
 pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
 return rc;
}
static int dw_stat_path(int dirfd,const char *pathname,int flags,struct l_newstat *st)
{
  if(flags&~(LINUX_AT_SYMLINK_NOFOLLOW|0x1000))return -LINUX_EINVAL;
  if(!*pathname){
    if(!(flags&0x1000))return -LINUX_ENOENT;
    if(dirfd==LINUX_AT_FDCWD)pathname=".";
    else {
      /* AT_EMPTY_PATH must pin the guest descriptor through the inode stat. */
      struct fdtable *t=&proc.fileinfo.fdtable;
      int e=pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
      if(e)return -darwin_to_linux_errno(e);
      struct file *f=dirfd>=0&&dirfd<t->size?do_get_file(t,dirfd):NULL;
      int rc=f&&f->ops&&f->ops->fstat?f->ops->fstat(f,st):-LINUX_EBADF;
      pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
      return rc;
    }
  }
  flags&=LINUX_AT_SYMLINK_NOFOLLOW;
  int gate=wsl023d3_dirfd(&dirfd,pathname);if(gate<0)return gate;
  if(wsl023f2_enabled()&&!strcmp(pathname,WSL_BOOT_PATH)){
    int fd=wsl023g2c_boot_open(LINUX_O_RDONLY|LINUX_O_CLOEXEC);if(fd<0)return fd;
    struct stat native;int rc=syswrap(fstat(fd,&native));close(fd);
    if(rc<0)return rc;stat_darwin_to_linux(&native,st);wsl023g2c_boot_stat(st);return 0;
  }
  int pts=wsl023f2_enabled()&&!strcmp(pathname,"/dev/pts/ptmx")?WSL_PTS_OTHER:wsl_pts_number(pathname);if(pts!=WSL_PTS_OTHER&&!(wsl023f2_enabled()&&pts==WSL_PTS_DIR))return wsl_pts_stat(pts,st);
  if(!flags){int hit;int result=mac_fd_alias(pathname,NULL,st,0,&hit);if(hit)return result;}
  struct path path;int rc=vfs_grab_dir(dirfd,pathname,flags?LOOKUP_NOFOLLOW:0,&path);
  if(rc<0)return rc;
  rc=path.fs->ops->fstatat(path.fs,path.dir,path.subpath,st,flags);vfs_ungrab_dir(&path);return rc;
}
DEFINE_SYSCALL(newfstatat,int,dirfd,gstr_t,path_ptr,gaddr_t,st_ptr,int,flags)
{
  if((flags&0x1000)&&!dw_modern_enabled())return -LINUX_EINVAL;
  if(flags&~(LINUX_AT_SYMLINK_NOFOLLOW|0x1000|0x800))return -LINUX_EINVAL;
  char pathname[LINUX_PATH_MAX];
  /* Linux 6.11 accepts NULL in combination with AT_EMPTY_PATH.
     AT_NO_AUTOMOUNT is implicit on this non-automount VFS. */
  if(!path_ptr){if(!(flags&0x1000))return -LINUX_EFAULT;pathname[0]=0;}
  else {ssize_t n=strncpy_from_user(pathname,path_ptr,sizeof pathname);
    if(n<0)return -LINUX_EFAULT;if((size_t)n>=sizeof pathname)return -LINUX_ENAMETOOLONG;}
  struct l_newstat st={0};int rc=dw_stat_path(dirfd,pathname,flags&~0x800,&st);
  if(rc>=0&&dw_copy_to_user(st_ptr,&st,sizeof st))return -LINUX_EFAULT;return rc;
}

DEFINE_SYSCALL(stat, gstr_t, path, gaddr_t, st)
{
  return sys_newfstatat(LINUX_AT_FDCWD, path, st, 0);
}

DEFINE_SYSCALL(lstat, gstr_t, path, gaddr_t, st)
{
  return sys_newfstatat(LINUX_AT_FDCWD, path, st, LINUX_AT_SYMLINK_NOFOLLOW);
}

static bool wsl023c6_mount_active(void);
static int wsl023c7_mutate_fd(int fd,bool chmod_op,l_mode_t mode,l_uid_t uid,l_gid_t gid)
{
  struct fdtable *t=&proc.fileinfo.fdtable;
  pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
  struct file *f=fd>=0&&fd<t->size?do_get_file(t,fd):NULL;
  int rc=-LINUX_EBADF;
  if(!f)goto out;
  if(!wsl_owner_enabled()||!f->ops||f->ops->fstat!=darwinfs_fstat){rc=-LINUX_EOPNOTSUPP;goto out;}
  struct stat st;struct statfs fs;
  if(fstat(f->fd,&st)<0){rc=-darwin_to_linux_errno(errno);goto out;}
  if(chmod_op&&S_ISREG(st.st_mode)&&st.st_nlink==0){int kind=wsl030q_kind(f->fd);
    if(kind<0){rc=kind;goto out;}
    if(kind>=4){rc=wsl030z_chmod(f->fd,mode);goto out;}
  }
  if(!wsl023b6_fd_scope(f->fd,&st)||!wsl_owner_supported(&st)){rc=-LINUX_EOPNOTSUPP;goto out;}
  /* Do not infer the original mount of an open descriptor. */
  if(wsl023c6_mount_active()){rc=-LINUX_EOPNOTSUPP;goto out;}
  if(fstatfs(f->fd,&fs)<0){rc=-darwin_to_linux_errno(errno);goto out;}
  if(fs.f_flags&MNT_RDONLY){rc=-LINUX_EROFS;goto out;}
  if(!chmod_op)rc=wsl023b5_chown(&st,uid,gid);
  else if(S_ISREG(st.st_mode))rc=wsl023b6_chmod_fd(f->fd,&st,mode);
  else if(S_ISDIR(st.st_mode))rc=wsl023b8_dir_chmod_fd(f->fd,&st,mode);
  else rc=-LINUX_EOPNOTSUPP;
 out:pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}
static int wsl023c7_mutate_cwd(bool chmod_op,l_mode_t mode,l_uid_t uid,l_gid_t gid)
{
  if(!wsl_owner_enabled()||wsl023c6_mount_active())return -LINUX_EOPNOTSUPP;
  /* Pin the actual cwd instead of looking it up with guest search DAC. */
  int fd=open(".",O_EVTONLY|O_DIRECTORY|O_CLOEXEC);
  if(fd<0)return -darwin_to_linux_errno(errno);
  struct stat st;struct statfs fs;int rc;
  if(fstat(fd,&st)<0){rc=-darwin_to_linux_errno(errno);goto out;}
  if(!wsl_owner_scope(fd)){rc=-LINUX_EOPNOTSUPP;goto out;}
  if(fstatfs(fd,&fs)<0){rc=-darwin_to_linux_errno(errno);goto out;}
  if(fs.f_flags&MNT_RDONLY){rc=-LINUX_EROFS;goto out;}
  /* fchmod on an event-only descriptor is not assumed to be available. */
  if(chmod_op)rc=wsl023b8_dir_chmod_at(fd,".",&st,mode);
  else rc=wsl023b5_chown(&st,uid,gid);
 out:close(fd);return rc;
}
DEFINE_SYSCALL(fchownat, int, dirfd, gstr_t, path_ptr, l_uid_t, user, l_gid_t, group, int, flags)
{
  if(flags&~(LINUX_AT_SYMLINK_NOFOLLOW|0x1000))return -LINUX_EINVAL;
  char pathname[LINUX_PATH_MAX];ssize_t n=strncpy_from_user(pathname,path_ptr,sizeof pathname);
  if(n<0)return -LINUX_EFAULT;
  if((size_t)n>=sizeof pathname)return -LINUX_ENAMETOOLONG;
  if(!*pathname){
    if(!(flags&0x1000))return -LINUX_ENOENT;
    return dirfd==LINUX_AT_FDCWD?wsl023c7_mutate_cwd(false,0,user,group):wsl023c7_mutate_fd(dirfd,false,0,user,group);
  }
  int gate=wsl023d3_dirfd(&dirfd,pathname);if(gate<0)return gate;
  flags&=LINUX_AT_SYMLINK_NOFOLLOW;
  if(wsl023f2_enabled()&&!strcmp(pathname,WSL_BOOT_PATH))return -LINUX_EROFS;
  int grab_flags=flags?LOOKUP_NOFOLLOW:0;
  struct path path;int r=vfs_grab_dir(dirfd,pathname,grab_flags,&path);
  if(r<0)return r;
  if(path.bind_ro){vfs_ungrab_dir(&path);return -LINUX_EROFS;}
  r=path.fs->ops->fchownat(path.fs,path.dir,path.subpath,user,group,flags);
  vfs_ungrab_dir(&path);return r;
}

DEFINE_SYSCALL(chown, gstr_t, path, int, uid, int, gid)
{
  return sys_fchownat(LINUX_AT_FDCWD, path, uid, gid, 0);
}

DEFINE_SYSCALL(lchown, gstr_t, path, int, uid, int, gid)
{
  return sys_fchownat(LINUX_AT_FDCWD, path, uid, gid, LINUX_AT_SYMLINK_NOFOLLOW);
}

DEFINE_SYSCALL(fchmodat, int, dirfd, gstr_t, path_ptr, l_mode_t, mode)
{
  char pathname[LINUX_PATH_MAX];
  ssize_t len=strncpy_from_user(pathname,path_ptr,sizeof pathname);
  if(len<0)return -LINUX_EFAULT;
  if((size_t)len>=sizeof pathname)return -LINUX_ENAMETOOLONG;
  if(!*pathname)return -LINUX_ENOENT;
  int gate=wsl023d3_dirfd(&dirfd,pathname);if(gate<0)return gate;
  if(wsl023f2_enabled()&&!strcmp(pathname,WSL_BOOT_PATH))return -LINUX_EROFS;
  int hit;int result=mac_fd_alias(pathname,NULL,NULL,mode,&hit);if(hit)return result;
  struct path path;
  int r = vfs_grab_dir(dirfd, pathname, 0, &path);
  if (r < 0) {
    return r;
  }
  if(path.bind_ro){vfs_ungrab_dir(&path);return -LINUX_EROFS;}
  r = path.fs->ops->fchmodat(path.fs, path.dir, path.subpath, mode);
  vfs_ungrab_dir(&path);
  return r;
}

DEFINE_SYSCALL(chmod, gstr_t, path, int, mode)
{
  return sys_fchmodat(LINUX_AT_FDCWD, path, mode);
}

DEFINE_SYSCALL(statfs, gstr_t, path_ptr, gaddr_t, buf_ptr)
{
  char pathname[LINUX_PATH_MAX];
  strncpy_from_user(pathname, path_ptr, sizeof pathname);
  
  int pts = wsl023f2_enabled()&&!strcmp(pathname,"/dev/pts/ptmx")?WSL_PTS_OTHER:wsl_pts_number(pathname);

  if (pts != WSL_PTS_OTHER) {

    if (pts != WSL_PTS_DIR) {

      struct stat native;

      if (pts < 0)
        return -LINUX_ENOENT;

      int ret = wsl_pts_host_stat(pts, &native);

      if (ret < 0)
        return ret;
    }

    struct l_statfs pts_fs;

    memset(&pts_fs, 0, sizeof pts_fs);

    pts_fs.f_type = WSL_DEVPTS_MAGIC;
    pts_fs.f_bsize = 4096;
    pts_fs.f_frsize = 4096;
    pts_fs.f_namelen = 255;

    if (copy_to_user(buf_ptr,
                     &pts_fs,
                     sizeof pts_fs))
      return -LINUX_EFAULT;

    return 0;
  }

struct path path;
  int r = vfs_grab_dir(LINUX_AT_FDCWD, pathname, 0, &path);
  if (r < 0) {
    return r;
  }
  struct l_statfs st;
  r = path.fs->ops->statfs(path.fs, path.dir, path.subpath, &st);
  vfs_ungrab_dir(&path);
  if (0 <= r && copy_to_user(buf_ptr, &st, sizeof st))
    return -LINUX_EFAULT;
  return r;
}

static int
wsl023c5_faccessat(int dirfd,const char *name,int mode,int real)
{
  if(mode&~7)return -LINUX_EINVAL;
  if(wsl023f2_enabled()&&!strcmp(name,WSL_BOOT_PATH)){
    int fd=wsl023g2c_boot_open(LINUX_O_RDONLY|LINUX_O_CLOEXEC);if(fd<0)return fd;close(fd);
    return mode&(2|1)?-LINUX_EACCES:0;
  }
  int previous=wsl023c5_access_real;
  wsl023c5_access_real=real;
  struct path path;
  int r=vfs_grab_dir(dirfd,name,0,&path);
  if(r>=0){
    if(path.bind_ro&&(mode&2))r=-LINUX_EROFS;
    else r=path.fs->ops->faccessat(path.fs,path.dir,path.subpath,mode);
    vfs_ungrab_dir(&path);
  }
  wsl023c5_access_real=previous;
  return r;
}
int
do_faccessat(int dirfd,const char *name,int mode)
{
  return wsl023c5_faccessat(dirfd,name,mode,1);
}

int do_access(const char *path, int mode)
{
  return do_faccessat(LINUX_AT_FDCWD, path, mode);
}

DEFINE_SYSCALL(faccessat, int, dirfd, gstr_t, path_ptr, int, mode)
{
  char path[LINUX_PATH_MAX];
  ssize_t n=strncpy_from_user(path,path_ptr,sizeof path);
  if(n<0)return -LINUX_EFAULT;
  if((size_t)n>=sizeof path)return -LINUX_ENAMETOOLONG;
  if(mode&~7)return -LINUX_EINVAL;
  if(!*path)return -LINUX_ENOENT;
  int gate=wsl023d3_dirfd(&dirfd,path);if(gate<0)return gate;
  return do_faccessat(dirfd,path,mode);
}

DEFINE_SYSCALL(access, gstr_t, path_ptr, int, mode)
{
  return sys_faccessat(LINUX_AT_FDCWD, path_ptr, mode);
}

DEFINE_SYSCALL(renameat, int, oldfd, gstr_t, oldpath_ptr, int, newfd, gstr_t, newpath_ptr)
{
  char oldname[LINUX_PATH_MAX], newname[LINUX_PATH_MAX];

  ssize_t n=strncpy_from_user(oldname,oldpath_ptr,sizeof oldname);
  if(n<0)return -LINUX_EFAULT;if((size_t)n>=sizeof oldname)return -LINUX_ENAMETOOLONG;
  n=strncpy_from_user(newname,newpath_ptr,sizeof newname);
  if(n<0)return -LINUX_EFAULT;if((size_t)n>=sizeof newname)return -LINUX_ENAMETOOLONG;
  if(!*oldname||!*newname)return -LINUX_ENOENT;
  int gate=wsl023d3_dirfd(&oldfd,oldname);if(gate<0)return gate;
  gate=wsl023d3_dirfd(&newfd,newname);if(gate<0)return gate;

  int busy=fguard(oldname);if(!busy)busy=fguard(newname);if(busy)return busy;
  struct path oldpath, newpath;
  int r;
  if ((r = vfs_grab_dir(oldfd, oldname, LOOKUP_NOFOLLOW, &oldpath)) < 0) {
    goto out1;
  }
  if ((r = vfs_grab_dir(newfd, newname, LOOKUP_NOFOLLOW, &newpath)) < 0) {
    goto out2;
  }
  if (oldpath.fs != newpath.fs) {
    vfs_ungrab_dir(&newpath);r = -LINUX_EXDEV;
    goto out2;
  }
  if(oldpath.bind_ro||newpath.bind_ro){vfs_ungrab_dir(&newpath);r=-LINUX_EROFS;goto out2;}
  r = newpath.fs->ops->renameat(newpath.fs, oldpath.dir, oldpath.subpath, newpath.dir, newpath.subpath);
  vfs_ungrab_dir(&newpath);
 out2:
  vfs_ungrab_dir(&oldpath);
 out1:
  return r;
}

DEFINE_SYSCALL(rename, gstr_t, oldpath_ptr, gstr_t, newpath_ptr)
{
  return sys_renameat(LINUX_AT_FDCWD, oldpath_ptr, LINUX_AT_FDCWD, newpath_ptr);
}

DEFINE_SYSCALL(unlinkat, int, dirfd, gstr_t, path_ptr, int, flags)
{
  char name[LINUX_PATH_MAX];
  if(flags&~LINUX_AT_REMOVEDIR)return -LINUX_EINVAL;
  int rc=wsl023d3_path_arg(path_ptr,name,sizeof name);if(rc<0)return rc;
  rc=wsl023d3_dirfd(&dirfd,name);if(rc<0)return rc;
  int busy=fguard(name);if(busy)return busy;
  struct path path;
  int r;
  if ((r = vfs_grab_dir(dirfd, name, LOOKUP_NOFOLLOW, &path)) < 0) {
    return r;
  }
  if(path.bind_ro){vfs_ungrab_dir(&path);return -LINUX_EROFS;}
  r = path.fs->ops->unlinkat(path.fs, path.dir, path.subpath, flags);
  vfs_ungrab_dir(&path);
  return r;
}

DEFINE_SYSCALL(unlink, gstr_t, path)
{
  return sys_unlinkat(LINUX_AT_FDCWD, path, 0);
}

DEFINE_SYSCALL(rmdir, gstr_t, path)
{
  return sys_unlinkat(LINUX_AT_FDCWD, path, LINUX_AT_REMOVEDIR);
}

DEFINE_SYSCALL(linkat, int, oldfd, gstr_t, oldpath_ptr, int, newfd, gstr_t, newpath_ptr, int, flags)
{
  char oldname[LINUX_PATH_MAX], newname[LINUX_PATH_MAX];

  if(flags&~LINUX_AT_SYMLINK_FOLLOW)return -LINUX_EINVAL;
  int rc=wsl023d3_path_arg(oldpath_ptr,oldname,sizeof oldname);if(rc<0)return rc;
  rc=wsl023d3_path_arg(newpath_ptr,newname,sizeof newname);if(rc<0)return rc;
  rc=wsl023d3_dirfd(&oldfd,oldname);if(rc<0)return rc;
  rc=wsl023d3_dirfd(&newfd,newname);if(rc<0)return rc;

  int lkflag = flags & LINUX_AT_SYMLINK_FOLLOW ? 0 : LOOKUP_NOFOLLOW;

  struct path oldpath, newpath;
  int r;
  if ((r = vfs_grab_dir(oldfd, oldname, lkflag, &oldpath)) < 0) {
    goto out1;
  }
  if ((r = vfs_grab_dir(newfd, newname, LOOKUP_NOFOLLOW, &newpath)) < 0) {
    goto out2;
  }
  if (oldpath.fs != newpath.fs) {
    vfs_ungrab_dir(&newpath);r = -LINUX_EXDEV;
    goto out2;
  }
  if(oldpath.bind_ro||newpath.bind_ro){vfs_ungrab_dir(&newpath);r=-LINUX_EROFS;goto out2;}
  r = newpath.fs->ops->linkat(newpath.fs, oldpath.dir, oldpath.subpath, newpath.dir, newpath.subpath, flags);
  vfs_ungrab_dir(&newpath);
 out2:
  vfs_ungrab_dir(&oldpath);
 out1:
  return r;
}

DEFINE_SYSCALL(link, gstr_t, oldpath, gstr_t, newpath)
{
  return sys_linkat(LINUX_AT_FDCWD, oldpath, LINUX_AT_FDCWD, newpath, 0);
}

DEFINE_SYSCALL(readlinkat, int, dirfd, gstr_t, path_ptr, gaddr_t, buf_ptr, int, bufsize)
{
  char name[LINUX_PATH_MAX];
  if(bufsize<=0)return -LINUX_EINVAL;
  ssize_t len=strncpy_from_user(name,path_ptr,sizeof name);
  if(len<0)return -LINUX_EFAULT;
  if((size_t)len>=sizeof name)return -LINUX_ENAMETOOLONG;
  if(!*name){
    if(dirfd==LINUX_AT_FDCWD)return -LINUX_ENOENT;
    int rc=-LINUX_ENOENT;char physical[PATH_MAX],target[LINUX_PATH_MAX];struct stat held,before,after;
    pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
    struct fdtable *tab=&proc.fileinfo.fdtable;
    struct file *f=dirfd>=0&&dirfd<tab->size?do_get_file(tab,dirfd):NULL;
    if(!f)rc=-LINUX_EBADF;
    else if(f->ops->fstat==darwinfs_fstat&&wsl023g2a_pathfd(f->fd)&&
            !fstat(f->fd,&held)&&S_ISLNK(held.st_mode)&&wsl_owner_scope(f->fd)){
        if(fcntl(f->fd,F_GETPATH,physical)<0)rc=-darwin_to_linux_errno(errno);
        else if(lstat(physical,&before)<0)rc=-darwin_to_linux_errno(errno);
        else if(!wsl023g2a_same(&held,&before))rc=-LINUX_EAGAIN;
        else {
            ssize_t n=readlink(physical,target,sizeof target);
            if(n<0)rc=-darwin_to_linux_errno(errno);
            else if(lstat(physical,&after)<0||!wsl023g2a_same(&held,&after))rc=-LINUX_EAGAIN;
            else {if(n>bufsize)n=bufsize;rc=dw_copy_to_user(buf_ptr,target,n)?-LINUX_EFAULT:(int)n;}
        }
    }
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
  }
  int gate=wsl023d3_dirfd(&dirfd,name);if(gate<0)return gate;
  char target[PATH_MAX];int hit;
  int count=mac_fd_alias(name,target,NULL,0,&hit);
  if(hit){
    if(count<0)return count;
    if(count>bufsize)count=bufsize;
    return dw_copy_to_user(buf_ptr,target,count)?-LINUX_EFAULT:count;
  }


  /*
   * Terminal-specific /proc/self/fd/N.
   * Other descriptors retain existing behavior.
   */

  const char prefix[] = "/proc/self/fd/";

  if (strncmp(name, prefix,
              sizeof prefix - 1) == 0) {

    const char *digits =
        name + sizeof prefix - 1;

    unsigned int guestfd = 0;

    bool valid = (*digits != '\0');

    if (*digits == '0' && digits[1])
      valid = false;

    while (valid && *digits) {

      if (*digits < '0' || *digits > '9') {
        valid = false;
        break;
      }

      if (guestfd > 214748364u ||
          (guestfd == 214748364u &&
           *digits > '7')) {
        valid = false;
        break;
      }

      guestfd = guestfd * 10 +
                (*digits++ - '0');
    }

    if (valid) {

      if (bufsize <= 0)
        return -LINUX_EINVAL;

      char result[128] = {0};

      bool found = false;
      bool opened = false;

      pthread_rwlock_rdlock(
          &proc.fileinfo.fdtable_lock);

      if (guestfd < proc.fileinfo.fdtable.size &&
          (proc.fileinfo.fdtable.open_fds[guestfd / 64]
           & (1ULL << (guestfd % 64)))) {

        opened = true;

        int fd = (int)guestfd;

        char physical[128] = {0};

        struct stat native;
        struct stat expected;

        if (fstat(fd, &native) == 0 &&
            S_ISCHR(native.st_mode) &&
            ttyname_r(fd, physical,
                      sizeof physical) == 0) {

          int number = -1;
          int consumed = 0;

          if (sscanf(physical,
                     "/dev/ttys%d%n",
                     &number,
                     &consumed) == 1 &&
              number >= 0 &&
              number <= 999 &&
              physical[consumed] == '\0' &&
              wsl_pts_host_stat(
                  number, &expected) == 0 &&
              wsl_pts_same_device(
                  &native, &expected)) {

            snprintf(result, sizeof result,
                     "/dev/pts/%d", number);

            found = true;
          }
        }
      }

      pthread_rwlock_unlock(
          &proc.fileinfo.fdtable_lock);

      if (!opened)
        return -LINUX_ENOENT;

      if (found) {

        size_t length = strlen(result);

        if (length > (size_t)bufsize)
          length = (size_t)bufsize;

        /*
         * Linux readlink() returns only the bytes
         * copied and does not append a NUL.
         */

        if (copy_to_user(buf_ptr,
                         result,
                         length))
          return -LINUX_EFAULT;

        return (int)length;
      }
    }
  }



  int r;
  struct path path;
  if ((r = vfs_grab_dir(dirfd, name, LOOKUP_NOFOLLOW, &path)) < 0) {
    return r;
  }
  /* Linux readlink returns bytes only, no terminator or trailing writes. */
  char buf[LINUX_PATH_MAX];
  int cap=bufsize>(int)sizeof buf?(int)sizeof buf:bufsize;
  r=path.fs->ops->readlinkat(path.fs,path.dir,path.subpath,buf,cap);
  if(r>cap)r=-LINUX_EIO;
  else if(r>0&&dw_copy_to_user(buf_ptr,buf,(size_t)r))r=-LINUX_EFAULT;
  vfs_ungrab_dir(&path);return r;
}

DEFINE_SYSCALL(readlink, gstr_t, path_ptr, gaddr_t, buf_ptr, int, bufsize)
{
  return sys_readlinkat(LINUX_AT_FDCWD, path_ptr, buf_ptr, bufsize);
}

DEFINE_SYSCALL(mkdirat, int, dirfd, gstr_t, path_ptr, int, mode)
{
  char name[LINUX_PATH_MAX];ssize_t n=strncpy_from_user(name,path_ptr,sizeof name);
  if(n<0)return -LINUX_EFAULT;
  if((size_t)n>=sizeof name)return -LINUX_ENAMETOOLONG;
  if(!*name)return -LINUX_ENOENT;
  int gate=wsl023d3_dirfd(&dirfd,name);if(gate<0)return gate;
  struct path path;
  int r;
  if ((r = vfs_grab_dir(dirfd, name, LOOKUP_NOFOLLOW, &path)) < 0) {
    return r;
  }
  if(path.bind_ro){vfs_ungrab_dir(&path);return -LINUX_EROFS;}
  r = path.fs->ops->mkdirat(path.fs, path.dir, path.subpath, mode);
  vfs_ungrab_dir(&path);
  return r;
}

DEFINE_SYSCALL(mkdir, gstr_t, path_ptr, int, mode)
{
  return sys_mkdirat(LINUX_AT_FDCWD, path_ptr, mode);
}

int
vfs_getcwd(char *buf, size_t size)
{
  char host[PATH_MAX];
  if (!getcwd(host,sizeof host)) return -darwin_to_linux_errno(errno);
  char *guest=host;
  const char *root=getenv("DARWIN_WSL_GUEST_ROOT");
  const char *scope=getenv("DARWIN_WSL_CASEFS");
  if ((!root || !*root) && scope && *scope) root=scope;
  if (root && root[0]=='/') {
    size_t r=strlen(root);
    if (!strncmp(host,root,r) && (host[r]=='/' || host[r]=='\0')) {
      guest=host+r;
      if (!*guest) guest="/";
      else if (scope && *scope && wsl_cs_inside(host)) wsl_cs_decode(guest);
    }
  }
  size_t n=strlen(guest)+1;
  if(n>size)return -LINUX_ERANGE;
  memcpy(buf,guest,n);
  return 0;
}

/* WSL_023C9: chdir needs search, not directory read permission.
 * Check the actual pinned directory, using current filesystem credentials. */
static int wsl023c9_chdir_fd(int fd,bool require_managed)
{
  struct stat st;struct wsl_owner o;int rc;
  if(fstat(fd,&st)<0)return -darwin_to_linux_errno(errno);
  if(!S_ISDIR(st.st_mode))return -LINUX_ENOTDIR;
  if(wsl_owner_enabled()&&wsl_owner_scope(fd)){
    rc=wsl023d1_dir_record(&st,&o);if(rc<0)return rc;
    rc=wsl023b9_dir_permission(&o,1,0);if(rc<0)return rc;
  }else if(require_managed)return -LINUX_EAGAIN;
  else if(wsl_owner_enabled()&&st.st_nlink==0){
    /* Deleted-directory identity is not yet modeled. Fail closed. */
    struct stat root;
    if(fstat(proc.fileinfo.rootfd,&root)<0)return -darwin_to_linux_errno(errno);
    if(root.st_dev==st.st_dev)return -LINUX_EOPNOTSUPP;
  }
  return syswrap(fchdir(fd));
}
int
vfs_fchdir(int fd)
{
  struct fdtable *t=&proc.fileinfo.fdtable;
  pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
  struct file *f=fd>=0&&fd<t->size?do_get_file(t,fd):NULL;
  int rc=f?wsl023c9_chdir_fd(f->fd,false):-LINUX_EBADF;
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  return rc;
}

int
vfs_umask(int mask)
{
  return syswrap(umask(mask));
}

/*
 * The syscall version of getcwd differs from that provided by glibc!
 * Quoting a part of source code of linux:
 *
 * > NOTE! The user-level library version returns a
 * > character pointer. The kernel system call just
 * > returns the length of the buffer filled (which
 * > includes the ending '\0' character), or a negative
 * > error value. So libc would do something like
 */
DEFINE_SYSCALL(getcwd, gaddr_t, buf_ptr, unsigned long, size)
{
  char *buf = malloc(size);
  if (buf == NULL) {
    return -LINUX_ENOMEM;
  }
  memset(buf, 0, size);
  int r;
  if ((r = vfs_getcwd(buf, size)) < 0) {
    goto out;
  }
  if (copy_to_user(buf_ptr, buf, size)) {
    r = -LINUX_EFAULT;
    goto out;
  }
  r = strlen(buf) + 1;
out:
  free(buf);
  return r;
}

DEFINE_SYSCALL(fchdir, int, fd)
{
  return vfs_fchdir(fd);
}

DEFINE_SYSCALL(chdir, gstr_t, path_ptr)
{
  char path[LINUX_PATH_MAX];
  ssize_t n=strncpy_from_user(path,path_ptr,sizeof path);
  if(n<0)return -LINUX_EFAULT;
  if((size_t)n>=sizeof path)return -LINUX_ENAMETOOLONG;
  if(wsl_owner_enabled()){
    struct path p;int rc=vfs_grab_dir(LINUX_AT_FDCWD,path,LOOKUP_DIRECTORY,&p);
    if(rc<0)return rc;
    if(p.fs->ops->openat==darwinfs_openat){
      struct stat before,after;char physical[PATH_MAX];
      if(fstatat(p.dir->fd,p.subpath,&before,AT_SYMLINK_NOFOLLOW)<0){rc=-darwin_to_linux_errno(errno);vfs_ungrab_dir(&p);return rc;}
      if(!S_ISDIR(before.st_mode)){vfs_ungrab_dir(&p);return -LINUX_ENOTDIR;}
      rc=wsl_owner_path(p.dir->fd,p.subpath,&before,physical);
      if(rc!=-LINUX_EPERM){
        if(rc<0){vfs_ungrab_dir(&p);return rc;}
        int fd=openat(p.dir->fd,p.subpath,O_EVTONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if(fd<0)rc=-darwin_to_linux_errno(errno);
        else{
          if(fstat(fd,&after)<0)rc=-darwin_to_linux_errno(errno);
          else if(before.st_dev!=after.st_dev||before.st_ino!=after.st_ino||
                  before.st_birthtimespec.tv_sec!=after.st_birthtimespec.tv_sec||
                  before.st_birthtimespec.tv_nsec!=after.st_birthtimespec.tv_nsec||!S_ISDIR(after.st_mode))rc=-LINUX_EAGAIN;
          else rc=wsl023c9_chdir_fd(fd,true);
          close(fd);
        }
        vfs_ungrab_dir(&p);return rc;
      }
    }
    vfs_ungrab_dir(&p);
  }
  /* Existing host/synthetic provider semantics, not guest DAC. */
  int fd=user_openat(LINUX_AT_FDCWD,path,LINUX_O_DIRECTORY,0);
  if(fd<0)return fd;
  int r=sys_fchdir(fd);user_close(fd);return r;
}

DEFINE_SYSCALL(umask, int, mask)
{
  return vfs_umask(mask);
}


/* TODO: functions below are not yet ported to the new vfs archtecture. */


static int wsl026c_pipe(gaddr_t outptr,int flags)
{
  if(flags & ~(LINUX_O_NONBLOCK|LINUX_O_CLOEXEC|LINUX_O_DIRECT))return -LINUX_EINVAL;
  int pe=pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  if(pe)return -darwin_to_linux_errno(pe);
  int fd[2],rc=-LINUX_EMFILE;bool registered[2]={false,false};
  uint64_t pipe_inode=0;
  if(!wsl026c_fd_room(2))goto out;
  rc=syswrap(pipe(fd));if(rc<0)goto out;
  /* XNU has distinct inode hashes for the two native endpoints.
   * Linux exposes a single pipe inode. Allocate once, before publication;
   * keep it in guest FD metadata, never derive it from a reused FD number. */
  if(wsl028g6b1_enabled())do{arc4random_buf(&pipe_inode,sizeof pipe_inode);pipe_inode&=UINT64_C(0x7fffffffffffffff);}while(!pipe_inode);
  if(!in_userfd(fd[0])||!in_userfd(fd[1])||!wsl026c_fd_allowed(fd[0])||!wsl026c_fd_allowed(fd[1])){rc=-LINUX_EMFILE;goto fail;}
  for(int i=0;i<2;i++){
    if((flags&LINUX_O_CLOEXEC)&&(rc=syswrap(fcntl(fd[i],F_SETFD,FD_CLOEXEC)))<0)goto fail;
    if((flags&LINUX_O_NONBLOCK)&&(rc=syswrap(fcntl(fd[i],F_SETFL,O_NONBLOCK)))<0)goto fail;
    if((flags&LINUX_O_DIRECT)&&(rc=syswrap(fcntl(fd[i],F_NOCACHE,1)))<0)goto fail;
    rc=register_fd(fd[i],!!(flags&LINUX_O_CLOEXEC));if(rc<0)goto fail;
    registered[i]=true;
    do_get_file(&proc.fileinfo.fdtable,fd[i])->wsl028g6_export=pipe_inode;
  }
  if(wsl029f699m_enabled()&&((flags&LINUX_O_NONBLOCK)||wsl029f699n_enabled())&&!(flags&LINUX_O_DIRECT)){
    const char *native=getenv("DARWIN_WSL_BROKER_NATIVE_GUEST_029F63");
    const char *shared=getenv("DARWIN_WSL_BROKER_SHARED_EPOLL_EXPERIMENTAL");
    if(!dw_bg_mode||!dw_bg_dynamic||proc.nr_tasks!=1||!native||strcmp(native,"1")||!shared||strcmp(shared,"1")){rc=-LINUX_EOPNOTSUPP;goto fail;}
    struct dw_broker_request q={.op=DW_B_VPIPE_PAIR};struct dw_broker_reply r={0};
    rc=dw_bg_call_request(&q,NULL,&r,NULL,0);if(rc<0){if(!r.error){fprintf(stderr,"WSL029F699M_PAIR_TRANSPORT_UNKNOWN\n");exit(125);}goto fail;}
    if(!r.first||!r.second||r.first==r.second||r.length){fprintf(stderr,"WSL029F699M_BAD_PAIR\n");exit(125);}
    struct file *a=do_get_file(&proc.fileinfo.fdtable,fd[0]),*z=do_get_file(&proc.fileinfo.fdtable,fd[1]);
    a->wsl029f63_native_id=r.first;z->wsl029f63_native_id=r.second;
    a->wsl029f699b_pipe_role=4;z->wsl029f699b_pipe_role=5;
    if(dw_copy_to_user(outptr,fd,sizeof fd)){rc=-LINUX_EFAULT;goto fail;}
    rc=0;goto out;
  }
  rc=dw_bg_native_track_029f63(fd[0]);if(rc<0)goto fail;
  /* Separate opt-in: the prior read-only profile is unchanged. Register
   * both endpoints before publication; failure unwinds both references. */
  const char *write_native=getenv("DARWIN_WSL_BROKER_NATIVE_GUEST_WRITE_029F641");
  if(write_native&&!strcmp(write_native,"1")&&dw_bg_native_id_locked(fd[0])){
    rc=dw_bg_native_track_029f63(fd[1]);if(rc<0)goto fail;
  }
  if(wsl029f699b_enabled()&&((flags&LINUX_O_NONBLOCK)||wsl029f699e_enabled())&&!(flags&LINUX_O_DIRECT)){
    bool fixed_block=!(flags&LINUX_O_NONBLOCK);
    if(fixed_block){
      int fl=fcntl(fd[1],F_GETFL);
      if(fl<0||fcntl(fd[1],F_SETFL,fl|O_NONBLOCK)<0){rc=-darwin_to_linux_errno(errno);goto fail;}
    }
    uint64_t rd=dw_bg_native_id_locked(fd[0]),wr=dw_bg_native_id_locked(fd[1]);
    if(!rd||!wr||proc.nr_tasks!=1){rc=-LINUX_EOPNOTSUPP;goto fail;}
    struct dw_broker_request q={.op=DW_B_PIPE_LINK,.handle=rd,.target=wr};
    struct dw_broker_reply r={0};
    rc=dw_bg_call_request(&q,NULL,&r,NULL,0);if(rc<0)goto fail;
    do_get_file(&proc.fileinfo.fdtable,fd[0])->wsl029f699b_pipe_role=1;
    do_get_file(&proc.fileinfo.fdtable,fd[1])->wsl029f699b_pipe_role=fixed_block?3:2;
  }
  if(dw_copy_to_user(outptr,fd,sizeof fd)){rc=-LINUX_EFAULT;goto fail;}
  rc=0;goto out;
fail:
  for(int i=0;i<2;i++){
    if(registered[i])dw_close_registered_locked(fd[i]);else dw_epoll_host_close(fd[i]);
  }
out:
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}
DEFINE_SYSCALL(pipe,gaddr_t,fildes_ptr){return wsl026c_pipe(fildes_ptr,0);}
DEFINE_SYSCALL(pipe2,gaddr_t,fildes_ptr,int,flags){return wsl026c_pipe(fildes_ptr,flags);}

DEFINE_SYSCALL(dup, unsigned int, fd)
{
  /* fcntl already serializes allocation and registers the descriptor. */
  int rc=(int)sys_fcntl(fd,LINUX_F_DUPFD,0);
  return rc==-LINUX_EINVAL && dw_modern_enabled() ? -LINUX_EMFILE : rc;
}

DEFINE_SYSCALL(dup2, unsigned int, fd1, unsigned int, fd2)
{
  if(dw_seq_ep_aliasable(fd1)){if(fd1==fd2)return (int)fd1;return dw_seq_ep_replace(fd1,fd2,false);}
  if (dw_seq_guest_is(fd1) && fd1==fd2) return (int)fd1;
  if (dw_seq_guest_is(fd1) && dw_seq_guest_inherit_enabled()) return dw_seq_guest_replace_flags(fd1,fd2,false);
  if (dw_seq_guest_is(fd2) && dw_seq_guest_inherit_enabled() && !dw_guest_fd_registered(fd1)) return -LINUX_EBADF;
  if (dw_seq_guest_is(fd1) || dw_seq_guest_is(fd2) || dw_seq_ep_is(fd1) || dw_seq_ep_is(fd2) || dw_seq_ep_native_watched(fd1) || dw_seq_ep_native_watched(fd2)) return -LINUX_EOPNOTSUPP;

  if (!in_userfd(fd1) || !in_userfd(fd2)) {
    return -LINUX_EBADF;
  }
  pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  if(!dw_abs_guest_fd_locked(fd1)){pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return -LINUX_EBADF;}
  if(fd1==fd2){pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return (int)fd1;}
  if(!wsl026c_fd_allowed(fd2)){pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return -LINUX_EBADF;}
  pid_t target=do_get_file(&proc.fileinfo.fdtable,fd1)->wsl028g2_target;
  pid_t owner=do_get_file(&proc.fileinfo.fdtable,fd1)->wsl028g3_owner;
  struct wsl028g3b_ref *ref=do_get_file(&proc.fileinfo.fdtable,fd1)->wsl028g3b_ref;
  uint64_t ofd=do_get_file(&proc.fileinfo.fdtable,fd1)->wsl028g3c_ofd;
  uint64_t export_tag=do_get_file(&proc.fileinfo.fdtable,fd1)->wsl028g6_export,native_id=dw_bg_native_id_locked(fd1);
  unsigned char pipe_role=do_get_file(&proc.fileinfo.fdtable,fd1)->wsl029f699b_pipe_role;
  int ret = syswrap(dup2(fd1, fd2));
  if (ret >= 0) {
    int err = register_fd(ret, false);
    if(!err){int a=wsl028g2_alias_locked(ret,target,owner,ref,ofd);if(a<0){dw_close_registered_locked(ret);ret=a;}else {struct file *dest=do_get_file(&proc.fileinfo.fdtable,ret);dest->wsl028g6_export=export_tag;dest->wsl029f63_native_id=native_id;dest->wsl029f699b_pipe_role=pipe_role;}}
    if (err < 0) {
      dw_epoll_host_close(ret);
      ret = err;
    }
  }
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  return ret;
}

DEFINE_SYSCALL(dup3, unsigned int, oldfd, unsigned int, newfd, int, flags)
{
  if(dw_seq_ep_aliasable(oldfd)){if(oldfd==newfd||(flags&~LINUX_O_CLOEXEC))return -LINUX_EINVAL;return dw_seq_ep_replace(oldfd,newfd,!!(flags&LINUX_O_CLOEXEC));}
  if (dw_seq_guest_is(oldfd)) {
    if (flags & ~LINUX_O_CLOEXEC || oldfd==newfd) return -LINUX_EINVAL;
    if (flags==LINUX_O_CLOEXEC) return dw_seq_guest_replace_cloexec(oldfd,newfd);
    if (dw_seq_guest_inherit_enabled()) return dw_seq_guest_replace_flags(oldfd,newfd,false);
    return -LINUX_EOPNOTSUPP;
  }
  if (dw_seq_guest_is(newfd) && !dw_guest_fd_registered(oldfd)) return -LINUX_EBADF;
  if (dw_seq_guest_is(oldfd) || dw_seq_guest_is(newfd) || dw_seq_ep_is(oldfd) || dw_seq_ep_is(newfd) || dw_seq_ep_native_watched(oldfd) || dw_seq_ep_native_watched(newfd)) return -LINUX_EOPNOTSUPP;


  if (oldfd >= proc.fileinfo.vkern_fdtable.start ||
      newfd >= proc.fileinfo.vkern_fdtable.start)
    return -LINUX_EBADF;


  if (flags & ~LINUX_O_CLOEXEC) {
    return -LINUX_EINVAL;
  }
  if (oldfd == newfd) {
    return -LINUX_EINVAL;
  }

  pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  if(!dw_abs_guest_fd_locked(oldfd)){pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return -LINUX_EBADF;}
  if(!wsl026c_fd_allowed(newfd)){pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return -LINUX_EBADF;}
  pid_t target=do_get_file(&proc.fileinfo.fdtable,oldfd)->wsl028g2_target;
  pid_t owner=do_get_file(&proc.fileinfo.fdtable,oldfd)->wsl028g3_owner;
  struct wsl028g3b_ref *ref=do_get_file(&proc.fileinfo.fdtable,oldfd)->wsl028g3b_ref;
  uint64_t ofd=do_get_file(&proc.fileinfo.fdtable,oldfd)->wsl028g3c_ofd;
  uint64_t export_tag=do_get_file(&proc.fileinfo.fdtable,oldfd)->wsl028g6_export,native_id=dw_bg_native_id_locked(oldfd);
  unsigned char pipe_role=do_get_file(&proc.fileinfo.fdtable,oldfd)->wsl029f699b_pipe_role;
  int ret = syswrap(dup2(oldfd, newfd));
  if (ret < 0) {
    goto out;
  }
  if (flags & LINUX_O_CLOEXEC) {
    int fcntl_err = syswrap(fcntl(newfd, F_SETFD, FD_CLOEXEC));
    if (fcntl_err < 0) {
      if(do_get_file(&proc.fileinfo.fdtable,ret))dw_close_registered_locked(ret);
      else {dw_epoll_host_close(ret);e5_forget(ret);}
      ret = fcntl_err;
      goto out;
    }
  }
  int err = register_fd(ret, flags & LINUX_O_CLOEXEC);
  if(!err){int a=wsl028g2_alias_locked(ret,target,owner,ref,ofd);if(a<0){dw_close_registered_locked(ret);ret=a;}else {struct file *dest=do_get_file(&proc.fileinfo.fdtable,ret);dest->wsl028g6_export=export_tag;dest->wsl029f63_native_id=native_id;dest->wsl029f699b_pipe_role=pipe_role;}}
  if (err < 0) {
    dw_epoll_host_close(ret);
    ret = err;
  }

out:
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  return ret;
}

static int wsl023d7_positioned(int fd,gaddr_t addr,size_t count,off_t pos,bool writing);
DEFINE_SYSCALL(pread64, unsigned int, fd, gstr_t, buf_ptr, size_t, count, off_t, pos)
{return wsl023d7_positioned((int)fd,buf_ptr,count,pos,false);}
DEFINE_SYSCALL(pwrite64, unsigned int, fd, gstr_t, buf_ptr, size_t, count, off_t, pos)
{return wsl023d7_positioned((int)fd,buf_ptr,count,pos,true);}

/* NOAH_SEQUOIA_PATCH_07B */

static int dw7_path_attr(gaddr_t,gaddr_t,gaddr_t,size_t,int,int,bool);
DEFINE_SYSCALL(getxattr,gstr_t,p,gstr_t,k,gaddr_t,v,size_t,n)
{return dw7_path_attr(p,k,v,n,0,0,false);}
DEFINE_SYSCALL(lgetxattr,gstr_t,p,gstr_t,k,gaddr_t,v,size_t,n)
{return dw7_path_attr(p,k,v,n,0,0,true);}

static int dw5_xattr(int,gaddr_t,gaddr_t,size_t,int,int);
static int dw5_flist(int,gaddr_t,size_t);
DEFINE_SYSCALL(fgetxattr, int, fd, gaddr_t, name, gaddr_t, value, size_t, size)
{
  if(dw5_enabled())return dw5_xattr(fd,name,value,size,0,0);
  return -LINUX_ENOSYS;
}

DEFINE_SYSCALL(setxattr, gstr_t, pathname, gstr_t, name, gaddr_t, value, size_t, size, int, flags)
{
  return dw7_path_attr(pathname,name,value,size,flags,1,false);
}

DEFINE_SYSCALL(fsetxattr, int, fd, gaddr_t, name, gaddr_t, value, size_t, size, int, flags)
{
  if(dw5_enabled())return dw5_xattr(fd,name,value,size,flags,1);
  return -LINUX_ENOSYS;
}

/* Linux fadvise is a hint, not a guarantee of cache residency. Use native
 * read-ahead controls only on real regular files, never on a private broker
 * descriptor. No F_NOCACHE substitution: that changes subsequent I/O.
 * Hold the existing descriptor lease across fstat and native fcntl. */
DEFINE_SYSCALL(fadvise64, int, fd, off_t, offset, size_t, len, int, advice)
{
  int pe=pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
  if(pe)return -darwin_to_linux_errno(pe);
  int rc=-LINUX_EBADF,fl;struct stat st;
  if(!in_userfd(fd)||!dw_abs_guest_fd_locked(fd))goto done;
  /* Virtual sockets/epoll have no regular-file cache to advise. */
  if(dw_seq_guest_is_locked(fd)||dw_seq_ep_is(fd)){
    rc=(len>INT64_MAX||advice<0||advice>5)?-LINUX_EINVAL:0;goto done;
  }
  fl=fcntl(fd,F_GETFL);if(fl<0){rc=-darwin_to_linux_errno(errno);goto done;}
  if(fl&O_EVTONLY)goto done;
  if(fstat(fd,&st)<0){rc=-darwin_to_linux_errno(errno);goto done;}
  if(S_ISFIFO(st.st_mode)){rc=-LINUX_ESPIPE;goto done;}
  if(len>INT64_MAX||advice<0||advice>5){rc=-LINUX_EINVAL;goto done;}
  /* No meaningful native read-ahead for devices, sockets, directories.
   * Linux also accepts and ignores hints on no-op backing devices. */
  rc=0;
  if(!S_ISREG(st.st_mode))goto done;
  if((fl&O_ACCMODE)==O_WRONLY)goto done;
  switch(advice){
    case 0: /* NORMAL: Darwin default read-ahead enabled. */
    case 2: /* SEQUENTIAL: enable read-ahead, no Linux 2x window promise. */
      rc=syswrap(fcntl(fd,F_RDAHEAD,1));break;
    case 1: /* RANDOM */
      rc=syswrap(fcntl(fd,F_RDAHEAD,0));break;
    case 3: { /* WILLNEED: bounded asynchronous native prefetch. */
      if(offset<0||offset>=st.st_size)break;
      uint64_t count=(uint64_t)(st.st_size-offset);
      if(len&&len<count)count=len;
      if(count>8*1024*1024)count=8*1024*1024;
      struct radvisory request={.ra_offset=offset,.ra_count=(int)count};
      if(count)rc=syswrap(fcntl(fd,F_RDADVISE,&request));
      break;
    }
    case 4: /* DONTNEED: no safe range eviction primitive in this backend. */
    case 5: /* NOREUSE: no equivalent per-OFD LRU hint. */
      /* Advisory-only degradation, deliberately no eviction claim. */
      break;
  }
 done:pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}

/* Experimental select ABI. The virtual peer cannot change during a wait
 * (single guest task, no descriptor transfer/fork). Native descriptors use
 * host pselect; virtual placeholders NEVER enter host fd_sets. */
static bool dw_bg_readiness(void) {
    const char *s=getenv("DARWIN_WSL_BROKER_READINESS_EXPERIMENTAL");
    return dw_bg_mode && s && !strcmp(s,"1");
}
static struct timespec dw_bg_remaining(struct timespec total,struct timespec begin,struct timespec now) {
    int64_t sec=now.tv_sec-begin.tv_sec,ns=now.tv_nsec-begin.tv_nsec;
    if(ns<0){sec--;ns+=1000000000;}
    if(sec<0)return total;
    if(sec>total.tv_sec || (sec==total.tv_sec && ns>=total.tv_nsec))return (struct timespec){0,0};
    total.tv_sec-=sec;total.tv_nsec-=ns;
    if(total.tv_nsec<0){total.tv_sec--;total.tv_nsec+=1000000000;}
    return total;
}
static int dw_bg_wait_slice(int timeout,struct timespec begin,int *slice) {
    if(timeout<0){*slice=10;return 0;}
    struct timespec now;
    if(clock_gettime(CLOCK_MONOTONIC,&now)<0)return -darwin_to_linux_errno(errno);
    struct timespec left=dw_bg_remaining((struct timespec){timeout/1000,(timeout%1000)*1000000L},begin,now);
    *slice=left.tv_sec||left.tv_nsec>=10000000?10:(int)((left.tv_nsec+999999)/1000000);
    return 0;
}
static bool dw_bg_vector_enabled(void){const char *v=getenv("DARWIN_WSL_BROKER_VECTOR_WAIT_EXPERIMENTAL");return dw_bg_mode&&v&&!strcmp(v,"1");}
static bool dw_bg_vector_add(struct dw_broker_interest *items,size_t *n,int fd,uint32_t mask){
    uint64_t id=dw_bg_slot_id(dw_seq_lookup_locked(fd));if(!id)return false;
    for(size_t j=0;j<*n;j++)if(items[j].id==id){items[j].mask|=mask;return true;}
    if(*n>=DW_B_WAIT_VECTOR_MAX)return false;
    items[(*n)++]=(struct dw_broker_interest){id,mask,0};return true;
}
static int dw_bg_vector_wait(struct dw_broker_interest *items,size_t n,int ms){
    struct dw_broker_reply r;int rc=dw_bg_rpc(DW_B_WAIT_VECTOR,0,0,0,ms,items,NULL,n*sizeof *items,&r);
    return rc==-LINUX_EAGAIN?0:rc<0?rc:r.result;
}
static int dw_bg_deadline_ms(struct timespec rem){
    if(rem.tv_sec>=DW_BROKER_MAX_WAIT_MS/1000)return DW_BROKER_MAX_WAIT_MS;
    return (int)(rem.tv_sec*1000+(rem.tv_nsec+999999)/1000000);
}
#define DW_SELECT_MAX 1024
static bool dw_seq_select_enabled(void) {
    const char *s=getenv("DARWIN_WSL_SEQSELECT_EXPERIMENTAL");
    return dw_bg_readiness() || (s && !strcmp(s,"1") && dw_seq_guest_active());
}
/* 029f66: observe typed PIDFD lifetime using the same snapshot as poll.
 * Do not pass its private lifetime pipe to host select. */
extern int wsl028g3_state(int,pid_t,struct wsl028g3b_ref *);
struct dw_select_time { int64_t sec, sub; };
static int dw_seq_select_common(int nfds,gaddr_t r,gaddr_t w,gaddr_t x,
                                gaddr_t t,bool nano,gaddr_t sig) {
    if (sig || (dw_bg_mode && !dw_bg_readiness())) return -LINUX_EOPNOTSUPP;
    if (nfds<0 || nfds>DW_SELECT_MAX || nfds>FD_SETSIZE) return -LINUX_EINVAL;
    if (proc.nr_tasks!=1) return -LINUX_EOPNOTSUPP;
    const char *opt=getenv("DARWIN_WSL_BROKER_MIXED_SELECT_029F66");
    bool mixed=opt&&!strcmp(opt,"1")&&dw_bg_readiness()&&dw_bg_pidfd_029f1_enabled();
    gaddr_t ptr[3]={r,w,x};
    uint64_t in[3][DW_SELECT_MAX/64]={{0}}, out[3][DW_SELECT_MAX/64]={{0}};
    size_t bytes=((size_t)nfds+63)/64*8;
    fd_set h[3];
    struct dw_select_time gt;
    struct timespec timeout,zero={0,0},start,end;
    if (t) {
        if (dw_copy_from_user(&gt,t,sizeof gt) || dw_check_user_write(t,sizeof gt)) return -LINUX_EFAULT;
        if (gt.sec<0 || gt.sub<0 || gt.sub>=(nano?1000000000:1000000)) return -LINUX_EINVAL;
        timeout.tv_sec=gt.sec;timeout.tv_nsec=nano?gt.sub:gt.sub*1000;
    }
    for (int j=0;j<3;j++) {
        FD_ZERO(&h[j]);
        if (ptr[j] && bytes && (dw_copy_from_user(in[j],ptr[j],bytes) || dw_check_user_write(ptr[j],bytes))) return -LINUX_EFAULT;
    }
    int highest,ready,ret;bool remote;
    if(t && clock_gettime(CLOCK_MONOTONIC,&start)<0)return -darwin_to_linux_errno(errno);
    for (;;) {
    highest=-1;ready=0;remote=false;
    struct dw_broker_interest vec[DW_B_WAIT_VECTOR_MAX];size_t vn=0;bool vector=dw_bg_vector_enabled();
    memset(out,0,sizeof out);for(int j=0;j<3;j++)FD_ZERO(&h[j]);
    for (int fd=0;fd<nfds;fd++) {
        uint64_t bit=UINT64_C(1)<<(fd%64);int i=fd/64;
        bool rr=(in[0][i]&bit)!=0,ww=(in[1][i]&bit)!=0,xx=(in[2][i]&bit)!=0;
        if (!rr&&!ww&&!xx) continue;
        if(wsl029f699m_fd(fd)){
            short re=0;int rc=wsl029f699p_ready(fd,(rr?0x41:0)|(ww?0x104:0)|(xx?2:0),&re);
            if(rc<0)return rc;
            remote=true;vector=false;
            if(rr&&(re&0x59)){out[0][i]|=bit;ready++;}
            if(ww&&(re&0x10c)){out[1][i]|=bit;ready++;}
            if(xx&&(re&2)){out[2][i]|=bit;ready++;}
            continue;
        }
        if (!dw_guest_fd_registered(fd)) return -LINUX_EBADF;
        struct file *typed=get_file(fd);
        if(typed&&typed->wsl028g2_target){
            if(!mixed)return -LINUX_EOPNOTSUPP;
            /* Linux PIDFD readiness is read-only, including after reap.
             * Disable broker-only vector wait: it cannot observe PIDFDs. */
            remote=true;vector=false;
            int state=wsl028g3_state(fd,typed->wsl028g2_target,typed->wsl028g3b_ref);
            if(state<0)return state;
            if(rr&&(state==1||state==2)){out[0][i]|=bit;ready++;}
            continue;
        }
        if (dw_seq_ep_is(fd)) return -LINUX_EOPNOTSUPP;
        if (dw_seq_guest_is(fd)) {
            remote=true;short re=0;
            if(vector&&!dw_bg_vector_add(vec,&vn,fd,(rr?0x59:0)|(ww?0x10c:0)|(xx?2:0)))vector=false;
            int ret=dw_seq_guest_poll(fd,(rr?0x41:0)|(ww?0x104:0)|(xx?2:0),&re);
            if (ret<0) return ret;
            /* Linux select: IN/OUT include ERR; HUP alone is readable,
               not exceptional. Virtual send after peer close returns EPIPE. */
            if (rr && (re&0x59)) {out[0][i]|=bit;ready++;}
            if (ww && (re&0x10c)) {out[1][i]|=bit;ready++;}
            if (xx && (re&2)) {out[2][i]|=bit;ready++;}
        } else {
            if (rr) FD_SET(fd,&h[0]);
            if (ww) FD_SET(fd,&h[1]);
            if (xx) FD_SET(fd,&h[2]);
            highest=fd;
        }
    }
    struct timespec slice={0,10000000},left;
    if(vector&&vn&&highest<0&&!ready){
        int ms=-1;if(t){if(clock_gettime(CLOCK_MONOTONIC,&end)<0)return -darwin_to_linux_errno(errno);
            left=dw_bg_remaining(timeout,start,end);ms=dw_bg_deadline_ms(left);if(!ms)break;}
        ret=dw_bg_vector_wait(vec,vn,ms);if(ret<0)return ret;
        if(t&&!ret){if(clock_gettime(CLOCK_MONOTONIC,&end)<0)return -darwin_to_linux_errno(errno);left=dw_bg_remaining(timeout,start,end);if(!left.tv_sec&&!left.tv_nsec)break;}
        continue;
    }
    const struct timespec *wait=ready?&zero:t?&timeout:NULL;
    if(dw_bg_readiness() && remote && !ready){
        if(t){if(clock_gettime(CLOCK_MONOTONIC,&end)<0)return -darwin_to_linux_errno(errno);
            left=dw_bg_remaining(timeout,start,end);
            if(!left.tv_sec && left.tv_nsec<slice.tv_nsec)slice=left;
        }
        wait=&slice;
    }
    ret=syswrap(pselect(highest+1,&h[0],&h[1],&h[2],wait,NULL));
    if(ret<0)return ret;
    for(int fd=0;fd<=highest;fd++)for(int j=0;j<3;j++)
        if(FD_ISSET(fd,&h[j])){out[j][fd/64]|=UINT64_C(1)<<(fd%64);ready++;}
    if(ready || !dw_bg_readiness() || !remote)break;
    if(t){if(clock_gettime(CLOCK_MONOTONIC,&end)<0)return -darwin_to_linux_errno(errno);
        left=dw_bg_remaining(timeout,start,end);if(!left.tv_sec&&!left.tv_nsec)break;}
    }
    if (t) {
        if (clock_gettime(CLOCK_MONOTONIC,&end)<0) return -darwin_to_linux_errno(errno);
        int64_t sec=end.tv_sec-start.tv_sec,ns=end.tv_nsec-start.tv_nsec;
        if (ns<0) {sec--;ns+=1000000000;}
        if (sec>timeout.tv_sec || (sec==timeout.tv_sec && ns>=timeout.tv_nsec)) gt=(struct dw_select_time){0,0};
        else {
            gt.sec=timeout.tv_sec-sec;ns=timeout.tv_nsec-ns;
            if (ns<0) {gt.sec--;ns+=1000000000;}
            gt.sub=nano?ns:ns/1000;
        }
    }
    for (int j=0;j<3;j++) if (ptr[j]&&bytes&&dw_copy_to_user(ptr[j],out[j],bytes)) return -LINUX_EFAULT;
    if (t && dw_copy_to_user(t,&gt,sizeof gt)) return -LINUX_EFAULT;
    return ready;
}

DEFINE_SYSCALL(select, int, nfds, gaddr_t, readfds_ptr, gaddr_t, writefds_ptr, gaddr_t, errorfds_ptr, gaddr_t, timeout_ptr)
{
  if (dw_seq_select_enabled()) return dw_seq_select_common(nfds,readfds_ptr,writefds_ptr,errorfds_ptr,timeout_ptr,false,0);

  // TODO: Check if fd is in userspace
  // Darwin's fd_set and timeval is compatible with those of Linux

  struct timeval timeout;
  fd_set readfds, writefds, errorfds;
  struct timeval *to;
  fd_set *rfds, *wfds, *efds;

  if (nfds - 1 >= proc.fileinfo.vkern_fdtable.start) {
    return -LINUX_EBADF;
  }

  if (timeout_ptr == 0) {
    to = NULL;
  } else {
    if (copy_from_user(&timeout, timeout_ptr, sizeof timeout))
      return -LINUX_EFAULT;
    to = &timeout;
  }
  if (readfds_ptr == 0) {
    rfds = NULL;
  } else {
    if (copy_from_user(&readfds, readfds_ptr, sizeof readfds))
      return -LINUX_EFAULT;
    rfds = &readfds;
  }
  if (writefds_ptr == 0) {
    wfds = NULL;
  } else {
    if (copy_from_user(&writefds, writefds_ptr, sizeof writefds))
      return -LINUX_EFAULT;
    wfds = &writefds;
  }
  if (errorfds_ptr == 0) {
    efds = NULL;
  } else {
    if (copy_from_user(&errorfds, errorfds_ptr, sizeof errorfds))
      return -LINUX_EFAULT;
    efds = &errorfds;
  }

  for(int i=0;i<nfds&&i<FD_SETSIZE;i++){
    if(!((rfds&&FD_ISSET(i,rfds))||(wfds&&FD_ISSET(i,wfds))||(efds&&FD_ISSET(i,efds))))continue;
    struct file *typed=get_file(i);
    if(typed&&typed->wsl028g2_target)return -LINUX_EOPNOTSUPP;
  }
  if (dw_seq_guest_active()) {
    for (int i=0;i<nfds && i<FD_SETSIZE;i++)
      if (((rfds && FD_ISSET(i,rfds)) || (wfds && FD_ISSET(i,wfds)) || (efds && FD_ISSET(i,efds))) && (dw_seq_guest_is(i) || dw_seq_ep_is(i))) return -LINUX_EOPNOTSUPP;
  }
  int r;
  if(dw10_enabled()){
    if(to&&(to->tv_sec<0||to->tv_usec<0||to->tv_usec>=1000000))return -LINUX_EINVAL;
    struct timespec ts={to?to->tv_sec:0,to?to->tv_usec*1000L:0};
    r=syswrap(dw10_select(nfds,rfds,wfds,efds,to?&ts:NULL));
  }else r=syswrap(select(nfds,rfds,wfds,efds,to));
  if (r < 0)
    return r;

  if (readfds_ptr != 0 && copy_to_user(readfds_ptr, &readfds, sizeof readfds))
    return -LINUX_EFAULT;
  if (writefds_ptr != 0 && copy_to_user(writefds_ptr, &writefds, sizeof writefds))
    return -LINUX_EFAULT;
  if (errorfds_ptr != 0 && copy_to_user(errorfds_ptr, &errorfds, sizeof errorfds))
    return -LINUX_EFAULT;
  return r;
}

DEFINE_SYSCALL(pselect6, int, nfds, gaddr_t, readfds_ptr, gaddr_t, writefds_ptr, gaddr_t, errorfds_ptr, gaddr_t, timeout_ptr, gaddr_t, sigmask_ptr)
{
  if (dw_seq_select_enabled()) return dw_seq_select_common(nfds,readfds_ptr,writefds_ptr,errorfds_ptr,timeout_ptr,true,sigmask_ptr);

  // TODO: Check if fd is in userspace
  // Darwin's fd_set and timeval is compatible with those of Linux

  struct timespec timeout;
  fd_set readfds, writefds, errorfds;
  struct timespec *to;
  fd_set *rfds, *wfds, *efds;

  if (nfds - 1 >= proc.fileinfo.vkern_fdtable.start) {
    return -LINUX_EBADF;
  }

  if (timeout_ptr == 0) {
    to = NULL;
  } else {
    if (copy_from_user(&timeout, timeout_ptr, sizeof timeout))
      return -LINUX_EFAULT;
    to = &timeout;
  }
  if (readfds_ptr == 0) {
    rfds = NULL;
  } else {
    if (copy_from_user(&readfds, readfds_ptr, sizeof readfds))
      return -LINUX_EFAULT;
    rfds = &readfds;
  }
  if (writefds_ptr == 0) {
    wfds = NULL;
  } else {
    if (copy_from_user(&writefds, writefds_ptr, sizeof writefds))
      return -LINUX_EFAULT;
    wfds = &writefds;
  }
  if (errorfds_ptr == 0) {
    efds = NULL;
  } else {
    if (copy_from_user(&errorfds, errorfds_ptr, sizeof errorfds))
      return -LINUX_EFAULT;
    efds = &errorfds;
  }

  // FIXME: Ignore sigmask now. Support it after implementing signal handling
  for(int i=0;i<nfds&&i<FD_SETSIZE;i++){
    if(!((rfds&&FD_ISSET(i,rfds))||(wfds&&FD_ISSET(i,wfds))||(efds&&FD_ISSET(i,efds))))continue;
    struct file *typed=get_file(i);
    if(typed&&typed->wsl028g2_target)return -LINUX_EOPNOTSUPP;
  }
  if (dw_seq_guest_active()) {
    for (int i=0;i<nfds && i<FD_SETSIZE;i++)
      if (((rfds && FD_ISSET(i,rfds)) || (wfds && FD_ISSET(i,wfds)) || (efds && FD_ISSET(i,efds))) && (dw_seq_guest_is(i) || dw_seq_ep_is(i))) return -LINUX_EOPNOTSUPP;
  }
  int r = syswrap(dw10_select(nfds,rfds,wfds,efds,to));
  if (r < 0)
    return r;

  if (readfds_ptr != 0 && copy_to_user(readfds_ptr, &readfds, sizeof readfds))
    return -LINUX_EFAULT;
  if (writefds_ptr != 0 && copy_to_user(writefds_ptr, &writefds, sizeof writefds))
    return -LINUX_EFAULT;
  if (errorfds_ptr != 0 && copy_to_user(errorfds_ptr, &errorfds, sizeof errorfds))
    return -LINUX_EFAULT;
  return r;
}


/* DARWIN_WSL_POLL_018B */

/*
 * Explicit Linux x86-64 pollfd ABI.
 */

struct dw_pollfd {

    int32_t fd;
    int16_t events;
    int16_t revents;
};

_Static_assert(
    sizeof(struct dw_pollfd) == 8,
    "Unexpected Linux pollfd layout"
);

struct dw_poll_flag {

    unsigned short linux_flag;
    unsigned short darwin_flag;
};

static const struct dw_poll_flag dw_poll_flags[] = {

    {0x0001, POLLIN},
    {0x0002, POLLPRI},
    {0x0004, POLLOUT},
    {0x0008, POLLERR},
    {0x0010, POLLHUP},
    {0x0020, POLLNVAL},
    {0x0040, POLLRDNORM},
    {0x0080, POLLRDBAND},
    {0x0100, POLLWRNORM},
    {0x0200, POLLWRBAND}
};

static short
dw_poll_to_darwin(unsigned short events)
{
    short result = 0;

    events &= ~(0x0008 | 0x0010 | 0x0020);

    for (size_t i = 0;
         i < sizeof dw_poll_flags /
             sizeof dw_poll_flags[0];
         i++) {

        if (events & dw_poll_flags[i].linux_flag)

            result |=
                dw_poll_flags[i].darwin_flag;
    }

    return result;
}

static short
dw_poll_to_linux(
    unsigned short events,
    unsigned short requested)
{
    unsigned short result = 0;

    for (size_t i = 0;
         i < sizeof dw_poll_flags /
             sizeof dw_poll_flags[0];
         i++) {

        if (events & dw_poll_flags[i].darwin_flag)

            result |=
                dw_poll_flags[i].linux_flag;
    }

    return result &
        (requested | 0x0008 | 0x0010 | 0x0020);
}

/*
 * Check the actual guest descriptor bitmap.
 * Never expose internal Noah descriptors.
 */

bool
dw_guest_fd_registered(int fd)
{
    if (!in_userfd(fd))
        return false;

    bool valid = false;

    pthread_rwlock_rdlock(
        &proc.fileinfo.fdtable_lock);

    struct fdtable *table =
        &proc.fileinfo.fdtable;

    if (fd >= table->start &&
        fd - table->start < table->size) {

        unsigned int index =
            fd - table->start;

        valid =
            (table->open_fds[index / 64] &
             (UINT64_C(1) << (index % 64))) != 0;
    }

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    return valid;
}

/*
 * Shared native poll backend.
 *
 * The memory lock is not held during
 * the potentially blocking host syscall.
 */



/* DARWIN_WSL_POLL_018B1 */

struct dw_poll_member {

    int fd;

    size_t index;

    size_t slot;
};

static int
dw_poll_member_compare(
    const void *left,
    const void *right)
{
    const struct dw_poll_member *a = left;
    const struct dw_poll_member *b = right;

    return (a->fd > b->fd) -
           (a->fd < b->fd);
}

/* Called only for registered ordinary guest FDs, never private/pidfd FDs. */
static bool wsl028g3a1_dev_ready(int fd,unsigned short events,int16_t *revents)
{
    if(!wsl023f2_enabled())return false;
    struct stat st,dev;
    if(fstat(fd,&st)<0||!S_ISCHR(st.st_mode))return false;
    static const char *const paths[]={"/dev/null","/dev/zero"};
    for(size_t i=0;i<sizeof paths/sizeof paths[0];i++){
        if(lstat(paths[i],&dev)==0&&S_ISCHR(dev.st_mode)&&
           st.st_dev==dev.st_dev&&st.st_rdev==dev.st_rdev){
            *revents=events&0x145; /* IN | OUT | RDNORM | WRNORM */
            return true;
        }
    }
    return false;
}
extern int wsl028g3_state(int,pid_t,struct wsl028g3b_ref *);
/* 029f651: collapse repeated native descriptors before entering Darwin.
 * Reuse the caller's scratch member array. First save ALL event masks,
 * then compact host[] in-place. Save ALL results before restoring the
 * original occurrence indexes. The caller filters each original mask. */
static int wsl029f651_grouped_poll(struct pollfd *host,
    struct dw_poll_member *members,size_t count,int timeout)
{
    size_t used=0,unique=0;
    for(size_t i=0;i<count;i++)if(host[i].fd>=0){
        members[used++]=(struct dw_poll_member){.fd=host[i].fd,
            .index=i,.slot=(unsigned short)host[i].events};
    }
    qsort(members,used,sizeof *members,dw_poll_member_compare);
    for(size_t i=0;i<used;i++){
        short events=(short)members[i].slot;
        if(!i||members[i].fd!=members[i-1].fd){
            host[unique++]=(struct pollfd){.fd=members[i].fd};
        }
        members[i].slot=unique-1;
        host[unique-1].events|=events;
    }
    int rc=dw10_poll(dw_event_host_poll,host,(nfds_t)unique,timeout);
    if(rc<0)return rc;
    for(size_t i=0;i<used;i++)
        members[i].slot=(unsigned short)host[members[i].slot].revents;
    for(size_t i=0;i<count;i++)host[i]=(struct pollfd){.fd=-1};
    for(size_t i=0;i<used;i++){
        host[members[i].index].fd=members[i].fd;
        host[members[i].index].revents=(short)members[i].slot;
    }
    return rc;
}
static int wsl028g3_poll(struct dw_pollfd *guest,struct pollfd *host,struct dw_poll_member *members,size_t count,int timeout)
{
    if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    /* 029f65: one non-consuming snapshot per domain; never poll a
     * broker placeholder as a native socket. Existing PIDFD-only path
     * and profiles with the gate off keep their previous behavior. */
    const char *opt=getenv("DARWIN_WSL_BROKER_MIXED_POLL_029F65");
    bool mixed=opt&&!strcmp(opt,"1")&&dw_bg_pidfd_029f1_enabled();
    struct timespec begin;
    if(clock_gettime(CLOCK_MONOTONIC,&begin)<0)return -darwin_to_linux_errno(errno);
    for(;;){
        int ready=0,slice=timeout;
        bool bounded=false;
        for(size_t i=0;i<count;i++){
            int fd=guest[i].fd;
            host[i]=(struct pollfd){.fd=-1};guest[i].revents=0;
            if(fd<0)continue;
            if(wsl029f699m_fd(fd)){
                int rc=wsl029f699p_ready(fd,guest[i].events,&guest[i].revents);
                if(rc<0)return rc;
                if(guest[i].revents)ready++;
                bounded=true;continue;
            }
            if(dw_seq_ep_is(fd))return -LINUX_EOPNOTSUPP;
            if(dw_seq_guest_is(fd)){
                if(!mixed)return -LINUX_EOPNOTSUPP;
                int rc=dw_seq_guest_poll(fd,guest[i].events,&guest[i].revents);
                if(rc<0)return rc;
                if(guest[i].revents)ready++;
                bounded=true;continue;
            }
            if(!dw_guest_fd_registered(fd)){guest[i].revents=0x20;ready++;continue;}
            struct file *f=get_file(fd);
            if(f&&f->wsl028g2_target){
                int state=wsl028g3_state(fd,f->wsl028g2_target,f->wsl028g3b_ref);
                if(state<0)return state;
                unsigned short readmask=guest[i].events&0x41;
                if(state==1||state==2)guest[i].revents=readmask|(state==2?0x10:0);
                if(guest[i].revents){ready++;continue;}
                if(state==0&&readmask)host[i]=(struct pollfd){.fd=fd,.events=POLLIN};
                else bounded=true;
            }else if(wsl028g3a1_dev_ready(fd,guest[i].events,&guest[i].revents)){
                if(guest[i].revents)ready++;
            }else host[i]=(struct pollfd){.fd=fd,.events=dw_poll_to_darwin(guest[i].events)};
        }
        if(timeout>=0){
            struct timespec now;
            if(clock_gettime(CLOCK_MONOTONIC,&now)<0)return -darwin_to_linux_errno(errno);
            struct timespec left=dw_bg_remaining((struct timespec){timeout/1000,(timeout%1000)*1000000L},begin,now);
            int64_t ms=(int64_t)left.tv_sec*1000+(left.tv_nsec+999999)/1000000;
            slice=ms>INT_MAX?INT_MAX:(int)ms;
        }
        bool expired=slice==0;
        if(ready)slice=0;
        else if(bounded&&(slice<0||slice>10))slice=10;
        int rc=syswrap(mixed?wsl029f651_grouped_poll(host,members,count,slice):
                       dw10_poll(dw_event_host_poll,host,(nfds_t)count,slice));
        if(rc<0)return rc;
        ready=0;
        for(size_t i=0;i<count;i++){
            if(wsl029f699m_fd(guest[i].fd)){
                int rc=wsl029f699p_ready(guest[i].fd,guest[i].events,&guest[i].revents);
                if(rc<0)return rc;
                if(guest[i].revents)ready++;
                continue;
            }
            if(mixed&&dw_seq_guest_is(guest[i].fd)){
                int rc=dw_seq_guest_poll(guest[i].fd,guest[i].events,&guest[i].revents);
                if(rc<0)return rc;
                if(guest[i].revents)ready++;
                continue;
            }
            struct file *f=get_file(guest[i].fd);
            if(f&&f->wsl028g2_target){
                int state=wsl028g3_state(guest[i].fd,f->wsl028g2_target,f->wsl028g3b_ref);
                if(state<0)return state;
                guest[i].revents=(state==1||state==2)?((guest[i].events&0x41)|(state==2?0x10:0)):0;
            }else if(host[i].fd>=0)guest[i].revents=dw_poll_to_linux(host[i].revents,guest[i].events);
            if(guest[i].revents)ready++;
        }
        if(ready||expired)return ready;
        /* EOF may precede waitable exit; the next iteration omits that
         * native FD and sleeps at most 10 ms instead of spinning on EOF. */
    }
}
static int
dw_poll_common(
    gaddr_t fds_ptr,
    uint64_t nfds,
    int timeout)
{
    if (nfds > OPEN_MAX)
        return -LINUX_EINVAL;

    size_t count = (size_t)nfds;

    if (count == 0)
        return syswrap(
            poll(NULL, 0, timeout));

    struct dw_pollfd *guest =
        calloc(count, sizeof *guest);

    struct pollfd *host =
        calloc(count, sizeof *host);

    struct dw_poll_member *members =
        calloc(count, sizeof *members);

    int ret;

    if (!guest || !host || !members) {

        ret = -LINUX_ENOMEM;
        goto out;
    }

    if (dw_copy_from_user(
            guest, fds_ptr,
            count * sizeof *guest)) {

        ret = -LINUX_EFAULT;
        goto out;
    }

    bool typed_poll=false;
    for(size_t i=0;i<count;i++){
        struct file *typed=get_file(guest[i].fd);
        if(wsl029f699m_virtual(typed)){
            if(!wsl029f699p_enabled()){ret=-LINUX_EOPNOTSUPP;goto out;}
            typed_poll=true;
        }
        if(typed&&typed->wsl028g2_target)typed_poll=true;
    }
    if(typed_poll){
        ret=wsl028g3_poll(guest,host,members,count,timeout);
        if(ret>=0&&dw_copy_to_user(fds_ptr,guest,count*sizeof *guest))ret=-LINUX_EFAULT;
        goto out;
    }
    size_t used = 0;

    bool immediate = false;

    /*
     * Gather valid descriptor occurrences.
     */

    for (size_t i = 0; i < count; i++) {

        guest[i].revents = 0;

        if (guest[i].fd < 0)
            continue;

        if (dw_seq_ep_is(guest[i].fd)) {ret=-LINUX_EOPNOTSUPP;goto out;}
        if (dw_seq_guest_is(guest[i].fd)) {
            ret=dw_seq_guest_poll(guest[i].fd,guest[i].events,&guest[i].revents);
            if (ret<0) goto out;
            if (guest[i].revents) immediate=true;
            continue;
        }
        if (!dw_guest_fd_registered(
                guest[i].fd)) {

            guest[i].revents = 0x0020;

            immediate = true;

            continue;
        }

        struct file *typed=get_file(guest[i].fd);
        if(typed&&typed->wsl028g2_target){ret=-LINUX_EOPNOTSUPP;goto out;}
        if(wsl028g3a1_dev_ready(guest[i].fd,guest[i].events,&guest[i].revents)){
            if(guest[i].revents)immediate=true;
            continue;
        }
        members[used].fd =
            guest[i].fd;

        members[used].index = i;

        used++;
    }

    /*
     * Group identical descriptors.
     * Preserve the original guest array order.
     */

    qsort(
        members,
        used,
        sizeof *members,
        dw_poll_member_compare);

    size_t unique = 0;

    for (size_t i = 0; i < used; i++) {

        if (i == 0 ||
            members[i].fd !=
            members[i - 1].fd) {

            host[unique].fd =
                members[i].fd;

            host[unique].events = 0;

            unique++;
        }

        size_t slot = unique - 1;

        size_t index = members[i].index;

        members[i].slot = slot;

        /*
         * Aggregate all requested events
         * into one native pollfd.
         */

        host[slot].events |=
            dw_poll_to_darwin(
                guest[index].events);
    }

    if(dw_bg_mode){
        struct timespec begin;
        if(clock_gettime(CLOCK_MONOTONIC,&begin)<0){ret=-darwin_to_linux_errno(errno);goto out;}
        bool remote=false,vector=dw_bg_vector_enabled()&&!unique;
        struct dw_broker_interest vec[DW_B_WAIT_VECTOR_MAX];size_t vn=0;
        for(size_t i=0;i<count;i++)if(dw_seq_guest_is(guest[i].fd)){
            remote=true;if(vector&&!dw_bg_vector_add(vec,&vn,guest[i].fd,((unsigned short)guest[i].events&DW_B_EP_MASK)|0x18))vector=false;
        }
        for(;;){
            int slice=immediate?0:timeout;
            if(remote&&!immediate){ret=dw_bg_wait_slice(timeout,begin,&slice);if(ret<0)goto out;}
            if(vector&&vn&&!immediate&&timeout!=0){
                int ms=-1;if(timeout>0){struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)<0){ret=-darwin_to_linux_errno(errno);goto out;}
                    ms=dw_bg_deadline_ms(dw_bg_remaining((struct timespec){timeout/1000,(timeout%1000)*1000000L},begin,now));}
                ret=dw_bg_vector_wait(vec,vn,ms);
            }else ret=syswrap(unique?dw_event_host_poll(host,(nfds_t)unique,slice):poll(NULL,0,slice));
            if(ret<0)goto out;
            for(size_t i=0;i<count;i++)if(dw_seq_guest_is(guest[i].fd)){
                int rc=dw_seq_guest_poll(guest[i].fd,guest[i].events,&guest[i].revents);if(rc<0){ret=rc;goto out;}if(guest[i].revents)immediate=true;
            }
            if((ret&&!vector)||immediate||!remote||timeout==0)break;
            if(timeout>0){int left=0;ret=dw_bg_wait_slice(timeout,begin,&left);if(ret<0)goto out;if(!left)break;}
        }
    }else ret = syswrap(dw10_poll(unique?dw_event_host_poll:poll,unique?host:NULL,(nfds_t)unique,immediate?0:timeout));

    if (ret < 0)
        goto out;

    /*
     * Fan out native readiness to each
     * original Linux pollfd occurrence.
     */

    for (size_t i = 0; i < used; i++) {

        size_t index = members[i].index;

        size_t slot = members[i].slot;

        guest[index].revents =
            dw_poll_to_linux(
                host[slot].revents,
                guest[index].events);
    }

    /*
     * Count ready array elements,
     * not unique native descriptors.
     */

    ret = 0;

    for (size_t i = 0; i < count; i++) {

        if (guest[i].revents)
            ret++;
    }

    if (dw_copy_to_user(
            fds_ptr, guest,
            count * sizeof *guest))

        ret = -LINUX_EFAULT;

out:

    free(members);
    free(host);
    free(guest);

    return ret;
}


DEFINE_SYSCALL(poll, gaddr_t, fds_ptr,
               int, nfds, int, timeout)
{
    if (nfds < 0)
        return -LINUX_EINVAL;

    return dw_poll_common(
        fds_ptr, (uint64_t)nfds, timeout);
}

/*
 * First ppoll implementation.
 *
 * Native polling is performed in bounded
 * intervals when a temporary signal mask
 * is supplied.
 */

DEFINE_SYSCALL(ppoll,
               gaddr_t, fds_ptr,
               uint64_t, nfds,
               gaddr_t, timeout_ptr,
               gaddr_t, mask_ptr,
               size_t, mask_size)
{
    if (nfds > OPEN_MAX)
        return -LINUX_EINVAL;

    struct l_timespec requested = {0, 0};

    struct timespec deadline = {0, 0};

    if (timeout_ptr) {

        if (dw_copy_from_user(
                &requested,
                timeout_ptr,
                sizeof requested))
            return -LINUX_EFAULT;

        if (requested.tv_sec < 0 ||
            requested.tv_nsec < 0 ||
            requested.tv_nsec >= 1000000000L)
            return -LINUX_EINVAL;

        if (clock_gettime(
                CLOCK_MONOTONIC, &deadline))
            return -LINUX_EIO;

        if (__builtin_add_overflow(
                deadline.tv_sec,
                requested.tv_sec,
                &deadline.tv_sec))
            return -LINUX_EINVAL;

        deadline.tv_nsec += requested.tv_nsec;

        if (deadline.tv_nsec >= 1000000000L) {

            if (__builtin_add_overflow(
                    deadline.tv_sec,
                    1,
                    &deadline.tv_sec))
                return -LINUX_EINVAL;

            deadline.tv_nsec -= 1000000000L;
        }
    }

    __typeof__(task.sigmask)
        old_guest_mask = task.sigmask;

    __typeof__(task.sigmask) new_guest_mask;

    sigset_t new_host_mask;
    sigset_t old_host_mask;

    bool changed = false;

    int ret = 0;

    if (mask_ptr) {

        if (mask_size != sizeof new_guest_mask)
            return -LINUX_EINVAL;

        if (dw_copy_from_user(
                &new_guest_mask,
                mask_ptr,
                sizeof new_guest_mask))
            return -LINUX_EFAULT;

        /*
         * Linux SIGKILL and SIGSTOP
         * cannot be blocked.
         */

        uint64_t bits = 0;

        _Static_assert(
            sizeof new_guest_mask == sizeof bits,
            "Unexpected guest sigset width"
        );

        memcpy(
            &bits,
            &new_guest_mask,
            sizeof bits);

        bits &= ~(UINT64_C(1) << 8);
        bits &= ~(UINT64_C(1) << 18);

        memcpy(
            &new_guest_mask,
            &bits,
            sizeof bits);

        linux_to_darwin_sigset(
            &new_guest_mask,
            &new_host_mask);

        task.sigmask = new_guest_mask;

        int rc = pthread_sigmask(
            SIG_SETMASK,
            &new_host_mask,
            &old_host_mask);

        if (rc != 0) {

            task.sigmask = old_guest_mask;

            return -darwin_to_linux_errno(rc);
        }

        changed = true;
    }

    for (;;) {

        int timeout = -1;

        if (timeout_ptr) {

            struct timespec now;

            if (clock_gettime(
                    CLOCK_MONOTONIC, &now)) {

                ret = -LINUX_EIO;
                break;
            }

            time_t sec =
                deadline.tv_sec - now.tv_sec;

            long nsec =
                deadline.tv_nsec - now.tv_nsec;

            if (nsec < 0) {

                sec--;
                nsec += 1000000000L;
            }

            if (sec < 0) {

                timeout = 0;

            } else if (sec >= INT_MAX / 1000) {

                timeout = INT_MAX;

            } else {

                int64_t ms =
                    (int64_t)sec * 1000 +
                    (nsec + 999999) / 1000000;

                timeout =
                    ms > INT_MAX ?
                    INT_MAX : (int)ms;
            }
        }

        /*
         * Bound the missed-wakeup interval
         * when using a temporary mask.
         */

        if (changed &&
            (timeout < 0 || timeout > 20))
            timeout = 20;

        if (task.sigpending &
            ~LINUX_SIGSET_TO_UI64(&task.sigmask)) {

            ret = -LINUX_EINTR;
            break;
        }

        ret = dw_poll_common(
            fds_ptr, nfds, timeout);

        if (ret != 0)
            break;

        if (timeout_ptr) {

            struct timespec now;

            if (clock_gettime(
                    CLOCK_MONOTONIC, &now)) {

                ret = -LINUX_EIO;
                break;
            }

            if (now.tv_sec > deadline.tv_sec ||
                (now.tv_sec == deadline.tv_sec &&
                 now.tv_nsec >= deadline.tv_nsec))
                break;
        }
    }

    if (changed) {

        task.sigmask = old_guest_mask;

        pthread_sigmask(
            SIG_SETMASK,
            &old_host_mask,
            NULL);
    }

    /*
     * Raw Linux ppoll updates the supplied
     * timeout with the remaining duration.
     */

    if (timeout_ptr &&
        (ret >= 0 || ret == -LINUX_EINTR)) {

        struct timespec now;

        if (clock_gettime(
                CLOCK_MONOTONIC, &now) == 0) {

            requested.tv_sec =
                deadline.tv_sec - now.tv_sec;

            requested.tv_nsec =
                deadline.tv_nsec - now.tv_nsec;

            if (requested.tv_nsec < 0) {

                requested.tv_sec--;
                requested.tv_nsec += 1000000000L;
            }

            if (requested.tv_sec < 0) {

                requested.tv_sec = 0;
                requested.tv_nsec = 0;
            }

            if (dw_copy_to_user(
                    timeout_ptr,
                    &requested,
                    sizeof requested))
                ret = -LINUX_EFAULT;
        }
    }

    return ret;
}





/* DARWIN_WSL_EPOLL_018C */

/*
 * Linux x86-64 epoll_event is packed:
 *
 * uint32_t events;
 * uint64_t data;
 *
 * Total: 12 bytes, not 16.
 */

struct __attribute__((packed)) dw_epoll_event {

    uint32_t events;
    uint64_t data;
};

_Static_assert(
    sizeof(struct dw_epoll_event) == 12,
    "Invalid Linux epoll ABI"
);

typedef int (*dw_epoll_create_fn)(int);

typedef int (*dw_epoll_ctl_fn)(
    int, int, int, struct dw_epoll_event *);

typedef int (*dw_epoll_wait_fn)(
    int, struct dw_epoll_event *, int, int);

typedef int (*dw_epoll_close_fn)(int);

static pthread_once_t dw_epoll_once =
    PTHREAD_ONCE_INIT;

static dw_epoll_create_fn
    dw_native_epoll_create1;

static dw_epoll_ctl_fn
    dw_native_epoll_ctl;

static dw_epoll_wait_fn
    dw_native_epoll_wait;

static dw_epoll_close_fn
    dw_native_epoll_close;

static void *dw_epoll_library;

static void
dw_epoll_initialize(void)
{
    void *lib = dlopen(
        "/Users/fernando/.noah/sequoia/backends/epoll-shim-018f/lib/libepoll-shim.dylib",
        RTLD_NOW | RTLD_LOCAL);

    if (!lib)
        return;

    dw_epoll_create_fn create_fn =
        (dw_epoll_create_fn)
        dlsym(lib, "epoll_create1");

    dw_epoll_ctl_fn ctl_fn =
        (dw_epoll_ctl_fn)
        dlsym(lib, "epoll_ctl");

    dw_epoll_wait_fn wait_fn =
        (dw_epoll_wait_fn)
        dlsym(lib, "epoll_wait");

    dw_epoll_close_fn close_fn =
        (dw_epoll_close_fn)
        dlsym(lib, "epoll_shim_close");

    if (!create_fn || !ctl_fn ||
        !wait_fn || !close_fn) {

        dlclose(lib);
        return;
    }

    dw_native_epoll_create1 = create_fn;
    dw_native_epoll_ctl = ctl_fn;
    dw_native_epoll_wait = wait_fn;

    dw_epoll_library = lib;

    /*
     * Publish the close wrapper only after
     * initialization is fully complete.
     */

    __atomic_store_n(
        &dw_native_epoll_close,
        close_fn,
        __ATOMIC_RELEASE);
}

static bool
dw_epoll_available(void)
{
    pthread_once(
        &dw_epoll_once,
        dw_epoll_initialize);

    return dw_epoll_library != NULL;
}

static int
dw_epoll_host_close(int fd)
{
    dw_epoll_close_fn fn =
        __atomic_load_n(
            &dw_native_epoll_close,
            __ATOMIC_ACQUIRE);

    if (fn)
        return fn(fd);

    return close(fd);
}

/*
 * Create a real host-backed descriptor.
 * Register it using Noah's existing fdtable.
 */

#include "seq_epoll_019b6c4b1.inc"

static int
dw_epoll_create_common(int flags)
{
    const int linux_cloexec = 0x80000;
    bool virtual_ep=dw_seq_ep_requested();
    if (virtual_ep && flags!=linux_cloexec && !dw_seq_ep_alias_enabled()) return -LINUX_EOPNOTSUPP;

    if (flags & ~linux_cloexec)
        return -LINUX_EINVAL;

    if (!dw_epoll_available())
        return -LINUX_ENOSYS;

    int host_flags =
        (flags & linux_cloexec)
        ? O_CLOEXEC : 0;

    int fd = syswrap(dw_bg_shared_ep_enabled()?socket(AF_UNIX,SOCK_STREAM,0):dw_native_epoll_create1(host_flags));
    if(fd>=0&&dw_bg_shared_ep_enabled()&&fcntl(fd,F_SETFD,FD_CLOEXEC)<0){int err=errno;close(fd);return -darwin_to_linux_errno(err);}

    if (fd < 0)
        return fd;

    pthread_rwlock_wrlock(
        &proc.fileinfo.fdtable_lock);

    int ret = register_fd(
        fd,
        (flags & linux_cloexec) != 0);

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    if (ret < 0) {

        if(dw_bg_shared_ep_enabled())close(fd);else dw_epoll_host_close(fd);

        return ret;
    }

    if (virtual_ep) {
        ret=dw_seq_ep_track(fd);
        if (ret<0) { user_close(fd); return ret; }
    }
    return fd;
}

DEFINE_SYSCALL(epoll_create, int, size)
{
    if (size <= 0)
        return -LINUX_EINVAL;

    return dw_epoll_create_common(0);
}

DEFINE_SYSCALL(epoll_create1, int, flags)
{
    return dw_epoll_create_common(flags);
}

DEFINE_SYSCALL(epoll_ctl,
               int, epfd,
               int, op,
               int, fd,
               gaddr_t, event_ptr)
{
  struct file *typed=get_file(fd);
  if(typed&&typed->wsl028g2_target){
    struct dw_seq_ep_instance *ep=dw_seq_ep_lookup(epfd);
    if(!ep||(!ep->pidfd_mode&&!(ep->broker_id&&wsl029f673_enabled()&&typed->wsl029f63_native_id)))return -LINUX_EOPNOTSUPP;
  }
  if(wsl029f699m_virtual(typed)&&!dw_seq_ep_is(epfd))return -LINUX_EOPNOTSUPP;
  if (dw_seq_guest_is(epfd)) return -LINUX_EOPNOTSUPP;
  if (dw_seq_ep_is(epfd)) {
    if (!dw_guest_fd_registered(fd)) return -LINUX_EBADF;
    return dw_seq_ep_ctl(epfd,op,fd,event_ptr);
  }
  if (dw_seq_ep_is(fd) || dw_seq_guest_is(fd)) return -LINUX_EOPNOTSUPP;

    if (!dw_epoll_available())
        return -LINUX_ENOSYS;

    if (!dw_guest_fd_registered(epfd) ||
        !dw_guest_fd_registered(fd))
        return -LINUX_EBADF;

    if (epfd == fd)
        return -LINUX_EINVAL;

    if (op < 1 || op > 3)
        return -LINUX_EINVAL;

    struct dw_epoll_event ev;

    struct dw_epoll_event *event = NULL;

    if (op != 2) {

        if (dw_copy_from_user(
                &ev, event_ptr, sizeof ev))
            return -LINUX_EFAULT;

        /*
         * Initial supported event flags:
         *
         * IN, PRI, OUT, ERR, HUP,
         * ONESHOT, ET.
         *
         * Other event flags will be
         * translated in a later revision.
         */

        const uint32_t supported =
            UINT32_C(0x0000001f) |
            UINT32_C(0x40000000) |
            UINT32_C(0x80000000);

        if (ev.events & ~supported)
            return -LINUX_EINVAL;

        event = &ev;
    }

    return syswrap(
        dw_native_epoll_ctl(
            epfd, op, fd, event));
}

static int dw10_epoll_wait(int fd,struct dw_epoll_event *events,int cap,int timeout){
    if(!dw10_enabled()||timeout==0)return dw_native_epoll_wait(fd,events,cap,timeout);
    struct timespec end,delta={timeout>0?timeout/1000:0,timeout>0?(timeout%1000)*1000000L:0};
    if(timeout>0&&dw10_deadline(CLOCK_MONOTONIC,&delta,&end)<0)return -1;
    for(;;){struct timespec s;int more=dw10_slice(CLOCK_MONOTONIC,timeout>0?&end:NULL,&s);if(more<0)return -1;
        int rc=dw_native_epoll_wait(fd,events,cap,dw10_ms(&s));if(rc||!more)return rc;}
}
DEFINE_SYSCALL(epoll_wait,
               int, epfd,
               gaddr_t, events_ptr,
               int, maxevents,
               int, timeout)
{
  if (dw_seq_ep_is(epfd)) return dw_seq_ep_wait(epfd,events_ptr,maxevents,timeout);

    if (!dw_epoll_available())
        return -LINUX_ENOSYS;

    if (!dw_guest_fd_registered(epfd))
        return -LINUX_EBADF;

    if (maxevents <= 0 ||
        maxevents > INT_MAX /
                    sizeof(struct dw_epoll_event))
        return -LINUX_EINVAL;

    if (!events_ptr)
        return -LINUX_EFAULT;

    /*
     * epoll_wait may legally return fewer
     * events than the maximum requested.
     *
     * Bound native temporary allocations.
     */

    int capacity =
        maxevents > 1024 ? 1024 : maxevents;

    struct dw_epoll_event *events =
        calloc(capacity, sizeof *events);

    if (!events)
        return -LINUX_ENOMEM;

    int ret = syswrap(
        dw10_epoll_wait(
            epfd,
            events,
            capacity,
            timeout));

    if (ret > 0) {

        if (dw_copy_to_user(
                events_ptr,
                events,
                (size_t)ret * sizeof *events))
            ret = -LINUX_EFAULT;
    }

    free(events);

    return ret;
}




/* DARWIN_WSL_EVENTFD_018D3 */

typedef int (*dw_eventfd_fn)(
    unsigned int, int);

typedef ssize_t (*dw_event_read_fn)(
    int, void *, size_t);

typedef ssize_t (*dw_event_write_fn)(
    int, const void *, size_t);

typedef int (*dw_event_poll_fn)(
    struct pollfd *, nfds_t, int);

typedef int (*dw_event_fcntl_fn)(
    int, int, ...);

static pthread_once_t dw_event_once =
    PTHREAD_ONCE_INIT;

static dw_eventfd_fn dw_native_eventfd;

static dw_event_read_fn dw_native_event_read;
static dw_event_write_fn dw_native_event_write;
static dw_event_poll_fn dw_native_event_poll;
static dw_event_fcntl_fn dw_native_event_fcntl;

static int dw_event_ready;

static void
dw_event_initialize(void)
{
    if (!dw_epoll_available())
        return;

    void *lib = dw_epoll_library;

    dw_native_eventfd =
        (dw_eventfd_fn)
        dlsym(lib, "eventfd");

    dw_native_event_read =
        (dw_event_read_fn)
        dlsym(lib, "epoll_shim_read");

    dw_native_event_write =
        (dw_event_write_fn)
        dlsym(lib, "epoll_shim_write");

    dw_native_event_poll =
        (dw_event_poll_fn)
        dlsym(lib, "epoll_shim_poll");

    dw_native_event_fcntl =
        (dw_event_fcntl_fn)
        dlsym(lib, "epoll_shim_fcntl");

    if (!dw_native_eventfd ||
        !dw_native_event_read ||
        !dw_native_event_write ||
        !dw_native_event_poll ||
        !dw_native_event_fcntl)
        return;

    __atomic_store_n(
        &dw_event_ready, 1,
        __ATOMIC_RELEASE);
}

static bool
dw_event_active(void)
{
    return __atomic_load_n(
        &dw_event_ready,
        __ATOMIC_ACQUIRE) != 0;
}

static ssize_t
dw_event_host_read(
    int fd, void *buf, size_t count)
{
    if (dw_event_active())

        return dw_native_event_read(
            fd, buf, count);

    return read(fd, buf, count);
}

static ssize_t
dw_event_host_write(
    int fd, const void *buf, size_t count)
{
    if (dw_event_active())

        return dw_native_event_write(
            fd, buf, count);

    return write(fd, buf, count);
}

static int
dw_event_host_poll(
    struct pollfd *fds,
    nfds_t count,
    int timeout)
{
    if (dw_event_active())

        return dw_native_event_poll(
            fds, count, timeout);

    return poll(fds, count, timeout);
}

static int
dw_event_host_getfl(int fd)
{
    if (dw_event_active())

        return dw_native_event_fcntl(
            fd, F_GETFL);

    return fcntl(fd, F_GETFL);
}

static int
dw_event_host_setfl(
    int fd, int flags)
{
    if (dw_event_active())

        return dw_native_event_fcntl(
            fd, F_SETFL, flags);

    return fcntl(fd, F_SETFL, flags);
}

static int
dw_eventfd_create(
    unsigned int initial,
    int flags)
{
    const int linux_semaphore = 0x1;
    const int linux_nonblock = 0x800;
    const int linux_cloexec = 0x80000;

    const int supported =
        linux_semaphore |
        linux_nonblock |
        linux_cloexec;

    if (flags & ~supported)
        return -LINUX_EINVAL;

    pthread_once(
        &dw_event_once,
        dw_event_initialize);

    if (!dw_event_active())
        return -LINUX_ENOSYS;

    int host_flags = 0;

    if (flags & linux_semaphore)
        host_flags |= 1;

    if (flags & linux_nonblock)
        host_flags |= O_NONBLOCK;

    if (flags & linux_cloexec)
        host_flags |= O_CLOEXEC;

    pthread_rwlock_wrlock(
        &proc.fileinfo.fdtable_lock);

    int fd = syswrap(
        dw_native_eventfd(
            initial, host_flags));

    if (fd < 0) {

        pthread_rwlock_unlock(
            &proc.fileinfo.fdtable_lock);

        return fd;
    }

    int ret = register_fd(
        fd,
        (flags & linux_cloexec) != 0);

    if (ret < 0)
        dw_epoll_host_close(fd);

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    return ret < 0 ? ret : fd;
}

DEFINE_SYSCALL(eventfd,
               unsigned int, initial)
{
    return dw_eventfd_create(initial, 0);
}

DEFINE_SYSCALL(eventfd2,
               unsigned int, initial,
               int, flags)
{
    return dw_eventfd_create(initial, flags);
}



#define EPOLL_SHIM_DISABLE_WRAPPER_MACROS 1
#define COMPAT_ENABLE_ITIMERSPEC 1
#include "compat/timerfd.h"
#undef COMPAT_ENABLE_ITIMERSPEC
#undef EPOLL_SHIM_DISABLE_WRAPPER_MACROS


/* DARWIN_WSL_TIMERFD_018E1 */

struct dw_linux_timespec {
    int64_t sec;
    int64_t nsec;
};

struct dw_linux_itimerspec {
    struct dw_linux_timespec interval;
    struct dw_linux_timespec value;
};

_Static_assert(
    sizeof(struct dw_linux_itimerspec) == 32,
    "Unexpected Linux timerfd ABI"
);

typedef int (*dw_timer_create_fn)(int, int);

typedef int (*dw_timer_set_fn)(
    int, int,
    const struct itimerspec *,
    struct itimerspec *);

typedef int (*dw_timer_get_fn)(
    int, struct itimerspec *);

static pthread_once_t dw_timer_once =
    PTHREAD_ONCE_INIT;

static dw_timer_create_fn dw_native_timer_create;
static dw_timer_set_fn dw_native_timer_set;
static dw_timer_get_fn dw_native_timer_get;

static bool dw_timer_ready;

static void
dw_timer_initialize(void)
{
    pthread_once(
        &dw_event_once,
        dw_event_initialize);

    if (!dw_event_active())
        return;

    dw_native_timer_create =
        (dw_timer_create_fn)
        dlsym(dw_epoll_library,
              "timerfd_create");

    dw_native_timer_set =
        (dw_timer_set_fn)
        dlsym(dw_epoll_library,
              "timerfd_settime");

    dw_native_timer_get =
        (dw_timer_get_fn)
        dlsym(dw_epoll_library,
              "timerfd_gettime");

    dw_timer_ready =
        dw_native_timer_create &&
        dw_native_timer_set &&
        dw_native_timer_get;
}

static bool
dw_timer_available(void)
{
    pthread_once(
        &dw_timer_once,
        dw_timer_initialize);

    return dw_timer_ready;
}

static bool
dw_timer_valid_timespec(
    struct dw_linux_timespec ts)
{
    return ts.sec >= 0 &&
           ts.nsec >= 0 &&
           ts.nsec < 1000000000L;
}

static struct itimerspec
dw_timer_to_host(
    struct dw_linux_itimerspec guest)
{
    return (struct itimerspec) {

        .it_interval = {
            guest.interval.sec,
            guest.interval.nsec
        },

        .it_value = {
            guest.value.sec,
            guest.value.nsec
        }
    };
}

static struct dw_linux_itimerspec
dw_timer_to_linux(
    struct itimerspec host)
{
    return (struct dw_linux_itimerspec) {

        .interval = {
            host.it_interval.tv_sec,
            host.it_interval.tv_nsec
        },

        .value = {
            host.it_value.tv_sec,
            host.it_value.tv_nsec
        }
    };
}

static bool
dw_timer_fd_valid_locked(int fd)
{
    struct fdtable *table =
        &proc.fileinfo.fdtable;

    if (fd < table->start ||
        fd - table->start >= table->size)
        return false;

    unsigned int index =
        fd - table->start;

    return (
        table->open_fds[index / 64] &
        (UINT64_C(1) << (index % 64))
    ) != 0;
}

DEFINE_SYSCALL(timerfd_create,
               int, clockid,
               int, flags)
{
    int native_clock;

    switch (clockid) {

    case 0:
        native_clock = CLOCK_REALTIME;
        break;

    case 1:
        native_clock = CLOCK_MONOTONIC;
        break;

    default:
        return -LINUX_EINVAL;
    }

    const int linux_nonblock = 0x800;
    const int linux_cloexec = 0x80000;

    if (flags &
        ~(linux_nonblock | linux_cloexec))
        return -LINUX_EINVAL;

    if (!dw_timer_available())
        return -LINUX_ENOSYS;

    int native_flags = 0;

    if (flags & linux_nonblock)
        native_flags |= O_NONBLOCK;

    if (flags & linux_cloexec)
        native_flags |= O_CLOEXEC;

    pthread_rwlock_wrlock(
        &proc.fileinfo.fdtable_lock);

    int fd = syswrap(
        dw_native_timer_create(
            native_clock, native_flags));

    int ret = fd;

    if (fd >= 0) {

        ret = register_fd(
            fd,
            (flags & linux_cloexec) != 0);

        if (ret < 0)
            dw_epoll_host_close(fd);

        else
            ret = fd;
    }

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    return ret;
}

DEFINE_SYSCALL(timerfd_settime,
               int, fd,
               int, flags,
               gaddr_t, new_ptr,
               gaddr_t, old_ptr)
{
    if (flags & ~3)
        return -LINUX_EINVAL;

    if (!dw_timer_available())
        return -LINUX_ENOSYS;

    if (!dw_guest_fd_registered(fd))
        return -LINUX_EBADF;

    struct dw_linux_itimerspec guest;

    if (dw_copy_from_user(
            &guest, new_ptr,
            sizeof guest))
        return -LINUX_EFAULT;

    if (!dw_timer_valid_timespec(
            guest.interval) ||
        !dw_timer_valid_timespec(
            guest.value))
        return -LINUX_EINVAL;

    struct itimerspec native =
        dw_timer_to_host(guest);

    struct itimerspec old = {0};

    pthread_rwlock_rdlock(
        &proc.fileinfo.fdtable_lock);

    int ret;

    if (!dw_timer_fd_valid_locked(fd)) {

        ret = -LINUX_EBADF;

    } else {

        ret = syswrap(
            dw_native_timer_set(
                fd, flags, &native,
                old_ptr ? &old : NULL));
    }

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    if (ret < 0)
        return ret;

    if (old_ptr) {

        guest = dw_timer_to_linux(old);

        if (dw_copy_to_user(
                old_ptr, &guest,
                sizeof guest))
            return -LINUX_EFAULT;
    }

    return 0;
}

DEFINE_SYSCALL(timerfd_gettime,
               int, fd,
               gaddr_t, current_ptr)
{
    if (!dw_timer_available())
        return -LINUX_ENOSYS;

    if (!current_ptr)
        return -LINUX_EFAULT;

    struct itimerspec native = {0};

    pthread_rwlock_rdlock(
        &proc.fileinfo.fdtable_lock);

    int ret;

    if (!dw_timer_fd_valid_locked(fd)) {

        ret = -LINUX_EBADF;

    } else {

        ret = syswrap(
            dw_native_timer_get(
                fd, &native));
    }

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    if (ret < 0)
        return ret;

    struct dw_linux_itimerspec guest =
        dw_timer_to_linux(native);

    if (dw_copy_to_user(
            current_ptr, &guest,
            sizeof guest))
        return -LINUX_EFAULT;

    return 0;
}




/* DARWIN_WSL_SIGNALFD_018F */

typedef int (*dw_signal_create_fn)(
    int, const sigset_t *, int);

typedef void (*dw_signal_mapper_set_fn)(
    int (*)(int));

typedef int (*dw_signal_fd_type_fn)(int);

static pthread_once_t dw_signal_once =
    PTHREAD_ONCE_INIT;

static dw_signal_create_fn dw_native_signalfd;

static dw_signal_fd_type_fn dw_native_signal_type;

static bool dw_signal_ready;

static void
dw_signal_initialize(void)
{
    pthread_once(
        &dw_event_once,
        dw_event_initialize);

    if (!dw_event_active())
        return;

    dw_native_signalfd =
        (dw_signal_create_fn)
        dlsym(dw_epoll_library,
              "signalfd");

    dw_native_signal_type =
        (dw_signal_fd_type_fn)
        dlsym(dw_epoll_library,
              "dw_signalfd_is_fd");

    dw_signal_mapper_set_fn setter =
        (dw_signal_mapper_set_fn)
        dlsym(dw_epoll_library,
              "dw_signalfd_set_mapper");

    if (!dw_native_signalfd ||
        !dw_native_signal_type ||
        !setter)
        return;

    setter(darwin_to_linux_signal);

    dw_signal_ready = true;
}

static bool
dw_signal_available(void)
{
    pthread_once(
        &dw_signal_once,
        dw_signal_initialize);

    return dw_signal_ready;
}

static int
dw_signalfd_common(
    int fd,
    gaddr_t mask_ptr,
    size_t mask_size,
    int flags)
{
    const int linux_nonblock = 0x800;
    const int linux_cloexec = 0x80000;

    if (mask_size != sizeof(uint64_t))
        return -LINUX_EINVAL;

    if (flags &
        ~(linux_nonblock | linux_cloexec))
        return -LINUX_EINVAL;

    if (!dw_signal_available())
        return -LINUX_ENOSYS;

    uint64_t mask;

    if (dw_copy_from_user(
            &mask, mask_ptr, sizeof mask))
        return -LINUX_EFAULT;

    /*
     * SIGKILL and SIGSTOP cannot be
     * received through signalfd.
     */

    mask &= ~(UINT64_C(1) << (9 - 1));
    mask &= ~(UINT64_C(1) << (19 - 1));

    /*
     * First supported subset:
     *
     * SIGHUP, SIGINT, SIGQUIT,
     * SIGUSR1, SIGUSR2,
     * SIGALRM, SIGTERM.
     *
     * Avoid unsupported real-time signals
     * and backend changes to default
     * ignored-signal dispositions.
     */

    sigset_t host_mask;

    sigemptyset(&host_mask);

    for (int sig = 1; sig <= 64; sig++) {

        if (!(mask &
              (UINT64_C(1) << (sig - 1))))
            continue;

        switch (sig) {

        case 1:
        case 2:
        case 3:
        case 10:
        case 12:
        case 14:
        case 15:
            break;

        default:
            return -LINUX_ENOSYS;
        }

        int host_sig =
            linux_to_darwin_signal(sig);

        if (host_sig <= 0 ||
            host_sig >= NSIG)
            return -LINUX_EINVAL;

        if (sigaddset(
                &host_mask, host_sig) < 0)
            return -LINUX_EINVAL;
    }

    /*
     * Existing descriptors:
     * distinguish an unsupported mask
     * update from an invalid FD type.
     */

    if (fd != -1) {

        if (!dw_guest_fd_registered(fd))
            return -LINUX_EBADF;

        if (!dw_native_signal_type(fd))
            return -LINUX_EINVAL;

        return -LINUX_ENOSYS;
    }

    int native_flags = 0;

    if (flags & linux_nonblock)
        native_flags |= O_NONBLOCK;

    if (flags & linux_cloexec)
        native_flags |= O_CLOEXEC;

    pthread_rwlock_wrlock(
        &proc.fileinfo.fdtable_lock);

    int native_fd = syswrap(
        dw_native_signalfd(
            -1, &host_mask, native_flags));

    int ret = native_fd;

    if (native_fd >= 0) {

        ret = register_fd(
            native_fd,
            (flags & linux_cloexec) != 0);

        if (ret < 0)
            dw_epoll_host_close(native_fd);

        else
            ret = native_fd;
    }

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    return ret;
}

DEFINE_SYSCALL(signalfd,
               int, fd,
               gaddr_t, mask_ptr,
               size_t, mask_size)
{
    return dw_signalfd_common(
        fd, mask_ptr, mask_size, 0);
}

DEFINE_SYSCALL(signalfd4,
               int, fd,
               gaddr_t, mask_ptr,
               size_t, mask_size,
               int, flags)
{
    return dw_signalfd_common(
        fd, mask_ptr, mask_size, flags);
}


DEFINE_SYSCALL(chroot, gstr_t, path_ptr)
{
  char path[PATH_MAX];
  int len = strncpy_from_user(path, path_ptr, sizeof path);
  if (len == PATH_MAX) {
    return -LINUX_ENAMETOOLONG;
  }
  if (len < 0) {
    return -LINUX_EFAULT;
  }

  /* We have not impelemented caps, just check if user is root */
  if (getuid() != 0) {
    return -LINUX_EPERM;
  }

  /* for pacman */
  if (! (path[0] == '/' && path[1] == '\0')) {
    return -LINUX_EACCES;
  }
  return 0;
}

#include "dw_memstage.h"
/* A regular, unlinked host file is the backing object. Native FD lifetime,
 * dup, fork, SCM_RIGHTS and mmap therefore reuse the existing VFS path.
 * Only F_SEAL_SEAL is supported; data seals and hugetlb remain unsupported. */
/* WSL030G: anonymous backing belongs to the current private session.
 * Pin the registry directory; never use a guest-supplied filename or a
 * stale absolute path. O_EXCL and unlinkat keep creation local to that inode. */
static int wsl030g_memfd_backing(void)
{
  const char *reg=getenv("DARWIN_WSL_PROC_DIR");
  if(!reg||reg[0]!='/')return -LINUX_EACCES;
  int dir=open(reg,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  if(dir<0)return -darwin_to_linux_errno(errno);
  struct stat st;int rc=-LINUX_EACCES;
  if(fstat(dir,&st)<0){rc=-darwin_to_linux_errno(errno);goto out;}
  if(!S_ISDIR(st.st_mode)||st.st_uid!=geteuid()||(st.st_mode&07777)!=0700)goto out;
  for(unsigned i=0;i<32;i++){
    char leaf[64];
    snprintf(leaf,sizeof leaf,".memfd-%08x%08x%08x",arc4random(),arc4random(),arc4random());
    int fd=openat(dir,leaf,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0){if(errno==EEXIST)continue;rc=-darwin_to_linux_errno(errno);goto out;}
    if(unlinkat(dir,leaf,0)<0){rc=-darwin_to_linux_errno(errno);close(fd);goto out;}
    rc=fd;goto out;
  }
  rc=-LINUX_EEXIST;
 out:close(dir);return rc;
}
DEFINE_SYSCALL(memfd_create, gaddr_t, name, unsigned int, flags)
{
  if (!dw_memstage_enabled()) return -LINUX_ENOSYS;
  if (flags & ~(wsl030z_enabled()?27u:3u)) return -LINUX_EINVAL;
  if((flags&24u)==24u)return -LINUX_EINVAL;
  unsigned char ch;
  bool terminated=false;
  for (size_t i=0;i<250;i++) {
    if (name>UINT64_MAX-i || dw_copy_from_user(&ch,name+i,1)) return -LINUX_EFAULT;
    if (!ch) {terminated=true;break;}
  }
  if (!terminated) return -LINUX_EINVAL;
  int lock_error = pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  if (lock_error) return -darwin_to_linux_errno(lock_error);
  int fd=wsl030g_memfd_backing(),rc;
  if (fd<0) {rc=fd;goto done;}
  rc=dw_d3_memfd_mark(fd,flags);if(rc<0){close(fd);goto done;}
  if (fcntl(fd,F_SETFD,(flags&1u)?FD_CLOEXEC:0)<0) {
    rc=-darwin_to_linux_errno(errno);close(fd);goto done;
  }
  rc=in_userfd(fd) ? register_fd(fd,!!(flags&1u)) : -LINUX_EMFILE;
  if (rc<0) close(fd);else rc=fd;
 done:
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}
/* Never traverse native/internal descriptor numbers. No CLONE_FILES unshare. */
DEFINE_SYSCALL(close_range, unsigned int, first, unsigned int, last, unsigned int, flags)
{
  if (!dw_memstage_enabled()) return -LINUX_ENOSYS;
  if (first>last || (flags&~4u)) return -LINUX_EINVAL;
  if (proc.nr_tasks!=1) return -LINUX_EOPNOTSUPP;
  unsigned int limit=(unsigned int)proc.fileinfo.fdtable.size;
  if (first>=limit) return 0;
  if (last>=limit) last=limit-1;
  for (unsigned int i=first;i<=last;i++) {
    if (!dw_guest_fd_registered((int)i)) continue;
    if (flags&4u) {
      int rc=(int)sys_fcntl(i,LINUX_F_SETFD,FD_CLOEXEC);
      if (rc<0) return rc;
    } else (void)user_close((int)i);
  }
  return 0;
}
/* WSL_023D8: length mutations use the registered descriptor for their
 * entire native operation. No duplicate/close of a guest OFD (POSIX locks).
 * Length validation and writable access differ between ftruncate/fallocate.
 * Retain the conservative allocation profile; never fake allocation. */
/* 030e: only credit an existing range when every extent has physical
 * backing. No seek/restore on the shared OFD and no data rewrite. */
static bool wsl030e_enabled(void)
{
  const char *v=getenv("DARWIN_WSL_ALLOC_EXTENTS_030E");return v&&!strcmp(v,"1");
}
static int wsl030e_backed(int fd,off_t pos,off_t end)
{
#ifdef F_LOG2PHYS_EXT
  /* XNU maps the containing block, then subtracts the in-block offset
   * from the returned run. Query aligned positions and lengths instead. */
  struct statfs fs;
  if(fstatfs(fd,&fs)<0)return -LINUX_EOPNOTSUPP;
  off_t block=(off_t)fs.f_bsize;
  if(block<512||block>1048576||pos<0||end<pos)return -LINUX_EOPNOTSUPP;
  for(unsigned i=0;pos<end&&i<1024;i++){
    off_t base=pos-pos%block;
    off_t need=end-base;
    off_t rem=need%block;
    if(rem){if(need>INT64_MAX-(block-rem))return -LINUX_EOPNOTSUPP;need+=block-rem;}
    if(base>INT64_MAX-need)return -LINUX_EOPNOTSUPP;
    struct log2phys m={0};
    m.l2p_devoffset=base;m.l2p_contigbytes=need;
    if(fcntl(fd,F_LOG2PHYS_EXT,&m)<0)return -LINUX_EOPNOTSUPP;
    if(m.l2p_devoffset<0||m.l2p_contigbytes<=0)return -LINUX_EOPNOTSUPP;
    if(m.l2p_contigbytes>=end-base)return 0;
    /* Do not skip unverified bytes: only advance by fully backed blocks. */
    off_t step=m.l2p_contigbytes-m.l2p_contigbytes%block;
    if(step<=pos-base)return -LINUX_EOPNOTSUPP;
    pos=base+step;
  }
  return pos==end?0:-LINUX_EOPNOTSUPP;
#else
  return -LINUX_EOPNOTSUPP;
#endif
}
/* 030h: APFS dense-tail KEEP_SIZE pilot. Query the data fork, not
 * st_blocks (which can include other allocations). Never write user data. */
static bool wsl030h_enabled(void)
{
  const char *v=getenv("DARWIN_WSL_ALLOC_KEEP_030H");
  return wsl030e_enabled()&&v&&!strcmp(v,"1");
}
#include <sys/attr.h>
static int wsl030h_data_alloc(int fd,off_t *out)
{
  struct attrlist a={0};a.bitmapcount=ATTR_BIT_MAP_COUNT;
  a.fileattr=ATTR_FILE_DATAALLOCSIZE;
  unsigned char b[sizeof(uint32_t)+sizeof(off_t)]={0};uint32_t len=0;
  if(fgetattrlist(fd,&a,b,sizeof b,0)<0)return -darwin_to_linux_errno(errno);
  memcpy(&len,b,sizeof len);
  if(len!=sizeof b)return -LINUX_EOPNOTSUPP;
  memcpy(out,b+sizeof len,sizeof *out);
  return *out<0?-LINUX_EOPNOTSUPP:0;
}
static int wsl030h_keep_tail(int fd,const struct stat *st,off_t end)
{
  struct statfs fs;struct stat now;off_t allocated,after;
  if(fstatfs(fd,&fs)<0)return -darwin_to_linux_errno(errno);
  if(strcmp(fs.f_fstypename,"apfs")||st->st_size<0||(st->st_flags&UF_COMPRESSED))return -LINUX_EOPNOTSUPP;
  off_t block=fs.f_bsize;
  if(block<512||block>1048576||end<=st->st_size||end>INT64_MAX-(block-1))return -LINUX_EOPNOTSUPP;
  off_t target=((end+block-1)/block)*block;
  off_t prefix=((st->st_size+block-1)/block)*block;
  if(fsync(fd)<0)return -darwin_to_linux_errno(errno);
  if(fstat(fd,&now)<0)return -darwin_to_linux_errno(errno);
  if(now.st_size!=st->st_size||now.st_dev!=st->st_dev||now.st_ino!=st->st_ino)return -LINUX_EAGAIN;
  int rc=wsl030h_data_alloc(fd,&allocated);if(rc<0)return rc;
  if(allocated<prefix||allocated%block)return -LINUX_EOPNOTSUPP;
  if(st->st_size&&(rc=wsl030e_backed(fd,0,st->st_size))<0)return rc;
  /* Existing allocated bytes must describe a dense prefix (including any
   * preallocation). Reject unverifiable layouts rather than overallocate. */
  if(allocated&&(rc=wsl030e_backed(fd,0,allocated<target?allocated:target))<0)return rc;
  if(allocated<target){
    struct fstore store={F_ALLOCATEALL,F_PEOFPOSMODE,0,target-allocated,0};
#ifdef F_ALLOCATEPERSIST
    store.fst_flags|=F_ALLOCATEPERSIST;
#endif
    if(fcntl(fd,F_PREALLOCATE,&store)<0)return -darwin_to_linux_errno(errno);
    if(store.fst_bytesalloc<target-allocated)return -LINUX_EOPNOTSUPP;
    if(fsync(fd)<0)return -darwin_to_linux_errno(errno);
  }
  if(fstat(fd,&now)<0)return -darwin_to_linux_errno(errno);
  if(now.st_size!=st->st_size||now.st_dev!=st->st_dev||now.st_ino!=st->st_ino)return -LINUX_EAGAIN;
  rc=wsl030h_data_alloc(fd,&after);if(rc<0)return rc;
  if(after<target)return -LINUX_EOPNOTSUPP;
  return wsl030e_backed(fd,0,target);
}
static int wsl023d8_size_change(int fd,int64_t length,bool allocate,int mode,int64_t offset)
{
  if(!allocate&&length<0)return -LINUX_EINVAL;
  int pe=pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
  if(pe)return -darwin_to_linux_errno(pe);
  int rc=-LINUX_EBADF,lease=-1;
  struct stat st;int fl;
  if(!in_userfd(fd)||!dw_abs_guest_fd_locked(fd))goto done;
  if(dw_seq_guest_is_locked(fd)||dw_seq_ep_is(fd)){
    rc=allocate?-LINUX_ENODEV:-LINUX_EINVAL;goto done;
  }
  rc=wsl030q_memfd_lease(fd,&lease);if(rc<0)goto done;
  rc=-LINUX_EBADF;
  if(fstat(fd,&st)<0){rc=-darwin_to_linux_errno(errno);goto done;}
  fl=fcntl(fd,F_GETFL);if(fl<0){rc=-darwin_to_linux_errno(errno);goto done;}
  if(fl&O_EVTONLY)goto done;
  if(allocate){
    if(offset<0||length<=0||offset>INT64_MAX-length){rc=-LINUX_EINVAL;goto done;}
    bool extended=wsl030e_enabled();
    if(mode!=0&&!(extended&&mode==1)){rc=-LINUX_EOPNOTSUPP;goto done;}
    if((fl&O_ACCMODE)==O_RDONLY)goto done;
    if(S_ISFIFO(st.st_mode)){rc=-LINUX_ESPIPE;goto done;}
    if(!S_ISREG(st.st_mode)){rc=-LINUX_ENODEV;goto done;}
    if(proc.nr_tasks!=1){rc=-LINUX_EOPNOTSUPP;goto done;}
    off_t end=offset+length;
    rc=wsl030r_resize_check(fd,end);if(rc<0)goto done;
    /* KEEP_SIZE beyond EOF and sparse realization require a different
     * allocation provider. Never report success for those cases here. */
    if((offset<st.st_size&&!extended)||(mode==1&&end>st.st_size&&!wsl030h_enabled())){
      rc=-LINUX_EOPNOTSUPP;goto done;
    }
    if(offset<st.st_size&&(fl&O_ACCMODE)!=O_RDWR){rc=-LINUX_EOPNOTSUPP;goto done;}
    if(offset<st.st_size&&(st.st_flags&UF_COMPRESSED)){rc=-LINUX_EOPNOTSUPP;goto done;}
    if(offset<st.st_size){
      /* Flush delayed writes before querying real extents. Preflight before
       * the metadata lease so unsupported ranges do not clear set-ID. */
      if(fsync(fd)<0){rc=-darwin_to_linux_errno(errno);goto done;}
      rc=wsl030e_backed(fd,offset,end<st.st_size?end:st.st_size);if(rc<0)goto done;
    }
    if(lease<0){rc=wsl023e2_begin(fd,&lease);if(rc<0)goto done;}
    if(mode==1&&end>st.st_size){
      if((fl&O_ACCMODE)!=O_RDWR){rc=-LINUX_EOPNOTSUPP;goto done;}
      rc=wsl030h_keep_tail(fd,&st,end);
      if(!rc)wsl023e2_filecap_only(fd);
      goto done;
    }
    if(offset<st.st_size){
      struct stat locked;
      if(fstat(fd,&locked)<0){rc=-darwin_to_linux_errno(errno);goto done;}
      if(locked.st_size!=st.st_size||locked.st_dev!=st.st_dev||locked.st_ino!=st.st_ino){
        rc=-LINUX_EAGAIN;goto done;
      }
      off_t limit=end<st.st_size?end:st.st_size;
      rc=wsl030e_backed(fd,offset,limit);if(rc<0)goto done;
      if(end<=st.st_size){wsl023e2_filecap_only(fd);rc=0;goto done;}
    }
    struct fstore store={F_ALLOCATEALL,F_PEOFPOSMODE,0,end-st.st_size,0};
    if(fcntl(fd,F_PREALLOCATE,&store)<0){rc=-darwin_to_linux_errno(errno);goto done;}
    struct stat now;
    if(fstat(fd,&now)<0){rc=-darwin_to_linux_errno(errno);goto done;}
    if(now.st_size!=st.st_size){rc=-LINUX_EAGAIN;goto done;}
    length=end;
  }else if(!S_ISREG(st.st_mode)||(fl&O_ACCMODE)==O_RDONLY){
    rc=-LINUX_EINVAL;goto done;
  }
  if(!allocate){
    if(lease<0){rc=wsl023e2_begin(fd,&lease);if(rc<0)goto done;}
    rc=wsl030q_shrink_check(fd,(off_t)length);if(rc<0)goto done;
    rc=wsl030r_resize_check(fd,(off_t)length);if(rc<0)goto done;
  }
  rc=syswrap(ftruncate(fd,(off_t)length));
  if(!rc)wsl023e2_filecap_only(fd);
 done:wsl023e2_end(lease);pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}
DEFINE_SYSCALL(ftruncate, unsigned int, fd, unsigned long, length)
{return wsl023d8_size_change((int)fd,(int64_t)length,false,0,0);}

DEFINE_SYSCALL(flistxattr, int, fd, gaddr_t, list, size_t, size)
{
  if(dw5_enabled())return dw5_flist(fd,list,size);
  return -LINUX_ENOSYS;
}

DEFINE_SYSCALL(flock, int, fd, int, operation)
{
  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(fd))
    return -LINUX_EBADF;

  // Linux's and Darwin's operation are compatible
  return syswrap(flock(fd, operation));
}

DEFINE_SYSCALL(fallocate, int, fd, int, mode, l_off_t, offset, l_off_t, len)
{return wsl023d8_size_change(fd,len,true,mode,offset);}

DEFINE_SYSCALL(sync)
{
  sync();
  return 0;
}

#include "../net/seqcore.h"
static int dw11_borrow_regular(int fd);
static void dw11_return_regular(void);
/* Native probe of the actual descriptor lease, with a fully occupied private
 * table. No guest memory, Hypervisor or artificial retries involved. */
struct dw11_worker_arg {int fd,index,ok;};
static void *dw11_worker(void *arg)
{
    struct dw11_worker_arg *a=arg;
    for(int i=0;i<256;i++){
        int fd=dw11_borrow_regular(a->fd);
        if(fd<0)return NULL;
        uint64_t value=((uint64_t)(a->index+1)<<32)|(unsigned)i,got=0;
        off_t pos=((off_t)a->index*256+i)*8;
        ssize_t w=pwrite(fd,&value,sizeof value,pos);
        ssize_t r=pread(fd,&got,sizeof got,pos);
        dw11_return_regular();
        if(w!=(ssize_t)sizeof value||r!=(ssize_t)sizeof got||got!=value)return NULL;
    }
    a->ok=1;return NULL;
}
static int dw11_native_borrow_test(int limit)
{
    char path[PATH_MAX];
    const char *tmp=getenv("TMPDIR");
    int plen=snprintf(path,sizeof path,"%s/dw11-fd.XXXXXX",(tmp&&tmp[0]=='/')?tmp:"/tmp");
    if(plen<0||(size_t)plen>=sizeof path)return 1;
    int source=mkstemp(path);if(source<0)return 1;
    if(unlink(path)<0){close(source);return 1;}
    int rc=1,n=0,created=0,held[64];pthread_t threads[16];
    struct dw11_worker_arg args[16];
    struct fdtable *t=&proc.fileinfo.vkern_fdtable;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    if(t->size!=64||t->open_fds[0]||register_fd(source,false)<0)goto done;
    for(;n<64;n++){
        int fd=dw_abs_internal_dup_locked(source);
        if(fd<0){fprintf(stderr,"DW11_NATIVE_FILL_FAIL n=%d rc=%d\n",n,fd);goto done;}
        held[n]=fd;
    }
    if(t->open_fds[0]!=UINT64_MAX||t->cloexec_fds[0]!=UINT64_MAX)goto done;
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    for(int i=0;i<16;i++){
        args[i]=(struct dw11_worker_arg){source,i,0};
        if(pthread_create(&threads[i],NULL,dw11_worker,&args[i]))break;
        created++;
    }
    for(int i=0;i<created;i++)pthread_join(threads[i],NULL);
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    if(created!=16||t->open_fds[0]!=UINT64_MAX||t->cloexec_fds[0]!=UINT64_MAX)goto done;
    for(int i=0;i<16;i++)if(!args[i].ok)goto done;
    for(int i=0;i<64;i++)if(fcntl(held[i],F_GETFD)<0)goto done;
    rc=0;
 done:
    for(int i=0;i<n;i++)dw_abs_internal_close_locked(held[i]);
    if(dw_abs_guest_fd_locked(source))dw_close_registered_locked(source);else close(source);
    if(t->open_fds[0]||t->cloexec_fds[0])rc=1;
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    if(!rc){
        /* The caller checks exact baseline FD count separately below. */
        printf("DW11_NATIVE_FULL_POOL_VECTOR_OPS=8192 LIMIT=%d\n",limit);
        puts("DW11_NATIVE_FULL_POOL_LEASE_OK");
    }
    return rc;
}

#include "seq_private_019b6c1.inc"

static bool dw_seq_exact_registered_locked(int fd) {
    struct fdtable *t=&proc.fileinfo.fdtable;
    return in_userfd(fd) && fd>=t->start && fd-t->start<t->size && test_fdbit(t,t->open_fds,fd);
}
static void dw_seq_exact_forget_metadata_locked(int fd) {
    f2forget(fd);dw_reg_forget_locked(fd);
    dw_peer_forget_locked(fd);
}
static void dw_seq_guest_set_cloexec_locked(int fd,bool value) {
    struct fdtable *t=&proc.fileinfo.fdtable;
    if (value) set_fdbit(t,t->cloexec_fds,fd);
    else clear_fdbit(t,t->cloexec_fds,fd);
}
static bool dw_seq_guest_get_cloexec_locked(int fd) {
    struct fdtable *t=&proc.fileinfo.fdtable;
    return test_fdbit(t,t->cloexec_fds,fd);
}
/* Adopt inherited trusted supervisor channels before guest FD registration. */
static int dw_bg_control[DW_BROKER_CLIENTS];
static int dw_bg_index, dw_bg_next=-1;
static bool dw_bg_dynamic;
static int dw_bg_child_control=-1;
static void dw_bg_init(int rootfd) {
    const char *opt=getenv("DARWIN_WSL_BROKER_GUEST_EXPERIMENTAL");
    if(!opt || strcmp(opt,"1"))return;
    const char *p=getenv("DARWIN_WSL_BROKER_FDS");int raw[DW_BROKER_CLIENTS];
    if(!p)goto fail;
    const char *dynamic=getenv("DARWIN_WSL_BROKER_DYNAMIC_FORK_EXPERIMENTAL");
    dw_bg_dynamic=dynamic&&!strcmp(dynamic,"1");
    int count=dw_bg_dynamic?1:DW_BROKER_CLIENTS;
    for(int i=0;i<DW_BROKER_CLIENTS;i++)dw_bg_control[i]=-1;
    for(int i=0;i<count;i++){
        char *end;long n=strtol(p,&end,10);if(end==p||n<3||n>=proc.fileinfo.vkern_fdtable.start||n==rootfd||(*end!=(i==count-1?'\0':',')))goto fail;
        raw[i]=(int)n;for(int j=0;j<i;j++)if(raw[j]==raw[i])goto fail;
        int typ;socklen_t sz=sizeof typ;struct sockaddr_storage a;socklen_t al=sizeof a;
        if(getsockopt(raw[i],SOL_SOCKET,SO_TYPE,&typ,&sz)<0||typ!=SOCK_STREAM||getpeername(raw[i],(struct sockaddr*)&a,&al)<0||a.ss_family!=AF_UNIX)goto fail;
        p=end+1;
    }
    for(int i=0;i<count;i++){dw_bg_control[i]=dw_abs_internal_dup_locked(raw[i]);if(dw_bg_control[i]<0)goto fail;close(raw[i]);}
    dw_bg_mode=true;unsetenv("DARWIN_WSL_BROKER_FDS");return;
fail:
    fprintf(stderr,"DARWIN_WSL_BROKER_INIT_FAILED\n");exit(125);
}
static bool dw_bg_internal(int fd){if(!dw_bg_mode)return false;for(int i=0;i<DW_BROKER_CLIENTS;i++)if(dw_bg_control[i]==fd)return true;return false;}

#include "seq_guest_019b6c2b.inc"

/* Linux x86-64 statx wire layout, independent of Darwin SDK structures. */
struct dw_statx_time { int64_t sec; uint32_t nsec; int32_t reserved; };
struct dw_statx_wire {
  uint32_t mask,blksize; uint64_t attributes;
  uint32_t nlink,uid,gid; uint16_t mode,pad;
  uint64_t ino,size,blocks,attributes_mask;
  struct dw_statx_time atime,btime,ctime,mtime;
  uint32_t rdev_major,rdev_minor,dev_major,dev_minor;
  uint64_t spare[14];
};
_Static_assert(sizeof(struct dw_statx_wire)==256,"Linux statx ABI");
_Static_assert(offsetof(struct dw_statx_wire,atime)==64,"Linux statx timestamp offset");
static void dw_statx_convert(const struct l_newstat *s,struct dw_statx_wire *w)
{
  memset(w,0,sizeof *w);w->mask=0x7ff;w->blksize=s->st_blksize;
  w->nlink=s->st_nlink;w->uid=s->st_uid;w->gid=s->st_gid;w->mode=s->st_mode;
  w->ino=s->st_ino;w->size=s->st_size;w->blocks=s->st_blocks;
  w->atime=(struct dw_statx_time){s->st_atim.tv_sec,s->st_atim.tv_nsec,0};
  w->ctime=(struct dw_statx_time){s->st_ctim.tv_sec,s->st_ctim.tv_nsec,0};
  w->mtime=(struct dw_statx_time){s->st_mtim.tv_sec,s->st_mtim.tv_nsec,0};
  uint64_t d=s->st_dev,r=s->st_rdev;
  w->dev_major=((d>>8)&0xfff)|((d>>32)&0xfffff000);w->dev_minor=(d&255)|((d>>12)&0xffffff00);
  w->rdev_major=((r>>8)&0xfff)|((r>>32)&0xfffff000);w->rdev_minor=(r&255)|((r>>12)&0xffffff00);
}
DEFINE_SYSCALL(statx,int,dirfd,gstr_t,path_ptr,int,flags,unsigned int,mask,gaddr_t,buf)
{
  if(!dw_modern_enabled())return -LINUX_ENOSYS;
  if((flags&~0x7900)||(flags&0x6000)==0x6000||(mask&0x80000000u))return -LINUX_EINVAL;
  char pathname[LINUX_PATH_MAX];
  if(!path_ptr){if(!(flags&0x1000))return -LINUX_EFAULT;pathname[0]=0;}
  else {ssize_t n=strncpy_from_user(pathname,path_ptr,sizeof pathname);if(n<0)return -LINUX_EFAULT;if((size_t)n>=sizeof pathname)return -LINUX_ENAMETOOLONG;}
  struct l_newstat st={0};int rc=dw_stat_path(dirfd,pathname,flags&(0x1000|LINUX_AT_SYMLINK_NOFOLLOW),&st);
  if(rc<0)return rc;
  struct dw_statx_wire w;dw_statx_convert(&st,&w);
  rc=fstatxid(pathname,mask,&w);if(rc)return rc;
  return dw_copy_to_user(buf,&w,sizeof w)?-LINUX_EFAULT:0;
}
/* WSL_023C6_ACCESS_FLAGS: leaf checks on the actual inode, without
 * following the final symlink or re-walking an already open descriptor.
 * This private-root profile deliberately does not infer a per-FD bind ID. */
static bool wsl023c6_mount_active(void);
static int wsl023c6_inode_access(const struct stat *st,int mode,int real)
{
  struct wsl_owner o;int rc;
  if(S_ISLNK(st->st_mode))return 0; /* Linux ordinary symlinks are 0777. */
  if(S_ISREG(st->st_mode)){
    rc=wsl023b6_regular(st,&o);return rc<0?rc:wsl023b6_check(&o,mode,real);
  }
  if(S_ISDIR(st->st_mode)){
    rc=wsl023d1_dir_record(st,&o);if(rc<0)return rc;
    return wsl023b9_dir_permission(&o,mode,real);
  }
  return -LINUX_EOPNOTSUPP;
}
static int wsl023c6_fd_access(int fd,int mode,int real)
{
  struct fdtable *t=&proc.fileinfo.fdtable;
  pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
  struct file *f=fd>=0&&fd<t->size?do_get_file(t,fd):NULL;
  int rc=-LINUX_EBADF;
  if(!f)goto out;
  if(!mode){struct l_newstat st={0};rc=f->ops&&f->ops->fstat?f->ops->fstat(f,&st):-LINUX_EOPNOTSUPP;goto out;}
  if(!wsl_owner_enabled()||!f->ops||f->ops->fstat!=darwinfs_fstat){rc=-LINUX_EOPNOTSUPP;goto out;}
  struct stat st;if(fstat(f->fd,&st)<0){rc=-darwin_to_linux_errno(errno);goto out;}
  if(!wsl023b6_fd_scope(f->fd,&st)){rc=-LINUX_EOPNOTSUPP;goto out;}
  if(mode&2){
    struct statfs fs;
    if(wsl023c6_mount_active()){rc=-LINUX_EOPNOTSUPP;goto out;}
    if(fstatfs(f->fd,&fs)<0){rc=-darwin_to_linux_errno(errno);goto out;}
    if(fs.f_flags&MNT_RDONLY){rc=-LINUX_EROFS;goto out;}
  }
  rc=wsl023c6_inode_access(&st,mode,real);
 out:pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}
static int wsl023c6_cwd_access(int mode,int real)
{
  struct stat st;char physical[PATH_MAX];
  if(fstatat(AT_FDCWD,".",&st,0)<0)return -darwin_to_linux_errno(errno);
  if(!mode)return 0;
  if(!wsl_owner_enabled())return -LINUX_EOPNOTSUPP;
  int rc=wsl_owner_path(AT_FDCWD,".",&st,physical);
  if(rc==-LINUX_EPERM)return -LINUX_EOPNOTSUPP;
  if(rc<0)return rc;
  if(mode&2){struct statfs fs;
    if(wsl023c6_mount_active())return -LINUX_EOPNOTSUPP;
    if(statfs(".",&fs)<0)return -darwin_to_linux_errno(errno);
    if(fs.f_flags&MNT_RDONLY)return -LINUX_EROFS;
  }
  return wsl023c6_inode_access(&st,mode,real);
}
static int wsl023c6_nofollow(int dirfd,const char *name,int mode,int real)
{
  int previous=wsl023c5_access_real;wsl023c5_access_real=real;
  struct path p;int rc=vfs_grab_dir(dirfd,name,LOOKUP_NOFOLLOW,&p);
  if(rc<0)goto out;
  struct stat st;char physical[PATH_MAX];
  if(p.fs->ops->fstatat!=darwinfs_fstatat){rc=-LINUX_EOPNOTSUPP;goto release;}
  if(fstatat(p.dir->fd,p.subpath,&st,AT_SYMLINK_NOFOLLOW)<0){rc=-darwin_to_linux_errno(errno);goto release;}
  if(!mode){rc=0;goto release;}
  if(p.bind_ro&&(mode&2)){rc=-LINUX_EROFS;goto release;}
  if(!wsl_owner_enabled()){rc=-LINUX_EOPNOTSUPP;goto release;}
  rc=wsl_owner_path(p.dir->fd,p.subpath,&st,physical);
  if(rc==-LINUX_EPERM&&!wsl_creation_scope(p.dir->fd,p.subpath)){rc=-LINUX_EOPNOTSUPP;goto release;}
  if(rc<0)goto release;
  rc=wsl023c6_inode_access(&st,mode,real);
 release:vfs_ungrab_dir(&p);
 out:wsl023c5_access_real=previous;return rc;
}
DEFINE_SYSCALL(faccessat2,int,dirfd,gstr_t,path,int,mode,int,flags)
{
  if(!dw_modern_enabled())return -LINUX_ENOSYS;
  if((mode&~7)||(flags&~0x1300))return -LINUX_EINVAL;
  char name[LINUX_PATH_MAX];ssize_t n=strncpy_from_user(name,path,sizeof name);
  if(n<0)return -LINUX_EFAULT;
  if((size_t)n>=sizeof name)return -LINUX_ENAMETOOLONG;
  int real=!(flags&0x200);
  if(*name=='/')dirfd=LINUX_AT_FDCWD;
  if(!*name){
    if(!(flags&0x1000))return -LINUX_ENOENT;
    if(dirfd!=LINUX_AT_FDCWD)return wsl023c6_fd_access(dirfd,mode,real);
    return wsl023c6_cwd_access(mode,real);
  }
  int gate=wsl023d3_dirfd(&dirfd,name);if(gate<0)return gate;
  /* EMPTY_PATH has no effect on a nonempty pathname. Preserve the existing
     synthetic stat path for F_OK + NOFOLLOW. */
  if((flags&0x1100)&&!mode){
    struct l_newstat st={0};int previous=wsl023c5_access_real;
    wsl023c5_access_real=real;int rc=dw_stat_path(dirfd,name,(flags&0x100)?LINUX_AT_SYMLINK_NOFOLLOW:0,&st);
    wsl023c5_access_real=previous;return rc;
  }
  if(flags&0x100)return wsl023c6_nofollow(dirfd,name,mode,real);
  return wsl023c5_faccessat(dirfd,name,mode,real);
}


/* Experimental real host-backed operations. No synthetic success for unsupported flags. */
static int dw5_native_file(int fd, bool dir_ok, struct stat *st)
{
  if(!dw_guest_fd_registered(fd))return -LINUX_EBADF;
  if(dw_seq_guest_is(fd)||dw_seq_ep_is(fd))return -LINUX_EINVAL;
  if(fstat(fd,st)<0)return -darwin_to_linux_errno(errno);
  if(!S_ISREG(st->st_mode)&&!(dir_ok&&S_ISDIR(st->st_mode)))return -LINUX_EINVAL;
  return 0;
}
/* Regular-file vector operations do not need a new host descriptor.
 * Hold a shared fdtable lease until the last host I/O and user copy complete.
 * All registered close/dup2 replacements take the write lock. Readers are
 * concurrent; no rendezvous, broker RPC or blocking pipe I/O under this lease.
 * Lock order for this path: fdtable_lock -> guest mm alloc_lock (uaccess).
 * File mmap validates the descriptor before acquiring alloc_lock. */
static int dw5_borrow_inode(int fd,bool allow_directory)
{
  int rc=-LINUX_EBADF;struct stat st;
  int err=pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
  if(err){fprintf(stderr,"DW12_FDLEASE_LOCK_FAIL fd=%d pthread=%d\n",fd,err);return -darwin_to_linux_errno(err);}
  if(!in_userfd(fd)||!dw_abs_guest_fd_locked(fd))goto fail;
  if(dw_seq_guest_is_locked(fd)||dw_seq_ep_is(fd)){rc=-LINUX_EINVAL;goto fail;}
  if(fstat(fd,&st)<0){rc=-darwin_to_linux_errno(errno);goto fail;}
  if(!S_ISREG(st.st_mode) && !(allow_directory && S_ISDIR(st.st_mode))){rc=-LINUX_EINVAL;goto fail;}
  return fd;
 fail:pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}
static int dw11_borrow_regular(int fd)
{
    return dw5_borrow_inode(fd,false);
}
static void dw11_return_regular(void)
{
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
}

/* The positioned path is thread-safe with respect to descriptor replacement.
 * For offset=-1 use the native OFD's read/write, never lseek+pwrite emulation.
 * Current-position reads preflight destination prefixes; until memory pinning
 * is available, retain the single-task gate for that form. */
/* Inspired by elfuse src/syscall/io.c, io_pwritev_at (Apache-2.0).
 * Unlike its save/write/restore path, use a distinct open file description:
 * neither a local alias nor a forked process loses a concurrent seek.
 * The pathname is only an acquisition hint: identity must match before I/O.
 * Do not close a temporary FD after POSIX record locking has been attempted
 * in this process, since close could release locks on the original inode.
 * All native F_SETLK/F_SETLKW entry points mark the sticky flag first.
 * No claim of support for unlinked or un-reopenable files. */

#include "dw4-native.h"
#include <sys/utsname.h>
static int dw4_backend_for(int fd)
{
    struct stat target;
    struct utsname kernel;
    if (0 == 0 || fstat(fd, &target) < 0 ||
        !S_ISREG(target.st_mode) || target.st_dev != (dev_t)16777221 ||
        uname(&kernel) < 0 || strcmp(kernel.version, "Darwin Kernel Version 24.6.0: Sun Oct 11 23:36:58 PDT 2026; root:xnu-11417.140.69.713.47~2/RELEASE_X86_64") != 0)
        return 0;
    return 0;
}

static ssize_t dw_d3_append_positioned(int fd,const void *buf,size_t len,int status)
{
  struct stat before,after;
  char path[PATH_MAX];
  int result=-1, saved=EOPNOTSUPP, aux=-1;
  int pe=pthread_mutex_lock(&dw_d3_record_lock_gate);
  if(pe){errno=pe;return -1;}
  if(dw_d3_record_lock_seen)goto out;
  if(fstat(fd,&before)<0){saved=errno;goto out;}
  if(!S_ISREG(before.st_mode)||!before.st_nlink)goto out;
  if(fcntl(fd,F_GETPATH,path)<0)goto out;
  int flags=O_WRONLY|O_APPEND|O_CLOEXEC|O_NONBLOCK|O_NOFOLLOW_ANY;
  flags|=status&O_SYNC;
#ifdef O_DSYNC
  flags|=status&O_DSYNC;
#endif
  aux=open(path,flags);
  if(aux<0){saved=(errno==EMFILE||errno==ENFILE)?errno:EOPNOTSUPP;goto out;}
  if(fstat(aux,&after)<0){saved=errno;goto out;}
  if(!S_ISREG(after.st_mode)||!after.st_nlink||before.st_dev!=after.st_dev||before.st_ino!=after.st_ino)goto out;
  /* The host appends the entire contiguous prefix in one native write. */
  ssize_t n=write(aux,buf,len);
  if(n<0)saved=errno;else result=(int)n;
 out:
  if(aux>=0)(void)close(aux);
  pthread_mutex_unlock(&dw_d3_record_lock_gate);
  errno=saved;return result;
}

/* WSL_023D7: scalar positioned I/O. For regular files retain the same
 * descriptor lease and independent append OFD used by positioned vectors.
 * No seek/restore, no shared status-flag changes, no split writes. */
static int wsl023d7_positioned(int fd,gaddr_t addr,size_t count,off_t pos,bool writing)
{
  struct file *typed=get_file(fd);if(typed&&typed->wsl028g2_target)return -LINUX_EINVAL;
  if(pos<0)return -LINUX_EINVAL;
  int pe=pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
  if(pe)return -darwin_to_linux_errno(pe);
  bool leased=true,regular=false;
  struct stat st;int rc=-LINUX_EBADF,fl,lease=-1;unsigned char *buf=NULL;
  if(!in_userfd(fd)||!dw_abs_guest_fd_locked(fd))goto done;
  if(dw_seq_guest_is_locked(fd)||dw_seq_ep_is(fd)){rc=-LINUX_ESPIPE;goto done;}
  if(fstat(fd,&st)<0){rc=-darwin_to_linux_errno(errno);goto done;}
  regular=S_ISREG(st.st_mode);
  fl=fcntl(fd,F_GETFL);
  if(fl<0){rc=-darwin_to_linux_errno(errno);goto done;}
  if(fl&O_EVTONLY){rc=-LINUX_EBADF;goto done;}
  if(S_ISFIFO(st.st_mode)||S_ISSOCK(st.st_mode)){rc=-LINUX_ESPIPE;goto done;}
  if(writing?(fl&O_ACCMODE)==O_RDONLY:(fl&O_ACCMODE)==O_WRONLY){rc=-LINUX_EBADF;goto done;}
  if(S_ISDIR(st.st_mode)){rc=writing?-LINUX_EBADF:-LINUX_EISDIR;goto done;}
  /* Do not hold the global descriptor lease across device I/O, which may
   * block. This retains the older native-device concurrency limitation. */
  if(!regular){pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);leased=false;}
  if(count>WSL023D6_IO_MAX){
    if(!regular){rc=-LINUX_EINVAL;goto done;}
    count=WSL023D6_IO_MAX;
  }
  if(!count&&regular){rc=0;goto done;}
  if(count&&addr>UINT64_MAX-(count-1)){rc=-LINUX_EFAULT;goto done;}
  buf=calloc(count?count:1,1);if(!buf){rc=-LINUX_ENOMEM;goto done;}
  size_t prepared=count,missing=0;
  if(writing&&count){
    missing=dw_copy_from_user(buf,addr,count);
    if(missing>count){rc=-LINUX_EIO;goto done;}
    if(missing&&(!regular||missing==count)){rc=-LINUX_EFAULT;goto done;}
    prepared=count-missing;
  }else if(!writing&&!regular&&count&&dw_check_user_write(addr,count)){
    rc=-LINUX_EFAULT;goto done;
  }
  ssize_t nr;
  if(writing&&regular&&prepared){rc=wsl023e2_begin(fd,&lease);if(rc<0)goto done;}
  int grow=0;
  if(writing&&regular&&prepared){grow=wsl030r_limit(fd,&pos,&prepared,false);if(grow<0){rc=grow;goto done;}}
  if(grow>0)nr=pwrite(fd,buf,prepared,pos);
  else if(writing&&regular&&(fl&O_APPEND)){
    int native=dw4_backend_for(fd);
    nr=native?dw4_append_io(native,fd,buf,prepared,pos):dw_d3_append_positioned(fd,buf,prepared,fl);
  }else if(writing)nr=pwrite(fd,buf,prepared,pos);
  else nr=pread(fd,buf,prepared,pos);
  if(nr<0){rc=-darwin_to_linux_errno(errno);goto done;}
  if((size_t)nr>prepared){rc=-LINUX_EIO;goto done;}
  rc=(int)nr;
  if(writing&&nr>0)wsl023e2_filecap_only(fd);
  if(!writing&&nr>0){
    missing=dw_copy_to_user(addr,buf,(size_t)nr);
    if(missing>(size_t)nr)rc=-LINUX_EIO;
    else if(missing)rc=(size_t)nr>missing?(int)((size_t)nr-missing):-LINUX_EFAULT;
  }
 done:wsl023e2_end(lease);free(buf);if(leased)pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}

static int dw8_vector(int guest,gaddr_t ptr,int count,int64_t pos,bool writing,bool current,unsigned rwflags)
{
  const bool request_append = (rwflags & 16u) != 0;
  if(count<0||count>1024||(!current&&pos<0))return -LINUX_EINVAL;
  if(current&&!writing&&proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
  int fd=dw11_borrow_regular(guest);if(fd<0)return fd;
  int rc=0,f=fcntl(fd,F_GETFL);struct l_iovec *v=NULL;char *b=NULL;
  size_t total=0,cursor=0;
  if(f<0){rc=-darwin_to_linux_errno(errno);goto out;}
  if((f&O_EVTONLY)||(writing&&(f&O_ACCMODE)==O_RDONLY)||(!writing&&(f&O_ACCMODE)==O_WRONLY)){rc=-LINUX_EBADF;goto out;}
  if(!count)goto out;
  v=calloc((size_t)count,sizeof *v);if(!v){rc=-LINUX_ENOMEM;goto out;}
  if(dw_copy_from_user(v,ptr,(size_t)count*sizeof *v)){rc=-LINUX_EFAULT;goto out;}
  for(int i=0;i<count;i++){
    if(v[i].iov_len>16*1024*1024-total){rc=-LINUX_EINVAL;goto out;}
    total+=v[i].iov_len;
  }
  if(!total)goto out;
  if(!current&&(uint64_t)pos>INT64_MAX-total){rc=-LINUX_EINVAL;goto out;}
  b=malloc(total);if(!b){rc=-LINUX_ENOMEM;goto out;}
  if(writing){
    for(int i=0;i<count;i++){
      size_t n=v[i].iov_len;if(!n)continue;
      size_t left=dw_copy_from_user(b+cursor,v[i].iov_base,n);
      if(left>n){rc=-LINUX_EIO;goto out;}
      cursor+=n-left;if(left)break;
    }
    if(!cursor){rc=-LINUX_EFAULT;goto out;}
    if(current&&request_append&&!(f&O_APPEND)){rc=-LINUX_EOPNOTSUPP;goto out;}
    int lease=-1;rc=wsl023e2_begin(fd,&lease);if(rc<0)goto out;
    ssize_t n;
    off_t at=current?-1:(off_t)pos;
    int grow=wsl030r_limit(fd,&at,&cursor,request_append);
    if(grow<0){wsl023e2_end(lease);rc=grow;goto out;}
    if(grow){
        n=pwrite(fd,b,cursor,at);
        if(current&&n>0&&lseek(fd,at+n,SEEK_SET)<0)n=-1;
    } else if (current) {
        n = write(fd, b, cursor);
    } else if (request_append || (f & O_APPEND)) {
        /* Forced append on a plain fd requires an independent O_APPEND OFD.
         * Never toggle the shared flags or emulate append with a seek. */
        int native = (f & O_APPEND) ? dw4_backend_for(fd) : 0;
        if (native)
            n = dw4_append_io(native, fd, b, cursor, pos);
        else
            n = dw_d3_append_positioned(fd, b, cursor, f);
    } else {
        n = pwrite(fd, b, cursor, pos);
    }
    rc=n<0?-darwin_to_linux_errno(errno):(int)n;
    if(n>0)wsl023e2_filecap_only(fd);
    wsl023e2_end(lease);
    /* ELFUSE sync-after-write, with the original fd lease held through fsync.
     * Darwin fsync also covers DSYNC. HIPRI is advisory. */
    if (n>0 && (rwflags & 6u)) {
        int synced;
        do { synced=fsync(fd); } while (synced<0 && errno==EINTR);
        if (synced<0) rc=-darwin_to_linux_errno(errno);
    }
  }else{
    size_t requested=total;
    if(current){
      requested=0;
      for(int i=0;i<count;i++){
        size_t k=v[i].iov_len;if(!k)continue;
        size_t missing=dw_check_user_write(v[i].iov_base,k);
        if(missing>k){rc=-LINUX_EIO;goto out;}
        requested+=k-missing;if(missing)break;
      }
      if(!requested){rc=-LINUX_EFAULT;goto out;}
    }
    ssize_t n=current?read(fd,b,requested):pread(fd,b,requested,pos);
    if(n<0){rc=-darwin_to_linux_errno(errno);goto out;}
    size_t left=(size_t)n;
    for(int i=0;i<count&&left;i++){
      size_t k=v[i].iov_len<left?v[i].iov_len:left;if(!k)continue;
      size_t missing=dw_copy_to_user(v[i].iov_base,b+cursor,k);
      if(missing>k){rc=-LINUX_EIO;goto out;}
      cursor+=k-missing;left-=k-missing;
      if(missing){rc=cursor?(int)cursor:-LINUX_EFAULT;goto out;}
    }
    rc=(int)cursor;
  }
 out:free(b);free(v);dw11_return_regular();return rc;
}
/* x86-64 ABI: arg4 carries the entire signed offset; arg5 is unused. */
DEFINE_SYSCALL(preadv,int,fd,gaddr_t,ptr,int,count,uint64_t,pos,uint64_t,high)
{(void)high;if(!dw5_enabled())return -LINUX_ENOSYS;return dw8_vector(fd,ptr,count,(int64_t)pos,false,false,false);}
DEFINE_SYSCALL(pwritev,int,fd,gaddr_t,ptr,int,count,uint64_t,pos,uint64_t,high)
{(void)high;if(!dw5_enabled())return -LINUX_ENOSYS;return dw8_vector(fd,ptr,count,(int64_t)pos,true,false,false);}
DEFINE_SYSCALL(preadv2,int,fd,gaddr_t,ptr,int,count,uint64_t,pos,uint64_t,high,int,flags)
{(void)high;if(!dw5_enabled())return -LINUX_ENOSYS;if(flags & ~7u)return -LINUX_EOPNOTSUPP;return dw8_vector(fd,ptr,count,(int64_t)pos,false,pos==UINT64_MAX,false);}
DEFINE_SYSCALL(pwritev2,int,fd,gaddr_t,ptr,int,count,uint64_t,pos,uint64_t,high,int,flags)
{(void)high;if(!dw5_enabled())return -LINUX_ENOSYS;if(flags & ~23u)return -LINUX_EOPNOTSUPP;return dw8_vector(fd,ptr,count,(int64_t)pos,true,pos==UINT64_MAX,flags);}
/* No-symlink resolve: unlike a preflight-only walk, the actual Darwin open
 * also forbids following symlinks in any path component. Preserve the existing
 * APFS name mapping and virtual owner creation path. This is not a sandbox. */
static int dw_d2_open_nosymlink(int dirfd,gstr_t ptr,int flags,int mode)
{
#ifndef O_NOFOLLOW_ANY
  return -LINUX_EOPNOTSUPP;
#else
  char name[LINUX_PATH_MAX];ssize_t n=strncpy_from_user(name,ptr,sizeof name);
  if(n<0)return -LINUX_EFAULT;if((size_t)n>=sizeof name)return -LINUX_ENAMETOOLONG;
  if(!*name)return -LINUX_ENOENT;
  int gate=wsl023d3_dirfd(&dirfd,name);if(gate<0)return gate;
  /* Do not silently bypass a synthetic VFS provider. */
  if(wsl023b9b_host_component(name,"/proc")||wsl023b9b_host_component(name,"/dev"))return -LINUX_EOPNOTSUPP;
  int err=pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);if(err)return -darwin_to_linux_errno(err);
  int rc;struct path p;
  if(!wsl026c_fd_room(1)){rc=-LINUX_EMFILE;goto done;}
  if(name[0]!='/'&&dirfd!=LINUX_AT_FDCWD&&!dw_abs_guest_fd_locked(dirfd)){rc=-LINUX_EBADF;goto done;}
  rc=vfs_grab_dir(name[0]=='/'?LINUX_AT_FDCWD:dirfd,name,LOOKUP_NO_SYMLINKS,&p);
  if(rc<0)goto done;
  if(p.fs->ops->openat!=darwinfs_openat){rc=-LINUX_EOPNOTSUPP;vfs_ungrab_dir(&p);goto done;}
  if(wsl023c8_open_ro_denied(p.bind_ro,flags)){rc=-LINUX_EROFS;vfs_ungrab_dir(&p);goto done;}
  rc=dw_d2_darwin_open(p.dir,p.subpath,flags,mode,O_NOFOLLOW_ANY);
  if(rc>=0&&(flags&LINUX_O_TRUNC)&&!(flags&LINUX_O_PATH))wsl023e2_filecap_only(rc);
  vfs_ungrab_dir(&p);
  if(rc>=0){int reg=register_fd(rc,flags&LINUX_O_CLOEXEC);if(reg<0){dw_epoll_host_close(rc);rc=reg;}}
 done:pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
#endif
}

DEFINE_SYSCALL(openat2,int,dirfd,gstr_t,path,gaddr_t,how,size_t,size)
{
  if(!dw5_enabled())return -LINUX_ENOSYS;
  if(size<24)return -LINUX_EINVAL;if(size>4096)return -LINUX_E2BIG;
  if(how>UINT64_MAX-size)return -LINUX_EFAULT;
  uint64_t a[3];if(dw_copy_from_user(a,how,sizeof a))return -LINUX_EFAULT;
  for(size_t i=24;i<size;){
    unsigned char tail[64];size_t n=sizeof tail;
    if(n>size-i)n=size-i;
    size_t page=4096-((how+i)&4095);if(n>page)n=page;
    if(dw_copy_from_user(tail,how+i,n))return -LINUX_EFAULT;
    for(size_t j=0;j<n;j++)if(tail[j])return -LINUX_E2BIG;
    i+=n;
  }
  const uint64_t mask=3|LINUX_O_CREAT|LINUX_O_EXCL|LINUX_O_NOCTTY|LINUX_O_TRUNC|LINUX_O_APPEND|LINUX_O_NONBLOCK|LINUX_O_DIRECTORY|LINUX_O_NOFOLLOW|LINUX_O_CLOEXEC|LINUX_O_LARGEFILE;
  /* Linux x86-64 UAPI flags known to this profile, including unsupported O_PATH/O_TMPFILE.
     Unknown bits are invalid, not merely unsupported. 0x100000000 is OPENAT2_REGULAR. */
  const uint64_t known=3|00100ULL|00200ULL|00400ULL|01000ULL|02000ULL|04000ULL|010000ULL|020000ULL|040000ULL|0100000ULL|0200000ULL|0400000ULL|01000000ULL|02000000ULL|04000000ULL|010000000ULL|020000000ULL|0x100000000ULL;
  if((a[0]&~known)||(a[2]&~0x3fULL)||((a[2]&0x18)==0x18))return -LINUX_EINVAL;
  const uint64_t pathmask=LINUX_O_PATH|LINUX_O_CLOEXEC|LINUX_O_DIRECTORY|LINUX_O_NOFOLLOW;
  const uint64_t tmpbit=020000000ULL;
  if(a[1]&~07777ULL)return -LINUX_EINVAL;
  if(a[0]&LINUX_O_PATH){
    /* Unlike legacy openat, openat2 rejects unrelated O_PATH flags. */
    if((a[0]&~pathmask)||a[1])return -LINUX_EINVAL;
    /* RESOLVE_NO_SYMLINKS + O_PATH|O_NOFOLLOW needs a distinct leaf policy.
       Do not weaken the existing resolver or silently ignore resolve flags. */
    if(a[2])return -LINUX_EOPNOTSUPP;
    return sys_openat(dirfd,path,(int)a[0],0);
  }
  if((a[0]&3)==3)return -LINUX_EINVAL;
  if((a[0]&LINUX_O_CREAT)&&(a[0]&LINUX_O_DIRECTORY))return -LINUX_EINVAL;
  if(a[0]&tmpbit){
    if(!(a[0]&LINUX_O_DIRECTORY)||!(a[0]&3))return -LINUX_EINVAL;
    return -LINUX_EOPNOTSUPP;
  }
  if(!(a[0]&LINUX_O_CREAT)&&a[1])return -LINUX_EINVAL;
  if((a[2]&&a[2]!=4&&a[2]!=6)||a[0]&~mask)return -LINUX_EOPNOTSUPP;
  if(a[2])return dw_d2_open_nosymlink(dirfd,path,(int)a[0],(int)a[1]);
  return sys_openat(dirfd,path,(int)a[0],(int)a[1]);
}
DEFINE_SYSCALL(renameat2,int,oldfd,gstr_t,oldptr,int,newfd,gstr_t,newptr,unsigned int,flags)
{
  if(!dw5_enabled())return -LINUX_ENOSYS;
  if(flags>2)return -LINUX_EINVAL;
  char a[LINUX_PATH_MAX],b[LINUX_PATH_MAX];ssize_t n=strncpy_from_user(a,oldptr,sizeof a);if(n<0)return -LINUX_EFAULT;if((size_t)n>=sizeof a)return -LINUX_ENAMETOOLONG;
  n=strncpy_from_user(b,newptr,sizeof b);if(n<0)return -LINUX_EFAULT;if((size_t)n>=sizeof b)return -LINUX_ENAMETOOLONG;
  if(!*a||!*b)return -LINUX_ENOENT;
  int gate=wsl023d3_dirfd(&oldfd,a);if(gate<0)return gate;
  gate=wsl023d3_dirfd(&newfd,b);if(gate<0)return gate;
  int busy=fguard(a);if(!busy)busy=fguard(b);if(busy)return busy;
  struct path x,y;int rc=vfs_grab_dir(oldfd,a,LOOKUP_NOFOLLOW,&x);if(rc<0)return rc;
  rc=vfs_grab_dir(newfd,b,LOOKUP_NOFOLLOW,&y);if(rc<0)goto done;
  if(x.bind_ro||y.bind_ro)rc=-LINUX_EROFS;else if(x.fs!=y.fs)rc=-LINUX_EXDEV;
  else if(x.fs->ops->renameat!=darwinfs_renameat)rc=-LINUX_EOPNOTSUPP;
  else rc=wsl023c8_rename(x.dir,x.subpath,y.dir,y.subpath,flags);
  vfs_ungrab_dir(&y);
 done:vfs_ungrab_dir(&x);return rc;
}
DEFINE_SYSCALL(fchmodat2,int,dirfd,gstr_t,path,l_mode_t,mode,int,flags)
{
  if(!dw5_enabled())return -LINUX_ENOSYS;
  if(flags&~0x1100)return -LINUX_EINVAL;
  char a[LINUX_PATH_MAX];ssize_t n=strncpy_from_user(a,path,sizeof a);
  if(n<0)return -LINUX_EFAULT;
  if((size_t)n>=sizeof a)return -LINUX_ENAMETOOLONG;
  if(!*a){
    if(!(flags&0x1000))return -LINUX_ENOENT;
    return dirfd==LINUX_AT_FDCWD?wsl023c7_mutate_cwd(true,mode,0,0):wsl023c7_mutate_fd(dirfd,true,mode,0,0);
  }
  int gate=wsl023d3_dirfd(&dirfd,a);if(gate<0)return gate;
  if(flags&0x100){
    struct path p;int rc=vfs_grab_dir(dirfd,a,LOOKUP_NOFOLLOW,&p);
    if(rc<0)return rc;
    struct stat st;char physical[PATH_MAX];
    if(p.bind_ro)rc=-LINUX_EROFS;
    else if(p.fs->ops->fchmodat!=darwinfs_fchmodat)rc=-LINUX_EOPNOTSUPP;
    else if(fstatat(p.dir->fd,p.subpath,&st,AT_SYMLINK_NOFOLLOW)<0)rc=-darwin_to_linux_errno(errno);
    else if(S_ISLNK(st.st_mode)||!wsl_owner_enabled())rc=-LINUX_EOPNOTSUPP;
    else if(!wsl_owner_supported(&st))rc=-LINUX_EOPNOTSUPP;
    else {
      rc=wsl_owner_path(p.dir->fd,p.subpath,&st,physical);
      if(rc==-LINUX_EPERM)rc=-LINUX_EOPNOTSUPP;
      if(!rc)rc=wsl023c7_chmod_managed_at(p.dir->fd,p.subpath,&st,mode);
    }
    vfs_ungrab_dir(&p);return rc;
  }
  return sys_fchmodat(dirfd,path,mode);
}

#include <sys/attr.h>
/* WSL_023G1E: the APFS birth timestamp is an inode identity component.
 * Explicitly retain it while setting Linux atime/mtime. Some Darwin
 * implementations clamp creation to mtime even with both attributes set;
 * restore creation alone if necessary, under the managed metadata lock.
 * The caller validates the metadata record first. */
static bool g1e_equal(struct timespec a,struct timespec b)
{return a.tv_sec==b.tv_sec&&a.tv_nsec==b.tv_nsec;}
static int g1e_set_native(int fd,const struct stat *before,
                         const struct timespec values[2],unsigned mask)
{
    struct attrlist a={0};a.bitmapcount=ATTR_BIT_MAP_COUNT;
    struct timespec data[3];size_t n=0;
    if(!mask)return 0;
    if(mask&2){a.commonattr|=ATTR_CMN_CRTIME|ATTR_CMN_MODTIME;
        data[n++]=before->st_birthtimespec;data[n++]=values[1];}
    if(mask&1){a.commonattr|=ATTR_CMN_ACCTIME;data[n++]=values[0];}
    if(fsetattrlist(fd,&a,data,n*sizeof data[0],0)<0)return -1;
    struct stat after;if(fstat(fd,&after)<0)return -1;
    if(!g1e_equal(after.st_birthtimespec,before->st_birthtimespec)){
        struct attrlist birth={0};birth.bitmapcount=ATTR_BIT_MAP_COUNT;
        birth.commonattr=ATTR_CMN_CRTIME;
        struct timespec t=before->st_birthtimespec;
        if(fsetattrlist(fd,&birth,&t,sizeof t,0)<0)return -1;
        if(fstat(fd,&after)<0)return -1;
    }
    if(after.st_dev!=before->st_dev||after.st_ino!=before->st_ino||
       !g1e_equal(after.st_birthtimespec,before->st_birthtimespec)||
       ((mask&1)&&!g1e_equal(after.st_atimespec,values[0]))||
       ((mask&2)&&!g1e_equal(after.st_mtimespec,values[1]))){errno=EIO;return -1;}
    return 0;
}

/* Managed timestamp updates use the existing inode record and DAC model.
 * Never invent a replacement record after a missing-key error. */
static int g1e_times_fd(int fd,const struct l_timespec *times,bool managed)
{
    struct timespec v[2]={{0}};unsigned mask=0;bool now_only=true;
    for(int i=0;i<2;i++){
        long ns=times?times[i].tv_nsec:LINUX_UTIME_NOW;
        if(ns==LINUX_UTIME_OMIT)continue;
        mask|=1u<<i;
        if(ns!=LINUX_UTIME_NOW){now_only=false;v[i].tv_sec=times[i].tv_sec;v[i].tv_nsec=ns;}
    }
    if(!mask)return 0;
    if(!managed){
        for(int i=0;i<2;i++){
            long ns=times?times[i].tv_nsec:LINUX_UTIME_NOW;
            if(ns==LINUX_UTIME_NOW)v[i].tv_nsec=UTIME_NOW;
            else if(ns==LINUX_UTIME_OMIT)v[i].tv_nsec=UTIME_OMIT;
        }
        return syswrap(futimens(fd,v));
    }
    int lock=wsl023b5_lock();if(lock<0)return -darwin_to_linux_errno(errno);
    int rc=0;struct stat st,overlay;struct wsl_owner o;
    if(fstat(fd,&st)<0){rc=-darwin_to_linux_errno(errno);goto done;}
    if(!wsl_owner_supported(&st)){rc=-LINUX_EOPNOTSUPP;goto done;}
    overlay=st;rc=wsl023d2_overlay(&overlay);if(rc<0)goto done;
    rc=wsl023b5_read(&st,&o);if(rc<0)goto done;
    uint32_t uid;bool member;wsl023b6_cred(0,o.gid,&uid,&member);
    if(uid&&uid!=o.uid){
        /* Mixed NOW/OMIT requires ownership, unlike both NOW. */
        if(!now_only||mask!=3){rc=-LINUX_EPERM;goto done;}
        if(S_ISLNK(st.st_mode))rc=0;
        else if(S_ISDIR(st.st_mode))rc=wsl023b9_dir_permission(&o,2,0);
        else rc=wsl023b6_check(&o,2,0);
        if(rc<0)goto done;
    }
    struct timespec now;
    if(now_only|| (times&&(times[0].tv_nsec==LINUX_UTIME_NOW||times[1].tv_nsec==LINUX_UTIME_NOW))){
        if(clock_gettime(CLOCK_REALTIME,&now)<0){rc=-darwin_to_linux_errno(errno);goto done;}
        for(int i=0;i<2;i++)if(!times||times[i].tv_nsec==LINUX_UTIME_NOW)v[i]=now;
    }
    if(g1e_set_native(fd,&st,v,mask)<0){
        int e=errno;struct stat failed;
        /* Best effort restore after a partial native update; do not hide error. */
        if(fstat(fd,&failed)==0&&(!g1e_equal(failed.st_birthtimespec,st.st_birthtimespec)||
            !g1e_equal(failed.st_mtimespec,st.st_mtimespec)||!g1e_equal(failed.st_atimespec,st.st_atimespec))){
            struct timespec old[2]={st.st_atimespec,st.st_mtimespec};
            if(g1e_set_native(fd,&st,old,3)<0)e=EIO;
        }
        rc=-darwin_to_linux_errno(e);goto done;
    }
    struct stat after;
    if(fstat(fd,&after)<0)rc=-darwin_to_linux_errno(errno);
    else rc=wsl023d2_overlay(&after);
 done:close(lock);return rc;
}
int wsl023g1e_utimens(int dirfd,const char *name,const struct l_timespec *times,int flags)
{
    if(flags&~0x1100)return -LINUX_EINVAL;
    if(times){for(int i=0;i<2;i++){
        long ns=times[i].tv_nsec;
        if(ns!=LINUX_UTIME_NOW&&ns!=LINUX_UTIME_OMIT&&(ns<0||ns>=1000000000L))return -LINUX_EINVAL;
    }
    if(times[0].tv_nsec==LINUX_UTIME_OMIT&&times[1].tv_nsec==LINUX_UTIME_OMIT)return 0;
    }
    if(!name||(!*name&&(flags&0x1000)&&dirfd!=LINUX_AT_FDCWD)){
        if(!name&&(flags&LINUX_AT_SYMLINK_NOFOLLOW))return -LINUX_EINVAL;
        pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
        struct fdtable *t=&proc.fileinfo.fdtable;
        struct file *f=dirfd>=0&&dirfd<t->size?do_get_file(t,dirfd):NULL;
        int rc=-LINUX_EBADF;
        if(f){struct stat st;
            if(!f->ops||f->ops->fstat!=darwinfs_fstat)rc=-LINUX_EOPNOTSUPP;
            else if(fstat(f->fd,&st)<0)rc=-darwin_to_linux_errno(errno);
            else if(!wsl_owner_supported(&st))rc=-LINUX_EOPNOTSUPP;
            else {bool managed=wsl_owner_enabled()&&wsl023b6_fd_scope(f->fd,&st);
                rc=managed&&wsl023c6_mount_active()?-LINUX_EOPNOTSUPP:g1e_times_fd(f->fd,times,managed);}
        }
        pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
    }
    if(!*name){if(!(flags&0x1000))return -LINUX_ENOENT;name=".";}
    int rc=wsl023d3_dirfd(&dirfd,name);if(rc<0)return rc;
    struct path p;rc=vfs_grab_dir(dirfd,name,flags&LINUX_AT_SYMLINK_NOFOLLOW?LOOKUP_NOFOLLOW:0,&p);if(rc<0)return rc;
    int fd=-1;struct stat st,actual;char physical[PATH_MAX];bool managed=false;
    if(p.bind_ro){rc=-LINUX_EROFS;goto path_done;}
    if(p.fs->ops->openat!=darwinfs_openat||wsl023f2_native_path(p.subpath)){rc=-LINUX_EOPNOTSUPP;goto path_done;}
    if(fstatat(p.dir->fd,p.subpath,&st,AT_SYMLINK_NOFOLLOW)<0){rc=-darwin_to_linux_errno(errno);goto path_done;}
    if(!wsl_owner_supported(&st)){rc=-LINUX_EOPNOTSUPP;goto path_done;}
    if(S_ISLNK(st.st_mode)&&!(flags&LINUX_AT_SYMLINK_NOFOLLOW)){rc=-LINUX_EAGAIN;goto path_done;}
    if(wsl_owner_enabled()){
        rc=wsl_owner_path(p.dir->fd,p.subpath,&st,physical);
        if(rc<0&&rc!=-LINUX_EPERM)goto path_done;
        managed=rc==0;
    }
    fd=openat(p.dir->fd,p.subpath,O_CLOEXEC|O_NONBLOCK|(S_ISLNK(st.st_mode)?O_SYMLINK:(O_RDONLY|O_NOFOLLOW)));
    if(fd<0){rc=-darwin_to_linux_errno(errno);goto path_done;}
    if(fstat(fd,&actual)<0){rc=-darwin_to_linux_errno(errno);goto path_done;}
    if(actual.st_dev!=st.st_dev||actual.st_ino!=st.st_ino||
       (actual.st_mode&S_IFMT)!=(st.st_mode&S_IFMT)||!g1e_equal(actual.st_birthtimespec,st.st_birthtimespec)){
        rc=-LINUX_EAGAIN;goto path_done;
    }
    if(managed&&!wsl_owner_scope(fd)){rc=-LINUX_EAGAIN;goto path_done;}
    rc=g1e_times_fd(fd,times,managed);
 path_done:if(fd>=0)close(fd);vfs_ungrab_dir(&p);return rc;
}

DEFINE_SYSCALL(truncate,gstr_t,path,int64_t,length)
{
  if(!dw5_enabled())return -LINUX_ENOSYS;
  if(length<0)return -LINUX_EINVAL;
  if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
  int fd=(int)sys_openat(LINUX_AT_FDCWD,path,LINUX_O_WRONLY|LINUX_O_NONBLOCK|LINUX_O_CLOEXEC,0);if(fd<0)return fd;
  int rc=wsl023d8_size_change(fd,length,false,0,0);(void)user_close(fd);return rc;
}
DEFINE_SYSCALL(readahead,int,fd,int64_t,offset,size_t,count)
{
  if(!dw5_enabled())return -LINUX_ENOSYS;
  if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
  struct stat st;int rc=dw5_native_file(fd,false,&st);if(rc<0)return rc;
  if(offset<0)return -LINUX_EINVAL;if(!count)return 0;
  if(count>INT_MAX)count=INT_MAX;
  struct radvisory r={.ra_offset=offset,.ra_count=(int)count};return syswrap(fcntl(fd,F_RDADVISE,&r));
}
/* Only user.* is exposed: never reveal host ownership or security metadata. */
/* Guest metadata only. Never interpreted by exec or granted to Darwin. */
#define MAC_CAP_KEY "org.fmorea.wsl.filecap.v2"
#define MAC_CAP_BIT (1u<<31)
static int g5on(void);
static int mac_caps(void){
 const char *v=getenv("DARWIN_WSL_FILECAP_021D");
 return v&&!strcmp(v,"1")&&g5on();
}
void mac_drop_filecap(int fd){
 int saved=errno;wsl023e1_after_write(fd);errno=saved;
 wsl023e2_filecap_only(fd);
}
static void wsl023e2_filecap_only(int fd){
 int saved=errno;
 const char *v=getenv("DARWIN_WSL_INVALIDATE_021F");
 if(v&&!strcmp(v,"1")){
  struct stat st;char path[PATH_MAX];
  if(!fstat(fd,&st)&&S_ISREG(st.st_mode)&&fcntl(fd,F_GETPATH,path)>=0&&wsl_cs_inside(path)){
   if(fremovexattr(fd,MAC_CAP_KEY,0)<0&&errno!=ENOATTR&&errno!=ENOTSUP)
    dw_host_trace("FILECAP_INVALIDATION_ERROR errno=%d",errno);
  }
 }
 errno=saved;
}
static int mac_cap_valid(const void *data,size_t n){
 uint32_t h=0;
 if(n!=20||!data)return 0;
 memcpy(&h,data,sizeof h);
 return (h&~1u)==0x02000000u;
}
static int dw5_xname(gaddr_t ptr,char *name)
{
  ssize_t n=strncpy_from_user(name,ptr,256);if(n<0)return -LINUX_EFAULT;if(n>=256)return -LINUX_ERANGE;
  if(mac_caps()&&!strcmp(name,"security.capability"))return 0;
  if(strncmp(name,"user.",5)||!name[5])return -LINUX_EOPNOTSUPP;return 0;
}
static int dw5_xerr(void){return errno==ENOATTR?-LINUX_ENODATA:-darwin_to_linux_errno(errno);}
/* Linux user.* permission is based on the inode, not the access mode of
 * the host descriptor. Apply the existing virtual DAC to managed inodes.
 * Host providers keep their existing native permissions. */
static int wsl026b_user_xattr_access(int fd,const char *path,int op)
{
  struct stat st; char physical[PATH_MAX];
  if (!wsl_owner_enabled()&&!wsl030z_enabled()) return 0;
  if (path) {
    if(!wsl_owner_enabled())return 0;
    if (lstat(path,&st)<0) return -darwin_to_linux_errno(errno);
    if (!S_ISREG(st.st_mode)&&!S_ISDIR(st.st_mode)) return 0;
    int rc=wsl_owner_path(AT_FDCWD,path,&st,physical);
    if (rc==-LINUX_EPERM) return 0;
    if (rc<0) return rc;
  } else {
    if (fstat(fd,&st)<0) return -darwin_to_linux_errno(errno);
    int v=wsl030ac_overlay(fd,&st);if(v<0)return v;
    if(v){struct wsl_owner o={0};o.uid=st.st_uid;o.gid=st.st_gid;o.mode=st.st_mode&07777;
      return wsl023b6_check(&o,op?2:4,0);}
    if (!wsl_owner_enabled()||!wsl023b6_fd_scope(fd,&st)) return 0;
  }
  return wsl023c6_inode_access(&st,op?2:4,0);
}
static int dw5_xattr_held(int fd,const char *path,gaddr_t nameptr,gaddr_t val,size_t size,int flags,int op)
{
  int rc=0;
  char name[256];rc=dw5_xname(nameptr,name);if(rc<0)return rc;
  int cap=!strcmp(name,"security.capability");
  if(op==1&&(flags<0||flags>3))return -LINUX_EINVAL;
  if(!cap){rc=wsl026b_user_xattr_access(fd,path,op);if(rc<0)return rc;}
  if(cap){
    if(op&&!g5allowed(31))return -LINUX_EPERM;
    char real[PATH_MAX];struct stat st;
    if(path){
      if(lstat(path,&st)<0||!realpath(path,real))return -darwin_to_linux_errno(errno);
    }else if(fstat(fd,&st)<0||fcntl(fd,F_GETPATH,real)<0)return -darwin_to_linux_errno(errno);
    if(!wsl_cs_inside(real))return -LINUX_EOPNOTSUPP;
    if(!S_ISREG(st.st_mode))return op?-LINUX_EINVAL:-LINUX_ENODATA;
    strcpy(name,MAC_CAP_KEY);
    if(op==1&&size!=20)return -LINUX_EINVAL;
  }
  if(op==2)return (path ? removexattr(path,name,XATTR_NOFOLLOW) : fremovexattr(fd,name,0))<0?dw5_xerr():0;
  if(flags<0||flags>3)return -LINUX_EINVAL;
  if(size>65536){if(op==1)return -LINUX_E2BIG;size=65536;}
  void *buf=size?malloc(size):NULL;if(size&&!buf)return -LINUX_ENOMEM;
  if(op==1){if(size&&dw_copy_from_user(buf,val,size))rc=-LINUX_EFAULT;else if(cap&&!mac_cap_valid(buf,size))rc=-LINUX_EINVAL;else if(flags==3){
    /* Linux CREATE|REPLACE is unsatisfiable, but the error depends on existence.
       Query only, never attempt to modify the value. Preserve unrelated host errors. */
    ssize_t n=(path ? getxattr(path,name,NULL,0,0,XATTR_NOFOLLOW) : fgetxattr(fd,name,NULL,0,0,0));rc=n<0?dw5_xerr():-LINUX_EEXIST;
  }else rc=(path ? setxattr(path,name,buf?buf:name,size,0,XATTR_NOFOLLOW|(flags==1?XATTR_CREATE:flags==2?XATTR_REPLACE:0)) : fsetxattr(fd,name,buf,size,0,flags==1?XATTR_CREATE:flags==2?XATTR_REPLACE:0))<0?dw5_xerr():0;}
  else{ssize_t n=(path ? getxattr(path,name,buf,size,0,XATTR_NOFOLLOW) : fgetxattr(fd,name,buf,size,0,0));if(n<0)rc=dw5_xerr();else if(size&&(size_t)n>size)rc=-LINUX_ERANGE;else if(size&&n&&dw_copy_to_user(val,buf,n))rc=-LINUX_EFAULT;else rc=(int)n;}
  free(buf);return rc;
}
static int dw5_flist_held(int fd,const char *path,gaddr_t ptr,size_t cap)
{
  int rc=0;
  ssize_t n=(path ? listxattr(path,NULL,0,XATTR_NOFOLLOW) : flistxattr(fd,NULL,0,0));if(n<0)return dw5_xerr();if(!n)return 0;if(n>1024*1024)return -LINUX_E2BIG;
  size_t bytes=(size_t)n;
  char *b=NULL;
  for (;;) {
    char *next=realloc(b,bytes);
    if(!next){rc=-LINUX_ENOMEM;goto out;}
    b=next;
    n=(path ? listxattr(path,b,bytes,XATTR_NOFOLLOW) : flistxattr(fd,b,bytes,0));
    if(n>=0)break;
    if(errno!=ERANGE || bytes>=1024*1024){rc=dw5_xerr();goto out;}
    bytes=bytes>512*1024 ? 1024*1024 : bytes*2;
  }
  size_t w=0;for(size_t i=0;i<(size_t)n;){char *end=memchr(b+i,0,(size_t)n-i);if(!end){rc=-LINUX_EIO;goto out;}size_t k=(size_t)(end-(b+i))+1;if(k>6&&!memcmp(b+i,"user.",5)){memmove(b+w,b+i,k);w+=k;}
  else if(mac_caps()&&!strcmp(b+i,MAC_CAP_KEY)){
    memcpy(b+w,"security.capability",sizeof("security.capability"));
    w+=sizeof("security.capability");
  }i+=k;}
  if(!cap)rc=(int)w;else if(w>cap)rc=-LINUX_ERANGE;else if(w&&dw_copy_to_user(ptr,b,w))rc=-LINUX_EFAULT;else rc=(int)w;
 out:free(b);return rc;
}
static int dw5_xattr(int fd,gaddr_t nameptr,gaddr_t val,size_t size,int flags,int op)
{
    int host = dw5_borrow_inode(fd,true);
    if (host < 0) return host;
    int result = wsl023g2a_pathfd(host)?-LINUX_EBADF:dw5_xattr_held(host,NULL,nameptr,val,size,flags,op);
    dw11_return_regular();
    return result;
}
static int dw5_flist(int fd,gaddr_t ptr,size_t cap)
{
    int host = dw5_borrow_inode(fd,true);
    if (host < 0) return host;
    int result = wsl023g2a_pathfd(host)?-LINUX_EBADF:dw5_flist_held(host,NULL,ptr,cap);
    dw11_return_regular();
    return result;
}
DEFINE_SYSCALL(fremovexattr,int,fd,gaddr_t,name)
{if(!dw5_enabled())return -LINUX_ENOSYS;return dw5_xattr(fd,name,0,0,0,2);}
/* Darwin WSL adapter inspired by elfuse src/syscall/io.c, copy_fd_range.
 * Upstream: https://github.com/sysprog21/elfuse (Apache-2.0).
 * Implementation here is independently written for Noah's fd/uaccess ABI.
 * No AArch64, Rosetta, or elfuse runtime dependencies.
 * Single guest task only: the native read/write cursor is shared with any
 * other processes holding the OFD; a short-write rewind cannot be atomic
 * against external OFD users. Explicit-offset copies remain bounded as before.
 */
static ssize_t dw_d1_copy_chunk(int src,int dst,void *buf,size_t len,
                               int64_t x,int64_t y,bool current_in,bool current_out)
{
  ssize_t nr=current_in?read(src,buf,len):pread(src,buf,len,(off_t)x);
  if(nr<=0)return nr;
  int lease=-1,guard=wsl023e2_begin(dst,&lease);
  if(guard<0){
    if(current_in)(void)lseek(src,-nr,SEEK_CUR);
    /* Translate a guest error without feeding it into Darwin errno. */
    errno=EIO;return -1;
  }
  ssize_t nw=wsl030r_write(dst,buf,(size_t)nr,current_out?-1:(off_t)y,false);
  if(nw>0)wsl023e2_filecap_only(dst);
  wsl023e2_end(lease);
  int saved=errno;
  ssize_t used=nw>0?nw:0;
  if(current_in && used<nr && lseek(src,(off_t)(used-nr),SEEK_CUR)<0)return -1;
  if(nw<0)errno=saved;
  return nw;
}
DEFINE_SYSCALL(copy_file_range,int,src,gaddr_t,src_off,int,dst,gaddr_t,dst_off,size_t,len,unsigned int,flags)
{
  if(!dw5_enabled())return -LINUX_ENOSYS;
  if(flags)return -LINUX_EINVAL;
  if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
  struct stat a,b;int rc=dw5_native_file(src,true,&a);if(rc<0)return rc;
  rc=dw5_native_file(dst,true,&b);if(rc<0)return rc;
  int fi=fcntl(src,F_GETFL);if(fi<0)return -darwin_to_linux_errno(errno);
  int fo=fcntl(dst,F_GETFL);if(fo<0)return -darwin_to_linux_errno(errno);
  /* Path descriptors cannot be used for I/O, even for zero-length copies.
     A real directory is EISDIR, not the generic unsupported-type error. */
  if((fi&O_EVTONLY)||(fo&O_EVTONLY))return -LINUX_EBADF;
  if(S_ISDIR(a.st_mode)||S_ISDIR(b.st_mode))return -LINUX_EISDIR;
  if((fi&O_ACCMODE)==O_WRONLY||(fo&O_ACCMODE)==O_RDONLY||(fo&O_APPEND))return -LINUX_EBADF;
  if(src_off&&dst_off&&(src_off==dst_off||((src_off<dst_off?dst_off-src_off:src_off-dst_off)<8)))return -LINUX_EINVAL;
  int64_t x,y;
  if(src_off){if(dw_copy_from_user(&x,src_off,8)||dw_check_user_write(src_off,8))return -LINUX_EFAULT;}
  else {off_t z=lseek(src,0,SEEK_CUR);if(z<0)return -darwin_to_linux_errno(errno);x=z;}
  if(dst_off){if(dw_copy_from_user(&y,dst_off,8)||dw_check_user_write(dst_off,8))return -LINUX_EFAULT;}
  else {off_t z=lseek(dst,0,SEEK_CUR);if(z<0)return -darwin_to_linux_errno(errno);y=z;}
  if(x<0||y<0||len>INT64_MAX-(uint64_t)x||len>INT64_MAX-(uint64_t)y)return -LINUX_EINVAL;
  if(a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&len&&((x<=y?(uint64_t)(y-x):(uint64_t)(x-y))<len))return -LINUX_EINVAL;
  if(!len)return 0;
  if(len>1024*1024)len=1024*1024;
  char *buf=malloc(len);if(!buf)return -LINUX_ENOMEM;
  ssize_t n=dw_d1_copy_chunk(src,dst,buf,len,x,y,!src_off,!dst_off);
  int saved=errno;free(buf);
  if(n<0)return -darwin_to_linux_errno(saved);
  x+=n;y+=n;
  if((src_off&&dw_copy_to_user(src_off,&x,8))||(dst_off&&dw_copy_to_user(dst_off,&y,8)))return -LINUX_EFAULT;
  return (int)n;
}


/* elfuse-inspired common epoll deadline/mask path; retain Noah's epoll shim,
 * broker dispatch and packed Linux event ABI. The backend has ms resolution. */
static int dw_d2_epoll_wait(int fd,gaddr_t events,int maxevents,struct timespec *end,bool zero,gaddr_t mask,size_t mask_size)
{
  if(!dw_modern_enabled())return -LINUX_ENOSYS;
  l_sigset_t old=task.sigmask,next;sigset_t host_old,host_new;bool changed=false;
  if(mask){
    if(mask_size!=sizeof next)return -LINUX_EINVAL;
    if(dw_copy_from_user(&next,mask,sizeof next))return -LINUX_EFAULT;
    uint64_t bits=LINUX_SIGSET_TO_UI64(&next);bits&=~((UINT64_C(1)<<8)|(UINT64_C(1)<<18));
    memcpy(&next,&bits,sizeof bits);linux_to_darwin_sigset(&next,&host_new);
    int e=pthread_sigmask(SIG_SETMASK,&host_new,&host_old);if(e)return -darwin_to_linux_errno(e);
    task.sigmask=next;changed=true;
  }
  int rc;
  for(;;){
    int ms=zero?0:10;bool final=zero;
    if(!zero&&end){struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)){rc=-LINUX_EIO;break;}
      if(now.tv_sec>end->tv_sec||(now.tv_sec==end->tv_sec&&now.tv_nsec>=end->tv_nsec)){ms=0;final=true;}
      else if(end->tv_sec-now.tv_sec<=1){int64_t ns=(end->tv_sec-now.tv_sec)*INT64_C(1000000000)+end->tv_nsec-now.tv_nsec;
        if(ns<=10000000){ms=timespec_to_poll_ms(0,ns);final=true;}}
    }
    /* Validate FD/maxevents and allow already-ready events to win. */
    rc=(int)sys_epoll_wait(fd,events,maxevents,has_sigpending()?0:ms);
    if(rc)break;
    if(has_sigpending()){rc=-LINUX_EINTR;break;}
    if(final)break;
    if(dw9_requested())dw9_checkpoint();
  }
  if(changed){task.sigmask=old;int e=pthread_sigmask(SIG_SETMASK,&host_old,NULL);if(e&&rc>=0)rc=-darwin_to_linux_errno(e);}
  return rc;
}
DEFINE_SYSCALL(epoll_pwait,int,fd,gaddr_t,events,int,maxevents,int,timeout,gaddr_t,mask,size_t,mask_size)
{
  if(!dw_modern_enabled())return -LINUX_ENOSYS;
  struct timespec end,delta={timeout>0?timeout/1000:0,timeout>0?(timeout%1000)*1000000L:0};
  if(timeout>0&&dw10_deadline(CLOCK_MONOTONIC,&delta,&end)<0)return -LINUX_EINVAL;
  return dw_d2_epoll_wait(fd,events,maxevents,timeout>0?&end:NULL,timeout==0,mask,mask_size);
}
DEFINE_SYSCALL(epoll_pwait2,int,fd,gaddr_t,events,int,maxevents,gaddr_t,timeout,gaddr_t,mask,size_t,mask_size)
{
  if(!dw_modern_enabled())return -LINUX_ENOSYS;
  struct timespec end,delta;bool zero=false;
  if(timeout){struct l_timespec t;if(dw_copy_from_user(&t,timeout,sizeof t))return -LINUX_EFAULT;
    if(!timespec_valid(t.tv_sec,t.tv_nsec))return -LINUX_EINVAL;
    delta.tv_sec=t.tv_sec;delta.tv_nsec=t.tv_nsec;zero=!t.tv_sec&&!t.tv_nsec;
    if(dw10_deadline(CLOCK_MONOTONIC,&delta,&end)<0)return -LINUX_EINVAL;}
  return dw_d2_epoll_wait(fd,events,maxevents,timeout?&end:NULL,zero,mask,mask_size);
}

/* Bounded, copied regular-file -> managed-pipe transfer. Explicit offsets
 * avoid rewinding or changing a shared input OFD on a short broker write. */
static int wsl029f699d_copy(int src,int dst,void *buf,size_t len,int64_t pos){
    struct file *f=get_file(dst);
    if(!f||f->wsl029f699b_pipe_role!=2)return -LINUX_EBADF;
    if(len>DW_SEQ_MAX)return -LINUX_EINVAL;
    ssize_t n=pread(src,buf,len,(off_t)pos);
    if(n<0)return -darwin_to_linux_errno(errno);
    if(!n)return 0;
    struct iovec v={.iov_base=buf,.iov_len=(size_t)n};
    return wsl029f699b_writev(f,&v,1);
}

/* Copy-backed virtual pipe transfers: the explicit file offset is updated
 * only after confirmed delivery. Never pass a placeholder to host I/O. */
static int wsl029f699q_to_pipe(int src,int dst,void *buf,size_t len,int64_t pos,bool nonblock){
    struct file *f=get_file(dst);
    if(!f||f->wsl029f699b_pipe_role!=5)return -LINUX_EBADF;
    if(len>4096)return -LINUX_EINVAL;
    ssize_t n=pread(src,buf,len,(off_t)pos);
    if(n<0)return -darwin_to_linux_errno(errno);
    if(!n)return 0;
    struct iovec v={.iov_base=buf,.iov_len=(size_t)n};
    return wsl029f699r_write(f,&v,1,nonblock);
}
/* elfuse-inspired bounded file transfer, using Noah's native descriptor and
 * offset validation. No emulated zero-copy claim; native write owns delivery. */
DEFINE_SYSCALL(sendfile,int,dst,int,src,gaddr_t,off,size_t,count)
{
  bool virt=wsl029f699m_fd(dst);
  if(wsl029f699m_fd(src)||(virt&&(!wsl029f699q_enabled()||!off)))return -LINUX_EOPNOTSUPP;
  bool managed=wsl029f699b_writer(dst);
  if(managed&&(!wsl029f699d_enabled()||!off||wsl029f699e_fixed(dst)))return -LINUX_EOPNOTSUPP;
  if(!dw5_enabled())return -LINUX_ENOSYS;
  if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
  struct stat a,b;int rc=dw5_native_file(src,false,&a);if(rc<0)return rc;
  if(!dw_guest_fd_registered(dst))return -LINUX_EBADF;
  if(dw_seq_guest_is(dst)||dw_seq_ep_is(dst))return -LINUX_EOPNOTSUPP;
  if(fstat(dst,&b)<0)return -darwin_to_linux_errno(errno);
  if(!S_ISREG(b.st_mode)&&!S_ISFIFO(b.st_mode)&&!S_ISSOCK(b.st_mode))return -LINUX_EOPNOTSUPP;
  int fi=fcntl(src,F_GETFL),fo=fcntl(dst,F_GETFL);if(fi<0||fo<0)return -darwin_to_linux_errno(errno);
  int64_t pos;
  if(off){if(dw_copy_from_user(&pos,off,8)||dw_check_user_write(off,8))return -LINUX_EFAULT;}
  else{off_t p=lseek(src,0,SEEK_CUR);if(p<0)return -darwin_to_linux_errno(errno);pos=p;}
  if(pos<0)return -LINUX_EINVAL;
  if((fi&O_ACCMODE)==O_WRONLY||(fo&O_ACCMODE)==O_RDONLY)return -LINUX_EBADF;
  if(fo&O_APPEND)return -LINUX_EINVAL;
  if(a.st_dev==b.st_dev&&a.st_ino==b.st_ino)return -LINUX_EOPNOTSUPP;
  if(count>1024*1024)count=1024*1024;
  if(managed&&count>DW_SEQ_MAX)count=DW_SEQ_MAX;
  if(virt&&count>4096)count=4096;
  if(count>INT64_MAX-(uint64_t)pos)return -LINUX_EINVAL;
  if(!count)return 0;
  char *buf=malloc(count);if(!buf)return -LINUX_ENOMEM;
  ssize_t n=virt?wsl029f699q_to_pipe(src,dst,buf,count,pos,false):managed?wsl029f699d_copy(src,dst,buf,count,pos):dw_d1_copy_chunk(src,dst,buf,count,pos,0,!off,true);
  int saved=errno;free(buf);
  if(n<0)return (managed||virt)?(int)n:-darwin_to_linux_errno(saved);
  pos+=n;if(off&&dw_copy_to_user(off,&pos,8))return -LINUX_EFAULT;
  return (int)n;
}

/* File identity and monotonic seal state, inspired by elfuse's descriptor
 * seal checks. The host backing inode owns these internal attributes, so
 * dup/fork/SCM_RIGHTS do not require a separate descriptor-index registry.
 * Only F_SEAL_SEAL is implemented: never report success for data seals. */
#define DW_D3_MEMFD_TAG "org.darwinwsl.memfd.v1"
#define DW_D3_MEMFD_LATCH "org.darwinwsl.memfd.seal.v1"
#define DW_AC_MEMFD_META "org.darwinwsl.memfd.meta.v6"
struct wsl030ac_meta {uint32_t mode,uid,gid;};
_Static_assert(sizeof(struct wsl030ac_meta)==12,"memfd v6 metadata layout");
static int wsl030ac_read(int fd,struct wsl030ac_meta *m){
  struct stat st;
  if(fstat(fd,&st)<0)return -darwin_to_linux_errno(errno);
  if(!S_ISREG(st.st_mode)||st.st_nlink!=0||(st.st_mode&07777)!=0600)return -LINUX_EIO;
  ssize_t n=fgetxattr(fd,DW_AC_MEMFD_META,m,sizeof *m,0,0);
  if(n<0)return errno==ENOATTR?-LINUX_EIO:-darwin_to_linux_errno(errno);
  if(n!=(ssize_t)sizeof *m||(m->mode&~07777u))return -LINUX_EIO;
  return 0;
}
/* Return 1 only for a valid v6 inode. Do not virtualize ordinary files. */
static int wsl030ac_overlay(int fd,struct stat *st){
  if(!wsl030z_enabled()||!S_ISREG(st->st_mode)||st->st_nlink!=0)return 0;
  int kind=wsl030q_kind(fd);if(kind<0)return kind;
  if(kind!=5)return 0;
  struct wsl030ac_meta m;int rc=wsl030ac_read(fd,&m);if(rc<0)return rc;
  st->st_mode=(st->st_mode&~07777)|m.mode;
  st->st_uid=m.uid;st->st_gid=m.gid;return 1;
}
static int dw_d3_memfd_mark(int fd,unsigned flags)
{
  const char *write=getenv("DARWIN_WSL_MEMFD_WRITE_030X");
  bool tracked=wsl030r_enabled()&&write&&!strcmp(write,"1");
  bool mode_policy=wsl030z_enabled();
  if((tracked||mode_policy)&&(!e5_ready||e5_floor<=0))return -LINUX_EOPNOTSUPP;
  if(mode_policy&&!tracked)return -LINUX_EOPNOTSUPP;
  bool noexec=mode_policy&&(flags&8u);
  /* The backing is still anonymous and unpublished. Use fchmod rather
   * than creation mode so the host umask cannot alter the Linux ABI. */
  if(mode_policy){
    struct wsl030ac_meta m={.mode=noexec?0666u:0777u};
    wsl_cred_getowner(&m.uid,&m.gid);
    if(fchmod(fd,0600)<0)return -darwin_to_linux_errno(errno);
    if(fsetxattr(fd,DW_AC_MEMFD_META,&m,sizeof m,0,XATTR_CREATE)<0)return -darwin_to_linux_errno(errno);
  }
  const unsigned char marker[8]={'D','W','M','E','M','F',mode_policy?6:tracked?4:wsl030r_enabled()?3:wsl030q_enabled()?2:1,((flags&2u)||noexec)?0:1};
  if(fsetxattr(fd,DW_D3_MEMFD_TAG,marker,sizeof marker,0,XATTR_CREATE)<0)return -darwin_to_linux_errno(errno);
  if(noexec){const unsigned char initial=32;
    if(fsetxattr(fd,DW_D3_MEMFD_LATCH,&initial,1,0,XATTR_CREATE)<0)return -darwin_to_linux_errno(errno);
  }
  return 0;
}
static int dw_d3_seals_get(int fd)
{
  struct stat st;unsigned char marker[8],latch;
  static const unsigned char prefix[6]={'D','W','M','E','M','F'};
  if(fstat(fd,&st)<0)return -darwin_to_linux_errno(errno);
  if(!S_ISREG(st.st_mode)||st.st_nlink!=0)return -LINUX_EINVAL;
  ssize_t n=fgetxattr(fd,DW_D3_MEMFD_TAG,marker,sizeof marker,0,0);
  if(n<0)return errno==ENOATTR?-LINUX_EINVAL:-darwin_to_linux_errno(errno);
  if(n!=(ssize_t)sizeof marker||memcmp(marker,prefix,sizeof prefix)||(marker[6]!=1&&marker[6]!=2&&marker[6]!=3&&marker[6]!=4&&marker[6]!=5&&marker[6]!=6)||marker[7]>1)return -LINUX_EINVAL;
  if(marker[6]==6){struct wsl030ac_meta m;int rc=wsl030ac_read(fd,&m);if(rc<0)return rc;}
  if(marker[7])return 1;
  n=fgetxattr(fd,DW_D3_MEMFD_LATCH,&latch,sizeof latch,0,0);
  if(n<0)return errno==ENOATTR?0:-darwin_to_linux_errno(errno);
  return n==1&&latch!=0&&!(latch&~(marker[6]>=5?63u:marker[6]==4?31u:marker[6]==3?23u:marker[6]==2?3u:1u))?(int)latch:-LINUX_EIO;
}
/* Only a genuine, unlinked, marked backing is eligible. Linked files
 * cannot be enrolled by guest xattrs (the internal namespace is hidden).
 * All participants in this bounded experiment use the same owner DB.
 * No claim is made for independent sessions or native direct I/O. */
static int wsl030q_kind(int fd){
  struct stat st;if(fstat(fd,&st)<0)return -darwin_to_linux_errno(errno);
  if(!S_ISREG(st.st_mode)||st.st_nlink!=0)return 0;
  unsigned char marker[8];
  ssize_t n=fgetxattr(fd,DW_D3_MEMFD_TAG,marker,sizeof marker,0,0);
  if(n<0)return errno==ENOATTR||errno==ENOTSUP?0:-darwin_to_linux_errno(errno);
  if(n!=8||memcmp(marker,"DWMEMF",6)||(marker[6]!=1&&marker[6]!=2&&marker[6]!=3&&marker[6]!=4&&marker[6]!=5&&marker[6]!=6)||marker[7]>1)return -LINUX_EIO;
  return (int)marker[6]-1;
}
static int wsl030q_memfd_lease(int fd,int *lease){
  *lease=-1;
  /* Enrollment is inode-owned: it follows dup and fork regardless
   * of the process environment. The creation flag only selects v2. */
  int kind=wsl030q_kind(fd);if(kind<=0)return kind;
  if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
  int lock=wsl023b5_lock();if(lock<0)return -darwin_to_linux_errno(errno);
  *lease=lock;return kind;
}
static int wsl030z_chmod(int fd,unsigned int mode){
  int lease=-1,kind=wsl030q_memfd_lease(fd,&lease),rc;
  if(kind<0)return kind;
  if(kind!=4&&kind!=5){rc=-LINUX_EOPNOTSUPP;goto out;}
  struct stat st;int seals=dw_d3_seals_get(fd);
  if(seals<0){rc=seals;goto out;}
  if(fstat(fd,&st)<0){rc=-darwin_to_linux_errno(errno);goto out;}
  if(kind==5){
    struct wsl030ac_meta m;rc=wsl030ac_read(fd,&m);if(rc<0)goto out;
    uint32_t uid;bool member;wsl023b6_cred(0,m.gid,&uid,&member);
    if(uid!=0&&uid!=m.uid){rc=-LINUX_EPERM;goto out;}
    if((seals&32u)&&((m.mode^mode)&0111)){rc=-LINUX_EPERM;goto out;}
    /* Set-ID and sticky modes need the full privilege lifecycle. */
    if(mode&07000){rc=-LINUX_EOPNOTSUPP;goto out;}
    m.mode=mode&0777;
    rc=syswrap(fsetxattr(fd,DW_AC_MEMFD_META,&m,sizeof m,0,XATTR_REPLACE));
  }else{
    if((seals&32u)&&((st.st_mode^mode)&0111)){rc=-LINUX_EPERM;goto out;}
    rc=syswrap(fchmod(fd,mode&07777));
  }
 out:wsl023e2_end(lease);return rc;
}
static int wsl030q_shrink_check(int fd,off_t len){
  int kind=wsl030q_kind(fd);if(kind<=0)return kind;
  int flags=dw_d3_seals_get(fd);if(flags<0)return flags;
  struct stat st;if(fstat(fd,&st)<0)return -darwin_to_linux_errno(errno);
  return (flags&2u)&&len<st.st_size?-LINUX_EPERM:0;
}
/* Called while the inode mutation lease is held. Unlike a checked
 * native write, explicit pwrite cannot extend the file when another
 * process changes the shared cursor after the check. Current-offset
 * operations retain a bounded read/seek race, not a size bypass. */
static int wsl030r_resize_check(int fd,off_t end){
  int kind=wsl030q_kind(fd);if(kind<=0)return kind;
  int seals=dw_d3_seals_get(fd);if(seals<0)return seals;
  if(!(seals&4u))return 0;
  struct stat st;if(fstat(fd,&st)<0)return -darwin_to_linux_errno(errno);
  return end>st.st_size?-LINUX_EPERM:0;
}
static int wsl030r_limit(int fd,off_t *pos,size_t *count,bool append){
  int kind=wsl030q_kind(fd);if(kind<=0)return kind;
  int seals=dw_d3_seals_get(fd);if(seals<0)return seals;
  if(!(seals&28u))return 0;
  if(!*count)return 1;
  int fl=fcntl(fd,F_GETFL);if(fl<0)return -darwin_to_linux_errno(errno);
  if((fl&O_ACCMODE)==O_RDONLY||fl&O_EVTONLY)return -LINUX_EBADF;
  if((seals&24u)||append||fl&O_APPEND)return -LINUX_EPERM;
  if(*pos==-1){*pos=lseek(fd,0,SEEK_CUR);if(*pos<0)return -darwin_to_linux_errno(errno);}
  if(*pos<0)return -LINUX_EINVAL;
  struct stat st;if(fstat(fd,&st)<0)return -darwin_to_linux_errno(errno);
  if(*pos>=st.st_size)return -LINUX_EPERM;
  if(*count>(uint64_t)(st.st_size-*pos))*count=(size_t)(st.st_size-*pos);
  return 1;
}
/* Native errno boundary: only used by already validated regular I/O. */
static ssize_t wsl030r_write(int fd,const void *buf,size_t len,off_t pos,bool append){
  bool current=pos==-1;
  int guard=wsl030r_limit(fd,&pos,&len,append);
  if(guard<0){errno=guard==-LINUX_EPERM?EPERM:guard==-LINUX_EBADF?EBADF:guard==-LINUX_EINVAL?EINVAL:EIO;return -1;}
  if(!guard)return current?write(fd,buf,len):pwrite(fd,buf,len,pos);
  if(!len)return 0;
  ssize_t n=pwrite(fd,buf,len,pos);
  if(current&&n>0&&lseek(fd,pos+n,SEEK_SET)<0)return -1;
  return n;
}
/* The validated policy core is compiled into this translation unit, as
 * for the existing fs .inc modules. Only the latch is committed here;
 * data seals still need the shared mutation/mapping authority. */
#include "sealcore-030p.inc"
/* The same session mutation lock orders mmap admission against F_ADD_SEALS.
 * Existing VMA permissions are not revoked by FUTURE_WRITE. A new read-only
 * shared VMA loses the right to become writable, independently of its FD. */
int wsl030w_map_begin(int fd,bool requested_write,bool *maywrite,int *lease,struct wsl023e5_mapref **ref)
{
  *lease=-1;
  int kind=wsl030q_kind(fd);if(kind<0)return kind;
  if(kind<2)return 0;
  int rc=wsl030q_memfd_lease(fd,lease);if(rc<0)return rc;
  int seals=dw_d3_seals_get(fd);
  if(seals<0){wsl023e2_end(*lease);*lease=-1;return seals;}
  if(seals&24u){
    if(requested_write){wsl023e2_end(*lease);*lease=-1;return -LINUX_EPERM;}
    *maywrite=false;
  }
  if(kind>=3&&*maywrite){rc=wsl030x_map_hold(fd,ref);if(rc<0){wsl023e2_end(*lease);*lease=-1;return rc;}}
  return 0;
}
void wsl030w_map_end(int lease){wsl023e2_end(lease);}
/* 030ab: borrow a genuine v5 MEMFD, then serialize snapshot admission
 * with data writes, chmod, sealing and writable shared-map admission.
 * No host execution, pathname reopening, or guest FD consumption. */
int wsl030ab_exec_begin(int guest,struct stat *st,int *lease,bool *cloexec)
{
  *lease=-1;*cloexec=false;
  int fd=dw11_borrow_regular(guest);if(fd<0)return fd;
  /* dw11_borrow_regular holds the guest fdtable read lock. Read the
   * actual guest close-on-exec bitmap, not an unpinned descriptor number. */
  *cloexec=test_fdbit(&proc.fileinfo.fdtable,proc.fileinfo.fdtable.cloexec_fds,guest);
  int rc=wsl030q_memfd_lease(fd,lease);
  if(rc<0)goto fail;
  if(rc!=4&&rc!=5){rc=-LINUX_EOPNOTSUPP;goto fail;}
  if(fstat(fd,st)<0){rc=-darwin_to_linux_errno(errno);goto fail;}
  /* Keep the native stat for wsl023e3_snapshot_end; only authorization
   * sees the logical mode. Never compare virtual mode to native 0600. */
  struct stat logical=*st;
  rc=wsl030ac_overlay(fd,&logical);if(rc<0)goto fail;
  if(!(logical.st_mode&0111)){rc=-LINUX_EACCES;goto fail;}
  /* Virtual ownership of anonymous inodes is not yet authoritative.
   * Admit universal execute permission only; never infer virtual owner
   * from native uid/gid, nor confer set-ID privileges. */
  if((logical.st_mode&0111)!=0111||(logical.st_mode&06000)){
    rc=-LINUX_EOPNOTSUPP;goto fail;
  }
  rc=dw_d3_seals_get(fd);if(rc<0)goto fail;
  /* A pre-existing writable mapping can mutate bytes outside the syscall
   * lock. Refuse rather than snapshot a changing image. */
  rc=wsl030x_map_idle(fd);if(rc<0)goto fail;
  return fd;
 fail:wsl023e2_end(*lease);*lease=-1;dw11_return_regular();return rc;
}
void wsl030ab_exec_unpin(void){dw11_return_regular();}

static int dw_d3_seal_fcntl(unsigned fd,unsigned cmd,unsigned long arg)
{
  int host=dw11_borrow_regular((int)fd);if(host<0)return host;
  int lease=-1,rc=dw_d3_seals_get(host);
  if(rc<0||cmd==1034)goto out;
  int enrolled=wsl030q_memfd_lease(host,&lease);if(enrolled<0){rc=enrolled;goto out;}
  if(enrolled){rc=dw_d3_seals_get(host);if(rc<0)goto out;}
  /* Linux shmem_add_seals takes unsigned int, not unsigned long. */
  unsigned mask=(uint32_t)arg;
  if(mask&~63u){rc=-LINUX_EINVAL;goto out;}
  int f=fcntl(host,F_GETFL);
  if(f<0){rc=-darwin_to_linux_errno(errno);goto out;}
  if((f&O_ACCMODE)==O_RDONLY||rc&DW_SEAL_SEAL){rc=-LINUX_EPERM;goto out;}
  const char *future=getenv("DARWIN_WSL_MEMFD_FUTURE_030W");
  unsigned supported=DW_SEAL_SEAL|(enrolled?DW_SEAL_SHRINK:0u)|(enrolled>=2?DW_SEAL_GROW:0u);
  if(enrolled>=2&&future&&!strcmp(future,"1"))supported|=DW_SEAL_FUTURE_WRITE;
  if(enrolled>=3)supported|=DW_SEAL_WRITE|DW_SEAL_FUTURE_WRITE;
  if(enrolled>=4)supported|=32u;
  if(mask&~supported){rc=-LINUX_EOPNOTSUPP;goto out;}
  unsigned previous=(unsigned)rc;
  /* F_SEAL_EXEC on an executable inode implies all four data seals.
   * Expand before checking mapping leases, then commit a single mask. */
  if(mask&32u){struct stat st;
    if(fstat(host,&st)<0){rc=-darwin_to_linux_errno(errno);goto out;}
    if(enrolled==5){int m=wsl030ac_overlay(host,&st);if(m<0){rc=m;goto out;}}
    if(st.st_mode&0111)mask|=DW_SEAL_SHRINK|DW_SEAL_GROW|DW_SEAL_WRITE|DW_SEAL_FUTURE_WRITE;
  }
  if((mask&DW_SEAL_WRITE)&&!(previous&DW_SEAL_WRITE)){
    int idle=wsl030x_map_idle(host);if(idle<0){rc=idle;goto out;}
  }
  struct dw_seal_core policy;
  dw_seal_init(&policy,host,1);
  policy.seals=(unsigned)rc;
  int decision=dw_seal_add(&policy,mask&~32u,1);
  if(decision<0){rc=-darwin_to_linux_errno(-decision);goto out;}
  policy.seals|=mask&32u;
  if(policy.seals==previous){rc=0;goto out;}
  const unsigned char latch=(unsigned char)policy.seals;
  /* Monotone inode-owned state, updated under the shared mutation lock
   * in the experimental profile. Old latch-only profile keeps CREATE. */
  int xflags=previous?XATTR_REPLACE:XATTR_CREATE;
  if(fsetxattr(host,DW_D3_MEMFD_LATCH,&latch,1,0,xflags)<0)
    rc=errno==EEXIST?-LINUX_EPERM:-darwin_to_linux_errno(errno);
  else rc=0;
 out:wsl023e2_end(lease);dw11_return_regular();return rc;
}

/* Adapted from sysprog21/elfuse src/syscall/io.c, Apache-2.0.
 * Copyright 2026 elfuse contributors
 * Copyright 2025 Moritz Angermann, zw3rk pte. ltd.
 * Darwin WSL changes: Noah fd registry, bounded guest copies, explicit offsets.
 * See ELFUSE-LICENSE.txt and ELFUSE-D6-PROVENANCE.txt. */
static int64_t splice_in_check(int in_hfd)
{
    int fl = fcntl(in_hfd, F_GETFL);
    return fl >= 0 && (fl & O_ACCMODE) == O_WRONLY ? -LINUX_EBADF : 0;
}
static int64_t splice_out_check(int out_hfd)
{
    int fl = fcntl(out_hfd, F_GETFL);
    if (fl < 0)
        return 0;
    if ((fl & O_ACCMODE) == O_RDONLY)
        return -LINUX_EBADF;

    struct stat st;
    if ((fl & O_APPEND) && fstat(out_hfd, &st) == 0 && !S_ISFIFO(st.st_mode))
        return -LINUX_EINVAL;
    return 0;
}

static int dw6_stat(int fd, struct stat *st)
{
    if (!dw_guest_fd_registered(fd)) return -LINUX_EBADF;
    if (dw_seq_guest_is(fd) || dw_seq_ep_is(fd)) return -LINUX_EOPNOTSUPP;
    if (fstat(fd, st) < 0) return -darwin_to_linux_errno(errno);
    return 0;
}

/* Never change flags on a possibly shared open file description. */
static int dw6_pipe_mode(int fd, unsigned flags, int *mode)
{
    *mode = fcntl(fd, F_GETFL);
    if (*mode < 0) return -darwin_to_linux_errno(errno);
    if ((flags & 2u) && !(*mode & O_NONBLOCK) && !(wsl029f699r_enabled()&&wsl029f699m_fd(fd))) return -LINUX_EOPNOTSUPP;
    return 0;
}

/* One broker request owns both queues; never stage data via a guest read.
 * Retry only a confirmed EAGAIN. A lost reply has unknown commit status. */
static int wsl029f699u_pair(int src,int dst,size_t len,unsigned flags,bool move){
    if(!wsl029f699u_enabled()||proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    if(flags&~15u)return -LINUX_EINVAL;
    struct file *a=get_file(src),*b=get_file(dst);
    if(!a||!b||a->wsl029f699b_pipe_role!=4||b->wsl029f699b_pipe_role!=5)return -LINUX_EBADF;
    if(!a->wsl029f63_native_id||!b->wsl029f63_native_id)return -LINUX_EIO;
    if(!len)return 0;
    int af=fcntl(a->fd,F_GETFL);if(af<0)return -darwin_to_linux_errno(errno);
    int bf=fcntl(b->fd,F_GETFL);if(bf<0)return -darwin_to_linux_errno(errno);
    bool blocking=!(flags&2u)&&!((af|bf)&O_NONBLOCK);
    struct dw_broker_request q={.op=DW_B_VPIPE_XFER,.handle=a->wsl029f63_native_id,.target=b->wsl029f63_native_id,.length=(uint32_t)(len>DW_SEQ_MAX?DW_SEQ_MAX:len),.flags=move?1u:0u};
    for(;;){
        struct dw_broker_reply r={0};int rc=dw_bg_call_request(&q,NULL,&r,NULL,0);
        if(rc<0){
            if(!r.error){fprintf(stderr,"WSL029F699U_XFER_TRANSPORT_UNKNOWN\n");exit(125);}
            if(blocking&&rc==-LINUX_EAGAIN&&(r.error==EAGAIN||r.error==EWOULDBLOCK)){
                rc=wsl029f699n_pause();if(rc<0)return rc;continue;
            }
            if(rc==-LINUX_EPIPE&&r.error==EPIPE){int e=pthread_kill(pthread_self(),SIGPIPE);if(e)return -darwin_to_linux_errno(e);}
            return rc;
        }
        if(r.length||r.result<0||(uint32_t)r.result>q.length||(!r.result&&!r.eof))return -LINUX_EIO;
        return r.result;
    }
}
DEFINE_SYSCALL(splice,int,src,gaddr_t,srcpos,int,dst,gaddr_t,dstpos,size_t,len,unsigned,flags)
{
    bool vin=wsl029f699m_fd(src),vout=wsl029f699m_fd(dst);
    if(vin&&vout&&wsl029f699u_enabled()){
        if(!dw5_enabled())return -LINUX_ENOSYS;
        if(srcpos||dstpos)return -darwin_to_linux_errno(ESPIPE);
        return wsl029f699u_pair(src,dst,len,flags,true);
    }
    if((vin||vout)&&(!wsl029f699q_enabled()||(vin&&vout)))return -LINUX_EOPNOTSUPP;
    bool managed=wsl029f699b_writer(dst);
    if(managed&&(!wsl029f699d_enabled()||wsl029f699e_fixed(dst)))return -LINUX_EOPNOTSUPP;
    if (!dw5_enabled()) return -LINUX_ENOSYS;
    if (!len) return 0;
    if (flags & ~15u) return -LINUX_EINVAL;
    if (proc.nr_tasks != 1) return -LINUX_EOPNOTSUPP;
    struct stat a,b;
    int mode, rc = dw6_stat(src,&a);
    if (rc < 0) return rc;
    rc = dw6_stat(dst,&b);
    if (rc < 0) return rc;
    if (!S_ISFIFO(a.st_mode) && !S_ISFIFO(b.st_mode)) return -LINUX_EINVAL;
    if ((S_ISFIFO(a.st_mode) && srcpos) || (S_ISFIFO(b.st_mode) && dstpos))
        return -darwin_to_linux_errno(ESPIPE);
    rc = splice_in_check(src);
    if (rc < 0) return rc;
    rc = splice_out_check(dst);
    if (rc < 0) return rc;
    if(vin){
        if(!S_ISREG(b.st_mode))return -LINUX_EOPNOTSUPP;
        bool current=!dstpos;
        if(current){
            const char *enabled=getenv("DARWIN_WSL_VPIPE_MEMFD_CURRENT_030U");
            if(!enabled||strcmp(enabled,"1"))return -LINUX_EOPNOTSUPP;
            int kind=wsl030q_kind(dst);if(kind<0)return kind;
            if(kind<2)return -LINUX_EOPNOTSUPP;
        }
        struct file *f=get_file(src);
        if(!f||f->wsl029f699b_pipe_role!=4)return -LINUX_EBADF;
        rc=dw6_pipe_mode(src,flags,&mode);if(rc<0)return rc;
        int64_t pos=0;
        if(len>4096)len=4096;
        if(!current){
            if(dw_copy_from_user(&pos,dstpos,sizeof pos)||dw_check_user_write(dstpos,sizeof pos))return -LINUX_EFAULT;
            if(pos<0||(uint64_t)pos>INT64_MAX-len)return -LINUX_EINVAL;
        }
        unsigned char data[4096];uint64_t token=0;
        rc=wsl029f699r_peek(f,data,len,&token,wsl029f699r_enabled()&&!!(flags&2u));if(rc<=0)return rc;
        int lease=-1,guard=wsl030q_memfd_lease(dst,&lease);
        if(guard<0){wsl029f699m_finish(f,token,0);return guard;}
        /* Peek before locking: a blocked reader must not own the mutation
         * lock. Snapshot the cursor only after taking the lease. This
         * serializes participating mutations, not arbitrary read/lseek. */
        if(current){
            if(guard!=2){wsl023e2_end(lease);wsl029f699m_finish(f,token,0);return -LINUX_EOPNOTSUPP;}
            off_t at=lseek(dst,0,SEEK_CUR);
            if(at<0||(uint64_t)at>INT64_MAX-(size_t)rc){
                int err=at<0?-darwin_to_linux_errno(errno):-LINUX_EINVAL;
                wsl023e2_end(lease);wsl029f699m_finish(f,token,0);return err;
            }
            pos=at;
        }
        ssize_t moved=wsl030r_write(dst,data,(size_t)rc,(off_t)pos,false);int error=errno;
        /* Commit the actual written prefix even if cursor publication
         * unexpectedly fails; never leave written bytes queued for retry. */
        bool cursor_failed=current&&moved>0&&lseek(dst,(off_t)(pos+moved),SEEK_SET)<0;
        wsl023e2_end(lease);
        wsl029f699m_finish(f,token,moved>0?(size_t)moved:0);
        if(cursor_failed){fprintf(stderr,"WSL030U_CURSOR_COMMIT_UNKNOWN\n");exit(125);}
        if(moved<0)return -darwin_to_linux_errno(error);
        if(!current){pos+=moved;if(dw_copy_to_user(dstpos,&pos,sizeof pos))return -LINUX_EFAULT;}
        return (int)moved;
    }
    if (!S_ISREG(a.st_mode) || !S_ISFIFO(b.st_mode) || !srcpos)
        return -LINUX_EOPNOTSUPP;
    rc = dw6_pipe_mode(dst,flags,&mode);
    if (rc < 0) return rc;
    int64_t pos;
    if (dw_copy_from_user(&pos,srcpos,sizeof pos) ||
        dw_check_user_write(srcpos,sizeof pos)) return -LINUX_EFAULT;
    if (pos < 0) return -LINUX_EINVAL;
    if (len > 65536) len = 65536;
    if(vout&&len>4096)len=4096;
    if ((uint64_t)pos > INT64_MAX-len) return -LINUX_EINVAL;
    void *data = malloc(len);
    if (!data) return -LINUX_ENOMEM;
    ssize_t moved = vout?wsl029f699q_to_pipe(src,dst,data,len,pos,wsl029f699r_enabled()&&!!(flags&2u)):managed?wsl029f699d_copy(src,dst,data,len,pos):dw_d1_copy_chunk(src,dst,data,len,pos,0,false,true);
    int error = errno;
    free(data);
    if (moved < 0) return (managed||vout)?(int)moved:-darwin_to_linux_errno(error);
    pos += moved;
    if (dw_copy_to_user(srcpos,&pos,sizeof pos)) return -LINUX_EFAULT;
    return (int)moved;
}

/* Copy from a virtual pipe into a bounded guest iovec prefix. Linux's
 * vmsplice read direction uses SPLICE_F_NONBLOCK, not the OFD flag,
 * for its wait policy. Reserve data only while copying, never while waiting. */
static int wsl029f699s_readvm(int fd,gaddr_t ptr,size_t count,unsigned flags){
    struct file *f=get_file(fd);
    if(!f||f->wsl029f699b_pipe_role!=4)return -LINUX_EBADF;
    if(ptr>UINT64_MAX-count*sizeof(struct l_iovec))return -LINUX_EFAULT;
    struct l_iovec *iov=calloc(count,sizeof *iov);if(!iov)return -LINUX_ENOMEM;
    unsigned char data[512];size_t prepared=0,copied=0;uint64_t token=0;
    int rc=-LINUX_EFAULT;
    if(dw_copy_from_user(iov,ptr,count*sizeof *iov))goto done;
    for(size_t i=0;i<count;i++)if(iov[i].iov_len>INT64_MAX){rc=-LINUX_EINVAL;goto done;}
    for(size_t i=0;i<count&&prepared<sizeof data;i++){
        size_t n=iov[i].iov_len;if(n>sizeof data-prepared)n=sizeof data-prepared;
        if(!n)continue;
        size_t missing=iov[i].iov_base>UINT64_MAX-(n-1)?n:dw_check_user_write(iov[i].iov_base,n);
        if(missing>n){rc=-LINUX_EIO;goto done;}
        prepared+=n-missing;
        if(missing){if(!prepared)goto done;break;}
    }
    if(!prepared){rc=0;goto done;}
    for(;;){
        rc=wsl029f699r_peek(f,data,prepared,&token,true);
        if(rc!=-LINUX_EAGAIN||(flags&2u))break;
        rc=wsl029f699n_pause();if(rc<0)break;
    }
    if(rc<=0)goto done;
    size_t total=(size_t)rc;
    for(size_t i=0;i<count&&copied<total;i++){
        size_t n=iov[i].iov_len;if(n>total-copied)n=total-copied;
        if(!n)continue;
        size_t missing=dw_copy_to_user(iov[i].iov_base,data+copied,n);
        if(missing>n){rc=-LINUX_EIO;goto done;}
        copied+=n-missing;
        if(missing){rc=copied?(int)copied:-LINUX_EFAULT;goto done;}
    }
    rc=(int)copied;
 done:
    if(token)wsl029f699m_finish(f,token,copied);
    free(iov);return rc;
}

/* Copy a bounded prefix into a single native pipe write. A short count lets
 * the caller advance its iovec without changing shared descriptor flags. */
DEFINE_SYSCALL(vmsplice,int,fd,gaddr_t,ptr,size_t,count,unsigned,flags)
{
    bool virt=wsl029f699m_fd(fd);
    if(virt&&!wsl029f699r_enabled())return -LINUX_EOPNOTSUPP;
    bool managed=wsl029f699b_writer(fd);
    if(managed&&(!wsl029f699d_enabled()||wsl029f699e_fixed(fd)))return -LINUX_EOPNOTSUPP;
    if (!dw5_enabled()) return -LINUX_ENOSYS;
    if (count > 1024 || (flags & ~15u)) return -LINUX_EINVAL;
    if (proc.nr_tasks != 1 || (flags & 8u)) return -LINUX_EOPNOTSUPP;
    struct stat st;
    int mode, rc = dw6_stat(fd,&st);
    if (rc < 0) return rc;
    if (!S_ISFIFO(st.st_mode)) return -LINUX_EBADF;
    if (!count) return 0;
    rc = dw6_pipe_mode(fd,flags,&mode);
    if (rc < 0) return rc;
    if ((mode & O_ACCMODE) == O_RDONLY){
        if(virt&&wsl029f699s_enabled())return wsl029f699s_readvm(fd,ptr,count,flags);
        return -LINUX_EOPNOTSUPP;
    }
    unsigned char bytes[512];
    size_t used = 0;
    if (ptr > UINT64_MAX-count*sizeof(struct l_iovec)) return -LINUX_EFAULT;
    struct l_iovec *iov = calloc(count,sizeof *iov);
    if (!iov) return -LINUX_ENOMEM;
    if (dw_copy_from_user(iov,ptr,count*sizeof *iov)) {
        free(iov);
        return -LINUX_EFAULT;
    }
    for (size_t i=0; i<count; ++i) {
        if (iov[i].iov_len > INT64_MAX) { free(iov); return -LINUX_EINVAL; }
    }
    for (size_t i=0; i<count && used<sizeof bytes; ++i) {
        size_t size = iov[i].iov_len;
        if (!size) continue;
        if (size > sizeof bytes-used) size = sizeof bytes-used;
        size_t left = dw_copy_from_user(bytes+used,iov[i].iov_base,size);
        if (left > size) { free(iov); return -LINUX_EIO; }
        used += size-left;
        if (left) {
            if (!used) { free(iov); return -LINUX_EFAULT; }
            break;
        }
    }
    free(iov);
    if (!used) return 0;
    if(virt){
        struct file *f=get_file(fd);
        if(!f||f->wsl029f699b_pipe_role!=5)return -LINUX_EBADF;
        struct iovec v={.iov_base=bytes,.iov_len=used};
        return wsl029f699r_write(f,&v,1,!!(flags&2u));
    }
    if(managed){
        struct file *f=get_file(fd);
        if(!f||f->wsl029f699b_pipe_role!=2)return -LINUX_EBADF;
        struct iovec v={.iov_base=bytes,.iov_len=used};
        return wsl029f699b_writev(f,&v,1);
    }
    ssize_t n = write(fd,bytes,used);
    return n < 0 ? -darwin_to_linux_errno(errno) : (int)n;
}

/*-
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Copyright (c) 2002 Doug Rabson
 * Copyright (c) 1994-1995 Søren Schmidt
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer
 *    in this position and unchanged.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */


#include <sys/resource.h>
#include <time.h>

/* Adapted from FreeBSD Linuxulator linux_times and scheduler priority queries.
 * See the BSD notice distributed with this engine. Linux x86-64 USER_HZ=100. */
static int64_t dw7_ticks(struct timeval t)
{
    return (int64_t)t.tv_sec * 100 + t.tv_usec / 10000;
}
DEFINE_SYSCALL(times,gaddr_t,buf)
{
    if (!dw5_enabled()) return -LINUX_ENOSYS;
    if (buf) {
        struct rusage self, children;
        if (getrusage(RUSAGE_SELF,&self) || getrusage(RUSAGE_CHILDREN,&children))
            return -darwin_to_linux_errno(errno);
        int64_t ticks[4] = {dw7_ticks(self.ru_utime),dw7_ticks(self.ru_stime),
                            dw7_ticks(children.ru_utime),dw7_ticks(children.ru_stime)};
        if (dw_copy_to_user(buf,ticks,sizeof ticks)) return -LINUX_EFAULT;
    }
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)) return -darwin_to_linux_errno(errno);
    return (uint64_t)t.tv_sec * 100 + t.tv_nsec / 10000000;
}
static int dw7_priority(int policy,bool maximum)
{
    if (!dw5_enabled()) return -LINUX_ENOSYS;
    switch (policy) {
    case 1: case 2: return maximum ? 99 : 1;
    case 0: case 3: case 5: case 6: case 7: return 0;
    default: return -LINUX_EINVAL;
    }
}
DEFINE_SYSCALL(sched_get_priority_min,int,policy) {return dw7_priority(policy,false);}
DEFINE_SYSCALL(sched_get_priority_max,int,policy) {return dw7_priority(policy,true);}

/* Darwin has no equivalent range flush. Use a stronger whole-file barrier. */
DEFINE_SYSCALL(sync_file_range,int,fd,int64_t,offset,int64_t,length,unsigned,flags)
{
    if (!dw5_enabled()) return -LINUX_ENOSYS;
    if ((flags & ~7u) || offset<0 || length<0 || length>INT64_MAX-offset)
        return -LINUX_EINVAL;
    int host=dw11_borrow_regular(fd);
    if (host==-LINUX_EINVAL) return -darwin_to_linux_errno(ESPIPE);
    if (host<0) return host;
    int rc=0;
    if (flags && fsync(host)<0) rc=-darwin_to_linux_errno(errno);
    dw11_return_regular();
    return rc;
}

/* Path xattrs use Noah mount resolution and the same user.* filter as fd I/O.
 * Resolve the parent independently when the final component must not be followed. */
static int dw7_path_attr(gaddr_t pathptr,gaddr_t key,gaddr_t value,size_t size,
                         int flags,int operation,bool nofollow)
{
    if (!dw5_enabled()) return -LINUX_ENOSYS;
    if (proc.nr_tasks!=1) return -LINUX_EOPNOTSUPP;
    char name[LINUX_PATH_MAX],full[LINUX_PATH_MAX],parent[LINUX_PATH_MAX];
    ssize_t n=strncpy_from_user(name,pathptr,sizeof name);
    if (n<0) return -LINUX_EFAULT;
    if (!n) return -LINUX_ENOENT;
    if ((size_t)n>=sizeof name) return -LINUX_ENAMETOOLONG;
    const char *leaf=NULL,*lookup=name;
    if (nofollow && name[n-1]!='/') {
        char *slash=strrchr(name,'/');
        leaf=slash ? slash+1 : name;
        if (!slash) lookup=".";
        else if (slash==name) {
            /* Absolute host mounts must be classified by the VFS as a whole. */
            lookup=name;
            leaf=NULL;
        } else {
            *slash=0;
            lookup=name;
        }
    }
    struct path resolved;
    int rc=vfs_grab_dir(LINUX_AT_FDCWD,lookup,nofollow && !leaf ? LOOKUP_NOFOLLOW : 0,&resolved);
    if (rc<0) return rc;
    if((operation==1||operation==2)&&resolved.bind_ro){
        vfs_ungrab_dir(&resolved);return -LINUX_EROFS;
    }
    const char *prefix="";
    if (resolved.subpath[0]!='/' && resolved.dir->fd!=AT_FDCWD) {
        if (fcntl(resolved.dir->fd,F_GETPATH,parent)<0) {
            rc=-darwin_to_linux_errno(errno);
            vfs_ungrab_dir(&resolved);
            return rc;
        }
        prefix=parent;
    }
    int length=snprintf(full,sizeof full,"%s%s%s%s%s",prefix,*prefix?"/":"",
                        resolved.subpath,leaf?"/":"",leaf?leaf:"");
    vfs_ungrab_dir(&resolved);
    if (length<0 || (size_t)length>=sizeof full) return -LINUX_ENAMETOOLONG;
    struct stat st;
    if (lstat(full,&st)<0) return -darwin_to_linux_errno(errno);
    if (S_ISLNK(st.st_mode)) {
        if (!nofollow) return -LINUX_ELOOP;
        if (operation==1 || operation==2) return -LINUX_EPERM;
    }
    if (operation==3) return dw5_flist_held(-1,full,value,size);
    return dw5_xattr_held(-1,full,key,value,size,flags,operation);
}
uint64_t dw_e2_lgetxattr(gaddr_t p,gaddr_t k,gaddr_t v,size_t n)
{return dw7_path_attr(p,k,v,n,0,0,true);}
DEFINE_SYSCALL(lsetxattr,gaddr_t,p,gaddr_t,k,gaddr_t,v,size_t,n,int,f)
{return dw7_path_attr(p,k,v,n,f,1,true);}
DEFINE_SYSCALL(listxattr,gaddr_t,p,gaddr_t,v,size_t,n)
{return dw7_path_attr(p,0,v,n,0,3,false);}
DEFINE_SYSCALL(llistxattr,gaddr_t,p,gaddr_t,v,size_t,n)
{return dw7_path_attr(p,0,v,n,0,3,true);}
DEFINE_SYSCALL(removexattr,gaddr_t,p,gaddr_t,k)
{return dw7_path_attr(p,k,0,0,0,2,false);}
DEFINE_SYSCALL(lremovexattr,gaddr_t,p,gaddr_t,k)
{return dw7_path_attr(p,k,0,0,0,2,true);}

/* Adapted from elfuse src/syscall/io.c. Copyright 2026 elfuse contributors, 2025 Moritz Angermann, zw3rk pte. ltd. Apache-2.0. Noah guest copies, same process only. */
static int64_t process_vm_import_iov(uint64_t iov_gva,
                                     uint64_t iovcnt,
                                     struct l_iovec **iov_out)
{
    *iov_out = NULL;

    if (iovcnt > 1024)
        return -LINUX_EINVAL;
    if (iovcnt == 0)
        return 0;
    if (iovcnt > SIZE_MAX / sizeof(struct l_iovec))
        return -LINUX_EINVAL;

    size_t bytes = (size_t) iovcnt * sizeof(struct l_iovec);
    struct l_iovec *iov = malloc(bytes);
    if (!iov)
        return -LINUX_ENOMEM;
    if (dw_copy_from_user(iov, iov_gva, bytes)) {
        free(iov);
        return -LINUX_EFAULT;
    }

    uint64_t total = 0;
    for (uint64_t i = 0; i < iovcnt; i++) {
        if (iov[i].iov_len > INT64_MAX-total) {
            free(iov);
            return -LINUX_EINVAL;
        }
        total += iov[i].iov_len;
    }

    *iov_out = iov;
    return 0;
}

static void process_vm_advance_iov(struct l_iovec *iov,
                                   uint64_t iovcnt,
                                   uint64_t *idx,
                                   uint64_t *off)
{
    while (*idx < iovcnt && *off >= iov[*idx].iov_len) {
        *off = 0;
        (*idx)++;
    }
}

static int64_t process_vm_copy(struct l_iovec *local_iov,
                               uint64_t local_iovcnt,
                               struct l_iovec *remote_iov,
                               uint64_t remote_iovcnt,
                               bool write_remote)
{
    uint64_t li = 0, ri = 0, lo = 0, ro = 0;
    uint64_t copied = 0;

    for (;;) {
        process_vm_advance_iov(local_iov, local_iovcnt, &li, &lo);
        process_vm_advance_iov(remote_iov, remote_iovcnt, &ri, &ro);
        if (li >= local_iovcnt || ri >= remote_iovcnt)
            return (int64_t) copied;

        uint64_t local_left = local_iov[li].iov_len - lo;
        uint64_t remote_left = remote_iov[ri].iov_len - ro;
        uint64_t len = local_left < remote_left ? local_left : remote_left;
        if (len == 0)
            continue;

        if (local_iov[li].iov_base > UINT64_MAX - lo ||
            remote_iov[ri].iov_base > UINT64_MAX - ro)
            return copied > 0 ? (int64_t) copied : -LINUX_EFAULT;

        uint64_t src_gva = write_remote ? local_iov[li].iov_base + lo
                                        : remote_iov[ri].iov_base + ro;
        uint64_t dst_gva = write_remote ? remote_iov[ri].iov_base + ro
                                        : local_iov[li].iov_base + lo;

        if (len > 4096) len = 4096;
        if (len > 4096-(src_gva & 4095)) len = 4096-(src_gva & 4095);
        if (len > 4096-(dst_gva & 4095)) len = 4096-(dst_gva & 4095);
        unsigned char block[4096];
        size_t unread=dw_copy_from_user(block,src_gva,len);
        if (unread>len) return copied ? (int64_t)copied : -LINUX_EFAULT;
        size_t available=len-unread;
        size_t left=available ? dw_copy_to_user(dst_gva,block,available) : 0;
        if (left>available) return copied ? (int64_t)copied : -LINUX_EFAULT;
        size_t moved=available-left;
        copied+=moved;
        if (moved<len) return copied ? (int64_t)copied : -LINUX_EFAULT;
        lo+=moved;
        ro+=moved;
    }
}
static int64_t dw7_self_vm(int pid,gaddr_t local,size_t nl,gaddr_t remote,size_t nr,
                           uint64_t flags,bool writing)
{
    if (!dw5_enabled()) return -LINUX_ENOSYS;
    if (flags || nl>1024 || nr>1024) return -LINUX_EINVAL;
    if (!nl || !nr) return 0;
    if (pid!=getpid()) return -LINUX_EOPNOTSUPP;
    struct l_iovec *a=NULL,*b=NULL;
    int64_t rc=process_vm_import_iov(local,nl,&a);
    if (!rc) rc=process_vm_import_iov(remote,nr,&b);
    if (!rc) rc=process_vm_copy(a,nl,b,nr,writing);
    free(a);
    free(b);
    return rc;
}
DEFINE_SYSCALL(process_vm_readv,int,pid,gaddr_t,a,size_t,na,gaddr_t,b,size_t,nb,uint64_t,flags)
{return dw7_self_vm(pid,a,na,b,nb,flags,false);}
DEFINE_SYSCALL(process_vm_writev,int,pid,gaddr_t,a,size_t,na,gaddr_t,b,size_t,nb,uint64_t,flags)
{return dw7_self_vm(pid,a,na,b,nb,flags,true);}

/* Darwin WSL e2. Independent implementation of a bounded Linux 6.12 profile.
 * Tables are confined to single-task guests. Discard on exec and after fork. */
#include <sys/resource.h>
#include <sys/time.h>
#include <time.h>
#include <sched.h>
struct e2_ts { int64_t sec, ns; };
struct e2_it { struct e2_ts interval, value; };
struct e2_timer { int id, clock; int64_t interval, deadline; };
struct e2_event { uint64_t data, object; int64_t result, extra; };
struct e2_cb {
    uint64_t data;
    uint32_t key, rwflags;
    uint16_t op, priority;
    uint32_t fd;
    uint64_t buffer, count;
    int64_t offset;
    uint64_t reserved;
    uint32_t flags, eventfd;
};
_Static_assert(sizeof(struct e2_cb)==64,"iocb wire size");
struct e2_context {
    uint64_t id;
    unsigned capacity,head,used;
    struct e2_event events[128];
};
static struct e2_timer e2_timers[128];
static struct e2_context e2_contexts[16];
static pid_t e2_owner;
static uint32_t e2_seq;
void dw_e2_exec_reset(void)
{
    memset(e2_timers,0,sizeof e2_timers);
    memset(e2_contexts,0,sizeof e2_contexts);
    e2_owner=getpid();
}
static int e2_ready(void)
{
    if (!dw5_enabled()) return -LINUX_ENOSYS;
    if (proc.nr_tasks!=1) return -LINUX_EOPNOTSUPP;
    if (e2_owner!=getpid()) dw_e2_exec_reset();
    return 0;
}
static int64_t e2_ns(struct e2_ts t)
{
    if(t.sec<0 || t.ns<0 || t.ns>=1000000000 || t.sec>(INT64_MAX-t.ns)/1000000000)
        return -1;
    return t.sec*1000000000+t.ns;
}
static struct e2_ts e2_split(int64_t n)
{
    return (struct e2_ts){n/1000000000,n%1000000000};
}
static int64_t e2_now(int clock)
{
    struct timespec t;
    if(clock_gettime(clock?CLOCK_MONOTONIC:CLOCK_REALTIME,&t))return -1;
    return (int64_t)t.tv_sec*1000000000+t.tv_nsec;
}
static struct e2_timer *e2_find_timer(int id)
{
    for(unsigned i=0;i<128;i++)
        if(id>0 && e2_timers[i].id==id)return &e2_timers[i];
    return NULL;
}
static struct e2_it e2_remaining(struct e2_timer t,int64_t now)
{
    int64_t left=0;
    if(t.deadline>now)left=t.deadline-now;
    else if(t.deadline && t.interval)left=t.interval-(now-t.deadline)%t.interval;
    return (struct e2_it){e2_split(t.interval),e2_split(left)};
}
DEFINE_SYSCALL(timer_create,int,clock,gaddr_t,event,gaddr_t,out)
{
    int rc=e2_ready(); if(rc)return rc;
    if(clock!=0 && clock!=1)return -LINUX_EOPNOTSUPP;
    if(!event)return -LINUX_EOPNOTSUPP;
    int32_t sev[16];
    if(dw_copy_from_user(sev,event,sizeof sev))return -LINUX_EFAULT;
    if(sev[3]!=1)return -LINUX_EOPNOTSUPP;
    for(unsigned i=0;i<128;i++)if(!e2_timers[i].id){
        if(e2_seq>=INT32_MAX)return -LINUX_EAGAIN;
        int id=(int)++e2_seq;
        if(dw_copy_to_user(out,&id,4))return -LINUX_EFAULT;
        e2_timers[i]=(struct e2_timer){id,clock,0,0};
        return 0;
    }
    return -LINUX_EAGAIN;
}
DEFINE_SYSCALL(timer_settime,int,id,int,flags,gaddr_t,value,gaddr_t,old)
{
    int rc=e2_ready(); if(rc)return rc;
    struct e2_it spec;
    if(dw_copy_from_user(&spec,value,sizeof spec))return -LINUX_EFAULT;
    int64_t interval=e2_ns(spec.interval),start=e2_ns(spec.value);
    struct e2_timer *t=e2_find_timer(id);
    if(!t || interval<0 || start<0 || (flags&~1))return -LINUX_EINVAL;
    int64_t now=e2_now(t->clock);
    if(now<0)return -LINUX_EIO;
    if(!flags && start>INT64_MAX-now)return -LINUX_EINVAL;
    struct e2_it previous=e2_remaining(*t,now);
    t->interval=start?interval:0;
    t->deadline=start && !flags ? now+start : start;
    if(old && dw_copy_to_user(old,&previous,sizeof previous))return -LINUX_EFAULT;
    return 0;
}
DEFINE_SYSCALL(timer_gettime,int,id,gaddr_t,out)
{
    int rc=e2_ready(); if(rc)return rc;
    struct e2_timer *t=e2_find_timer(id);
    if(!t)return -LINUX_EINVAL;
    int64_t now=e2_now(t->clock);
    if(now<0)return -LINUX_EIO;
    struct e2_it value=e2_remaining(*t,now);
    return dw_copy_to_user(out,&value,sizeof value)?-LINUX_EFAULT:0;
}
DEFINE_SYSCALL(timer_getoverrun,int,id)
{
    int rc=e2_ready(); if(rc)return rc;
    /* SIGEV_NONE delivers no signal whose overruns could be reported. */
    return e2_find_timer(id)?0:-LINUX_EINVAL;
}
DEFINE_SYSCALL(timer_delete,int,id)
{
    int rc=e2_ready(); if(rc)return rc;
    struct e2_timer *t=e2_find_timer(id);
    if(!t)return -LINUX_EINVAL;
    t->id=0;
    return 0;
}
static struct e2_context *e2_find_context(uint64_t id)
{
    for(unsigned i=0;i<16;i++)
        if(id && e2_contexts[i].id==id)return &e2_contexts[i];
    return NULL;
}
DEFINE_SYSCALL(io_setup,unsigned,n,gaddr_t,out)
{
    int rc=e2_ready(); if(rc)return rc;
    uint64_t id;
    if(dw_copy_from_user(&id,out,8))return -LINUX_EFAULT;
    if(id || !n)return -LINUX_EINVAL;
    if(n>128)return -LINUX_EAGAIN;
    for(unsigned i=0;i<16;i++)if(!e2_contexts[i].id){
        if(e2_seq>=INT32_MAX)return -LINUX_EAGAIN;
        id=((uint64_t)(uint32_t)getpid()<<32)|++e2_seq;
        if(dw_copy_to_user(out,&id,8))return -LINUX_EFAULT;
        struct e2_context *c=&e2_contexts[i];
        c->id=id;c->capacity=n;c->head=c->used=0;
        return 0;
    }
    return -LINUX_EAGAIN;
}
DEFINE_SYSCALL(io_destroy,uint64_t,id)
{
    int rc=e2_ready(); if(rc)return rc;
    struct e2_context *c=e2_find_context(id);
    if(!c)return -LINUX_EINVAL;
    c->id=0;
    return 0;
}
/* Inline completion for buffered regular files. One lease per submitted IOCB.
 * Only accepted requests enter the completion queue, including I/O failures. */
static int e2_submit_one(struct e2_context *c,uint64_t ptr)
{
    struct e2_cb b;
    if(dw_copy_from_user(&b,ptr,sizeof b))return -LINUX_EFAULT;
    bool vector=b.op==7||b.op==8;
    if(b.reserved || b.flags || b.rwflags || (b.op>3&&!vector))return -LINUX_EINVAL;
    if(vector&&(b.offset<0||b.count>1024))return -LINUX_EINVAL;
    if(b.op<2 && (b.offset<0 || b.count>16777216 || b.count>(uint64_t)(INT64_MAX-b.offset)))
        return -LINUX_EINVAL;
    int fd=dw11_borrow_regular((int)b.fd);
    if(fd<0)return fd;
    int rc=0,mode=fcntl(fd,F_GETFL);bool borrowed=true;
    unsigned char *data=NULL;
    int64_t result=0;
    if(mode<0){rc=-darwin_to_linux_errno(errno);goto done;}
    if(((b.op==0||b.op==7) && (mode&O_ACCMODE)==O_WRONLY) ||
       ((b.op==1||b.op==8) && (mode&O_ACCMODE)==O_RDONLY)){rc=-LINUX_EBADF;goto done;}
    if((b.op==1||b.op==8) && (mode&O_APPEND)){rc=-LINUX_EOPNOTSUPP;goto done;}
    if(vector){
        /* e2_ready confines this profile to one guest task. dw8_vector
         * owns its own descriptor and mutation leases; do not nest them.
         * Completion carries the actual byte count or Linux errno. */
        dw11_return_regular();borrowed=false;
        result=dw8_vector((int)b.fd,b.buffer,(int)b.count,b.offset,b.op==8,false,0);
        goto complete;
    }
    if(b.op>=2)result=fsync(fd);
    else if(b.count){
        data=malloc(b.count);
        if(!data){rc=-LINUX_ENOMEM;goto done;}
        if(b.op==1){
            if(dw_copy_from_user(data,b.buffer,b.count)){rc=-LINUX_EFAULT;goto done;}
            int lease=-1;rc=wsl023e2_begin(fd,&lease);if(rc<0)goto done;
            result=wsl030r_write(fd,data,b.count,b.offset,false);
            if(result>0)wsl023e2_filecap_only(fd);
            wsl023e2_end(lease);
        }else{
            if(dw_check_user_write(b.buffer,b.count)){rc=-LINUX_EFAULT;goto done;}
            result=pread(fd,data,b.count,b.offset);
            if(result>0 && dw_copy_to_user(b.buffer,data,result)){
                result=-LINUX_EFAULT;
                goto complete;
            }
        }
    }
    if(result<0)result=-darwin_to_linux_errno(errno);
complete:
    c->events[(c->head+c->used)%c->capacity]=(struct e2_event){b.data,ptr,result,0};
    c->used++;
done:
    free(data);
    if(borrowed)dw11_return_regular();
    return rc;
}
DEFINE_SYSCALL(io_submit,uint64_t,id,int64_t,n,gaddr_t,array)
{
    int rc=e2_ready(); if(rc)return rc;
    struct e2_context *c=e2_find_context(id);
    if(!c || n<0)return -LINUX_EINVAL;
    int accepted=0;
    while(accepted<n){
        uint64_t ptr;
        if(c->used==c->capacity)rc=-LINUX_EAGAIN;
        else if(array>UINT64_MAX-8u*accepted || dw_copy_from_user(&ptr,array+8u*accepted,8))rc=-LINUX_EFAULT;
        else rc=e2_submit_one(c,ptr);
        if(rc)return accepted?accepted:rc;
        accepted++;
    }
    return accepted;
}
static int e2_reap(uint64_t id,int64_t minimum,int64_t maximum,gaddr_t out,gaddr_t timeout)
{
    int rc=e2_ready(); if(rc)return rc;
    struct e2_context *c=e2_find_context(id);
    if(!c || minimum<0 || maximum<minimum)return -LINUX_EINVAL;
    int64_t duration=INT64_MAX;
    if(timeout){
        struct e2_ts t;
        if(dw_copy_from_user(&t,timeout,sizeof t))return -LINUX_EFAULT;
        duration=e2_ns(t);
        if(duration<0)return -LINUX_EINVAL;
    }
    int64_t start=e2_now(1);
    if(start<0)return -LINUX_EIO;
    while(c->used<minimum){
        int64_t now=e2_now(1);
        if(now<0)return -LINUX_EIO;
        int64_t left=duration-(now-start);
        if(left<=0)break;
        if(has_sigpending()){if(!c->used)return -LINUX_EINTR;break;}
        struct timespec delay={0,left<10000000?left:10000000};
        nanosleep(&delay,NULL);
    }
    int count=0;
    while(count<maximum && c->used){
        struct e2_event *e=&c->events[c->head];
        size_t delta=(size_t)count*sizeof *e;
        if(out>UINT64_MAX-delta || dw_copy_to_user(out+delta,e,sizeof *e))
            return count?count:-LINUX_EFAULT;
        c->head=(c->head+1)%c->capacity;c->used--;count++;
    }
    return count;
}
DEFINE_SYSCALL(io_getevents,uint64_t,id,int64_t,min_count,int64_t,max_count,gaddr_t,out,gaddr_t,timeout)
{return e2_reap(id,min_count,max_count,out,timeout);}
DEFINE_SYSCALL(io_pgetevents,uint64_t,id,int64_t,min_count,int64_t,max_count,gaddr_t,out,gaddr_t,timeout,gaddr_t,mask)
{
    if(mask)return -LINUX_EOPNOTSUPP;
    return e2_reap(id,min_count,max_count,out,timeout);
}
DEFINE_SYSCALL(io_cancel,uint64_t,id,gaddr_t,request,gaddr_t,result)
{
    (void)result;
    int rc=e2_ready(); if(rc)return rc;
    uint32_t key;
    if(request>UINT64_MAX-8 || dw_copy_from_user(&key,request+8,4))return -LINUX_EFAULT;
    if(!e2_find_context(id))return -LINUX_EINVAL;
    /* All submissions have already completed when control returns to the guest. */
    return -LINUX_EINVAL;
}

/* Linux ordinary scheduling maps to the current Darwin timesharing thread.
 * Preserve its native base priority when Linux requests priority zero. */
static int e2_sched(int pid,int *policy,struct sched_param *param)
{
    if(!dw5_enabled())return -LINUX_ENOSYS;
    if(pid<0)return -LINUX_EINVAL;
    if(pid && (uint64_t)pid!=do_gettid() && !(proc.nr_tasks==1 && pid==getpid()))
        return -LINUX_EOPNOTSUPP;
    int err=pthread_getschedparam(pthread_self(),policy,param);
    if(err)return -darwin_to_linux_errno(err);
    return *policy==SCHED_OTHER ? 0 : -LINUX_EOPNOTSUPP;
}
DEFINE_SYSCALL(sched_getscheduler,int,pid)
{
    int p;struct sched_param v;
    return e2_sched(pid,&p,&v);
}
DEFINE_SYSCALL(sched_getparam,int,pid,gaddr_t,out)
{
    int p,zero=0;struct sched_param v;
    int rc=e2_sched(pid,&p,&v);
    if(rc)return rc;
    if(!out)return -LINUX_EINVAL;
    return dw_copy_to_user(out,&zero,4)?-LINUX_EFAULT:0;
}
static int e2_set_policy(int pid,int policy,gaddr_t ptr)
{
    int native,priority;struct sched_param param;
    int rc=e2_sched(pid,&native,&param);
    if(rc)return rc;
    if(!ptr || policy<0)return -LINUX_EINVAL;
    if(dw_copy_from_user(&priority,ptr,4))return -LINUX_EFAULT;
    if(policy)return -LINUX_EOPNOTSUPP;
    if(priority)return -LINUX_EINVAL;
    int err=pthread_setschedparam(pthread_self(),native,&param);
    return err ? -darwin_to_linux_errno(err) : 0;
}
DEFINE_SYSCALL(sched_setparam,int,pid,gaddr_t,ptr)
{return e2_set_policy(pid,0,ptr);}
DEFINE_SYSCALL(sched_setscheduler,int,pid,int,policy,gaddr_t,ptr)
{return e2_set_policy(pid,policy,ptr);}
struct e2_attr {
    uint32_t size,policy;
    uint64_t flags;
    int32_t nice;
    uint32_t priority;
    uint64_t runtime,deadline,period;
    uint32_t low,high;
};
DEFINE_SYSCALL(sched_getattr,int,pid,gaddr_t,out,unsigned,size,unsigned,flags)
{
    int p;struct sched_param v;
    int rc=e2_sched(pid,&p,&v);
    if(rc)return rc;
    if(flags || size<48 || size>4096 || !out)return -LINUX_EINVAL;
    struct e2_attr a={0};
    a.size=size<sizeof a ? size : sizeof a;
    errno=0;
    a.nice=getpriority(PRIO_PROCESS,0);
    if(errno)return -darwin_to_linux_errno(errno);
    a.high=1024;
    /* Linux 6.12 leaves the unknown extension untouched. Newer kernels
     * zero it. Opt in explicitly; never copy uninitialized host bytes. */
    const char *tail=getenv("DARWIN_WSL_SCHED_ZERO_TAIL_030J");
    if(tail&&!strcmp(tail,"1")&&size>sizeof a){
        if(out>UINT64_MAX-(size-1))return -LINUX_EFAULT;
        unsigned char zero[4096]={0};
        if(dw_copy_to_user(out+sizeof a,zero,size-sizeof a))return -LINUX_EFAULT;
    }
    return dw_copy_to_user(out,&a,a.size)?-LINUX_EFAULT:0;
}
DEFINE_SYSCALL(sched_setattr,int,pid,gaddr_t,ptr,unsigned,flags)
{
    int p;struct sched_param v;
    int rc=e2_sched(pid,&p,&v);
    if(rc)return rc;
    if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    if(flags || !ptr)return -LINUX_EINVAL;
    struct e2_attr a={0};
    if(dw_copy_from_user(&a,ptr,4))return -LINUX_EFAULT;
    unsigned size=a.size?a.size:48;
    if(size<48 || size>sizeof a)return -LINUX_E2BIG;
    if(dw_copy_from_user(&a,ptr,size))return -LINUX_EFAULT;
    if(a.policy || a.flags || a.runtime || a.period || a.deadline)return -LINUX_EOPNOTSUPP;
    if(a.priority)return -LINUX_EINVAL;
    int nice=a.nice<-20?-20:(a.nice>19?19:a.nice);
    errno=0;
    int current=getpriority(PRIO_PROCESS,0);
    if(errno)return -darwin_to_linux_errno(errno);
    if(current==nice)return 0;
    return syswrap(setpriority(PRIO_PROCESS,0,nice));
}
DEFINE_SYSCALL(tkill,int,tid,int,sig)
{
    int rc=e2_ready();if(rc)return rc;
    if(tid<=0 || sig<0 || sig>64)return -LINUX_EINVAL;
    if((uint64_t)tid!=do_gettid())return -LINUX_EOPNOTSUPP;
    if(sig>=32)return -LINUX_EOPNOTSUPP;
    return send_signal(getpid(),sig);
}
DEFINE_SYSCALL(pause)
{
    int rc=e2_ready();if(rc)return rc;
    struct timespec delay={0,10000000};
    while(!has_sigpending())nanosleep(&delay,NULL);
    return -LINUX_EINTR;
}
#include <sys/wait.h>
/* 028c: Linux waitid writes six scalar fields, not the entire siginfo.
 * Copyout follows the host child event, including on ECHILD/EINVAL.
 * Direct-child credentials come from the 028d ledger. XNU continuation
 * identity is not a Linux child PID; 028f selects an unambiguous path. */
extern uint32_t wsl028d_child_uid(pid_t,int,uint32_t);
extern void wsl028g3b_confirm(pid_t);
static int wsl028c_waitid_out(gaddr_t info,const int32_t wire[6],int rc)
{
    static const unsigned offsets[]={0,4,8,16,20,24};
    if(!info)return rc;
    if(info>=user_addr_max || 128>user_addr_max-info)return -LINUX_EFAULT;
    for(unsigned i=0;i<6;i++){
        gaddr_t dest=info+offsets[i];
        if(dw_check_user_write(dest,4)||dw_copy_to_user(dest,&wire[i],4))return -LINUX_EFAULT;
    }
    return rc;
}
/* 028e/028f: wait4 identifies the actual child atomically. Use it for
 * consuming exit-only resource accounting, or aggregate exit/continue
 * waits without usage. XNU does not fill rusage for live stop/continue
 * events; never synthesize it. Linux copies usage before siginfo. */
extern void wsl028e_rusage(struct rusage *,struct l_rusage *);
static int wsl028e_waitid_usage(int which,int pid,gaddr_t info,int options,gaddr_t usage)
{
    int32_t wire[6]={0};
    int target=-1;
    if(which==1)target=pid;
    else if(which==2){
        if(pid==1 && getpgrp()!=1)return -LINUX_EOPNOTSUPP;
        target=pid<=1?0:-pid;
    }
    struct rusage native={0};
    int status=0;
    int opts=(options&1)?WNOHANG:0;
    if(options&2)opts|=WUNTRACED;
    if(options&8)opts|=WCONTINUED;
    int ret=syswrap(dw10_wait4(target,&status,opts,usage?&native:NULL));
    if(ret<=0)return wsl028c_waitid_out(info,wire,ret);
    int terminal=WIFEXITED(status)||WIFSIGNALED(status);
    /* Native traced stops are outside the exit-only usage path. */
    if(usage&&!terminal)return -LINUX_EOPNOTSUPP;
    wire[0]=17;wire[3]=ret;
    if(WIFCONTINUED(status)){wire[2]=6;wire[5]=LINUX_SIGCONT;}
    else if(WIFEXITED(status)){wire[2]=1;wire[5]=WEXITSTATUS(status);}
    else if(WIFSIGNALED(status)){wire[2]=WCOREDUMP(status)?3:2;wire[5]=darwin_to_linux_signal(WTERMSIG(status));}
    else if(WIFSTOPPED(status)&&(options&2)){wire[2]=5;wire[5]=darwin_to_linux_signal(WSTOPSIG(status));}
    else return -LINUX_EOPNOTSUPP;
    wire[4]=(int32_t)wsl028d_child_uid(ret,terminal,0);
    if(usage){
        struct l_rusage ru={0};
        wsl028e_rusage(&native,&ru);
        if(dw_copy_to_user(usage,&ru,sizeof ru))return -LINUX_EFAULT;
    }
    return wsl028c_waitid_out(info,wire,0);
}
DEFINE_SYSCALL(waitid,int,which,int,pid,gaddr_t,info,int,options,gaddr_t,usage)
{
    int rc=e2_ready();if(rc)return rc;
    int32_t wire[6]={0};
    const unsigned known=1u|2u|4u|8u|0x1000000u|0xe0000000u;
    if(((unsigned)options&~known)||!(options&(2|4|8)))
        return wsl028c_waitid_out(info,wire,-LINUX_EINVAL);
    if(which<0||which>3||(which==1&&pid<=0)||((which==2||which==3)&&pid<0))
        return wsl028c_waitid_out(info,wire,-LINUX_EINVAL);
    if((unsigned)options&0xe0000000u)return -LINUX_EOPNOTSUPP;
    bool pidfd_nowait=false;
    if(which==3){
        const char *opt=getenv("DARWIN_WSL_PIDFD_028G2");
        if(!opt||strcmp(opt,"1")||!dw_modern_enabled()||(dw_bg_mode&&!dw_bg_pidfd_029f1_enabled()))
            return -LINUX_EOPNOTSUPP;
        struct file *f=get_file(pid);
        if(!f||!f->wsl028g2_target)return wsl028c_waitid_out(info,wire,-LINUX_EBADF);
        extern int wsl028g4_wait_target(int,pid_t,struct wsl028g3b_ref *);
        rc=wsl028g4_wait_target(pid,f->wsl028g2_target,f->wsl028g3b_ref);
        if(rc<0)return wsl028c_waitid_out(info,wire,rc);
        /* Single task, direct native child: no other guest wait or fork
         * can recycle this child before the existing wait path completes. */
        pidfd_nowait=(f->wsl028g3c_ofd&WSL030D_PIDFD_NONBLOCK)&&!(options&1);
        if(pidfd_nowait&&usage)return -LINUX_EOPNOTSUPP;
        pid=rc;which=1;
    }
    if((options&8)&&which!=1){
        /* Aggregate native waitid continuation has ambiguous identity.
         * wait4 is safe only when exits are also requested, without peek
         * or usage. Leave unsupported combinations non-destructive. */
        if(usage||!(options&4)||(options&0x1000000))return -LINUX_EOPNOTSUPP;
        return wsl028e_waitid_usage(which,pid,info,options,0);
    }
    if(usage){
        if((options&~1)!=4)return -LINUX_EOPNOTSUPP;
        return wsl028e_waitid_usage(which,pid,info,options,usage);
    }
    idtype_t type=P_ALL;id_t target=0;
    if(which==1){type=P_PID;target=(id_t)pid;}
    else if(which==2){type=P_PGID;target=(id_t)(pid?pid:getpgrp());}
    int opts=0;
    if((options&1)||pidfd_nowait)opts|=WNOHANG;
    if(options&2)opts|=WSTOPPED;
    if(options&4)opts|=WEXITED;
    if(options&8)opts|=WCONTINUED;
    if(options&0x1000000)opts|=WNOWAIT;
    siginfo_t result={0};
    if(waitid(type,target,&result,opts)<0){
        rc=-darwin_to_linux_errno(errno);
        return wsl028c_waitid_out(info,wire,rc);
    }
    /* XNU reports p_contproc/p_xstat for CLD_CONTINUED, not necessarily
     * the selected child and SIGCONT. P_PID gives us the actual child;
     * use si_code even if native si_pid is zero. Retain the UID ledger. */
    if(result.si_code==CLD_CONTINUED){
        if(which!=1||!(options&8))return -LINUX_EIO;
        wire[0]=17;wire[2]=6;wire[3]=pid;
        wire[4]=(int32_t)wsl028d_child_uid(pid,0,result.si_uid);
        wire[5]=LINUX_SIGCONT;
        return wsl028c_waitid_out(info,wire,0);
    }
    if(pidfd_nowait&&!result.si_pid)return -LINUX_EAGAIN;
    if(result.si_pid){
        wire[0]=17;
        wire[3]=result.si_pid;
        /* Keep the record for WNOWAIT and nonterminal events. */
        int terminal=result.si_code==CLD_EXITED||result.si_code==CLD_KILLED||result.si_code==CLD_DUMPED;
        int consume=!(options&0x1000000) && terminal;
        if(terminal&&!consume)wsl028g3b_confirm(result.si_pid);
        wire[4]=(int32_t)wsl028d_child_uid(result.si_pid,consume,result.si_uid);
        switch(result.si_code){
        case CLD_EXITED:wire[2]=1;wire[5]=result.si_status&255;break;
        case CLD_KILLED:wire[2]=2;wire[5]=darwin_to_linux_signal(result.si_status);break;
        case CLD_DUMPED:wire[2]=3;wire[5]=darwin_to_linux_signal(result.si_status);break;
        case CLD_TRAPPED:wire[2]=4;wire[5]=darwin_to_linux_signal(result.si_status);break;
        case CLD_STOPPED:wire[2]=5;wire[5]=darwin_to_linux_signal(result.si_status);break;
        default:return -LINUX_EIO;
        }
    }
    return wsl028c_waitid_out(info,wire,0);
}

DEFINE_SYSCALL(syncfs,int,fd)
{
    if(!dw5_enabled())return -LINUX_ENOSYS;
    int host=dw5_borrow_inode(fd,true);
    if(host<0)return host;
    int rc=fsync_volume_np(host,SYNC_VOLUME_WAIT);
    int saved=rc>0?rc:errno;
    dw11_return_regular();
    return rc?-darwin_to_linux_errno(saved):0;
}
uint64_t dw_e2_getxattr(gaddr_t p,gaddr_t k,gaddr_t v,size_t n)
{return dw7_path_attr(p,k,v,n,0,0,false);}
uint64_t dw_e2_setxattr(gaddr_t p,gaddr_t k,gaddr_t v,size_t n,int flags)
{return dw7_path_attr(p,k,v,n,flags,1,false);}

#define Q3ROOT "/Users/fernando/.noah/experimental/023a1.023f2.4yxMpeXT/experimental-state-023f2"
/* Candidate-local POSIX queues. Independent code. All metadata is validated
 * before indexing. One namespace lock serializes publication, rename and I/O.
 * Shared flock leases survive dup/fork. Unlinked queues live until last close. */
#include <dirent.h>
#include <sys/file.h>
#define Q3MAX 10
#define Q3SIZE 8192
struct q3attr {int64_t flags,max,size,count,pad[4];};
struct q3head {uint64_t magic;unsigned max,size,count,perm,len[10],prio[10],order[10];};
#define Q3MAG UINT64_C(0x44574d5130330001)
static int q3err(void){return -darwin_to_linux_errno(errno);}
static int q3name(gaddr_t ptr,char *dst){
 char s[128];ssize_t n=strncpy_from_user(s,ptr,sizeof s);
 if(n<0)return -LINUX_EFAULT;
 if(n>=sizeof s)return -LINUX_ENAMETOOLONG;
 if(!*s)return -LINUX_ENOENT;
 if(strchr(s,'/'))return -LINUX_EACCES;
 if(!strcmp(s,".")||!strcmp(s,".."))return -LINUX_EINVAL;
 dst[0]='q';for(unsigned i=0;s[i];i++)sprintf(dst+1+2*i,"%02x",(unsigned char)s[i]);
 return 0;
}
static int q3lock(void){
 int d=open(Q3ROOT,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(d<0)return q3err();
 struct stat st;
 if(fstat(d,&st)||st.st_uid!=geteuid()||(st.st_mode&077)){close(d);return -LINUX_EACCES;}
 int l=openat(d,"lock",O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
 close(d);if(l<0)return q3err();
 if(flock(l,LOCK_EX)){int r=q3err();close(l);return r;}return l;
}
static int q3dir(void){return open(Q3ROOT,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);}
static int q3headread(int f,struct q3head *h){
 if(pread(f,h,sizeof *h,0)!=sizeof *h||h->magic!=Q3MAG||!h->max||h->max>10||!h->size||h->size>8192||h->count>h->max)return -LINUX_EIO;
 unsigned seen=0;
 for(unsigned i=0;i<h->count;i++){unsigned j=h->order[i];if(j>=10||(seen&(1u<<j))||h->len[j]>h->size||h->prio[j]>=32768)return -LINUX_EIO;seen|=1u<<j;}
 return 0;
}
static int q3save(int f,struct q3head *h){return pwrite(f,h,sizeof *h,0)==sizeof *h?0:-LINUX_EIO;}
/* Resolve an open description by identity, including renamed tombstones.
 * Reopen independently so internal I/O never changes the guest offset. */
static int q3find(int fd){
 struct stat a,b;int want=fd>=0;
 if(want&&fstat(fd,&a))return -LINUX_EBADF;
 int d=q3dir();if(d<0)return q3err();
 DIR *dir=fdopendir(d);if(!dir){close(d);return -LINUX_EIO;}
 int result=-LINUX_EBADF;struct dirent *e;
 while((e=readdir(dir))){
  const char *n=e->d_name;if(*n!='q'&&*n!='z')continue;
  if(fstatat(d,n,&b,AT_SYMLINK_NOFOLLOW)||!S_ISREG(b.st_mode)||b.st_nlink!=1)continue;
  int match=want&&a.st_dev==b.st_dev&&a.st_ino==b.st_ino;
  if(!match&&*n!='z')continue;
  int f=openat(d,n,O_RDWR|O_NOFOLLOW|O_CLOEXEC);if(f<0)continue;
  if(match){result=f;break;}
  if(!flock(f,LOCK_EX|LOCK_NB))unlinkat(d,n,0);
  close(f);
 }
 closedir(dir);return result;
}
DEFINE_SYSCALL(mq_open,gaddr_t,name,int,flags,unsigned,mode,gaddr_t,attr){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 char n[256];int r=q3name(name,n);if(r)return r;
 int acc=flags&3;if(acc==3||(flags&~(3|64|128|2048|524288)))return -LINUX_EINVAL;
 int l=q3lock();if(l<0)return l;
 q3find(-1);int d=q3dir(),f=-1,g=-1,created=0;
 struct q3head h={0};
 if(d<0){r=q3err();goto end;}
 f=openat(d,n,O_RDWR|O_NOFOLLOW|O_CLOEXEC);
 if(f<0){
  if(errno!=ENOENT||!(flags&64)){r=q3err();goto end;}
  struct q3attr a={0,10,8192,0,{0}};
  if(attr&&dw_copy_from_user(&a,attr,sizeof a)){r=-LINUX_EFAULT;goto end;}
  if(a.max<1||a.max>10||a.size<1||a.size>8192){r=-LINUX_EINVAL;goto end;}
  f=openat(d,n,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
  if(f<0){r=q3err();goto end;}created=1;
  h.magic=Q3MAG;h.max=a.max;h.size=a.size;h.perm=mode&0600;
  if((r=q3save(f,&h)))goto end;
 }else{
  if((flags&192)==192){r=-LINUX_EEXIST;goto end;}
  if((r=q3headread(f,&h)))goto end;
  if((acc!=1&&!(h.perm&0400))||(acc!=0&&!(h.perm&0200))){r=-LINUX_EACCES;goto end;}
 }
 g=openat(d,n,(acc==0?O_RDONLY:acc==1?O_WRONLY:O_RDWR)|O_CLOEXEC|O_NOFOLLOW|((flags&2048)?O_NONBLOCK:0));
 if(g<0||flock(g,LOCK_SH|LOCK_NB)){r=q3err();goto end;}
 pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
 r=register_fd(g,true);
 pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
 if(!r){r=g;g=-1;}
 end:if(g>=0)close(g);if(f>=0)close(f);if(created&&r<0)unlinkat(d,n,0);if(d>=0)close(d);close(l);return r;
}
DEFINE_SYSCALL(mq_unlink,gaddr_t,name){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 char n[256],z[64];int r=q3name(name,n);if(r)return r;
 int l=q3lock();if(l<0)return l;int d=q3dir();struct stat st;
 if(d<0||fstatat(d,n,&st,AT_SYMLINK_NOFOLLOW))r=q3err();
 else{snprintf(z,sizeof z,"z%llu",(unsigned long long)st.st_ino);r=renameat(d,n,d,z)?q3err():0;}
 if(d>=0)close(d);q3find(-1);close(l);return r;
}

/* Single issuer, process-local one-shot notification. */
extern int dw9mq_signal(int,uint64_t,int);
extern int dw9mq_now(struct timespec *);
struct n9watch {pid_t owner;int fd,sig;dev_t dev;ino_t ino;uint64_t value;};
static struct n9watch n9tab[32];
static void n9forget(int fd){
 for(int i=0;i<32;i++)if(n9tab[i].owner&&n9tab[i].fd==fd)n9tab[i].owner=0;
}
static struct n9watch *n9find(struct stat *st,int allocate){
 struct n9watch *empty=NULL;
 for(int i=0;i<32;i++){
  struct n9watch *w=n9tab+i;
  if(w->owner!=getpid()){empty=w;continue;}
  if(w->dev==st->st_dev&&w->ino==st->st_ino)return w;
 }
 return allocate?empty:NULL;
}
static void n9fire(int fd){
 struct stat st;if(proc.nr_tasks!=1||fstat(fd,&st))return;
 struct n9watch *w=n9find(&st,0);if(!w)return;
 w->owner=0;
 if(w->sig)dw9mq_signal(w->sig,w->value,1);
}
DEFINE_SYSCALL(mq_notify,int,fd,gaddr_t,event){
 const char *v=getenv("DARWIN_WSL_MQ_NOTIFY_EXPERIMENTAL");
 if(!dw5_enabled()||!v||strcmp(v,"1"))return -LINUX_ENOSYS;
 if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
 if(!dw_guest_fd_registered(fd))return -LINUX_EBADF;
 struct {uint64_t value;int32_t sig,kind;char pad[48];} e={0};
 if(event){
  if(dw_copy_from_user(&e,event,sizeof e))return -LINUX_EFAULT;
  if(e.kind==1)e.sig=0;
  else if(e.kind!=0)return -LINUX_EOPNOTSUPP;
  else{int rc=dw9mq_signal(e.sig,e.value,0);if(rc)return rc;}
 }
 int l=q3lock();if(l<0)return l;
 int f=q3find(fd),r=f;
 if(f>=0){
  struct stat st;struct q3head h;r=q3headread(f,&h);
  if(!r&&fstat(f,&st))r=q3err();
  if(!r){
   struct n9watch *w=n9find(&st,event!=0);
   if(!event){if(w)w->owner=0;}
   else if(!w)r=-LINUX_ENOSPC;
   else if(w->owner==getpid())r=-LINUX_EBUSY;
   else *w=(struct n9watch){getpid(),fd,e.sig,st.st_dev,st.st_ino,e.value};
  }
  close(f);
 }
 close(l);return r;
}
static int q3pinned(int fd,int op,gaddr_t data,uint64_t len,uint64_t pri,gaddr_t timeout){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 if(op==1&&pri>=32768)return -LINUX_EINVAL;
 struct e2_ts t={0};
 if(timeout&&dw_copy_from_user(&t,timeout,sizeof t))return -LINUX_EFAULT;
 if(t.sec<0||t.ns<0||t.ns>=1000000000)return -LINUX_EINVAL;
 for(;;){

  int l=q3lock();if(l<0)return l;
  int f=q3find(fd),r=f,wait=0,fl=fcntl(fd,F_GETFL);
  struct q3head h;
  if(f<0)goto done;
  if(fl<0||(op==1&&(fl&O_ACCMODE)==O_RDONLY)||(op==2&&(fl&O_ACCMODE)==O_WRONLY)){r=-LINUX_EBADF;goto done;}
  if((r=q3headread(f,&h)))goto done;
  if(!op){
   struct q3attr a={(fl&O_NONBLOCK)?2048:0,h.max,h.size,h.count,{0}},b={0};
   if(data&&dw_copy_from_user(&b,data,sizeof b)){r=-LINUX_EFAULT;goto done;}
   if(b.flags&~2048LL){r=-LINUX_EINVAL;goto done;}
   if(pri&&dw_copy_to_user(pri,&a,sizeof a)){r=-LINUX_EFAULT;goto done;}
   if(data&&fcntl(fd,F_SETFL,(fl&~O_NONBLOCK)|(b.flags?O_NONBLOCK:0)))r=q3err();
   goto done;
  }
  if((op==1&&len>h.size)||(op==2&&len<h.size)){r=-LINUX_EMSGSIZE;goto done;}
  if(op==1?h.count==h.max:!h.count){r=-LINUX_EAGAIN;wait=!(fl&O_NONBLOCK);goto done;}
  char *buf=malloc(h.size);if(!buf){r=-LINUX_ENOMEM;goto done;}
  if(op==1){
   unsigned mask=0,j=0,i=h.count;
   for(unsigned k=0;k<h.count;k++)mask|=1u<<h.order[k];
   while(mask&(1u<<j))j++;
   if(len&&dw_copy_from_user(buf,data,len))r=-LINUX_EFAULT;
   else if(pwrite(f,buf,len,sizeof h+j*8192)!=(ssize_t)len)r=-LINUX_EIO;
   else{
    while(i&&h.prio[h.order[i-1]]<pri){h.order[i]=h.order[i-1];i--;}
    h.order[i]=j;h.len[j]=len;h.prio[j]=pri;h.count++;r=q3save(f,&h);if(!r&&h.count==1)n9fire(f);
   }
  }else{
   unsigned j=h.order[0],size=h.len[j];
   if(pread(f,buf,size,sizeof h+j*8192)!=size)r=-LINUX_EIO;
   else if((size&&dw_copy_to_user(data,buf,size))||(pri&&dw_copy_to_user(pri,&h.prio[j],4)))r=-LINUX_EFAULT;
   else{h.count--;memmove(h.order,h.order+1,h.count*sizeof(unsigned));r=q3save(f,&h);if(!r)r=size;}
  }
  free(buf);
  done:if(f>=0)close(f);close(l);if(!wait)return r;
  struct timespec now,delay={0,1000000};
  if(timeout){if(dw9mq_now(&now))return q3err();
   if(now.tv_sec>t.sec||(now.tv_sec==t.sec&&now.tv_nsec>=t.ns))return -LINUX_ETIMEDOUT;}
  if(nanosleep(&delay,NULL))return q3err();
 }
}
static int q3op(int fd,int op,gaddr_t data,uint64_t len,uint64_t pri,gaddr_t timeout){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 int source=dw11_borrow_regular(fd);
 if(source<0)return -LINUX_EBADF;
 int held=fcntl(source,F_DUPFD_CLOEXEC,0);
 int error=held<0?q3err():0;
 dw11_return_regular();
 if(held<0)return error;
 int r=q3pinned(held,op,data,len,pri,timeout);
 close(held);return r;
}
DEFINE_SYSCALL(mq_getsetattr,int,fd,gaddr_t,in,gaddr_t,out){return q3op(fd,0,in,0,out,0);}
DEFINE_SYSCALL(mq_timedsend,int,fd,gaddr_t,p,uint64_t,n,unsigned,prio,gaddr_t,t){return q3op(fd,1,p,n,prio,t);}
DEFINE_SYSCALL(mq_timedreceive,int,fd,gaddr_t,p,uint64_t,n,gaddr_t,prio,gaddr_t,t){return q3op(fd,2,p,n,prio,t);}
DEFINE_SYSCALL(mknodat,int,fd,gstr_t,ptr,unsigned,mode,unsigned,dev){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 (void)dev;char n[LINUX_PATH_MAX];ssize_t z=strncpy_from_user(n,ptr,sizeof n);
 if(z<0)return -LINUX_EFAULT;if(z>=sizeof n)return -LINUX_ENAMETOOLONG;
 unsigned kind=mode&0170000;
 if(!kind||kind==0100000){
  int g=user_openat(fd,n,LINUX_O_CREAT|LINUX_O_EXCL|LINUX_O_WRONLY|LINUX_O_CLOEXEC,mode&07777);
  return g<0?g:user_close(g);
 }
 if(kind!=0010000)return -LINUX_EOPNOTSUPP;
 struct path path;int r=vfs_grab_dir(fd,n,LOOKUP_NOFOLLOW,&path);if(r<0)return r;
 if(path.fs->ops->mkdirat!=darwinfs_mkdirat)r=-LINUX_EOPNOTSUPP;
 else if(__builtin_available(macOS 13.0,*)){bool own=wsl_creation_scope(path.dir->fd,path.subpath);r=syswrap(mkfifoat(path.dir->fd,path.subpath,mode&07777));if(!r&&own)r=wsl_owner_created_path(path.dir->fd,path.subpath);}
 else r=-LINUX_EOPNOTSUPP;
 vfs_ungrab_dir(&path);return r;
}
DEFINE_SYSCALL(mknod,gstr_t,p,unsigned,mode,unsigned,dev){return sys_mknodat(LINUX_AT_FDCWD,p,mode,dev);}
/* Linux x86-64 timeval has two signed 64-bit fields. Darwin tv_usec is narrower. */
struct q3it {int64_t is,iu,vs,vu;};
/* CPU clocks are process-wide. Sample on guest syscall entry, coalesce
 * missed periods and deliver outside the lock. A fork starts disarmed. */
#include <signal.h>
struct c3slot {int64_t deadline,period;};
static struct c3slot c3slots[2];
static pid_t c3owner;
static int c3active;
static pid_t c3busy;
static int64_t c3us(struct timeval v){return (int64_t)v.tv_sec*1000000+v.tv_usec;}
static int c3sample(int which,int set,gaddr_t in,gaddr_t out){
 struct q3it v={0},old={0};
 if(set&&in&&dw_copy_from_user(&v,in,sizeof v))return -LINUX_EFAULT;
 if(v.is<0||v.vs<0||v.iu<0||v.vu<0||v.iu>=1000000||v.vu>=1000000||
    v.is>INT64_MAX/2000000||v.vs>INT64_MAX/2000000)return -LINUX_EINVAL;
 int pending=0;
 pid_t pid=getpid();
 /* A fork inherits private memory. A lock held by another PID belongs
    to the parent and cannot have a live owner in this address space. */
 for(;;){
   pid_t seen=__atomic_load_n(&c3busy,__ATOMIC_RELAXED);
   if(seen==pid){sched_yield();continue;}
   if(__atomic_compare_exchange_n(&c3busy,&seen,pid,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED))break;
 }
 if(c3owner!=pid){memset(c3slots,0,sizeof c3slots);c3owner=pid;}
 struct rusage ru;
 if(getrusage(RUSAGE_SELF,&ru)){int r=q3err();__atomic_store_n(&c3busy,0,__ATOMIC_RELEASE);return r;}
 for(int i=0;i<2;i++){
   int64_t now=c3us(ru.ru_utime)+(i?c3us(ru.ru_stime):0);
   struct c3slot *s=&c3slots[i];
   if(s->deadline&&now>=s->deadline){
     pending|=1<<i;
     s->deadline=s->period?now+s->period-(now-s->deadline)%s->period:0;
   }
   if(which==i+1){
     int64_t left=s->deadline?s->deadline-now:0;
     old=(struct q3it){s->period/1000000,s->period%1000000,left/1000000,left%1000000};
     if(set){
       int64_t delay=v.vs*1000000+v.vu;
       s->period=delay?v.is*1000000+v.iu:0;
       s->deadline=delay?now+delay:0;
     }
   }
 }
 __atomic_store_n(&c3active,!!(c3slots[0].deadline||c3slots[1].deadline),__ATOMIC_RELEASE);
 __atomic_store_n(&c3busy,0,__ATOMIC_RELEASE);
 if(pending&1)kill(pid,SIGVTALRM);
 if(pending&2)kill(pid,SIGPROF);
 return which&&(out||!set)&&dw_copy_to_user(out,&old,sizeof old)?-LINUX_EFAULT:0;
}
void dw_c3_tick(void){
 if(__atomic_load_n(&c3active,__ATOMIC_ACQUIRE))c3sample(0,0,0,0);
}

static int q3timer(int which,int set,gaddr_t in,gaddr_t out){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 if(which<0||which>2)return -LINUX_EINVAL;
 if(which)return c3sample(which,set,in,out);
 int kind=ITIMER_REAL;
 struct itimerval a={{0,0},{0,0}},b={{0,0},{0,0}};
 if(set){
  struct q3it v={0};
  if(in&&dw_copy_from_user(&v,in,sizeof v))return -LINUX_EFAULT;
  if(v.is<0||v.vs<0||v.iu<0||v.vu<0||v.iu>=1000000||v.vu>=1000000)return -LINUX_EINVAL;
  a.it_interval.tv_sec=v.is;a.it_interval.tv_usec=v.iu;
  a.it_value.tv_sec=v.vs;a.it_value.tv_usec=v.vu;
  if(setitimer(kind,&a,&b))return q3err();
 }else if(getitimer(kind,&b))return q3err();
 struct q3it v={b.it_interval.tv_sec,b.it_interval.tv_usec,b.it_value.tv_sec,b.it_value.tv_usec};
 return (out||!set)&&dw_copy_to_user(out,&v,sizeof v)?-LINUX_EFAULT:0;
}
DEFINE_SYSCALL(getitimer,int,which,gaddr_t,p){return q3timer(which,0,0,p);}
DEFINE_SYSCALL(setitimer,int,which,gaddr_t,p,gaddr_t,old){return q3timer(which,1,p,old);}


uint64_t dw_e2_lgetxattr(gaddr_t p,gaddr_t k,gaddr_t v,size_t n);
uint64_t dw_e2_getxattr(gaddr_t p,gaddr_t k,gaddr_t v,size_t n);
uint64_t dw_e2_setxattr(gaddr_t p,gaddr_t k,gaddr_t v,size_t n,int flags);
bool dw_e2_dispatch(uint64_t nr,const uint64_t *a,uint64_t *out)
{
    switch(nr) {
    case 192:*out=dw_e2_lgetxattr((gaddr_t)a[0],(gaddr_t)a[1],(gaddr_t)a[2],(size_t)a[3]);return true;
    case 191:*out=dw_e2_getxattr((gaddr_t)a[0],(gaddr_t)a[1],(gaddr_t)a[2],(size_t)a[3]);return true;
    case 188:*out=dw_e2_setxattr((gaddr_t)a[0],(gaddr_t)a[1],(gaddr_t)a[2],(size_t)a[3],(int)a[4]);return true;
    default:return false;
    }
}

/* libinotify-kqueue exports the Linux x86 flag values and event wire format. */
extern int inotify_init1(int);
extern int inotify_add_watch(int,const char *,uint32_t);
extern int inotify_rm_watch(int,int);
DEFINE_SYSCALL(inotify_init1,int,flags){
 /* WSL 022j2: inotify is independent of the experimental ABI switch. */
 if(flags&~(2048|524288))return -LINUX_EINVAL;
 int fd=inotify_init1(flags);
 if(fd<0)return q3err();
 pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
 int r=register_fd(fd,!!(flags&524288));
 pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
 if(r<0){close(fd);return r;}return fd;
}
DEFINE_SYSCALL(inotify_init){return sys_inotify_init1(0);}
DEFINE_SYSCALL(inotify_add_watch,int,fd,gstr_t,ptr,unsigned,mask){
 /* WSL 022j2: inotify is independent of the experimental ABI switch. */
 if(!dw_guest_fd_registered(fd))return -LINUX_EBADF;
 if(!(mask&4095))return -LINUX_EINVAL;
 if(mask&0x10000000u)return -LINUX_EOPNOTSUPP;
 char name[LINUX_PATH_MAX],base[LINUX_PATH_MAX],full[LINUX_PATH_MAX*2+2];
 ssize_t z=strncpy_from_user(name,ptr,sizeof name);
 if(z<0)return -LINUX_EFAULT;
 if(z>=sizeof name)return -LINUX_ENAMETOOLONG;
 struct path p;
 int r=vfs_grab_dir(LINUX_AT_FDCWD,name,(mask&0x02000000)?LOOKUP_NOFOLLOW:0,&p);
 if(r<0)return r;
 if(p.fs->ops->mkdirat!=darwinfs_mkdirat)r=-LINUX_EOPNOTSUPP;
 else if(p.subpath[0]=='/')r=syswrap(inotify_add_watch(fd,p.subpath,mask));
 else if(p.dir->fd==AT_FDCWD?!getcwd(base,sizeof base):fcntl(p.dir->fd,F_GETPATH,base)<0)r=q3err();
 else{
   snprintf(full,sizeof full,"%s/%s",base,p.subpath);
   r=syswrap(inotify_add_watch(fd,full,mask));
 }
 vfs_ungrab_dir(&p);return r;
}
DEFINE_SYSCALL(inotify_rm_watch,int,fd,int,wd){
 /* WSL 022j2: inotify is independent of the experimental ABI switch. */
 if(!dw_guest_fd_registered(fd))return -LINUX_EBADF;
 return syswrap(inotify_rm_watch(fd,wd));
}

/* Guest UTS state. No host hostname or domain changes. The shared file
 * belongs to this build. A private namespace is inherited by guest fork. */
struct u4names {unsigned valid;char value[2][65];};
static char u4path[LINUX_PATH_MAX]=Q3ROOT "/uts";
static pid_t u4busy;
static int u4root(void){
 uint32_t u,g;wsl_cred_getowner(&u,&g);return u==0;
}
static int u4state(int op,int slot,char *value,gaddr_t out){
 int rc=0;
 pid_t pid=getpid();
 for(;;){
   pid_t seen=__atomic_load_n(&u4busy,__ATOMIC_RELAXED);
   if(seen==pid){sched_yield();continue;}
   if(__atomic_compare_exchange_n(&u4busy,&seen,pid,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED))break;
 }
 int f=open(u4path,O_RDWR|(op?O_CREAT:0)|O_CLOEXEC|O_NOFOLLOW,0600);
 if(f<0&&!op&&errno==ENOENT)goto done;
 if(f<0){rc=q3err();goto done;}
 if(flock(f,LOCK_EX)){rc=q3err();goto finish;}
 struct u4names a={0};
 ssize_t n=pread(f,&a,sizeof a,0);
 if(n!=0&&n!=sizeof a){rc=-LINUX_EIO;goto finish;}
 if(op==1){
   memcpy(a.value[slot],value,65);a.valid|=1u<<slot;
   if(pwrite(f,&a,sizeof a,0)!=sizeof a)rc=-LINUX_EIO;
 }else if(op==2){
   char path[]=Q3ROOT "/uts-private-XXXXXX";
   int g=mkstemp(path);
   if(g<0){rc=q3err();goto finish;}
   if(write(g,&a,sizeof a)!=sizeof a){rc=-LINUX_EIO;unlink(path);}
   else strcpy(u4path,path);
   close(g);
 }else{
   for(int i=0;i<2;i++)if(a.valid&(1u<<i)){
     a.value[i][64]=0;
     if(dw_copy_to_user(out+(i?325:65),a.value[i],65))rc=-LINUX_EFAULT;
   }
 }
 finish:close(f);
 done:__atomic_store_n(&u4busy,0,__ATOMIC_RELEASE);return rc;
}
int dw4_uts_read(gaddr_t out){return dw5_enabled()?u4state(0,0,NULL,out):0;}
static int u4set(int slot,gaddr_t p,int len){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 if(!u4root())return -LINUX_EPERM;
 if(len<0||len>64)return -LINUX_EINVAL;
 char value[65]={0};
 if(len&&dw_copy_from_user(value,p,len))return -LINUX_EFAULT;
 return u4state(1,slot,value,0);
}
DEFINE_SYSCALL(sethostname,gaddr_t,p,int,len){return u4set(0,p,len);}
DEFINE_SYSCALL(setdomainname,gaddr_t,p,int,len){return u4set(1,p,len);}
DEFINE_SYSCALL(unshare,unsigned long,flags){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 if(!flags)return 0;
 if(flags==0x00020000UL)return fprivate();
 if(flags!=0x04000000UL||proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
 if(!u4root())return -LINUX_EPERM;
 return u4state(2,0,NULL,0);
}

/* Darwin exposes fewer disk priority classes. Remember the requested
 * Linux value per calling thread only while the native policy agrees. */
static __thread int i4value,i4native=-1;
static int i4target(int which,int who){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 if(which<1||which>3)return -LINUX_EINVAL;if(who<0)return -LINUX_ESRCH;
 if(which!=1||(who&&who!=do_gettid()&&!(proc.nr_tasks==1&&who==getpid())))return -LINUX_EOPNOTSUPP;
 return 0;
}
DEFINE_SYSCALL(ioprio_set,int,which,int,who,int,priority){
 int r=i4target(which,who);if(r)return r;
 unsigned cls=(unsigned)priority>>13,data=priority&8191;
 if(cls>3||(!cls&&data)||(cls==2&&data>7))return -LINUX_EINVAL;
 if(cls==1)return -LINUX_EOPNOTSUPP;
 int policy=!cls?IOPOL_DEFAULT:cls==3?IOPOL_THROTTLE:data>=6?IOPOL_UTILITY:IOPOL_STANDARD;
 if(setiopolicy_np(IOPOL_TYPE_DISK,IOPOL_SCOPE_THREAD,policy)<0)return q3err();
 i4native=getiopolicy_np(IOPOL_TYPE_DISK,IOPOL_SCOPE_THREAD);
 if(i4native<0)return q3err();
 i4value=priority;return 0;
}
DEFINE_SYSCALL(ioprio_get,int,which,int,who){
 int r=i4target(which,who);if(r)return r;
 int p=getiopolicy_np(IOPOL_TYPE_DISK,IOPOL_SCOPE_THREAD);
 if(p<0)return q3err();
 if(p==i4native)return i4value;
 return p==IOPOL_THROTTLE?24576:p==IOPOL_UTILITY?16390:0;
}

/* Only advertise barriers that can be completed for one guest task. */
static unsigned b4registered;
void dw4_barrier_exec(void){b4registered=0;}
DEFINE_SYSCALL(membarrier,int,cmd,unsigned,flags,int,cpu){
 (void)cpu;
 if(!dw5_enabled())return -LINUX_ENOSYS;
 if(flags)return -LINUX_EINVAL;
 if(proc.nr_tasks!=1)return cmd?-LINUX_EOPNOTSUPP:0;
 if(cmd==0)return 8|16;
 if(cmd==16){b4registered=1;return 0;}
 if(cmd!=8)return -LINUX_EINVAL;
 if(!b4registered)return -LINUX_EPERM;
 __atomic_thread_fence(__ATOMIC_SEQ_CST);return 0;
}


/* Experimental directory bind mounts, scoped to a guest process tree.
 * Immutable snapshots are published by rename. Fork inherits the name;
 * unshare publishes a copy under a fresh name. Never call Darwin mount. */
#define FROOT UINT64_C(4294967297)
#define FCAP 32
struct fentry {uint64_t id,dev,ino,prop,ro;char src[4096],dst[4096];};
struct ftable {uint64_t next,n;struct fentry e[FCAP];};
static char fspace[4096];
static bool wsl023c6_mount_active(void){return *fspace!=0;}
static int fenabled(void){
 const char *s=getenv("DARWIN_WSL_MOUNTS_EXPERIMENTAL");
 return dw5_enabled()&&s&&!strcmp(s,"1");
}
static int fbelow(const char *p,const char *root){
 size_t n=strlen(root);return !strncmp(p,root,n)&&(!p[n]||p[n]=='/');
}
static int fnormal(const char *p,char *out){
 if(*p!='/')return -LINUX_EOPNOTSUPP;
 size_t used=0;
 while(*p){
  while(*p=='/')p++;
  const char *s=p;while(*p&&*p!='/')p++;
  size_t n=p-s;
  if(!n||(n==1&&*s=='.'))continue;
  if(n==2&&s[0]=='.'&&s[1]=='.')return -LINUX_EOPNOTSUPP;
  if(used+n+2>4096)return -LINUX_ENAMETOOLONG;
  out[used++]='/';memcpy(out+used,s,n);used+=n;
 }
 if(!used)out[used++]='/';out[used]=0;return 0;
}
static int fname5(gaddr_t ptr,char *out){
 char p[4096];ssize_t n=strncpy_from_user(p,ptr,sizeof p);
 if(n<0)return -LINUX_EFAULT;if(n>=sizeof p)return -LINUX_ENAMETOOLONG;
 return *p?fnormal(p,out):-LINUX_ENOENT;
}
static int fload(struct ftable **out){
 struct ftable *t=calloc(1,sizeof *t);if(!t)return -LINUX_ENOMEM;
 t->next=FROOT+1;
 if(*fspace){
  int f=open(fspace,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
  if(f<0){int r=q3err();free(t);return r;}
  ssize_t n=read(f,t,sizeof *t);close(f);
  if(n<16||t->n>FCAP||n!=(ssize_t)(16+t->n*sizeof(t->e[0]))){free(t);return -LINUX_EIO;}
  for(unsigned i=0;i<t->n;i++){
   struct fentry *e=t->e+i;
   if(!memchr(e->src,0,4096)||!memchr(e->dst,0,4096)||*e->src!='/'||*e->dst!='/'){free(t);return -LINUX_EIO;}
  }
 }
 *out=t;return 0;
}
static int fpublish(struct ftable *t,bool detach){
 char p[]=Q3ROOT "/mounts-XXXXXX";int f=mkstemp(p);if(f<0)return q3err();
 size_t n=16+t->n*sizeof(t->e[0]);int rc=write(f,t,n)==(ssize_t)n?0:-LINUX_EIO;
 if(close(f)&&!rc)rc=q3err();
 if(!rc){
  if(detach||!*fspace)strcpy(fspace,p);
  else if(rename(p,fspace))rc=q3err();
 }
 if(rc)unlink(p);return rc;
}
/* Opt in only for engines sharing a private Q3ROOT and the same rootfs.
 * Publish the initial namespace before fork, so a child's first bind is
 * visible to the parent and subsequent invocations in this test session. */
int mac_mount_session(void){
 const char *v=getenv("DARWIN_WSL_SHARED_MOUNTS_0201");
 if(!v||strcmp(v,"1"))return 0;
 if(!fenabled())return -LINUX_EOPNOTSUPP;
 int l=q3lock();if(l<0)return l;
 int r=0;
 if(sizeof(Q3ROOT "/session.mounts")>sizeof fspace){close(l);return -LINUX_ENAMETOOLONG;}
 strcpy(fspace,Q3ROOT "/session.mounts");
 struct ftable *t=NULL;
 r=fload(&t);
 if(r==-LINUX_ENOENT){
   t=calloc(1,sizeof *t);
   if(!t)r=-LINUX_ENOMEM;
   else {t->next=FROOT+1;r=fpublish(t,false);}
 }
 free(t);close(l);return r;
}
static int fprivate(void){
 if(!fenabled())return -LINUX_ENOSYS;
 if(!g5allowed(21))return -LINUX_EPERM;
 if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
 int l=q3lock();if(l<0)return l;
 struct ftable *t=NULL;int r=fload(&t);
 if(!r)r=fpublish(t,true);
 free(t);close(l);return r;
}
static int fnodeinfo(const char *name,struct stat *st){
 struct dir d={.fd=AT_FDCWD};struct path p;
 int r=fbase_resolve_path(&d,name,LOOKUP_NO_SYMLINKS,&p,0);
 if(r<0)return r;
 r=syswrap(fstatat(p.dir->fd,p.subpath,st,AT_SYMLINK_NOFOLLOW));
 vfs_ungrab_dir(&p);
 if(!r&&!S_ISDIR(st->st_mode)&&!S_ISREG(st->st_mode))return -LINUX_EINVAL;
 return r;
}
static int fdirinfo(const char *name,struct stat *st){
 int r=fnodeinfo(name,st);
 if(!r&&!S_ISDIR(st->st_mode))r=-LINUX_ENOTDIR;
 return r;
}
/* Match complete components. This first profile rejects nested mounts. */
static int flookup_mode(const char *name,char *translated,uint64_t *id,bool *exact,bool *ro){
 if(ro)*ro=false;
 *id=FROOT;*exact=false;
 if(!*fspace||*name!='/')return 0;
 struct ftable *t=NULL;int r=fload(&t);if(r)return r;
 if(!t->n){free(t);return 0;}
 char normal[4096];r=fnormal(name,normal);
 if(r<0){free(t);return r;}
 for(unsigned i=0;i<t->n;i++){
  struct fentry *e=t->e+i;
  if(!fbelow(normal,e->dst))continue;
  struct stat st;r=fnodeinfo(e->src,&st);if(r)break;
  if((uint64_t)st.st_dev!=e->dev||(uint64_t)st.st_ino!=e->ino){r=-LINUX_ESTALE;break;}
  const char *tail=normal+strlen(e->dst);
  if(S_ISREG(st.st_mode)&&(*tail||name[strlen(name)-1]=='/')){r=-LINUX_ENOTDIR;break;}
  *id=e->id;*exact=!*tail;if(ro)*ro=e->ro!=0;
  int n=snprintf(translated,4096,"%s%s%s",e->src,*tail?tail:(S_ISREG(st.st_mode)?"":"/."),*tail&&name[strlen(name)-1]=='/'?"/":"");
  if(n>=4096)r=-LINUX_ENAMETOOLONG;
  break;
 }
 free(t);return r;
}
static int flookup(const char *name,char *translated,uint64_t *id,bool *exact){return flookup_mode(name,translated,id,exact,NULL);}
int resolve_path(const struct dir *parent,const char *name,int flags,struct path *path,int loop){
 path->bind_ro=false;
 if(loop>LOOP_MAX)return -LINUX_ELOOP;
 if(!*fspace||!*name)return fbase_resolve_path(parent,name,flags,path,loop);
 char absolute[4096],base[4096],mapped[4096];const char *q=name;
 if(*name!='/'){
  bool ok=parent->fd==AT_FDCWD?getcwd(base,sizeof base)!=NULL:fcntl(parent->fd,F_GETPATH,base)>=0;
  if(!ok)return fbase_resolve_path(parent,name,flags,path,loop);
  char root[PATH_MAX];const char *prefix=base;
  if(fcntl(proc.fileinfo.rootfd,F_GETPATH,root)>=0 && fbelow(base,root)){
   char *relative=base+strlen(root);
   if(wsl_cs_inside(base))wsl_cs_decode(relative);
   prefix=relative;
  }
  if(snprintf(absolute,sizeof absolute,"%s/%s",prefix,name)>=4096)return -LINUX_ENAMETOOLONG;
  q=absolute;
 }
 uint64_t id;bool exact;int r=flookup_mode(q,mapped,&id,&exact,&path->bind_ro);if(r)return r;
 /* F_GETPATH loses the directory bind alias. Conservatively protect
 relative operations beneath its source until per-FD mount IDs exist. */
 if(*name!='/'&&!path->bind_ro){
  struct ftable *tab=NULL;r=fload(&tab);if(r)return r;
  char norm[4096];r=fnormal(q,norm);
  if(!tab->n)r=0;
  if(!r)for(unsigned i=0;i<tab->n;i++)
   if(tab->e[i].ro&&fbelow(norm,tab->e[i].src)){path->bind_ro=true;break;}
  free(tab);if(r)return r;
 }
 bool inherited=path->bind_ro;
 r=fbase_resolve_path(parent,id==FROOT?name:mapped,flags,path,loop);
 path->bind_ro|=inherited;return r;
}
static int fguard(const char *name){
 if(!*fspace)return 0;
 char mapped[4096];uint64_t id;bool exact;
 int r=flookup(name,mapped,&id,&exact);return r?r:exact?-LINUX_EBUSY:0;
}
static void x8event(const char *);
static int fchange_impl(int op,gaddr_t from,gaddr_t to,const char *source_override){
 if(!fenabled())return -LINUX_ENOSYS;
 if(!g5allowed(21))return -LINUX_EPERM;
 if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
 char a[4096],b[4096];int r=source_override?fnormal(source_override,a):fname5(from,a);if(r)return r;
 if(!strcmp(a,"/"))return -LINUX_EBUSY;
 if(op!=2){r=fname5(to,b);if(r)return r;if(!strcmp(b,"/"))return -LINUX_EBUSY;}
 int l=q3lock();if(l<0)return l;
 struct ftable *t=NULL;r=fload(&t);if(r)goto done;
 int old=-1;
 for(unsigned i=0;i<t->n;i++)if(!strcmp(a,t->e[i].dst))old=(int)i;
 if(op==1&&old>=0){
   if(t->e[old].prop==131072){r=-LINUX_EINVAL;goto done;}
   strcpy(a,t->e[old].src);
  }
  if(op!=1&&old<0){r=-LINUX_EINVAL;goto done;}
 if(op==2){
  memmove(t->e+old,t->e+old+1,(t->n-old-1)*sizeof(t->e[0]));t->n--;
 }else{
  struct stat src,dst;
  const char *source=op==1?a:t->e[old].src;

  for(unsigned i=0;i<t->n;i++){
   struct fentry *e=t->e+i;
   if(fbelow(b,e->dst)||fbelow(e->dst,b)||fbelow(e->src,b)||fbelow(b,e->src)||
      (op==1&&(fbelow(a,e->dst)||fbelow(e->dst,a)))){r=-LINUX_EBUSY;goto done;}
  }
  r=fnodeinfo(source,&src);if(r)goto done;
  r=fnodeinfo(b,&dst);if(r)goto done;
  if(!!S_ISDIR(src.st_mode)!=!!S_ISDIR(dst.st_mode)){r=-LINUX_ENOTDIR;goto done;}
  if(fbelow(source,b)||fbelow(b,source)){r=-LINUX_EINVAL;goto done;}
  if(src.st_dev==dst.st_dev&&src.st_ino==dst.st_ino){r=-LINUX_EINVAL;goto done;}
  if(op==1){
   if(t->n==FCAP){r=-LINUX_ENOSPC;goto done;}
   old=(int)t->n++;struct fentry *e=t->e+old;
   e->ro=0;e->prop=262144;e->id=t->next++;e->dev=src.st_dev;e->ino=src.st_ino;strcpy(e->src,a);
  }
  strcpy(t->e[old].dst,b);
 }
 r=fpublish(t,false);
 if(!r)x8event(op==2?"<6>darwin-wsl: directory detached\n":"<6>darwin-wsl: directory mounted or moved\n");
 done:free(t);close(l);return r;
}
static int fchange(int op,gaddr_t a,gaddr_t b){return fchange_impl(op,a,b,NULL);}
static int f2attach(int,gaddr_t,gaddr_t);
static int mac_remount_name(const char *name,unsigned long flags){
  const char *v=getenv("DARWIN_WSL_FILE_REMOUNT_021C");
  if(!v||strcmp(v,"1"))return -LINUX_EOPNOTSUPP;
  if(!g5allowed(21))return -LINUX_EPERM;
  if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
  int rc;
  int lock=q3lock();if(lock<0)return lock;
  struct ftable *table=NULL;rc=fload(&table);
  if(!rc){
   rc=-LINUX_EINVAL;
   for(unsigned i=0;i<table->n;i++){
    struct fentry *e=&table->e[i];
    if(strcmp(e->dst,name))continue;
    struct stat st;rc=fnodeinfo(e->src,&st);if(rc)break;
    if(!S_ISREG(st.st_mode)){
      const char *opt=getenv("DARWIN_WSL_DIR_RO_021F");
      if(!S_ISDIR(st.st_mode)||!opt||strcmp(opt,"1")){rc=-LINUX_EOPNOTSUPP;break;}
    }
    if((uint64_t)st.st_dev!=e->dev||(uint64_t)st.st_ino!=e->ino){rc=-LINUX_ESTALE;break;}
    e->ro=flags&1;rc=fpublish(table,false);break;
   }
  }
  free(table);close(lock);return rc;
 }

DEFINE_SYSCALL(mount,gstr_t,src,gstr_t,dst,gstr_t,type,unsigned long,flags,gaddr_t,data){
 (void)type;(void)data;
 if(!fenabled())return -LINUX_ENOSYS;
 if(flags==4128||flags==4129){
  char name[4096];int rc=fname5(dst,name);if(rc)return rc;
  return mac_remount_name(name,flags);
 }
 if(flags==4096)return fchange(1,src,dst);
 if(flags==8192)return fchange(3,src,dst);
 return -LINUX_EOPNOTSUPP;
}
DEFINE_SYSCALL(umount2,gstr_t,dst,int,flags){
 if(!fenabled())return -LINUX_ENOSYS;
 if(flags&~2)return -LINUX_EOPNOTSUPP;
 return fchange(2,dst,0);
}
DEFINE_SYSCALL(move_mount,int,fromfd,gstr_t,src,int,tofd,gstr_t,dst,unsigned,flags){
 if(!fenabled())return -LINUX_ENOSYS;
 if(flags==4&&tofd==LINUX_AT_FDCWD)return f2attach(fromfd,src,dst);
 if(flags||fromfd!=LINUX_AT_FDCWD||tofd!=LINUX_AT_FDCWD)return -LINUX_EOPNOTSUPP;
 return fchange(3,src,dst);
}
DEFINE_SYSCALL(open_tree,int,fd,gstr_t,ptr,unsigned,flags){
 if(!fenabled())return -LINUX_ENOSYS;
 if(flags&~524288u)return -LINUX_EOPNOTSUPP;
 char name[4096];ssize_t n=strncpy_from_user(name,ptr,sizeof name);
 if(n<0)return -LINUX_EFAULT;if(n>=sizeof name)return -LINUX_ENAMETOOLONG;
 return user_openat(fd,name,LINUX_O_RDONLY|LINUX_O_DIRECTORY|(flags?LINUX_O_CLOEXEC:0),0);
}
struct freq6 {uint32_t size,spare;uint64_t id,param,ns;};
static int freqread(gaddr_t ptr,struct freq6 *q){
 if(!fenabled())return -LINUX_ENOSYS;
 if(dw_copy_from_user(&q->size,ptr,4))return -LINUX_EFAULT;
 if(q->size!=24&&q->size!=32)return -LINUX_EINVAL;
 if(dw_copy_from_user(q,ptr,q->size))return -LINUX_EFAULT;
 if(q->spare||q->ns)return -LINUX_EOPNOTSUPP;
 return 0;
}
DEFINE_SYSCALL(listmount,gaddr_t,req,gaddr_t,out,size_t,count,unsigned,flags){
 struct freq6 q={0};int r=freqread(req,&q);if(r)return r;
 if(flags&~1u)return -LINUX_EINVAL;
 struct ftable *t=NULL;r=fload(&t);if(r)return r;
 uint64_t ids[FCAP+1];size_t n=0;
 if(q.id!=UINT64_MAX&&q.id!=FROOT){
  r=-LINUX_ENOENT;for(unsigned i=0;i<t->n;i++)if(q.id==t->e[i].id)r=0;
  free(t);return r;
 }
 for(unsigned k=0;k<=t->n&&n<count;k++){
  unsigned i=flags?(unsigned)t->n-k:k;
  uint64_t id=i?t->e[i-1].id:FROOT;
  if(!i&&q.id==FROOT)continue;
  if(q.param&&(flags?id>=q.param:id<=q.param))continue;
  ids[n++]=id;
 }
 free(t);return n&&dw_copy_to_user(out,ids,n*8)?-LINUX_EFAULT:(int)n;
}
struct fstat6{
 uint32_t size,opts;uint64_t mask;uint32_t major6,minor6;uint64_t magic;
 uint32_t sbflags,type;uint64_t id,parent;uint32_t old,parentold;
 uint64_t attr,prop,peer,master,from;uint32_t root,point;uint64_t ns,pad[49];
};
_Static_assert(sizeof(struct fstat6)==512,"Linux statmount wire");
DEFINE_SYSCALL(statmount,gaddr_t,req,gaddr_t,out,size_t,size,unsigned,flags){
 struct freq6 q={0};int r=freqread(req,&q);if(r)return r;
 if(flags)return -LINUX_EINVAL;
 struct ftable *t=NULL;r=fload(&t);if(r)return r;
 uint64_t propagation=262144;const char *src="/",*dst="/";
 if(q.id!=FROOT){
  unsigned i=0;while(i<t->n&&t->e[i].id!=q.id)i++;
  if(i==t->n){free(t);return -LINUX_ENOENT;}
  propagation=t->e[i].prop;src=t->e[i].src;dst=t->e[i].dst;
 }
 size_t n=512+((q.param&8)?strlen(src)+1:0)+((q.param&16)?strlen(dst)+1:0);
 if(size<n){free(t);return -LINUX_EOVERFLOW;}
 struct fstat6 *h=calloc(1,n);if(!h){free(t);return -LINUX_ENOMEM;}
 h->size=n;h->mask=q.param&26;
 if(q.param&2){h->id=q.id;h->parent=FROOT;h->old=(uint32_t)q.id;h->parentold=1;h->prop=propagation;}
 char *str=(char*)(h+1);unsigned off=0;
 if(q.param&8){strcpy(str,src);off=strlen(src)+1;}
 if(q.param&16){h->point=off;strcpy(str+off,dst);}
 r=dw_copy_to_user(out,h,n)?-LINUX_EFAULT:0;
 free(h);free(t);return r;
}
static int fstatxid(const char *name,unsigned mask,struct dw_statx_wire *w){
 if(!*fspace||*name!='/')return 0;
 char mapped[4096];uint64_t id;bool exact;
 int r=flookup(name,mapped,&id,&exact);if(r)return r;
 if(mask&0x4000){w->mask|=0x4000;w->spare[0]=id;}
 else if(mask&0x1000){w->mask|=0x1000;w->spare[0]=(uint32_t)id;}
 w->attributes_mask|=8192;if(exact||!strcmp(name,"/"))w->attributes|=8192;
 return 0;
}


int dw_f2_root(void){return g5allowed(25);}
struct f2ctx {int state,fd;dev_t dev,sd;ino_t ino,si;char path[4096];};
static struct f2ctx f2slots[64];
static void r3forget(int);
static void p5forget(int);
static void f2forget(int fd){g9forget(fd);g8forget(fd);g5forget(fd);g4forget(fd); n9forget(fd); p5forget(fd);r3forget(fd);
 for(int i=0;i<64;i++)if(__atomic_load_n(&f2slots[i].state,__ATOMIC_RELAXED)&&f2slots[i].fd==fd)
  __atomic_store_n(&f2slots[i].state,0,__ATOMIC_RELAXED);
}
static int f2gate(void){
 if(!fenabled())return -LINUX_ENOSYS;
 if(!g5allowed(21))return -LINUX_EPERM;
 return proc.nr_tasks==1?0:-LINUX_EOPNOTSUPP;
}
static struct f2ctx *f2get(int fd){
 struct stat st;if(!dw_guest_fd_registered(fd)||fstat(fd,&st))return NULL;
 for(int i=0;i<64;i++){
  struct f2ctx *c=f2slots+i;
  if(c->state&&c->fd==fd&&c->dev==st.st_dev&&c->ino==st.st_ino)return c;
 }
 return NULL;
}
static int f2save(int fd,int state,const struct f2ctx *src){
 struct stat st;if(fd<0)return fd;
 if(fstat(fd,&st)){user_close(fd);return -LINUX_EBADF;}
 for(int i=0;i<64;i++)if(!f2slots[i].state){
  struct f2ctx *c=f2slots+i;*c=*src;c->fd=fd;c->dev=st.st_dev;c->ino=st.st_ino;c->state=state;return fd;
 }
 user_close(fd);return -LINUX_EMFILE;
}
static int f2context(unsigned flags,int state,struct f2ctx *v){
 char p[]=Q3ROOT "/ctx-XXXXXX";
 int fd=mkstemp(p);if(fd<0)return -darwin_to_linux_errno(errno);
 if(unlink(p)||fcntl(fd,F_SETFD,flags?FD_CLOEXEC:0)<0){close(fd);return -LINUX_EIO;}
 pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
 int r=register_fd(fd,flags!=0);
 pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
 if(r<0){close(fd);return r;}
 return f2save(fd,state,v);
}
static int f2word(gaddr_t p,const char *s){
 char buf[32];if(!p)return -LINUX_EFAULT;
 ssize_t n=strncpy_from_user(buf,p,sizeof buf);
 if(n<0)return -LINUX_EFAULT;
 return n>=sizeof buf||strcmp(buf,s)?-LINUX_EINVAL:0;
}
/* Historical filesystem type enumeration, limited to this backend. */
DEFINE_SYSCALL(sysfs,int,op,gaddr_t,a,gaddr_t,b){
 if(!fenabled())return -LINUX_ENOSYS;
 if(op==3)return 1;
 if(op==2&&a==1)return dw_copy_to_user(b,"dwdir",6)?-LINUX_EFAULT:0;
 if(op==1){int r=f2word(a,"dwdir");return r?r:1;}
 return -LINUX_EINVAL;
}
DEFINE_SYSCALL(fsopen,gaddr_t,p,unsigned,flags){
 int r=f2gate();if(r)return r;if(flags&~1u)return -LINUX_EINVAL;
 r=f2word(p,"dwdir");if(r)return r==-LINUX_EINVAL?-LINUX_ENODEV:r;
 struct f2ctx v={0};return f2context(flags,1,&v);
}
static int f2identity(struct f2ctx *c,int pin){
 struct stat st;int r=fdirinfo(c->path,&st);if(r)return r;
 if(pin){c->sd=st.st_dev;c->si=st.st_ino;}
 return c->sd==st.st_dev&&c->si==st.st_ino?0:-LINUX_EINVAL;
}
DEFINE_SYSCALL(fsconfig,int,fd,unsigned,cmd,gaddr_t,key,gaddr_t,val,int,aux){
 int r=f2gate();if(r)return r;
 struct f2ctx *c=f2get(fd);if(!c)return -LINUX_EBADF;
 if(aux)return -LINUX_EINVAL;
 if(cmd==1&&c->state==1){
  r=f2word(key,"source");if(r)return r;
  char tmp[4096];r=fname5(val,tmp);if(!r)strcpy(c->path,tmp);return r;
 }
 if(cmd==6&&c->state==1&&!key&&!val&&*c->path){
  r=f2identity(c,1);if(!r)c->state=2;return r;
 }
 return -LINUX_EOPNOTSUPP;
}
DEFINE_SYSCALL(fsmount,int,fd,unsigned,flags,unsigned,attr){
 int r=f2gate();if(r)return r;if(flags&~1u)return -LINUX_EINVAL;
 if(attr)return -LINUX_EOPNOTSUPP;
 struct f2ctx *c=f2get(fd);if(!c)return -LINUX_EBADF;
 if(c->state!=2)return -LINUX_EINVAL;
 r=f2identity(c,0);if(r)return r;
 int d=user_openat(LINUX_AT_FDCWD,c->path,LINUX_O_RDONLY|LINUX_O_DIRECTORY|(flags?LINUX_O_CLOEXEC:0),0);
 if(d<0)return d;
 struct stat st;if(fstat(d,&st)||st.st_dev!=c->sd||st.st_ino!=c->si){user_close(d);return -LINUX_EINVAL;}
 return f2save(d,3,c);
}
/* A picked context can reopen a detached view. No live reconfiguration. */
DEFINE_SYSCALL(fspick,int,fd,gaddr_t,p,unsigned,flags){
 int r=f2gate();if(r)return r;if(fd!=LINUX_AT_FDCWD||flags&~1u)return -LINUX_EOPNOTSUPP;
 char name[4096];r=fname5(p,name);if(r)return r;
 struct ftable *t=NULL;r=fload(&t);if(r)return r;
 struct f2ctx v={0};
 for(unsigned i=0;i<t->n;i++)if(!strcmp(name,t->e[i].dst)){
  if(t->e[i].prop==131072){free(t);return -LINUX_EINVAL;} strcpy(v.path,t->e[i].src);v.sd=t->e[i].dev;v.si=t->e[i].ino;break;
 }
 free(t);if(!*v.path)return -LINUX_ENOENT;
 r=f2identity(&v,0);return r?r:f2context(flags,2,&v);
}
static int f2attach(int fd,gaddr_t p,gaddr_t dst){
 int r=f2gate();if(r)return r;r=f2word(p,"");if(r)return r;
 struct f2ctx *c=f2get(fd);if(!c)return -LINUX_EBADF;
 if(c->state!=3)return -LINUX_EINVAL;
 r=f2identity(c,0);if(r)return r;
 r=fchange_impl(1,0,dst,c->path);if(!r)c->state=4;return r;
}

#include "linux/mman.h"
/* Small single-issuer Linux ring. Only the issuing task touches guest memory.
 * The joined worker receives native buffers and performs regular-file I/O. */
struct r4vec {uint64_t addr,len;};
struct r3slot {int active,fd;dev_t dev;ino_t ino;unsigned n,count;struct r4vec fixed[32];};
static struct r3slot r3slots[8];
static int r3on(void){
 const char *s=getenv("DARWIN_WSL_RING_EXPERIMENTAL");
 return s&&!strcmp(s,"1")&&dw5_enabled();
}
static void r3forget(int fd){
 for(int i=0;i<8;i++)if(r3slots[i].active&&r3slots[i].fd==fd)r3slots[i].active=0;
}
static struct r3slot *r3find(int fd){
 for(int i=0;i<8;i++){
  struct r3slot *s=&r3slots[i];struct stat st;
  if(s->active&&s->fd==fd&&dw_guest_fd_registered(fd)&&!fstat(fd,&st)&&s->dev==st.st_dev&&s->ino==st.st_ino)return s;
 }
 return NULL;
}
int dw_r3map(int fd,off_t *off,size_t len,int flags){
 if(!r3on()||!r3find(fd))return 0;
 if(!(flags&LINUX_MAP_SHARED)||len>4096)return -LINUX_EINVAL;
 if(*off==0x10000000)*off=4096;
 else if(*off==0x8000000)*off=0;
 else if(*off)return -LINUX_EINVAL;
 return 0;
}
DEFINE_SYSCALL(io_uring_setup,unsigned,entries,gaddr_t,arg){
 if(!r3on())return -LINUX_ENOSYS;
 if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
 uint32_t p[30];if(dw_copy_from_user(p,arg,sizeof p))return -LINUX_EFAULT;
 if(!entries||entries>32||p[7]||p[8]||p[9])return -LINUX_EINVAL;
 if(p[2])return -LINUX_EOPNOTSUPP;
 struct r3slot *s=NULL;for(int i=0;i<8;i++)if(!r3slots[i].active){s=r3slots+i;break;}
 if(!s)return -LINUX_EMFILE;
 unsigned n=1;while(n<entries)n*=2;
 /* SINGLE_MMAP. SQ indices at 128, completions at 512. */
 uint32_t out[30]={n,2*n,0,0,0,1,0,0,0,0,0,4,8,12,16,20,128,0,0,0,64,68,72,76,80,512,84,0,0,0};
 uint32_t h[22]={0};h[2]=n-1;h[3]=n;h[18]=2*n-1;h[19]=2*n;
 /* Same private unlinked backing allocator as memfd; ring files are
  * not marked as MEMFD. Publish only after all initialization succeeds. */
 int pe=pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
 if(pe)return -darwin_to_linux_errno(pe);
 int fd=wsl030g_memfd_backing(),r;struct stat st;
 if(fd<0){r=fd;goto ring_done;}
 if(!in_userfd(fd)){r=-LINUX_EMFILE;goto ring_fail;}
 if(ftruncate(fd,8192)<0||fstat(fd,&st)<0){r=-darwin_to_linux_errno(errno);goto ring_fail;}
 if(pwrite(fd,h,sizeof h,0)!=sizeof h){r=-LINUX_EIO;goto ring_fail;}
 if(dw_copy_to_user(arg,out,sizeof out)){r=-LINUX_EFAULT;goto ring_fail;}
 r=register_fd(fd,true);if(r<0)goto ring_fail;
 pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
 goto ring_ready;
 ring_fail:close(fd);
 ring_done:pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return r;
 ring_ready:;
 *s=(struct r3slot){.active=1,.fd=fd,.dev=st.st_dev,.ino=st.st_ino,.n=n};return fd;
}
static int g1file(unsigned op){return op==18||op==19||op==21||op==28||(op>=35&&op<=39);}
static int g2op(unsigned op){return op==8||op==17||op==25||op==41||op==43||op==55;}
static int r3op(unsigned op){return g2op(op)||g1file(op)||op==0||op==1||op==2||op==3||op==4||op==5||op==22||op==23;}
DEFINE_SYSCALL(io_uring_register,int,fd,unsigned,op,gaddr_t,arg,unsigned,count){
 if(!r3on())return -LINUX_ENOSYS;
 if(!r3find(fd))return -LINUX_EBADF;
 if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
 struct r3slot *slot=r3find(fd);if(!slot)return -LINUX_EBADF;
 /* Store guest ranges only. Recheck memory on every transfer. */
 if(op==0){
  if(slot->count)return -LINUX_EBUSY;
  if(!count||count>32)return -LINUX_EINVAL;
  struct r4vec tmp[32];size_t total=0;
  if(dw_copy_from_user(tmp,arg,count*sizeof *tmp))return -LINUX_EFAULT;
  for(unsigned i=0;i<count;i++){
   if(!tmp[i].len||tmp[i].len>1048576-total)return -LINUX_EINVAL;
   if(tmp[i].addr>UINT64_MAX-tmp[i].len||dw_check_user_write(tmp[i].addr,tmp[i].len))return -LINUX_EFAULT;
   total+=tmp[i].len;
  }
  memcpy(slot->fixed,tmp,count*sizeof *tmp);slot->count=count;return 0;
 }
 if(op==1){
  if(arg||count)return -LINUX_EINVAL;
  if(!slot->count)return -LINUX_ENXIO;
  memset(slot->fixed,0,sizeof slot->fixed);slot->count=0;return 0;
 }
 if(op!=8)return -LINUX_EOPNOTSUPP;
 if(count>256)return -LINUX_EINVAL;
 unsigned n=count<56?count:56;uint8_t p[16+56*8]={55,(uint8_t)n};
 for(unsigned i=0;i<n;i++){p[16+i*8]=i;p[18+i*8]=r3op(i);}
 return dw_copy_to_user(arg,p,16+n*8)?-LINUX_EFAULT:0;
}
struct r3sq {uint8_t op,flags;uint16_t prio;int32_t fd;int64_t off;uint64_t addr;uint32_t len,rw;uint64_t tag,extra[3];};
struct r3cq {uint64_t tag;int32_t res;uint32_t flags;};
_Static_assert(sizeof(struct r3sq)==64&&sizeof(struct r3cq)==16,"ring ABI");
struct r3job {struct r3sq q;void *buf;int result,error;};
static void *r3worker(void *ptr){
 struct r3job *j=ptr;struct r3sq q=j->q;
 if(q.op==3)j->result=fsync(q.fd);
 else if(q.op==22)j->result=q.off==-1?read(q.fd,j->buf,q.len):pread(q.fd,j->buf,q.len,q.off);
 else j->result=wsl030r_write(q.fd,j->buf,q.len,q.off,false);
 j->error=errno;return NULL;
}

/* Path requests run on the issuing task, which owns guest memory and VFS state. */
static int g1dir(int fd){return fd==LINUX_AT_FDCWD||dw_guest_fd_registered(fd);}
static int g1name(gaddr_t p){
 char name[4096];if(!p)return -LINUX_EFAULT;
 ssize_t n=strncpy_from_user(name,p,sizeof name);
 if(n<0)return -LINUX_EFAULT;
 if(n>=sizeof name)return -LINUX_ENAMETOOLONG;
 return n?0:-LINUX_ENOENT;
}
static int g1path(struct r3sq q){
 if(q.flags||q.prio||q.extra[0]||q.extra[1]||q.extra[2])return -LINUX_EOPNOTSUPP;
 if(q.op==19){
  if(q.addr||q.off||q.len||q.rw)return -LINUX_EINVAL;
  if(!dw_guest_fd_registered(q.fd))return -LINUX_EBADF;
  if(r3find(q.fd))return -LINUX_EBUSY;
  return (int)sys_close(q.fd);
 }
 if(!g1dir(q.fd))return -LINUX_EBADF;
 int r=g1name(q.addr);if(r)return r;
 if(q.op==35||q.op==38||q.op==39){r=g1name((gaddr_t)q.off);if(r)return r;}
 switch(q.op){
 case 18:
  if(q.off)return -LINUX_EINVAL;
  return (int)sys_openat(q.fd,q.addr,q.rw,q.len);
 case 21:return (int)sys_statx(q.fd,q.addr,q.rw,q.len,(gaddr_t)q.off);
 case 28:
  if(q.rw)return -LINUX_EINVAL;
  return (int)sys_openat2(q.fd,q.addr,(gaddr_t)q.off,q.len);
 case 35:case 39:
  if(!g1dir((int32_t)q.len))return -LINUX_EBADF;
  if(q.op==35)return (int)sys_renameat2(q.fd,q.addr,(int32_t)q.len,(gaddr_t)q.off,q.rw);
  return (int)sys_linkat(q.fd,q.addr,(int32_t)q.len,(gaddr_t)q.off,q.rw);
 case 36:
  if(q.off||q.len||(q.rw&~512u))return -LINUX_EINVAL;
  return (int)sys_unlinkat(q.fd,q.addr,q.rw);
 case 37:
  if(q.off||q.rw)return -LINUX_EINVAL;
  return (int)sys_mkdirat(q.fd,q.addr,q.len);
 case 38:
  if(q.rw||q.len)return -LINUX_EINVAL;
  return (int)sys_symlinkat(q.addr,q.fd,(gaddr_t)q.off);
 default:return -LINUX_EOPNOTSUPP;
 }
}

extern uint64_t sys_madvise(gaddr_t,size_t,int);
static int g2run(struct r3sq q){
 if(q.flags||q.prio||q.extra[0]||q.extra[1]||q.extra[2])return -LINUX_EOPNOTSUPP;
 if(q.op==25){
  if(q.off)return -LINUX_EINVAL;
  return (int)sys_madvise(q.addr,q.len,q.rw);
 }
 if(!dw_guest_fd_registered(q.fd))return -LINUX_EBADF;
 if(r3find(q.fd)||f2get(q.fd))return -LINUX_EOPNOTSUPP;
 struct stat st;if(fstat(q.fd,&st))return -LINUX_EBADF;
 if(!S_ISREG(st.st_mode))return -LINUX_EOPNOTSUPP;
 switch(q.op){
 case 8:
  if(q.addr)return -LINUX_EINVAL;
  return (int)sys_sync_file_range(q.fd,q.off,q.len,q.rw);
 case 17:
  if(q.rw||q.addr>INT64_MAX)return -LINUX_EINVAL;
  return (int)sys_fallocate(q.fd,q.len,q.off,(int64_t)q.addr);
 case 41:case 43:
  if(!q.addr||(!q.off&&q.len))return -LINUX_EFAULT;
  if(q.op==41)return (int)sys_fsetxattr(q.fd,q.addr,(gaddr_t)q.off,q.len,q.rw);
  if(q.rw)return -LINUX_EINVAL;
  return (int)sys_fgetxattr(q.fd,q.addr,(gaddr_t)q.off,q.len);
 case 55:
  if(q.off<0||q.addr||q.len||q.rw)return -LINUX_EINVAL;
  return (int)sys_ftruncate(q.fd,q.off);
 default:return -LINUX_EOPNOTSUPP;
 }
}
static int r4run(struct r3slot *slot,struct r3sq q,int *short_io){
 if(g2op(q.op))return g2run(q); if(g1file(q.op))return g1path(q);
 int fixed=q.op==4||q.op==5,vector=q.op==1||q.op==2;
 if(!r3op(q.op)||q.flags||q.prio||q.rw||q.extra[1]||q.extra[2]||
    (q.extra[0]&~(fixed?UINT64_C(65535):UINT64_C(0))))return -LINUX_EOPNOTSUPP;
 if(!q.op)return 0;
 struct stat st;
 if(!dw_guest_fd_registered(q.fd)||fstat(q.fd,&st))return -LINUX_EBADF;
 if(!S_ISREG(st.st_mode)||r3find(q.fd))return -LINUX_EOPNOTSUPP;
 if(q.off< -1)return -LINUX_EINVAL;
 struct r4vec v[32];unsigned n=0;size_t total=0;
 if(fixed){
  unsigned index=(unsigned)q.extra[0];
  if(index>=slot->count)return -LINUX_EFAULT;
  struct r4vec b=slot->fixed[index];
  if(q.addr<b.addr||q.len>b.len||q.addr-b.addr>b.len-q.len)return -LINUX_EFAULT;
 }
 if(vector){
  n=q.len;if(n>32)return -LINUX_EINVAL;
  if(n&&dw_copy_from_user(v,q.addr,n*sizeof *v))return -LINUX_EFAULT;
 }else if(q.op!=3){n=1;v[0]=(struct r4vec){q.addr,q.len};}
 if(vector||fixed)q.op=(q.op==1||q.op==4)?22:23;
 for(unsigned i=0;i<n;i++){
  if(v[i].len>1048576-total)return -LINUX_EINVAL;
  if(v[i].len&&(v[i].addr>UINT64_MAX-v[i].len||
     (q.op==22&&dw_check_user_write(v[i].addr,v[i].len))))return -LINUX_EFAULT;
  total+=v[i].len;
 }
 q.len=(uint32_t)total;
 struct r3job j={q,malloc(total?total:1),0,0};if(!j.buf)return -LINUX_ENOMEM;
 char *buf=j.buf;size_t pos=0;
 if(q.op==23)for(unsigned i=0;i<n;i++){
  if(v[i].len&&dw_copy_from_user(buf+pos,v[i].addr,v[i].len)){free(buf);return -LINUX_EFAULT;}
  pos+=v[i].len;
 }
 int lease=-1;
 if(q.op==23&&total){int guard=wsl023e2_begin(q.fd,&lease);
  if(guard<0){free(buf);return guard;}}
 pthread_t th;int e=pthread_create(&th,NULL,r3worker,&j);
 if(e){wsl023e2_end(lease);free(buf);return -darwin_to_linux_errno(e);}
 pthread_join(th,NULL);
 int r=j.result<0?-darwin_to_linux_errno(j.error):j.result;
 if(q.op==23&&r>0)wsl023e2_filecap_only(q.fd);
 wsl023e2_end(lease);
 if(q.op==22&&r>0)for(unsigned i=0;i<n&&pos<(size_t)r;i++){
  size_t take=v[i].len;if(take>(size_t)r-pos)take=(size_t)r-pos;
  if(take&&dw_copy_to_user(v[i].addr,buf+pos,take)){free(buf);return -LINUX_EFAULT;}
  pos+=take;
 }
 if(r>=0&&(size_t)r<total)*short_io=1;
 free(buf);return r;
}
DEFINE_SYSCALL(io_uring_enter,int,fd,unsigned,submit,unsigned,minimum,unsigned,flags,gaddr_t,sig,size_t,sigsize){
 (void)sigsize;if(!r3on())return -LINUX_ENOSYS;
 if(proc.nr_tasks!=1||sig||(flags&~1u))return -LINUX_EOPNOTSUPP;
 struct r3slot *s=r3find(fd);if(!s)return -LINUX_EBADF;
 unsigned n=s->n;uint32_t h[18];
 if(pread(fd,h,sizeof h,0)!=sizeof h)return -LINUX_EIO;
 uint32_t head=h[0],avail=h[1]-head,tail=h[17],ready=tail-h[16];
 if(avail>n||ready>2*n||minimum>2*n)return -LINUX_EINVAL;
 unsigned k=0;int cancel=0;
 if((submit<avail?submit:avail)>2*n-ready)return -LINUX_EAGAIN;
 while(k<submit&&k<avail&&ready<2*n){
  uint32_t i;struct r3sq q;
  if(pread(fd,&i,4,128+4*(head&(n-1)))!=4)return -LINUX_EIO;
  if(i>=n){if(k)break;return -LINUX_EINVAL;}
  if(pread(fd,&q,sizeof q,4096+64*i)!=sizeof q)return -LINUX_EIO;
  unsigned link=q.flags&24u;int short_io=0;
  q.flags&=~24u;
  int result=cancel?-125:(link==24u?-LINUX_EINVAL:r4run(s,q,&short_io));
  /* Linux ECANCELED = 125. Soft links break on error or short transfer.
     Hard links continue after an execution error. */
  cancel=link&&(cancel||(link!=16&&(result<0||short_io)));
  struct r3cq c={q.tag,result,0};
  if(pwrite(fd,&c,sizeof c,512+16*(tail&(2*n-1)))!=sizeof c)return -LINUX_EIO;
  head++;tail++;ready++;k++;
  if(pwrite(fd,&head,4,0)!=4||pwrite(fd,&tail,4,68)!=4)return -LINUX_EIO;
 }
 if(!k&&((flags&1)&&ready<minimum))return -LINUX_EAGAIN;
 if(!k&&submit&&avail&&ready==2*n)return -LINUX_EAGAIN;
 return k;
}

/* Single-task self handles. A private unlinked FIFO stays non-readable
 * while idle. No foreign PID lookup, exit notification or inherited handle. */
extern uint64_t sys_kill(l_pid_t,int);
extern uint64_t sys_madvise(gaddr_t,size_t,int);
struct p5ref {int live,fd;pid_t owner;dev_t dev;ino_t ino;};
static struct p5ref p5refs[32];
static void p5forget(int fd){
 for(int i=0;i<32;i++)if(p5refs[i].live&&p5refs[i].fd==fd)p5refs[i].live=0;
}
static int p5gate(void){
 const char *v=getenv("DARWIN_WSL_SELF_PIDFD_EXPERIMENTAL");
 if(!dw5_enabled()||!v||strcmp(v,"1"))return -LINUX_ENOSYS;
 return proc.nr_tasks==1?0:-LINUX_EOPNOTSUPP;
}
static int p5check(int fd){
 int r=p5gate();if(r)return r;
 struct stat st;if(!dw_guest_fd_registered(fd)||fstat(fd,&st))return -LINUX_EBADF;
 for(int i=0;i<32;i++){
  struct p5ref *p=p5refs+i;
  if(p->live&&p->fd==fd&&p->owner==getpid()&&p->dev==st.st_dev&&p->ino==st.st_ino)return 0;
 }
 return -LINUX_EBADF;
}
/* Only the isolated conformance runner enables this initial ABI. The
 * original production launcher never exports this environment variable.
 * No signal, wait-by-pidfd or getfd path is connected to this object yet. */
extern int wsl028g2_pin_child(pid_t,struct wsl028g3b_ref **);
extern int wsl030d_pin_self(struct wsl028g3b_ref **);
/* Experimental PIDFD publication and optional independent lifetime observer. */
static int wsl029f671_enroll(int fd,struct wsl028g3b_ref *ref){
 const char *opt=getenv("DARWIN_WSL_BROKER_PIDFD_PUBLISH_029F671");
 if(!opt||strcmp(opt,"1"))return 0;
 const char *native=getenv("DARWIN_WSL_BROKER_NATIVE_GUEST_029F63");
 if(!native||strcmp(native,"1")||!dw_bg_mode||!dw_bg_dynamic||!dw_bg_shared_ep_enabled()||!dw_bg_pidfd_029f1_enabled()||proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
 struct file *f=do_get_file(&proc.fileinfo.fdtable,fd);
 if(!f||!ref||!f->wsl028g2_target||f->wsl029f63_native_id||dw_bg_control[dw_bg_index]<0)return -LINUX_EIO;
 /* Use the launcher's existing private registry, not the historical
  * absolute Q3ROOT. It is already inside the session sandbox. */
 const char *reg=getenv("DARWIN_WSL_PROC_DIR");char path[PATH_MAX];struct stat dir;
 if(!wsl023f2_enabled()||!reg||reg[0]!='/'){
  fprintf(stderr,"WSL029F671A_ENROLL_FAIL stage=registry-env\n");return -LINUX_EACCES;
 }
 if(lstat(reg,&dir)<0){int e=errno;fprintf(stderr,"WSL029F671A_ENROLL_FAIL stage=registry-stat errno=%d\n",e);return -darwin_to_linux_errno(e);}
 if(!S_ISDIR(dir.st_mode)||dir.st_uid!=geteuid()||(dir.st_mode&07777)!=0700){
  fprintf(stderr,"WSL029F671A_ENROLL_FAIL stage=registry-mode mode=%o uid=%u euid=%u\n",(unsigned)(dir.st_mode&07777),(unsigned)dir.st_uid,(unsigned)geteuid());return -LINUX_EACCES;
 }
 int len=snprintf(path,sizeof path,"%s/.pidfd-state-XXXXXX",reg);
 if(len<0||(size_t)len>=sizeof path)return -LINUX_ENAMETOOLONG;
 int floor=proc.fileinfo.vkern_fdtable.start+proc.fileinfo.vkern_fdtable.size;
 int rd=wsl029f671_export(ref,path,floor);if(rd<0){int e=errno;fprintf(stderr,"WSL029F671A_ENROLL_FAIL stage=export errno=%d floor=%d\n",e,floor);return -darwin_to_linux_errno(e);}
 uint64_t id=0;
 if(dw_broker_pidfd_open(dw_bg_control[dw_bg_index],rd,&id)<0){int e=errno;fprintf(stderr,"WSL029F671A_ENROLL_FAIL stage=broker-open errno=%d\n",e);return -darwin_to_linux_errno(e);}
 if(wsl029f673_enabled()){
    /* The guest PIDFD is the original pinned read end; transfer only a
     * duplicate through SCM_RIGHTS, never its writer or a numeric PID alone. */
    if(dw_broker_pidfd_life(dw_bg_control[dw_bg_index],id,fd,(uint32_t)f->wsl028g2_target,ref->unique)<0){
        int e=errno;fprintf(stderr,"WSL029F673_ENROLL_FAIL stage=life errno=%d\n",e);
        if(dw_bg_close(id)<0){fprintf(stderr,"WSL029F673_ROLLBACK_FAILED\n");exit(125);}
        return -darwin_to_linux_errno(e);
    }
 }
 f->wsl029f63_native_id=id;return 0;
}
static int wsl028g2_open(int pid,unsigned flags)
{
 if(pid<=0)return -LINUX_EINVAL;
 if(flags&~(unsigned)LINUX_O_NONBLOCK)return -LINUX_EINVAL;
 if(proc.nr_tasks!=1||(flags&&!wsl030d_enabled()))return -LINUX_EOPNOTSUPP;
 bool self=pid==getpid()&&wsl030d_enabled();
 /* Self publication into the shared broker is a separate lifetime contract. */
 if(self&&dw_bg_mode)return -LINUX_EOPNOTSUPP;
 pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
 struct wsl028g3b_ref *ref=NULL;
 int fd=self?wsl030d_pin_self(&ref):wsl028g2_pin_child(pid,&ref);
 if(fd>=0){
  int rc=register_fd(fd,true);
  if(rc<0){close(fd);fd=rc;}
  else{
   int a=wsl028g3c_next_ofd==WSL030D_PIDFD_NONBLOCK-1?-LINUX_EOVERFLOW:wsl028g2_alias_locked(fd,pid,getpid(),ref,(++wsl028g3c_next_ofd)|(flags?WSL030D_PIDFD_NONBLOCK:0));
   struct stat st;
   if(a<0){dw_close_registered_locked(fd);fd=a;}
   else if(fstat(fd,&st)<0||!S_ISFIFO(st.st_mode)){
    dw_close_registered_locked(fd);fd=-LINUX_EIO;
   }else{
    int enroll=wsl029f671_enroll(fd,ref);
    if(enroll<0){dw_close_registered_locked(fd);fd=enroll;}
    else dw_host_trace("WSL028G2_OPEN target=%d fd=%d dev=%llu ino=%llu",pid,fd,(unsigned long long)st.st_dev,(unsigned long long)st.st_ino);
   }
  }
 }
 wsl028g3b_drop(ref);
 pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
 return fd;
}
DEFINE_SYSCALL(pidfd_open,int,pid,unsigned,flags){
 const char *opt=getenv("DARWIN_WSL_PIDFD_028G2");
 if(opt&&!strcmp(opt,"1")&&dw_modern_enabled())return wsl028g2_open(pid,flags);
 int r=p5gate();if(r)return r;
 if(flags||pid<=0)return -LINUX_EINVAL;
 if(pid!=getpid())return -LINUX_EOPNOTSUPP;
 struct p5ref *p=NULL;
 for(int i=0;i<32;i++)if(!p5refs[i].live){p=p5refs+i;break;}
 if(!p)return -LINUX_EMFILE;
 char dir[]=Q3ROOT "/self-XXXXXX",path[sizeof dir+8];
 if(!mkdtemp(dir))return -darwin_to_linux_errno(errno);
 snprintf(path,sizeof path,"%s/p",dir);
 if(mkfifo(path,0600)){int e=errno;rmdir(dir);return -darwin_to_linux_errno(e);}
 int fd=open(path,O_RDWR|O_NONBLOCK|O_CLOEXEC);
 int e=errno;int u=unlink(path);int d=rmdir(dir);
 if(fd<0)return -darwin_to_linux_errno(e);
 struct stat st;if(u||d||fstat(fd,&st)||!S_ISFIFO(st.st_mode)){close(fd);return -LINUX_EIO;}
 pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
 r=register_fd(fd,true);
 pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
 if(r<0){close(fd);return r;}
 *p=(struct p5ref){1,fd,getpid(),st.st_dev,st.st_ino};return fd;
}
DEFINE_SYSCALL(pidfd_send_signal,int,fd,int,sig,gaddr_t,info,unsigned,flags){
 const char *opt=getenv("DARWIN_WSL_PIDFD_028G2"),*sendopt=getenv("DARWIN_WSL_PIDFD_SIGNAL_028G5B");
 if(opt&&!strcmp(opt,"1")&&sendopt&&!strcmp(sendopt,"1")&&dw_modern_enabled()){
  if(proc.nr_tasks!=1||(dw_bg_mode&&!dw_bg_pidfd_029f1_enabled()))return -LINUX_EOPNOTSUPP;
  if(flags&~7u||sig<0||sig>64)return -LINUX_EINVAL;
  if(flags||info)return -LINUX_EOPNOTSUPP;
  struct file *f=get_file(fd);
  if(!f||!f->wsl028g2_target)return -LINUX_EBADF;
  extern int wsl028g5_signal(int,pid_t,struct wsl028g3b_ref *,int);
  return wsl028g5_signal(fd,f->wsl028g2_target,f->wsl028g3b_ref,sig);
 }
 int r=p5check(fd);if(r)return r;
 if(flags||info)return -LINUX_EOPNOTSUPP;
 if(sig<0||sig>64)return -LINUX_EINVAL;
 if(!sig)return 0;
 if(sig>31||sig==16||sig==30)return -LINUX_EOPNOTSUPP;
 return sys_kill(getpid(),sig);
}
/* Caller holds fdtable write lock; a new socket may be tagged only by
 * the native socket syscall, or accept on an already tagged listener. */
void wsl029b_tag_inet_locked(int fd,int listener){
 if(!g6_inet_enabled()||!wsl028g6b1_enabled())return;
 struct fdtable *t=&proc.fileinfo.fdtable;
 if(!dw_abs_guest_fd_locked(fd))return;
 if(listener>=0){
  if(!dw_abs_guest_fd_locked(listener))return;
  struct file *parent=do_get_file(t,listener);
  if(!parent||parent->wsl028g6_export!=G6_INET)return;
 }
 struct file *f=do_get_file(t,fd);struct stat st;
 if(f&&!f->wsl028g2_target&&f->ops->readv==darwinfs_readv&&f->ops->writev==darwinfs_writev&&
    fstat(fd,&st)==0&&g6_inet_socket(fd,&st))f->wsl028g6_export=G6_INET;
}
/* Native worker: no guest memory, no vCPU/TLS, no synthetic files.
 * FD provenance and pin protected by the same lock as close/reuse. */
unsigned char wsl028g6b1_pin(void *ignored,const struct g6_request *q,int *out,struct g6_meta *meta)
{
 (void)ignored;*out=-1;*meta=(struct g6_meta){0};unsigned char result='D';
 uint32_t cred[3]={0};
 extern int wsl028g6b1_authorize(const struct g6_request *);
 pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
 if(!wsl028g6b1_authorize(q))goto done;
 result='B';
 struct fdtable *t=&proc.fileinfo.fdtable;
 if(!in_userfd(q->fd)||q->fd<t->start||q->fd-t->start>=t->size)goto done;
 struct file *f=do_get_file(t,q->fd);
 if(!f)goto done;
 result='U';
 /* Never export broker placeholders or virtual epoll objects as native OFDs. */
 if(dw_seq_guest_is_locked(q->fd)||dw_seq_ep_is(q->fd)||dw_bg_native_id_locked(q->fd))goto done;
 if(!f->wsl028g6_export||f->wsl028g2_target||f->ops->readv!=darwinfs_readv||f->ops->writev!=darwinfs_writev)goto done;
 struct stat st;if(fstat(f->fd,&st)<0)goto done;
 if(f->wsl028g6_export==G6_REGULAR){
  if(!wsl028g6b2_regular(f->fd,&st,true))goto done;
 }else if(f->wsl028g6_export==G6_INET){
  if(!g6_inet_socket(f->fd,&st))goto done;
 }else if(g6_peer_tag(f->wsl028g6_export)){
  if(!g6_unix_tag_matches(f->fd,&st,f->wsl028g6_export))goto done;
  /* No recursive fdtable lock and no fallback to host credentials. */
  bool found=false;
  for(struct dw_peer_record *r=dw_peer_records;r;r=r->next){
   if(r->fd==f->fd&&dw_peer_matches(r,&st)&&!r->passcred){
    memcpy(cred,r->cred,sizeof cred);found=true;break;
   }
  }
  if(!found||!cred[0]||cred[0]>INT32_MAX)goto done;
 }else if(f->wsl028g6_export>=G6_REGULAR||!S_ISFIFO(st.st_mode))goto done;
 int floor=proc.fileinfo.vkern_fdtable.start+proc.fileinfo.vkern_fdtable.size;
 *out=fcntl(f->fd,F_DUPFD_CLOEXEC,floor);
 if(*out>=0){meta->tag=f->wsl028g6_export;memcpy(meta->cred,cred,sizeof cred);}
 result=*out>=0?'R':'M';
 done:pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return result;
}
DEFINE_SYSCALL(pidfd_getfd,int,fd,int,target,unsigned,flags){
 if(wsl028g6b1_enabled()&&dw_modern_enabled()){
  if(flags)return -LINUX_EINVAL;
  if(proc.nr_tasks!=1||(dw_bg_mode&&!dw_bg_pidfd_029f1_enabled()))return -LINUX_EOPNOTSUPP;
  struct file *f=get_file(fd);if(!f||!f->wsl028g2_target)return -LINUX_EBADF;
  extern int wsl028g6b1_getfd(int,pid_t,struct wsl028g3b_ref *,int,struct g6_meta *);
  struct g6_meta meta={0};
  int native=wsl028g6b1_getfd(fd,f->wsl028g2_target,f->wsl028g3b_ref,target,&meta);
  uint64_t inode=meta.tag;
  if(native<0)return native;
  pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  /* Validate the live inode/sidecar, never transfer a stale stat snapshot.
   * register_fd reacquires the recipient's writer lease before publication.
   * If the sender released its last lease and exec won the race, the existing
   * lease arbitration rejects registration rather than publishing a writer. */
  struct stat received;
  bool valid=g6_meta_valid(&meta)&&
   (inode!=G6_INET||(fstat(native,&received)==0&&g6_inet_socket(native,&received)))&&
   (!g6_peer_tag(inode)||(fstat(native,&received)==0&&g6_unix_tag_matches(native,&received,inode)));
  int rc=(!valid||(inode==G6_REGULAR&&!wsl028g6b2_record(native,true)))?-LINUX_EIO:register_fd(native,true);
  if(rc<0)close(native);
  else{
   if(g6_peer_tag(inode))rc=dw_peer_store_locked(native,meta.cred);
   if(rc<0)dw_close_registered_locked(native);
   else{do_get_file(&proc.fileinfo.fdtable,native)->wsl028g6_export=inode;rc=native;}
  }
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
 }

 int r=p5check(fd);if(r)return r;
 if(flags)return -LINUX_EINVAL;
 struct stat st;if(!dw_guest_fd_registered(target)||fstat(target,&st))return -LINUX_EBADF;
 if(!S_ISREG(st.st_mode)||r3find(target)||f2get(target))return -LINUX_EOPNOTSUPP;
 return sys_fcntl(target,LINUX_F_DUPFD_CLOEXEC,0);
}
DEFINE_SYSCALL(process_madvise,int,fd,gaddr_t,ptr,size_t,n,int,advice,unsigned,flags){
 int r=p5check(fd);if(r)return r;
 if(flags||n>32)return -LINUX_EINVAL;
 if(advice!=3)return -LINUX_EOPNOTSUPP;
 struct r4vec v[32];if(n&&dw_copy_from_user(v,ptr,n*sizeof *v))return -LINUX_EFAULT;
 uint64_t total=0;
 for(size_t i=0;i<n;i++){
  if(v[i].len>16777216-total||v[i].addr>UINT64_MAX-v[i].len)return -LINUX_EINVAL;
  total+=v[i].len;
 }
 uint64_t done=0;
 for(size_t i=0;i<n;i++){
  if(!v[i].len)continue;
  int64_t rc=sys_madvise(v[i].addr,v[i].len,advice);
  if(rc<0){if(done)return done;return rc;}
  done+=v[i].len;
 }
 return done;
}

#include <sys/mman.h>
/* Process-local, bounded handles. Reopen through the guest VFS, read only.
 * Require the original parent directory as the mount descriptor. */
struct v6wire {uint32_t bytes,type;uint64_t serial,dev,ino;};
struct v6entry {struct v6wire w;pid_t owner;dev_t pd;ino_t pi;char path[4096];};
static struct v6entry v6tab[64];
static uint64_t v6seq;
static int v6gate(void){
 const char *s=getenv("DARWIN_WSL_FILE_ABI_EXPERIMENTAL");
 if(!dw5_enabled()||!s||strcmp(s,"1"))return -LINUX_ENOSYS;
 return proc.nr_tasks==1?0:-LINUX_EOPNOTSUPP;
}
static int v6stat(const char *path,struct stat *st){
 struct dir d={.fd=AT_FDCWD};struct path p;
 int r=resolve_path(&d,path,LOOKUP_NO_SYMLINKS,&p,0);
 if(r<0)return r;
 r=syswrap(fstatat(p.dir->fd,p.subpath,st,AT_SYMLINK_NOFOLLOW));
 vfs_ungrab_dir(&p);return r;
}
static struct v6entry *g4handle(const char *path,struct stat st,struct stat ps){
 struct v6entry *e=NULL;
 for(unsigned i=0;i<64;i++){
  struct v6entry *a=v6tab+i;
  if(a->owner==getpid()&&a->w.dev==(uint64_t)st.st_dev&&a->w.ino==(uint64_t)st.st_ino&&
     a->pd==ps.st_dev&&a->pi==ps.st_ino&&!strcmp(path,a->path)){e=a;break;}
 }
 if(!e){
  uint64_t seq=++v6seq;e=&v6tab[seq%64];
  e->w=(struct v6wire){24,0x445736,seq,st.st_dev,st.st_ino};
  e->owner=getpid();e->pd=ps.st_dev;e->pi=ps.st_ino;strcpy(e->path,path);
 }
 return e;
}
DEFINE_SYSCALL(name_to_handle_at,int,dirfd,gaddr_t,name,gaddr_t,out,gaddr_t,mountid,int,flags){
 int r=v6gate();if(r)return r;
 if(flags||dirfd!=LINUX_AT_FDCWD)return -LINUX_EOPNOTSUPP;
 char path[4096],parent[4096],mapped[4096];
 ssize_t n=strncpy_from_user(path,name,sizeof path);
 if(n<0)return -LINUX_EFAULT;
 if(n>=sizeof path)return -LINUX_ENAMETOOLONG;
 if(path[0]!='/'||strstr(path,"/../")||strstr(path,"/./")||strstr(path,"//"))return -LINUX_EOPNOTSUPP;
 struct stat st,ps;r=v6stat(path,&st);if(r)return r;
 if(!S_ISREG(st.st_mode))return -LINUX_EOPNOTSUPP;
 strcpy(parent,path);char *slash=strrchr(parent,'/');slash[slash==parent?1:0]=0;
 r=v6stat(parent,&ps);if(r)return r;
 uint64_t id;bool exact;r=flookup(path,mapped,&id,&exact);if(r)return r;
 uint32_t cap,need=24,mid=(uint32_t)id;
 if(dw_copy_from_user(&cap,out,4))return -LINUX_EFAULT;
 if(cap>128)return -LINUX_EINVAL;
 if(cap<need)return dw_copy_to_user(out,&need,4)?-LINUX_EFAULT:-LINUX_EOVERFLOW;
 struct v6entry *e=g4handle(path,st,ps);
 return dw_copy_to_user(mountid,&mid,4)||dw_copy_to_user(out,&e->w,sizeof e->w)?-LINUX_EFAULT:0;
}
DEFINE_SYSCALL(open_by_handle_at,int,parent,gaddr_t,arg,int,flags){
 int r=v6gate();if(r)return r;
 if(!u4root())return -LINUX_EPERM;
 if(flags&~(LINUX_O_CLOEXEC|32768))return -LINUX_EOPNOTSUPP;
 struct stat ps,st;if(!dw_guest_fd_registered(parent)||fstat(parent,&ps))return -LINUX_EBADF;
 struct v6wire w;if(dw_copy_from_user(&w.bytes,arg,4))return -LINUX_EFAULT;
 if(w.bytes!=24)return -LINUX_EINVAL;
 if(dw_copy_from_user(&w,arg,sizeof w))return -LINUX_EFAULT;
 struct v6entry *e=v6tab+w.serial%64;
 if(e->owner!=getpid()||memcmp(&w,&e->w,sizeof w)||ps.st_dev!=e->pd||ps.st_ino!=e->pi)return -LINUX_ESTALE;
 r=v6stat(e->path,&st);
 if(r||!S_ISREG(st.st_mode)||(uint64_t)st.st_dev!=w.dev||(uint64_t)st.st_ino!=w.ino)return -LINUX_ESTALE;
 int fd=user_openat(LINUX_AT_FDCWD,e->path,(flags&LINUX_O_CLOEXEC)|LINUX_O_NONBLOCK|LINUX_O_NOFOLLOW,0);
 if(fd<0)return fd;
 if(fstat(fd,&st)||(uint64_t)st.st_dev!=w.dev||(uint64_t)st.st_ino!=w.ino){user_close(fd);return -LINUX_ESTALE;}
 int fl=fcntl(fd,F_GETFL);if(fl<0||fcntl(fd,F_SETFL,fl&~O_NONBLOCK)<0){user_close(fd);return -LINUX_EIO;}
 return fd;
}
/* Approximation for Intel Darwin. Only residency is reported. Unknown
 * dirty/writeback/eviction counters are zero placeholders. Opt-in only. */
DEFINE_SYSCALL(cachestat,int,fd,gaddr_t,range,gaddr_t,out,unsigned,flags){
 int r=v6gate();if(r)return r;
 if(flags)return -LINUX_EINVAL;
 struct stat st;if(!dw_guest_fd_registered(fd)||fstat(fd,&st))return -LINUX_EBADF;
 if(!S_ISREG(st.st_mode)||getpagesize()!=4096)return -LINUX_EOPNOTSUPP;
 uint64_t v[2],counts[5]={0};if(dw_copy_from_user(v,range,sizeof v))return -LINUX_EFAULT;
 uint64_t end=st.st_size;
 if(v[1]&&v[1]>UINT64_MAX-v[0])return -LINUX_EINVAL;
 if(v[1]&&v[0]+v[1]<end)end=v[0]+v[1];
 if(v[0]<end){
  uint64_t start=v[0]&~UINT64_C(4095),bytes=end-start;
  if(bytes>16777216)return -LINUX_EOPNOTSUPP;
  char vec[4096];void *p=mmap(NULL,bytes,PROT_READ,MAP_PRIVATE,fd,(off_t)start);
  if(p==MAP_FAILED)return -darwin_to_linux_errno(errno);
  int rc=mincore(p,bytes,(void*)vec),err=errno;munmap(p,bytes);
  if(rc)return -darwin_to_linux_errno(err);
  for(size_t i=0;i<(bytes+4095)/4096;i++)counts[0]+=vec[i]&1;
 }
 return dw_copy_to_user(out,counts,sizeof counts)?-LINUX_EFAULT:0;
}

/* Experimental process-local user data. No host keychain, upcalls,
 * persistence, cryptography or confidential storage. */
struct x8item {int id;char name[128];unsigned size;unsigned char data[4096];};
static struct x8item x8items[16];
static unsigned x8next=1024;
static pid_t x8pid;
static char x8log[4096];
static size_t x8used,x8read,x8clear;
static int x8gate(void){
 const char *v=getenv("DARWIN_WSL_DATA_ABI_EXPERIMENTAL");
 if(!dw5_enabled()||!v||strcmp(v,"1"))return -LINUX_ENOSYS;
 if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
 if(x8pid!=getpid()){
  memset(x8items,0,sizeof x8items);x8used=x8read=x8clear=0;x8pid=getpid();
 }
 return 0;
}
static void x8event(const char *line){
 if(x8gate())return;
 size_t n=strlen(line);if(!n||n>sizeof x8log)return;
 while(x8used+n>sizeof x8log){
  char *p=memchr(x8log,'\n',x8used);size_t drop=p?(size_t)(p-x8log)+1:x8used;
  memmove(x8log,x8log+drop,x8used-drop);x8used-=drop;
  x8read=x8read>drop?x8read-drop:0;x8clear=x8clear>drop?x8clear-drop:0;
 }
 memcpy(x8log+x8used,line,n);x8used+=n;
}
DEFINE_SYSCALL(syslog,int,op,gaddr_t,buf,int,len){
 int r=x8gate();if(r)return r;
 if(!u4root())return -LINUX_EPERM;
 if(op==10)return sizeof x8log;
 if(op==9)return x8used-x8read;
 if(op==5){x8clear=x8used;return 0;}
 if(op!=2&&op!=3&&op!=4)return -LINUX_EOPNOTSUPP;
 if(len<0)return -LINUX_EINVAL;
 size_t start=op==2?x8read:x8clear,n=x8used-start;
 if(n>(size_t)len){n=len;if(op!=2)start=x8used-n;}
 if(op==2&&!n&&len)return -LINUX_EAGAIN;
 if(n&&dw_copy_to_user(buf,x8log+start,n))return -LINUX_EFAULT;
 if(op==2)x8read+=n;
 if(op==4)x8clear=x8used;
 return n;
}
static int x8name(gaddr_t p,char *out){
 if(!p)return -LINUX_EFAULT;
 ssize_t n=strncpy_from_user(out,p,128);
 if(n<0)return -LINUX_EFAULT;
 return n>=128||!*out?-LINUX_EINVAL:0;
}
static int x8type(gaddr_t p){
 char type[128];int r=x8name(p,type);return r?r:strcmp(type,"user")?-LINUX_EOPNOTSUPP:0;
}
static int x8ring(int id){return id==-2||id==1001;}
static struct x8item *x8find(int id,const char *name){
 for(int i=0;i<16;i++)if(x8items[i].id&&(name?!strcmp(x8items[i].name,name):x8items[i].id==id))return x8items+i;
 return NULL;
}
static int x8put(struct x8item *k,gaddr_t data,size_t n){
 if(n>4096)return -LINUX_E2BIG;
 unsigned char tmp[4096];
 if(n&&dw_copy_from_user(tmp,data,n))return -LINUX_EFAULT;
 memset(k->data,0,sizeof k->data);if(n)memcpy(k->data,tmp,n);k->size=n;return 0;
}
DEFINE_SYSCALL(add_key,gaddr_t,type,gaddr_t,desc,gaddr_t,data,size_t,len,int,ring){
 int r=x8gate();if(r)return r;
 if(!x8ring(ring))return -LINUX_EOPNOTSUPP;
 r=x8type(type);if(r)return r;
 char name[128];r=x8name(desc,name);if(r)return r;
 struct x8item *k=x8find(0,name);
 if(!k)for(int i=0;i<16;i++)if(!x8items[i].id){k=x8items+i;break;}
 if(!k||x8next>=0x7fffffff)return -LINUX_ENOSPC;
 r=x8put(k,data,len);if(r)return r;
 if(!k->id)k->id=x8next++;
 strcpy(k->name,name);x8event("<6>darwin-wsl: user record stored\n");return k->id;
}
DEFINE_SYSCALL(request_key,gaddr_t,type,gaddr_t,desc,gaddr_t,callout,int,ring){
 int r=x8gate();if(r)return r;
 if(callout||(ring&&!x8ring(ring)))return -LINUX_EOPNOTSUPP;
 r=x8type(type);if(r)return r;
 char name[128];r=x8name(desc,name);if(r)return r;
 struct x8item *k=x8find(0,name);return k?k->id:-LINUX_ENOKEY;
}
static int x8copy(gaddr_t out,size_t cap,void *data,size_t n){
 size_t take=cap<n?cap:n;
 if(out&&take&&dw_copy_to_user(out,data,take))return -LINUX_EFAULT;
 return (int)n;
}
DEFINE_SYSCALL(keyctl,int,op,int,id,gaddr_t,b,gaddr_t,c,gaddr_t,d){
 int r=x8gate();if(r)return r;
 if(op==0&&x8ring(id))return 1001;
 if(op==7&&x8ring(id)){memset(x8items,0,sizeof x8items);x8event("<6>darwin-wsl: process ring cleared\n");return 0;}
 if(op==10&&x8ring(id))return sys_request_key(b,c,0,(int)d);
 if(op==11&&x8ring(id)){
  int ids[16],n=0;for(int i=0;i<16;i++)if(x8items[i].id)ids[n++]=x8items[i].id;
  return x8copy(b,c,ids,n*4);
 }
 struct x8item *k=x8find(id,NULL);if(!k)return -LINUX_ENOKEY;
 if(op==11)return x8copy(b,c,k->data,k->size);
 if(op==2)return x8put(k,b,c);
 if(op==9&&x8ring((int)b)){memset(k,0,sizeof *k);return 0;}
 return -LINUX_EOPNOTSUPP;
}
/* Linux amd64 ustat for the guest root device, in 512-byte blocks. */
DEFINE_SYSCALL(ustat,unsigned,dev,gaddr_t,out){
 int r=x8gate();if(r)return r;
 struct stat st;struct statfs fs;
 if(fstat(proc.fileinfo.rootfd,&st)||fstatfs(proc.fileinfo.rootfd,&fs))return -darwin_to_linux_errno(errno);
 uint64_t ma=major(st.st_dev),mi=minor(st.st_dev);
 unsigned encoded=(unsigned)((mi&255)|((ma&4095)<<8)|((mi&~255ULL)<<12));
 if(dev!=encoded)return -LINUX_EINVAL;
 __uint128_t blocks=(__uint128_t)fs.f_bfree*fs.f_bsize/512;
 if(blocks>INT32_MAX)return -LINUX_EOVERFLOW;
 struct {int32_t blocks,pad;uint64_t files;char names[16];} w={(int32_t)blocks,0,fs.f_ffree,{0}};
 return dw_copy_to_user(out,&w,sizeof w)?-LINUX_EFAULT:0;
}
/* Only answer comparisons that can be established without disturbing offsets. */
DEFINE_SYSCALL(kcmp,int,p,int,q,int,kind,unsigned long,a,unsigned long,b){
 int r=x8gate();if(r)return r;
 if(p!=getpid()||q!=getpid())return -LINUX_EOPNOTSUPP;
 if(kind>=1&&kind<=6)return 0;
 if(kind)return -LINUX_EOPNOTSUPP;
 struct stat x,y;
 if(a>INT32_MAX||b>INT32_MAX||!dw_guest_fd_registered(a)||!dw_guest_fd_registered(b)||fstat(a,&x)||fstat(b,&y))return -LINUX_EBADF;
 if(a==b)return 0;
 if(x.st_dev!=y.st_dev||x.st_ino!=y.st_ino)return 3;
 return -LINUX_EOPNOTSUPP;
}

/* A namespace descriptor holds the name of a live virtual mount table.
 * Atomic replacement updates that table, unshare selects a different name. */
static int g3nsopen(int flags){
 int r=f2gate();if(r)return r;
 if(flags&~(524288|32768))return -LINUX_EOPNOTSUPP;
 if(!*fspace){r=fprivate();if(r)return r;}
 struct f2ctx c={0};strcpy(c.path,fspace);
 return f2context(!!(flags&524288),5,&c);
}
DEFINE_SYSCALL(setns,int,fd,int,type){
 int r=f2gate();if(r)return r;
 if(type&&type!=0x20000)return -LINUX_EINVAL;
 struct f2ctx *c=f2get(fd);
 if(!c)return dw_guest_fd_registered(fd)?-LINUX_EINVAL:-LINUX_EBADF;
 if(c->state!=5)return -LINUX_EINVAL;
 int lock=q3lock();if(lock<0)return lock;
 char old[4096];strcpy(old,fspace);strcpy(fspace,c->path);
 struct ftable *t=NULL;r=fload(&t);free(t);
 if(r)strcpy(fspace,old);
 close(lock);return r;
}
/* Only the two propagation modes that need no peer group. */
DEFINE_SYSCALL(mount_setattr,int,fd,gaddr_t,path,unsigned,flags,gaddr_t,attr,size_t,size){
 int r=f2gate();if(r)return r;
 if(flags)return -LINUX_EOPNOTSUPP;
 if(size<32)return -LINUX_EINVAL;
 if(size>32)return -LINUX_E2BIG;
 uint64_t a[4];if(dw_copy_from_user(a,attr,sizeof a))return -LINUX_EFAULT;
 int ro=!a[2]&&!a[3]&&((a[0]==1&&!a[1])||(!a[0]&&a[1]==1));
 if(!ro&&(a[0]||a[1]||a[3]||(a[2]!=262144&&a[2]!=131072)))return -LINUX_EOPNOTSUPP;
 char raw[4096],name[4096];
 ssize_t n=strncpy_from_user(raw,path,sizeof raw);
 if(n<0)return -LINUX_EFAULT;
 if((size_t)n>=sizeof raw)return -LINUX_ENAMETOOLONG;
 if(!n)return -LINUX_ENOENT;
 if(raw[0]=='/')r=fnormal(raw,name);
 else{
  char root[PATH_MAX],base[PATH_MAX],joined[4096];
  if(fd==LINUX_AT_FDCWD){if(!getcwd(base,sizeof base))return -darwin_to_linux_errno(errno);}
  else{
   struct file *file=get_file(fd);struct stat st;
   if(!file||!file->ops||file->ops->fstat!=darwinfs_fstat)return -LINUX_EBADF;
   if(fstat(file->fd,&st)<0)return -darwin_to_linux_errno(errno);
   if(!S_ISDIR(st.st_mode))return -LINUX_ENOTDIR;
   if(fcntl(file->fd,F_GETPATH,base)<0)return -darwin_to_linux_errno(errno);
  }
  if(fcntl(proc.fileinfo.rootfd,F_GETPATH,root)<0||!fbelow(base,root))return -LINUX_EOPNOTSUPP;
  char *rel=base+strlen(root);if(wsl_cs_inside(base))wsl_cs_decode(rel);
  if(snprintf(joined,sizeof joined,"%s/%s",rel,raw)>=4096)return -LINUX_ENAMETOOLONG;
  r=fnormal(joined,name);
 }
 if(r)return r;
 if(ro)return mac_remount_name(name,4128|a[0]);
 int l=q3lock();if(l<0)return l;
 struct ftable *t=NULL;r=fload(&t);
 if(!r){
  r=-LINUX_EINVAL;
  for(unsigned i=0;i<t->n;i++)if(!strcmp(name,t->e[i].dst)){
   t->e[i].prop=a[2];r=fpublish(t,false);break;
  }
 }
 free(t);close(l);return r;
}

/* Guest-local FAN_REPORT_FID. One datagram per Linux metadata record.
 * Only ordinary files and the single issuing guest task are supported. */
struct g4mark {unsigned mask;struct v6wire w;};
struct g4group {pid_t owner;int fd,tx,overflow;struct g4mark marks[16];};
static struct g4group g4groups[8];
static int g4gate(void){
 const char *v=getenv("DARWIN_WSL_FAN_EXPERIMENTAL");
 if(!v||strcmp(v,"1"))return -LINUX_ENOSYS;
 return v6gate();
}
static struct g4group *g4get(int fd){
 for(int i=0;i<8;i++)if(g4groups[i].owner==getpid()&&g4groups[i].fd==fd)return g4groups+i;
 return NULL;
}
static void g4forget(int fd){
 struct g4group *g=g4get(fd);if(!g)return;
 int tx=g->tx;memset(g,0,sizeof *g);do_close(&proc.fileinfo.vkern_fdtable,tx);
}
static void g4event(int fd,int opening){
 if(fd<0||g4gate())return;
 struct stat st;int checked=0,mask=32;
 for(int i=0;i<8;i++){
  struct g4group *g=g4groups+i;if(g->owner!=getpid())continue;
  if(!checked){
   if(fstat(fd,&st)||!S_ISREG(st.st_mode))return;
   if(!opening){int fl=fcntl(fd,F_GETFL);if(fl<0)return;mask=(fl&O_ACCMODE)==O_RDONLY?16:8;}
   checked=1;
  }
  for(int j=0;j<16;j++){
   struct g4mark *m=g->marks+j;
   if(!(m->mask&mask)||m->w.dev!=(uint64_t)st.st_dev||m->w.ino!=(uint64_t)st.st_ino)continue;
   unsigned char b[68]={0};uint32_t size=68;uint16_t meta=24,info=44;
   int32_t none=-1,pid=getpid();uint64_t bits=mask;
   memcpy(b,&size,4);b[4]=3;memcpy(b+6,&meta,2);
   memcpy(b+8,&bits,8);memcpy(b+16,&none,4);memcpy(b+20,&pid,4);
   b[24]=1;memcpy(b+26,&info,2);
   /* Synthetic guest filesystem identifier. */
   memcpy(b+28,&m->w.dev,8);memcpy(b+36,&m->w,32);
   if(g->overflow){
    unsigned char lost[24]={24,0,0,0,3,0,24,0,0,64};
    memcpy(lost+16,&none,4);
    if(send(g->tx,lost,24,MSG_DONTWAIT)!=24)break;
    g->overflow=0;
   }
   if(send(g->tx,b,sizeof b,MSG_DONTWAIT)!=sizeof b)g->overflow=1;
   break;
  }
 }
}
static int g4small(int fd,size_t size){
 struct g4group *g=g4get(fd);if(!g||size>=68)return 0;
 unsigned char b[68];ssize_t n=recv(fd,b,sizeof b,MSG_PEEK|MSG_DONTWAIT);
 return n>0&&(size_t)n>size;
}
DEFINE_SYSCALL(fanotify_init,unsigned,flags,unsigned,event_flags){
 int r=g4gate();if(r)return r;
 if(!(flags&512)||(flags&~515u)||(event_flags&~(32768u|524288u)))return -LINUX_EOPNOTSUPP;
 struct g4group *g=NULL;for(int i=0;i<8;i++)if(!g4groups[i].owner){g=g4groups+i;break;}
 if(!g)return -LINUX_EMFILE;
 int p[2];if(socketpair(AF_UNIX,SOCK_DGRAM,0,p))return -darwin_to_linux_errno(errno);
 if(fcntl(p[1],F_SETFD,FD_CLOEXEC)<0||fcntl(p[0],F_SETFD,(flags&1)?FD_CLOEXEC:0)<0||
    ((flags&2)&&fcntl(p[0],F_SETFL,O_NONBLOCK)<0)){
  int e=errno;close(p[0]);close(p[1]);return -darwin_to_linux_errno(e);
 }
 pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
 struct fdtable *internal=&proc.fileinfo.vkern_fdtable;
 int tx=find_emptyfd(internal);
 if(tx<0||tx==p[0]||tx==p[1]||!in_userfd(p[0]))r=-LINUX_EMFILE;
 else if(dup2(p[1],tx)<0)r=-darwin_to_linux_errno(errno);
 else{
  set_fdbit(internal,internal->open_fds,tx);
  clear_fdbit(internal,internal->cloexec_fds,tx);
  alloc_file(internal,tx);
  r=register_fd(p[0],!!(flags&1));
  if(r<0)do_close(internal,tx);
 }
 close(p[1]);
 pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
 if(r<0){close(p[0]);return r;}
 memset(g,0,sizeof *g);g->fd=p[0];g->tx=tx;g->owner=getpid();return p[0];
}
DEFINE_SYSCALL(fanotify_mark,int,fd,unsigned,flags,uint64_t,mask,int,dirfd,gaddr_t,path){
 int r=g4gate();if(r)return r;
 struct g4group *g=g4get(fd);if(!g||!dw_guest_fd_registered(fd))return -LINUX_EBADF;
 if(flags==128){memset(g->marks,0,sizeof g->marks);return 0;}
 if((flags!=1&&flags!=2)||dirfd!=LINUX_AT_FDCWD||(mask&~UINT64_C(56)))return -LINUX_EOPNOTSUPP;
 if(!mask)return -LINUX_EINVAL;
 char p[4096],parent[4096];r=fname5(path,p);if(r)return r;
 struct stat st,ps;r=v6stat(p,&st);if(r)return r;
 if(!S_ISREG(st.st_mode))return -LINUX_EOPNOTSUPP;
 strcpy(parent,p);char *slash=strrchr(parent,'/');if(!slash)return -LINUX_EINVAL;
 slash[slash==parent?1:0]=0;r=v6stat(parent,&ps);if(r)return r;
 struct g4mark *empty=NULL;
 for(int i=0;i<16;i++){
  struct g4mark *m=g->marks+i;
  if(!m->mask){empty=m;continue;}
  if(m->w.dev!=(uint64_t)st.st_dev||m->w.ino!=(uint64_t)st.st_ino)continue;
  if(flags==1)m->mask|=mask;
  else{if(!(m->mask&mask))return -LINUX_ENOENT;m->mask&=~mask;}
  return 0;
 }
 if(flags==2)return -LINUX_ENOENT;
 if(!empty)return -LINUX_ENOSPC;
 empty->w=g4handle(p,st,ps)->w;empty->mask=mask;return 0;
}

/* Process-local capability subset. Only virtual mount administration
 * and guest clock changes consult these bits. No host privileges. */
extern int wsl023g2d_caps_enabled(void);
extern int wsl023g2d_allowed(unsigned);
extern uint64_t wsl023g2d_caps(gaddr_t,gaddr_t,int);
static int g5on(void){
 if(wsl023g2d_caps_enabled())return 0;
 const char *s=getenv("DARWIN_WSL_G5_EXPERIMENTAL");
 return dw5_enabled()&&s&&!strcmp(s,"1");
}
#define G5CAP ((1u<<21)|(1u<<25))
static unsigned g5effective=G5CAP|MAC_CAP_BIT,g5permitted=G5CAP|MAC_CAP_BIT;
/* Restricted guest-only profile. Neither set can grow on exec. */
static int mac_exec_limit(const uint32_t v[5],unsigned eff,unsigned perm,unsigned out[3]){
 if(v[2]||v[3]||v[4])return -LINUX_EOPNOTSUPP;
 if((v[0]&1)&&(v[1]&~(eff&perm)))return -LINUX_EPERM;
 out[1]=perm&v[1];
 out[2]=(v[0]&1)?eff&out[1]:0;
 out[0]=1;
 return 0;
}
int mac_exec_prepare(int fd,unsigned out[3]){
 const char *v=getenv("DARWIN_WSL_EXEC_CAP_021E");
 if(!v||strcmp(v,"1")||!mac_caps())return 0;
 char path[PATH_MAX];
 if(fcntl(fd,F_GETPATH,path)<0)return -darwin_to_linux_errno(errno);
 if(!wsl_cs_inside(path))return 0;
 unsigned char magic[4];
 if(pread(fd,magic,4,0)!=4||memcmp(magic,"\177ELF",4))return 0;
 uint32_t bits[5];
 ssize_t n=fgetxattr(fd,MAC_CAP_KEY,bits,sizeof bits,0,0);
 if(n<0)return errno==ENOATTR?0:-darwin_to_linux_errno(errno);
 if(!mac_cap_valid(bits,(size_t)n))return -LINUX_EINVAL;
 return mac_exec_limit(bits,g5effective,g5permitted,out);
}
void mac_exec_commit(const unsigned out[3]){
 if(out[0]){g5permitted&=out[1];g5effective&=out[2]&g5permitted;}
}

static int g5allowed(unsigned bit){
 if(wsl023g2d_caps_enabled())return wsl023g2d_allowed(bit);
 return u4root()&&(!g5on()||(g5effective&(1u<<bit)));
}
static int g5caps(gaddr_t hp,gaddr_t dp,int set){
 if(!g5on())return -LINUX_ENOSYS;
 if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
 uint32_t h[2],d[6]={0};
 if(dw_copy_from_user(h,hp,8))return -LINUX_EFAULT;
 if(h[0]!=0x20080522&&h[0]!=0x20071026&&h[0]!=0x19980330){
  h[0]=0x20080522;if(dw_copy_to_user(hp,h,4))return -LINUX_EFAULT;
  return !set&&!dp?0:-LINUX_EINVAL;
 }
 if(h[1]&&h[1]!=(unsigned)getpid()&&h[1]!=(unsigned)do_gettid())return -LINUX_EOPNOTSUPP;
 size_t n=h[0]==0x19980330?12:24;
 unsigned allowed=u4root()?(g5permitted&(G5CAP|(mac_caps()?MAC_CAP_BIT:0))):0;
 if(!set){
  if(!dp)return 0;
  d[0]=g5effective&allowed;d[1]=allowed;
  return dw_copy_to_user(dp,d,n)?-LINUX_EFAULT:0;
 }
 if(dw_copy_from_user(d,dp,n))return -LINUX_EFAULT;
 if(d[2]||d[3]||d[4]||d[5]||(d[1]&~allowed)||(d[0]&~d[1]))return -LINUX_EPERM;
 g5permitted=d[1];g5effective=d[0];return 0;
}
uint64_t dwg5_capget(gaddr_t h,gaddr_t d){return g5caps(h,d,0);}
DEFINE_SYSCALL(capset,gaddr_t,h,gaddr_t,d){
 if(wsl023g2d_caps_enabled())return wsl023g2d_caps(h,d,1);
 return g5caps(h,d,1);
}

/* Software counters only. Values are process totals from Darwin getrusage. */
struct g5counter {pid_t owner;int fd,active;unsigned kind;uint64_t base,total;};
static struct g5counter g5meters[8];
static struct g5counter *g5find(int fd){
 for(int i=0;i<8;i++)if(g5meters[i].owner&&g5meters[i].fd==fd&&g5meters[i].owner==getpid())return g5meters+i;
 return NULL;
}
static void g5forget(int fd){
 struct g5counter *m=g5find(fd);if(m)memset(m,0,sizeof *m);
}
static int g5sample(unsigned kind,uint64_t *v){
 struct rusage u;if(getrusage(RUSAGE_SELF,&u))return -darwin_to_linux_errno(errno);
 switch(kind){
 case 1:*v=((uint64_t)u.ru_utime.tv_sec+u.ru_stime.tv_sec)*1000000000ULL+
          ((uint64_t)u.ru_utime.tv_usec+u.ru_stime.tv_usec)*1000;break;
 case 2:*v=u.ru_minflt+u.ru_majflt;break;
 case 3:*v=u.ru_nvcsw+u.ru_nivcsw;break;
 case 5:*v=u.ru_minflt;break;
 case 6:*v=u.ru_majflt;break;
 default:return -LINUX_EOPNOTSUPP;
 }
 return 0;
}
static int g5meter(int fd,unsigned cmd,gaddr_t arg,size_t len){
 struct g5counter *m=g5find(fd);if(!m)return -LINUX_EBADF;
 if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
 uint64_t now=0;int r=g5sample(m->kind,&now);if(r)return r;
 if(m->active&&now>=m->base)m->total+=now-m->base;
 m->base=now;
 if(!cmd){
  if(len<8)return -LINUX_EINVAL;
  return dw_copy_to_user(arg,&m->total,8)?-LINUX_EFAULT:8;
 }
 if(arg)return -LINUX_EOPNOTSUPP;
 switch(cmd){
 case 0x2400:m->active=1;break;
 case 0x2401:m->active=0;break;
 case 0x2403:m->total=0;break;
 default:return -LINUX_EOPNOTSUPP;
 }
 return 0;
}
DEFINE_SYSCALL(perf_event_open,gaddr_t,attr,int,pid,int,cpu,int,group,unsigned long,flags){
 if(!g5on())return -LINUX_ENOSYS;
 if(proc.nr_tasks!=1||(pid&&pid!=getpid())||cpu!=-1||group!=-1||(flags&~8UL))return -LINUX_EOPNOTSUPP;
 uint64_t a[16]={0};if(dw_copy_from_user(a,attr,8))return -LINUX_EFAULT;
 unsigned n=a[0]>>32;if(!n)n=64;
 if(n<64||n>sizeof a)return -LINUX_E2BIG;
 if(dw_copy_from_user(a,attr,n))return -LINUX_EFAULT;
 if((uint32_t)a[0]!=1||a[1]>6||(a[5]&~UINT64_C(1)))return -LINUX_EOPNOTSUPP;
 for(unsigned i=2;i<16;i++)if(i!=5&&a[i])return -LINUX_EOPNOTSUPP;
 struct g5counter *m=NULL;for(int i=0;i<8;i++)if(!g5meters[i].owner){m=g5meters+i;break;}
 if(!m)return -LINUX_EMFILE;
 uint64_t now;int r=g5sample(a[1],&now);if(r)return r;
 char p[]=Q3ROOT "/meter-XXXXXX";int fd=mkstemp(p);
 if(fd<0)return -darwin_to_linux_errno(errno);
 if(unlink(p)||fcntl(fd,F_SETFD,(flags&8)?FD_CLOEXEC:0)<0){close(fd);return -LINUX_EIO;}
 pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
 r=register_fd(fd,!!(flags&8));
 pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
 if(r<0){close(fd);return r;}
 *m=(struct g5counter){getpid(),fd,!a[5],(unsigned)a[1],now,0};return fd;
}
#include <mach/mach.h>
#include <mach/host_info.h>
/* Approximation for the ordinary scheduler, expressed in Linux timespec. */
DEFINE_SYSCALL(sched_rr_get_interval,int,pid,gaddr_t,out){
 if(!g5on())return -LINUX_ENOSYS;
 int policy;struct sched_param param;int r=e2_sched(pid,&policy,&param);if(r)return r;
 host_sched_info_data_t data={0};mach_msg_type_number_t n=HOST_SCHED_INFO_COUNT;
 host_t h=mach_host_self();
 kern_return_t k=host_info(h,HOST_SCHED_INFO,(host_info_t)&data,&n);
 mach_port_deallocate(mach_task_self(),h);
 if(k!=KERN_SUCCESS||n<HOST_SCHED_INFO_COUNT||data.min_quantum<=0)return -LINUX_EOPNOTSUPP;
 int64_t t[2]={data.min_quantum/1000,(data.min_quantum%1000)*1000000LL};
 return dw_copy_to_user(out,t,sizeof t)?-LINUX_EFAULT:0;
}

/* Guest has an empty LDT and no direct I/O grants. Never execute host port I/O. */
DEFINE_SYSCALL(modify_ldt,unsigned,op,gaddr_t,out,unsigned,n){
 if(op==0)return 0;
 if(op==2){
   unsigned char zero[128]={0};
   if(n>sizeof zero)n=sizeof zero;
   if(n && dw_copy_to_user(out,zero,n))return -LINUX_EFAULT;
   return n;
 }
 if(op==1||op==0x11)return n==16?-LINUX_EOPNOTSUPP:-LINUX_EINVAL;
 return -LINUX_ENOSYS;
}
DEFINE_SYSCALL(iopl,unsigned,level){
 if(level>3)return -LINUX_EINVAL;
 return level?-LINUX_EPERM:0;
}
DEFINE_SYSCALL(ioperm,uint64_t,first,uint64_t,count,int,enable){
 if(!count||first>=65536||count>65536-first)return -LINUX_EINVAL;
 return enable?-LINUX_EPERM:0;
}
/* No Linux security modules registered in this guest. */
DEFINE_SYSCALL(lsm_list_modules,gaddr_t,ids,gaddr_t,sizep,uint32_t,flags){
 uint32_t capacity,used=0;
 (void)ids;
 if(flags)return -LINUX_EINVAL;
 if(!sizep||dw_copy_from_user(&capacity,sizep,sizeof capacity))return -LINUX_EFAULT;
 if(dw_copy_to_user(sizep,&used,sizeof used))return -LINUX_EFAULT;
 return 0;
}

/* Restricted guest profile. Numeric errno values below are Linux ABI values. */
DEFINE_SYSCALL(restart_syscall){
 /* No saved kernel restart block in this engine. */
 return -LINUX_EINTR;
}
DEFINE_SYSCALL(pkey_alloc,unsigned,flags,unsigned,rights){
 if(flags||(rights&~3u))return -LINUX_EINVAL;
 return -28; /* ENOSPC: only the implicit key zero exists */
}
DEFINE_SYSCALL(pkey_free,int,key){
 (void)key;
 return -LINUX_EINVAL; /* no user-allocated keys */
}
DEFINE_SYSCALL(seccomp,unsigned,op,unsigned,flags,gaddr_t,arg){
 if(op>3)return -LINUX_EINVAL;
 if(op<2)return -LINUX_EOPNOTSUPP; /* never claim filter installation */
 if(flags)return -LINUX_EINVAL;
 if(op==2){
   uint32_t action;
   if(!arg||dw_copy_from_user(&action,arg,sizeof action))return -LINUX_EFAULT;
   return -LINUX_EOPNOTSUPP; /* no enforceable actions */
 }
 uint16_t sizes[3]={80,24,64};
 return !arg||dw_copy_to_user(arg,sizes,sizeof sizes)?-LINUX_EFAULT:0;
}
DEFINE_SYSCALL(lsm_get_self_attr,unsigned,attr,gaddr_t,ctx,gaddr_t,sizep,unsigned,flags){
 uint32_t size;
 if(!attr||flags>1)return -LINUX_EINVAL;
 if(!sizep||dw_copy_from_user(&size,sizep,sizeof size))return -LINUX_EFAULT;
 if(flags){
   uint64_t id;
   if(!ctx)return -LINUX_EINVAL;
   if(dw_copy_from_user(&id,ctx,sizeof id))return -LINUX_EFAULT;
   if(!id)return -LINUX_EINVAL;
 }
 /* No registered module supplies an attribute. */
 return -LINUX_EOPNOTSUPP;
}
DEFINE_SYSCALL(lsm_set_self_attr,unsigned,attr,gaddr_t,ctx,uint32_t,size,unsigned,flags){
 uint64_t h[4];
 if(flags||!attr||size<sizeof h)return -LINUX_EINVAL;
 if(size>4096)return -7;
 if(!ctx||dw_copy_from_user(h,ctx,sizeof h))return -LINUX_EFAULT;
 if(h[2]<sizeof h||h[2]>size||h[3]>h[2]-sizeof h)return -LINUX_EINVAL;
 return -LINUX_EOPNOTSUPP;
}
static int g7quota(unsigned cmd){
 if((cmd&255)>2)return -LINUX_EINVAL;
 switch(cmd>>8){
 case 0x800001:return 0; /* Q_SYNC, no active guest quotas */
 case 0x800004:case 0x800005:case 0x800007:case 0x800009:return -3;
 default:return -LINUX_EOPNOTSUPP;
 }
}
DEFINE_SYSCALL(quotactl,unsigned,cmd,gaddr_t,special,unsigned,id,gaddr_t,data){
 (void)id;(void)data;
 if(special)return -LINUX_EOPNOTSUPP;
 if((cmd>>8)!=0x800001)return -LINUX_EINVAL;
 return g7quota(cmd);
}
DEFINE_SYSCALL(quotactl_fd,int,fd,unsigned,cmd,unsigned,id,gaddr_t,data){
 struct stat st;(void)id;(void)data;
 int r=dw6_stat(fd,&st);if(r)return r;
 if(!S_ISREG(st.st_mode)&&!S_ISDIR(st.st_mode))return -LINUX_EOPNOTSUPP;
 return g7quota(cmd);
}
DEFINE_SYSCALL(process_mrelease,int,fd,unsigned,flags){
 if(flags)return -LINUX_EINVAL;
 int r=p5check(fd);if(r)return r;
 return -LINUX_EINVAL; /* live self is not exiting */
}
DEFINE_SYSCALL(tee,int,in,int,out,size_t,len,unsigned,flags){
 if(wsl029f699m_fd(in)&&wsl029f699m_fd(out)&&wsl029f699u_enabled())return wsl029f699u_pair(in,out,len,flags,false);
 if(wsl029f699m_fd(in)||wsl029f699m_fd(out))return -LINUX_EOPNOTSUPP;
 if(flags&~15u)return -LINUX_EINVAL;
 if(!len)return 0;
 struct stat a,b;
 int r=dw6_stat(in,&a);if(r)return r;
 r=dw6_stat(out,&b);if(r)return r;
 if(splice_in_check(in)||splice_out_check(out))return -LINUX_EBADF;
 if(!S_ISFIFO(a.st_mode)||!S_ISFIFO(b.st_mode)||in==out)return -LINUX_EINVAL;
 struct pollfd p={in,POLLIN,0};
 if(poll(&p,1,0)<0)return -darwin_to_linux_errno(errno);
 if(p.revents&POLLNVAL)return -LINUX_EBADF;
 if(p.revents&(POLLIN|POLLERR))return -LINUX_EOPNOTSUPP;
 if(p.revents&POLLHUP)return 0;
 int fl=fcntl(in,F_GETFL);if(fl<0)return -LINUX_EBADF;
 if((flags&2)||(fl&O_NONBLOCK))return -LINUX_EAGAIN;
 return -LINUX_EOPNOTSUPP; /* never consume data to emulate duplication */
}

/* No host administration. The current virtual capability set lacks
 * SYS_TTY_CONFIG, SYS_PACCT, SYS_BOOT and SYS_MODULE. Fail closed even
 * if a future guest profile grants one of them. */
static int g8admin(unsigned bit){
 if(!g5on())return -LINUX_ENOSYS;
 return g5allowed(bit)?-LINUX_EOPNOTSUPP:-LINUX_EPERM;
}
DEFINE_SYSCALL(vhangup){return g8admin(26);}
DEFINE_SYSCALL(acct,gaddr_t,path){(void)path;return g8admin(20);}
DEFINE_SYSCALL(reboot,int,a,int,b,unsigned,cmd,gaddr_t,arg){
 (void)a;(void)b;(void)cmd;(void)arg;return g8admin(22);
}
DEFINE_SYSCALL(init_module,gaddr_t,image,size_t,n,gaddr_t,args){
 (void)image;(void)n;(void)args;return g8admin(16);
}
DEFINE_SYSCALL(delete_module,gaddr_t,name,unsigned,flags){
 (void)name;(void)flags;return g8admin(16);
}
DEFINE_SYSCALL(finit_module,int,fd,gaddr_t,args,unsigned,flags){
 (void)fd;(void)args;(void)flags;return g8admin(16);
}
DEFINE_SYSCALL(kexec_load,uint64_t,entry,uint64_t,n,gaddr_t,segs,uint64_t,flags){
 (void)entry;(void)n;(void)segs;(void)flags;return g8admin(22);
}
DEFINE_SYSCALL(kexec_file_load,int,kfd,int,ifd,uint64_t,n,gaddr_t,line,uint64_t,flags){
 (void)kfd;(void)ifd;(void)n;(void)line;(void)flags;return g8admin(22);
}
DEFINE_SYSCALL(mseal,gaddr_t,start,uint64_t,len,uint64_t,flags){
 if(!g5on())return -LINUX_ENOSYS;
 if(flags||(start&4095)||len>UINT64_MAX-4095)return -LINUX_EINVAL;
 uint64_t span=(len+4095)&~UINT64_C(4095);
 if(start+span<start)return -LINUX_EINVAL;
 return span?-LINUX_EOPNOTSUPP:0;
}
/* Process-local bounded BPF data maps only. No program loading. */
struct g8map {
 pid_t owner;int fd;dev_t dev;ino_t ino;
 unsigned type,ks,vs,n;
 unsigned char used[32],key[32][32],value[32][64];
};
static struct g8map g8maps[8];
static void g8forget(int fd){
 for(unsigned i=0;i<8;i++){
  struct g8map *m=&g8maps[i];
  if(m->owner==getpid()&&m->fd==fd)memset(m,0,sizeof *m);
 }
}
static int g8create(const uint32_t *a){
 if(a[0]!=1&&a[0]!=2)return -LINUX_EOPNOTSUPP;
 if(!a[1]||!a[2]||!a[3]||(a[0]==2&&a[1]!=4))return -LINUX_EINVAL;
 if(a[1]>32||a[2]>64||a[3]>32)return -LINUX_E2BIG;
 for(int i=4;i<64;i++)if(a[i])return -LINUX_EOPNOTSUPP;
 struct g8map *m=NULL;
 for(unsigned i=0;i<8;i++)if(g8maps[i].owner!=getpid()){m=&g8maps[i];break;}
 if(!m)return -LINUX_EMFILE;
 char path[]=Q3ROOT "/map-XXXXXX";struct stat st;
 int fd=mkstemp(path);if(fd<0)return -darwin_to_linux_errno(errno);
 if(unlink(path)||fcntl(fd,F_SETFD,FD_CLOEXEC)<0||fstat(fd,&st)){close(fd);return -LINUX_EIO;}
 pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
 int r=register_fd(fd,true);
 pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
 if(r<0){close(fd);return r;}
 memset(m,0,sizeof *m);
 m->owner=getpid();m->fd=fd;m->dev=st.st_dev;m->ino=st.st_ino;
 m->type=a[0];m->ks=a[1];m->vs=a[2];m->n=a[3];
 if(m->type==2)for(unsigned i=0;i<m->n;i++){
  m->used[i]=1;memcpy(m->key[i],&i,4);
 }
 return fd;
}
DEFINE_SYSCALL(bpf,unsigned,cmd,gaddr_t,attr,unsigned,size){
 if(!g5on())return -LINUX_ENOSYS;
 if(proc.nr_tasks!=1||cmd>4)return -LINUX_EOPNOTSUPP;
 uint32_t a[64]={0};
 if(size>sizeof a)return -LINUX_E2BIG;
 if(size< (cmd==0?16u:cmd==3?16u:24u))return -LINUX_EINVAL;
 if(!attr||dw_copy_from_user(a,attr,size))return -LINUX_EFAULT;
 if(!cmd)return g8create(a);
 for(int i=8;i<64;i++)if(a[i])return -LINUX_E2BIG;
 uint64_t kp,vp,flags;
 memcpy(&kp,a+2,8);memcpy(&vp,a+4,8);memcpy(&flags,a+6,8);
 if(flags>(cmd==2?2u:0u))return -LINUX_EINVAL;
 int fd=(int)a[0];struct stat st;
 if(!dw_guest_fd_registered(fd)||fstat(fd,&st))return -LINUX_EBADF;
 struct g8map *m=NULL;
 for(unsigned i=0;i<8;i++){
  struct g8map *p=&g8maps[i];
  if(p->owner==getpid()&&p->fd==fd&&p->dev==st.st_dev&&p->ino==st.st_ino)m=p;
 }
 if(!m)return -LINUX_EINVAL;
 unsigned char key[32],val[64];int found=-1,empty=-1;
 if(!kp&&cmd!=4)return -LINUX_EFAULT;
 if(kp&&dw_copy_from_user(key,kp,m->ks))return -LINUX_EFAULT;
 for(int i=0;i<(int)m->n;i++){
  if(!m->used[i]){if(empty<0)empty=i;}
  else if(kp&&!memcmp(key,m->key[i],m->ks))found=i;
 }
 if(cmd==4){
  for(int i=found+1;i<(int)m->n;i++)if(m->used[i])
   return !vp||dw_copy_to_user(vp,m->key[i],m->ks)?-LINUX_EFAULT:0;
  return -LINUX_ENOENT;
 }
 if(cmd==3&&m->type==2)return -LINUX_EINVAL;
 if(cmd==2){
  if(m->type==2&&found<0)return -LINUX_E2BIG;
  if(flags==1&&found>=0)return -17;
  if(flags==2&&found<0)return -LINUX_ENOENT;
  int i=found<0?empty:found;if(i<0)return -LINUX_E2BIG;
  if(!vp||dw_copy_from_user(val,vp,m->vs))return -LINUX_EFAULT;
  memcpy(m->key[i],key,m->ks);memcpy(m->value[i],val,m->vs);m->used[i]=1;
  return 0;
 }
 if(found<0)return -LINUX_ENOENT;
 if(cmd==3){m->used[found]=0;return 0;}
 return !vp||dw_copy_to_user(vp,m->value[found],m->vs)?-LINUX_EFAULT:0;
}

/* Explicit unavailable operations. Preserve libc fallback, especially rseq.
 * Never substitute ordinary memory for protected memory. */
DEFINE_SYSCALL(rseq,gaddr_t,p,unsigned,n,int,flags,unsigned,sig){
 (void)p;(void)n;(void)flags;(void)sig;return -LINUX_ENOSYS;
}
DEFINE_SYSCALL(uretprobe){return -LINUX_ENOSYS;}
DEFINE_SYSCALL(userfaultfd,int,flags){(void)flags;return -LINUX_ENOSYS;}
DEFINE_SYSCALL(memfd_secret,unsigned,flags){(void)flags;return -LINUX_ENOSYS;}
DEFINE_SYSCALL(map_shadow_stack,gaddr_t,p,size_t,n,unsigned long,flags){
 (void)p;(void)n;(void)flags;return -LINUX_ENOSYS;
}
static int g9admin(void){
 if(!g5on())return -LINUX_ENOSYS;
 if(!g5allowed(21))return -LINUX_EPERM;
 return proc.nr_tasks==1?0:-LINUX_EOPNOTSUPP;
}
DEFINE_SYSCALL(pivot_root,gaddr_t,newp,gaddr_t,oldp){
 int r=g9admin();if(r)return r;
 char a[4096],b[4096],mapped[4096];uint64_t id;bool exact;
 if(!newp||!oldp)return -LINUX_EFAULT;
 r=fname5(newp,a);if(r)return r;
 r=fname5(oldp,b);if(r)return r;
 if(!strcmp(a,"/"))return -LINUX_EBUSY;
 if(!fbelow(b,a))return -LINUX_EINVAL;
 r=flookup(a,mapped,&id,&exact);if(r)return r;
 if(!exact)return -LINUX_EINVAL;
 /* A bind rewrite cannot atomically rebase cwd, absolute symlinks and open dirs. */
 return -LINUX_EOPNOTSUPP;
}
static int g9swap(gaddr_t p){
 int r=g9admin();if(r)return r;
 if(!p)return -LINUX_EFAULT;
 char name[4096];r=fname5(p,name);if(r)return r;
 return -LINUX_EOPNOTSUPP;
}
DEFINE_SYSCALL(swapon,gaddr_t,p,unsigned,flags){
 if(flags&~0x7ffffu)return -LINUX_EINVAL;
 return g9swap(p);
}
DEFINE_SYSCALL(swapoff,gaddr_t,p){return g9swap(p);}

/* Experimental in-memory rule construction only. No ABI version advertised,
 * and restrict_self always fails. Tokens never convey host privileges. */
struct g9rule {unsigned type;uint64_t rights,port;dev_t dev;ino_t ino;};
struct g9set {
 pid_t owner;int fd;dev_t dev;ino_t ino;
 uint64_t fs,net;unsigned n;struct g9rule rules[16];
};
static struct g9set g9sets[4];
static void g9forget(int fd){
 for(unsigned i=0;i<4;i++){
  struct g9set *s=&g9sets[i];
  if(s->owner==getpid()&&s->fd==fd)memset(s,0,sizeof *s);
 }
}
static int g9enabled(void){
 const char *v=getenv("DARWIN_WSL_G9_RULE_BUILDER");
 return g5on()&&proc.nr_tasks==1&&v&&!strcmp(v,"1");
}
static int g9find(int fd,struct g9set **out){
 struct stat st;int r=dw6_stat(fd,&st);if(r)return r;
 for(unsigned i=0;i<4;i++){
  struct g9set *s=&g9sets[i];
  if(s->owner==getpid()&&s->fd==fd&&s->dev==st.st_dev&&s->ino==st.st_ino){
   *out=s;return 0;
  }
 }
 return -LINUX_EINVAL;
}
DEFINE_SYSCALL(landlock_create_ruleset,gaddr_t,p,size_t,n,unsigned,flags){
 if(!g9enabled())return -LINUX_EOPNOTSUPP;
 if(flags==1&&!p&&!n)return -LINUX_EOPNOTSUPP;
 if(flags||n<8)return -LINUX_EINVAL;
 uint64_t a[3]={0};
 if(n>sizeof a)return -LINUX_E2BIG;
 if(!p||dw_copy_from_user(a,p,n))return -LINUX_EFAULT;
 if(a[2])return -LINUX_EOPNOTSUPP;
 if(a[0]>65535||a[1]>3)return -LINUX_EINVAL;
 if(!(a[0]|a[1]))return -42; /* Linux ENOMSG */
 struct g9set *s=NULL;
 for(unsigned i=0;i<4;i++)if(g9sets[i].owner!=getpid()){s=g9sets+i;break;}
 if(!s)return -LINUX_EMFILE;
 char path[]=Q3ROOT "/rules-XXXXXX";struct stat st;
 int fd=mkstemp(path);if(fd<0)return -darwin_to_linux_errno(errno);
 if(unlink(path)||fcntl(fd,F_SETFD,FD_CLOEXEC)<0||fstat(fd,&st)){close(fd);return -LINUX_EIO;}
 pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
 int r=register_fd(fd,true);
 pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
 if(r<0){close(fd);return r;}
 memset(s,0,sizeof *s);s->owner=getpid();s->fd=fd;s->dev=st.st_dev;s->ino=st.st_ino;
 s->fs=a[0];s->net=a[1];return fd;
}
DEFINE_SYSCALL(landlock_add_rule,int,fd,unsigned,type,gaddr_t,p,unsigned,flags){
 if(!g9enabled())return -LINUX_EOPNOTSUPP;
 if(flags||(type!=1&&type!=2))return -LINUX_EINVAL;
 struct g9set *s=NULL;int r=g9find(fd,&s);if(r)return r;
 unsigned char data[16];struct g9rule q={0};q.type=type;
 if(!p||dw_copy_from_user(data,p,type==1?12:16))return -LINUX_EFAULT;
 memcpy(&q.rights,data,8);
 if(!q.rights)return -42;
 if(q.rights&~(type==1?s->fs:s->net))return -LINUX_EINVAL;
 if(type==1){
  int parent;struct stat st;memcpy(&parent,data+8,4);
  r=dw6_stat(parent,&st);if(r)return r;
  if(!S_ISDIR(st.st_mode)&&!S_ISREG(st.st_mode))return -LINUX_EOPNOTSUPP;
  if(!S_ISDIR(st.st_mode)&&(q.rights&~UINT64_C(0xc007)))return -LINUX_EINVAL;
  q.dev=st.st_dev;q.ino=st.st_ino;
 }else{
  memcpy(&q.port,data+8,8);if(q.port>65535)return -LINUX_EINVAL;
 }
 for(unsigned i=0;i<s->n;i++){
  struct g9rule *old=s->rules+i;
  if(old->type==type&&old->dev==q.dev&&old->ino==q.ino&&old->port==q.port){
   old->rights|=q.rights;return 0;
  }
 }
 if(s->n==16)return -LINUX_E2BIG;
 s->rules[s->n++]=q;return 0;
}
DEFINE_SYSCALL(landlock_restrict_self,int,fd,unsigned,flags){
 if(!g9enabled())return -LINUX_EOPNOTSUPP;
 if(flags)return -LINUX_EINVAL;
 struct g9set *s=NULL;int r=g9find(fd,&s);
 return r?r:-LINUX_EOPNOTSUPP;
}

/* Linux 6.18 x86-64. Use the existing guest path resolver and inode guards. */
DEFINE_SYSCALL(uprobe){return -LINUX_ENOSYS;}
static int h1input(gaddr_t p,size_t n,void *dst,size_t known){
 if(n<known)return -LINUX_EINVAL;
 if(n>4096)return -LINUX_E2BIG;
 if(!p||dw_copy_from_user(dst,p,known))return -LINUX_EFAULT;
 for(size_t i=known;i<n;){
  unsigned char b[64];size_t z=n-i<sizeof b?n-i:sizeof b;
  if(dw_copy_from_user(b,p+i,z))return -LINUX_EFAULT;
  for(size_t j=0;j<z;j++)if(b[j])return -LINUX_E2BIG;
  i+=z;
 }
 return 0;
}
static int h1target(int d,gaddr_t p,unsigned flags,int *owned){
 *owned=0;
 if(!dw5_enabled())return -LINUX_ENOSYS;
 if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
 if(flags&~0x1100u)return -LINUX_EINVAL;
 char path[4096]={0};
 if(p){
  ssize_t n=strncpy_from_user(path,p,sizeof path);
  if(n<0)return -LINUX_EFAULT;
  if((size_t)n>=sizeof path)return -LINUX_ENAMETOOLONG;
 }else if(!(flags&4096))return -LINUX_EFAULT;
 if(!*path){
  if(!(flags&4096))return -LINUX_ENOENT;
  if(d!=LINUX_AT_FDCWD)return d<0?-LINUX_EBADF:d;
  strcpy(path,".");
 }
 int fd=user_openat(d,path,LINUX_O_RDONLY|LINUX_O_NONBLOCK|LINUX_O_CLOEXEC|
                   LINUX_O_NOCTTY|((flags&256)?LINUX_O_NOFOLLOW:0),0);
 if(fd>=0)*owned=1;
 return fd;
}
static int h1done(int fd,int owned,int r){
 if(owned){int e=(int)sys_close(fd);if(!r&&e<0)return e;}
 return r;
}
struct h1args {uint64_t value;uint32_t size,flags;};
static int h1x(int d,gaddr_t path,unsigned at,gaddr_t key,gaddr_t ptr,size_t n,int op){
 struct h1args a={0};int owned,r;
 if(op<2){
  r=h1input(ptr,n,&a,sizeof a);if(r)return r;
  if(a.flags>(op?3u:0u))return -LINUX_EINVAL;
 }
 int fd=h1target(d,path,at,&owned);if(fd<0)return fd;
 if(op==3)r=dw5_flist(fd,ptr,n);
 else r=dw5_xattr(fd,key,a.value,a.size,a.flags,op);
 return h1done(fd,owned,r);
}
DEFINE_SYSCALL(setxattrat,int,d,gaddr_t,p,unsigned,f,gaddr_t,k,gaddr_t,a,size_t,n){
 return h1x(d,p,f,k,a,n,1);
}
DEFINE_SYSCALL(getxattrat,int,d,gaddr_t,p,unsigned,f,gaddr_t,k,gaddr_t,a,size_t,n){
 return h1x(d,p,f,k,a,n,0);
}
DEFINE_SYSCALL(listxattrat,int,d,gaddr_t,p,unsigned,f,gaddr_t,b,size_t,n){
 return h1x(d,p,f,0,b,n,3);
}
DEFINE_SYSCALL(removexattrat,int,d,gaddr_t,p,unsigned,f,gaddr_t,k){
 return h1x(d,p,f,k,0,0,2);
}
DEFINE_SYSCALL(open_tree_attr,int,d,gaddr_t,p,unsigned,f,gaddr_t,a,size_t,n){
 uint64_t m[4]={0};int r;
 if(!p)return -LINUX_EFAULT;
 if(a){r=h1input(a,n,m,sizeof m);if(r)return r;}
 else if(n)return -LINUX_EINVAL;
 if(m[0]||m[1]||m[3]||(m[2]&&m[2]!=262144&&m[2]!=131072))return -LINUX_EOPNOTSUPP;
 if(m[2]&&(d!=LINUX_AT_FDCWD||proc.nr_tasks!=1))return -LINUX_EOPNOTSUPP;
 int fd=(int)sys_open_tree(d,p,f);if(fd<0||!m[2])return fd;
 r=(int)sys_mount_setattr(d,p,0,a,sizeof m);
 if(r){sys_close(fd);return r;}
 return fd;
}
/* Guest-only NODUMP, private metadata outside user.*. No host chflags. */
static int h1file(int d,gaddr_t p,gaddr_t buf,size_t n,unsigned flags,int set){
 if(n<24)return -LINUX_EINVAL;
 if(n>4096)return -LINUX_E2BIG;
 if(!buf)return -LINUX_EFAULT;
 uint64_t fields[3]={0};int owned,r=0;
 if(set){
  r=h1input(buf,n,fields,sizeof fields);if(r)return r;
  if((fields[0]&~UINT64_C(128))||fields[1]||fields[2])return -LINUX_EOPNOTSUPP;
 }
 int fd=h1target(d,p,flags,&owned);if(fd<0)return fd;
 int host=dw5_borrow_inode(fd,true);
 if(host<0)return h1done(fd,owned,host);
 const char *key="org.darwinwsl.fileattr.nodump.v1";
 unsigned char bit=1;
 if(set){
  if(fields[0]){
   if(fsetxattr(host,key,&bit,1,0,0)<0)r=dw5_xerr();
  }else if(fremovexattr(host,key,0)<0&&errno!=ENOATTR)r=dw5_xerr();
 }else{
  ssize_t got=fgetxattr(host,key,&bit,1,0,0);
  if(got<0){if(errno!=ENOATTR)r=dw5_xerr();}
  else if(got!=1||bit!=1)r=-LINUX_EIO;
  else fields[0]=128;
 }
 dw11_return_regular();
 if(!set&&!r){
  unsigned char *out=calloc(1,n);
  if(!out)r=-LINUX_ENOMEM;
  else{memcpy(out,fields,sizeof fields);if(dw_copy_to_user(buf,out,n))r=-LINUX_EFAULT;free(out);}
 }
 return h1done(fd,owned,r);
}
DEFINE_SYSCALL(file_getattr,int,d,gaddr_t,p,gaddr_t,b,size_t,n,unsigned,f){
 return h1file(d,p,b,n,f,0);
}
DEFINE_SYSCALL(file_setattr,int,d,gaddr_t,p,gaddr_t,b,size_t,n,unsigned,f){
 return h1file(d,p,b,n,f,1);
}

#include "identity0241.inc"
