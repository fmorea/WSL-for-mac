#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <pthread.h>
#include <signal.h>
#include <sched.h>
#include <assert.h>

/* DARWIN_WSL_ASSERT_HOOK_015F4 */

extern void dw_assert_rtn(
    const char *, const char *,
    int, const char *)
    __attribute__((noreturn));

extern void dw_host_trace(
    const char *, ...);

#define __assert_rtn dw_assert_rtn


#include "common.h"
#include "dw_parallel.h"
#include "dw_threadstage.h"
#include "dw_modern.h"
#include "noah.h"
#include "dw_blockwait.h"
#include "guest-task-033d.h"
#include "guest-cpu-032.h"
#include "mm.h"

#include "linux/common.h"
#include "linux/misc.h"
#include "linux/errno.h"
#include "linux/futex.h"

#include <sys/sysctl.h>

#define _GNU_SOURCE
#include <sys/syscall.h>

extern void wsl028d_publish_uid(uint32_t);
extern void wsl028g5_publish_ids(uint32_t,uint32_t);
extern uint32_t wsl028d_child_uid(pid_t,int,uint32_t);

struct proc proc;
_Thread_local struct task task;

DEFINE_SYSCALL(sched_yield)
{
  return syswrap(sched_yield());
}

DEFINE_SYSCALL(getpid)
{
  return syswrap(syscall(SYS_getpid));
}

DEFINE_SYSCALL(getuid)
{
  pthread_rwlock_rdlock(&proc.cred.lock);
  int ret = proc.cred.uid;
  pthread_rwlock_unlock(&proc.cred.lock);
  return ret;
}


/* DARWIN_WSL_VCRED_014 */

#define WSL_GROUPS_MAX 65536

static l_gid_t wsl_gid;
static l_gid_t wsl_egid;
static uint32_t dw7uid=UINT32_MAX,dw7gid=UINT32_MAX;
static l_gid_t wsl_sgid;

static l_gid_t wsl_groups[WSL_GROUPS_MAX];
static int wsl_ngroups;
/* 023g2d: restricted, guest-only capability state; all accesses hold cred.lock.
 * These two bits already gate the virtual mount and clock providers.  No
 * file capability, host capability, inheritable or ambient grant is implied. */
#define WSL_CAP_MASK ((1u<<21)|(1u<<25))
static uint32_t wsl_cap_p,wsl_cap_e;
#include "wsl028g6b1_abi.h"
/* Conservative: any credential-changing operation permanently revokes
 * exports in this lineage, even if IDs are subsequently restored.
 * Dumpability is separately controlled by prctl in this opt-in profile. */
static int wsl028g6b1_tainted;
static int wsl028g6b1_dumpable=1;
static void wsl028g6b1_taint(void){if(wsl028g6b1_enabled())__atomic_store_n(&wsl028g6b1_tainted,1,__ATOMIC_RELEASE);}
int wsl028g6b1_authorize(const struct g6_request *q){
 pthread_rwlock_rdlock(&proc.cred.lock);
 struct g6_creds c={{proc.cred.uid,proc.cred.euid,proc.cred.suid},{wsl_gid,wsl_egid,wsl_sgid},(uint32_t)wsl028g6b1_dumpable,wsl_cap_p};
 int ok=!__atomic_load_n(&wsl028g6b1_tainted,__ATOMIC_ACQUIRE)&&g6_allowed(q,&c);
 pthread_rwlock_unlock(&proc.cred.lock);return ok;
}
void wsl028g6b1_request_cred(struct g6_request *q){
 pthread_rwlock_rdlock(&proc.cred.lock);
 q->uid=proc.cred.uid;q->gid=wsl_gid;q->permitted=wsl_cap_p;
 pthread_rwlock_unlock(&proc.cred.lock);
}

static void wsl_cap_init(uint32_t euid){wsl_cap_p=wsl_cap_e=euid==0?WSL_CAP_MASK:0;}
static void wsl_cap_transition(uint32_t olde,uint32_t r,uint32_t e,uint32_t s){
 if(r&&e&&s){wsl_cap_p=wsl_cap_e=0;return;}
 if(olde==0&&e!=0)wsl_cap_e=0;
 if(olde!=0&&e==0)wsl_cap_e=wsl_cap_p;
}
static void wsl_cap_exec(uint32_t ruid,uint32_t euid){
 if(ruid&&euid)wsl_cap_p=0;
 wsl_cap_e=euid==0?wsl_cap_p:0;
}
static int wsl_cap_assign(const uint32_t d[6]){
 if(d[2]||d[3]||d[4]||d[5]||(d[1]&~wsl_cap_p)||(d[0]&~d[1]))return -LINUX_EPERM;
 wsl_cap_p=d[1];wsl_cap_e=d[0];return 0;
}

int wsl023g2d_caps_enabled(void){
 const char *p=getenv("DARWIN_WSL_CAP_ABI_023G2D");
 return p&&!strcmp(p,"1");
}
int wsl023g2d_allowed(unsigned bit){
 if(bit>=32)return 0;
 pthread_rwlock_rdlock(&proc.cred.lock);
 int ok=(wsl_cap_e&(1u<<bit))!=0;
 pthread_rwlock_unlock(&proc.cred.lock);return ok;
}


void
wsl_cred_init(void)
{
    const char *root = getenv("DARWIN_WSL_VROOT");

    bool vroot = root && strcmp(root, "1") == 0;

    if (vroot) {
        proc.cred.uid = 0;
        proc.cred.euid = 0;
        proc.cred.suid = 0;
    }

    wsl_gid = vroot ? 0 : getgid();
    wsl_egid = vroot ? 0 : getegid();
    wsl_sgid = wsl_egid;

    /* Do not expose Darwin supplementary groups. */

    wsl_groups[0] = wsl_gid;
    wsl_ngroups = 1;
    if(wsl023g2d_caps_enabled())wsl_cap_init(proc.cred.euid);
}

/* Initial guest-only supplementary group membership from trusted local NSS.
 * Never call host setgroups; this function is not a guest syscall. */
int wsl027c_initial_groups(const uint32_t *ids,size_t n)
{
    if(!n||n>WSL_GROUPS_MAX)return -LINUX_EINVAL;
    pthread_rwlock_wrlock(&proc.cred.lock);
    for(size_t i=0;i<n;i++)wsl_groups[i]=ids[i];
    wsl_ngroups=(int)n;
    /* Linux getgroups returns the sorted kernel group list. */
    for(size_t i=1;i<n;i++){
        l_gid_t v=wsl_groups[i];size_t j=i;
        while(j&&wsl_groups[j-1]>v){wsl_groups[j]=wsl_groups[j-1];j--;}
        wsl_groups[j]=v;
    }
    pthread_rwlock_unlock(&proc.cred.lock);return 0;
}

void
wsl_cred_exec(void)
{
    pthread_rwlock_wrlock(&proc.cred.lock);

    if(proc.cred.suid!=proc.cred.euid||wsl_sgid!=wsl_egid||dw7uid!=UINT32_MAX||dw7gid!=UINT32_MAX)wsl028g6b1_taint();
    proc.cred.suid = proc.cred.euid;
    if(wsl023g2d_caps_enabled())wsl_cap_exec(proc.cred.uid,proc.cred.euid);
    wsl028g5_publish_ids(proc.cred.uid,proc.cred.suid);
    wsl_sgid = wsl_egid;
    dw7uid=dw7gid=UINT32_MAX;

    pthread_rwlock_unlock(&proc.cred.lock);
}

/* E6: virtual exec credential commit. No host setuid/setgid calls. */
void wsl023e6_cred_commit(unsigned change,uint32_t uid,uint32_t gid)
{
    if(change)wsl028g6b1_taint();
    pthread_rwlock_wrlock(&proc.cred.lock);
    uint32_t olde=proc.cred.euid;
    if(change&1u)proc.cred.euid=uid;
    if(change&2u)wsl_egid=gid;
    proc.cred.suid=proc.cred.euid;
    if(wsl023g2d_caps_enabled())wsl_cap_transition(olde,proc.cred.uid,proc.cred.euid,proc.cred.suid);
    wsl028g5_publish_ids(proc.cred.uid,proc.cred.suid);
    wsl_sgid=wsl_egid;
    dw7uid=dw7gid=UINT32_MAX;
    pthread_rwlock_unlock(&proc.cred.lock);
}

void wsl023c_auxids(uint32_t ids[4])
{
    pthread_rwlock_rdlock(&proc.cred.lock);
    ids[0]=proc.cred.uid;ids[1]=proc.cred.euid;
    ids[2]=wsl_gid;ids[3]=wsl_egid;
    pthread_rwlock_unlock(&proc.cred.lock);
}

static bool
wsl_gid_allowed(l_gid_t id)
{
    return id == (l_gid_t)-1 ||
           proc.cred.euid == 0 ||
           id == wsl_gid ||
           id == wsl_egid ||
           id == wsl_sgid;
}

DEFINE_SYSCALL(getgid)
{

    pthread_rwlock_rdlock(&proc.cred.lock);
    l_gid_t ret = wsl_gid;
    pthread_rwlock_unlock(&proc.cred.lock);
    return ret;

}

static inline int
darwin_getsuid()
{
  struct kinfo_proc kinfo;
  size_t len = sizeof kinfo;
  int name[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
  int ret  = sysctl(name, 4, &kinfo, &len, NULL, 0);
  if (ret < 0) {
    return ret;
  }
  return kinfo.kp_eproc.e_pcred.p_svuid;
}

static inline bool
can_setresxid(l_uid_t id)
{
  return proc.cred.euid == 0 || proc.cred.euid == id || proc.cred.uid == id || proc.cred.suid == id;
}

int
do_setresuid(l_uid_t ruid, l_uid_t euid, l_uid_t suid)
{

    /* Validate the complete transition before changing anything. */

    if (ruid != (l_uid_t)-1 && !can_setresxid(ruid))
        return -LINUX_EPERM;

    if (euid != (l_uid_t)-1 && !can_setresxid(euid))
        return -LINUX_EPERM;

    if (suid != (l_uid_t)-1 && !can_setresxid(suid))
        return -LINUX_EPERM;

    /* WSL_023C4_FSIDS: successful real/saved changes or an explicit
       effective ID reset the filesystem identity. Preserve true no-ops. */
    if ((ruid != (l_uid_t)-1 && ruid != proc.cred.uid) ||
        euid != (l_uid_t)-1 ||
        (suid != (l_uid_t)-1 && suid != proc.cred.suid))
        dw7uid=UINT32_MAX;
    uint32_t olde=proc.cred.euid;
    if (ruid != (l_uid_t)-1){
        proc.cred.uid = ruid;
        wsl028d_publish_uid(ruid);
    }

    if (euid != (l_uid_t)-1)
        { if(proc.cred.euid != euid) dw7uid=UINT32_MAX; proc.cred.euid = euid; }

    if (suid != (l_uid_t)-1)
        proc.cred.suid = suid;
    if(wsl023g2d_caps_enabled())wsl_cap_transition(olde,proc.cred.uid,proc.cred.euid,proc.cred.suid);
    wsl028g5_publish_ids(proc.cred.uid,proc.cred.suid);
    return 0;

}


DEFINE_SYSCALL(setresuid, l_uid_t, ruid, l_uid_t, euid, l_uid_t, suid)
{
 wsl028g6b1_taint();
  pthread_rwlock_wrlock(&proc.cred.lock);
  int ret = do_setresuid(ruid, euid, suid);
  pthread_rwlock_unlock(&proc.cred.lock);
  return ret;
}

DEFINE_SYSCALL(getresuid, gaddr_t, ruid, gaddr_t, euid, gaddr_t, suid)
{
  l_uid_t ids[3];
  pthread_rwlock_rdlock(&proc.cred.lock);
  ids[0]=proc.cred.uid; ids[1]=proc.cred.euid; ids[2]=proc.cred.suid;
  pthread_rwlock_unlock(&proc.cred.lock);
  if (dw_copy_to_user(ruid,&ids[0],sizeof ids[0]) ||
      dw_copy_to_user(euid,&ids[1],sizeof ids[1]) ||
      dw_copy_to_user(suid,&ids[2],sizeof ids[2])) return -LINUX_EFAULT;
  return 0;
}

// Linux's setuid is not compatible with POSIX.1-2001.
// It does not set real uid and saved-uid unless the current uid is capable of CAP_SETUID (that means root in Noah now)
DEFINE_SYSCALL(setuid, l_uid_t, uid)
{
 wsl028g6b1_taint();

    if (uid == (l_uid_t)-1)
        return -LINUX_EINVAL;

    int ret = 0;

    pthread_rwlock_wrlock(&proc.cred.lock);

    uint32_t olde=proc.cred.euid;
    if (proc.cred.euid == 0) {
        proc.cred.uid = uid;
        wsl028d_publish_uid(uid);
        { if(proc.cred.euid != uid) dw7uid=UINT32_MAX; proc.cred.euid = uid; }
        proc.cred.suid = uid;
    } else if (uid == proc.cred.uid ||
               uid == proc.cred.suid) {
        { if(proc.cred.euid != uid) dw7uid=UINT32_MAX; proc.cred.euid = uid; }
    } else {
        ret = -LINUX_EPERM;
    }

    if (ret == 0){dw7uid=UINT32_MAX;
        if(wsl023g2d_caps_enabled())wsl_cap_transition(olde,proc.cred.uid,proc.cred.euid,proc.cred.suid);
    wsl028g5_publish_ids(proc.cred.uid,proc.cred.suid);
    }

    pthread_rwlock_unlock(&proc.cred.lock);

    return ret;

}

DEFINE_SYSCALL(setgid, l_gid_t, gid)
{
 wsl028g6b1_taint();

    if (gid == (l_gid_t)-1)
        return -LINUX_EINVAL;

    int ret = 0;

    pthread_rwlock_wrlock(&proc.cred.lock);

    if (proc.cred.euid == 0) {
        wsl_gid = gid;
        { if(wsl_egid != gid) dw7gid=UINT32_MAX; wsl_egid = gid; }
        wsl_sgid = gid;
    } else if (gid == wsl_gid ||
               gid == wsl_sgid) {
        { if(wsl_egid != gid) dw7gid=UINT32_MAX; wsl_egid = gid; }
    } else {
        ret = -LINUX_EPERM;
    }

    if (ret == 0) dw7gid=UINT32_MAX;

    pthread_rwlock_unlock(&proc.cred.lock);

    return ret;

}

DEFINE_SYSCALL(geteuid)
{
  pthread_rwlock_rdlock(&proc.cred.lock);
  int ret = proc.cred.euid;
  pthread_rwlock_unlock(&proc.cred.lock);
  return ret;
}

DEFINE_SYSCALL(getegid)
{

    pthread_rwlock_rdlock(&proc.cred.lock);
    l_gid_t ret = wsl_egid;
    pthread_rwlock_unlock(&proc.cred.lock);
    return ret;

}

DEFINE_SYSCALL(setresgid, l_gid_t, rgid, l_gid_t, egid, l_gid_t, sgid)
{
 wsl028g6b1_taint();

    int ret = 0;

    pthread_rwlock_wrlock(&proc.cred.lock);

    if (!wsl_gid_allowed(rgid) ||
        !wsl_gid_allowed(egid) ||
        !wsl_gid_allowed(sgid)) {
        ret = -LINUX_EPERM;
        goto out;
    }

    if ((rgid != (l_gid_t)-1 && rgid != wsl_gid) ||
        egid != (l_gid_t)-1 ||
        (sgid != (l_gid_t)-1 && sgid != wsl_sgid))
        dw7gid=UINT32_MAX;
    if (rgid != (l_gid_t)-1)
        wsl_gid = rgid;

    if (egid != (l_gid_t)-1)
        { if(wsl_egid != egid) dw7gid=UINT32_MAX; wsl_egid = egid; }

    if (sgid != (l_gid_t)-1)
        wsl_sgid = sgid;

out:
    pthread_rwlock_unlock(&proc.cred.lock);

    return ret;

}

DEFINE_SYSCALL(getresgid, gaddr_t, rgid, gaddr_t, egid, gaddr_t, sgid)
{
  l_gid_t ids[3];
  pthread_rwlock_rdlock(&proc.cred.lock);
  ids[0]=wsl_gid; ids[1]=wsl_egid; ids[2]=wsl_sgid;
  pthread_rwlock_unlock(&proc.cred.lock);
  if (dw_copy_to_user(rgid,&ids[0],sizeof ids[0]) ||
      dw_copy_to_user(egid,&ids[1],sizeof ids[1]) ||
      dw_copy_to_user(sgid,&ids[2],sizeof ids[2])) return -LINUX_EFAULT;
  return 0;
}

DEFINE_SYSCALL(setsid)
{
  return syswrap(setsid());
}

DEFINE_SYSCALL(setpgid, pid_t, pid, pid_t, pgid)
{
  return syswrap(setpgid(pid, pgid));
}

DEFINE_SYSCALL(getppid)
{
  return syswrap(getppid());
}

DEFINE_SYSCALL(getpgrp)
{
  return syswrap(getpgrp());
}

DEFINE_SYSCALL(getpgid, l_pid_t, pid)
{
  return syswrap(getpgid(pid));
}

DEFINE_SYSCALL(getsid, l_pid_t, pid)
{
  return syswrap(getsid(pid));
}

DEFINE_SYSCALL(getgroups, int, gidsetsize, gaddr_t, grouplist_ptr)
{
  if (gidsetsize < 0) return -LINUX_EINVAL;
  pthread_rwlock_rdlock(&proc.cred.lock);
  int count = wsl_ngroups;
  if (!gidsetsize || !count || gidsetsize < count) {
    pthread_rwlock_unlock(&proc.cred.lock);
    return gidsetsize && gidsetsize < count ? -LINUX_EINVAL : count;
  }
  size_t bytes = (size_t)count * sizeof(l_gid_t);
  l_gid_t *groups = malloc(bytes);
  if (!groups) {
    pthread_rwlock_unlock(&proc.cred.lock);
    return -LINUX_ENOMEM;
  }
  memcpy(groups,wsl_groups,bytes);
  pthread_rwlock_unlock(&proc.cred.lock);
  int rc = dw_copy_to_user(grouplist_ptr,groups,bytes) ? -LINUX_EFAULT : count;
  free(groups);
  return rc;
}

static int wsl025_gid_cmp(const void *a,const void *b) {
  l_gid_t x=*(const l_gid_t *)a,y=*(const l_gid_t *)b;
  return (x>y)-(x<y);
}

DEFINE_SYSCALL(setgroups, int, gidsetsize, gaddr_t, grouplist_ptr)
{
 wsl028g6b1_taint();
  if (gidsetsize < 0 || gidsetsize > WSL_GROUPS_MAX) return -LINUX_EINVAL;
  /* Preserve the current virtual-root policy; never call host setgroups. */
  pthread_rwlock_rdlock(&proc.cred.lock);
  int allowed = proc.cred.euid == 0;
  pthread_rwlock_unlock(&proc.cred.lock);
  if (!allowed) return -LINUX_EPERM;
  size_t bytes = (size_t)gidsetsize * sizeof(l_gid_t);
  l_gid_t *groups = bytes ? malloc(bytes) : NULL;
  if (bytes && !groups) return -LINUX_ENOMEM;
  int rc = 0;
  if (bytes && dw_copy_from_user(groups,grouplist_ptr,bytes)) {
    rc = -LINUX_EFAULT; goto out;
  }
  for (int i=0;i<gidsetsize;i++) {
    if (groups[i] == (l_gid_t)-1) { rc=-LINUX_EINVAL; goto out; }
  }
  if (gidsetsize > 1) qsort(groups,(size_t)gidsetsize,sizeof *groups,wsl025_gid_cmp);
  pthread_rwlock_wrlock(&proc.cred.lock);
  if (proc.cred.euid != 0) rc=-LINUX_EPERM;
  else {
    if (bytes) memcpy(wsl_groups,groups,bytes);
    wsl_ngroups=gidsetsize;
  }
  pthread_rwlock_unlock(&proc.cred.lock);
out:
  free(groups);
  return rc;
}

uint64_t do_gettid()
{
  return task.tid;
}

DEFINE_SYSCALL(gettid)
{
  return do_gettid();
}

/* Shared with the descriptor allocator; guest-only limit state. */
extern int wsl026c_nofile(gaddr_t newlim,gaddr_t oldlim);
/* 027a: CORE and NPROC are process-local native limits. Never raise a
 * host hard limit or enable dumps of the virtual kernel's address space.
 * XNU counts host-user processes, not Linux virtual UID tasks. */
static int wsl027a_native_limit(int resource, struct rlimit *rl)
{
  if(getrlimit(resource,rl)<0)return -darwin_to_linux_errno(errno);
  if(resource==RLIMIT_NPROC){
    int cap=0;size_t len=sizeof cap;
    if(sysctlbyname("kern.maxprocperuid",&cap,&len,NULL,0)<0)
      return -darwin_to_linux_errno(errno);
    if(len!=sizeof cap||cap<=0)return -LINUX_EIO;
    if(rl->rlim_max>(rlim_t)cap)rl->rlim_max=(rlim_t)cap;
    if(rl->rlim_cur>rl->rlim_max)rl->rlim_cur=rl->rlim_max;
  }
  return 0;
}
static int wsl027a_resource(int resource,gaddr_t newlim,gaddr_t oldlim)
{
  struct l_rlimit next,old;
  if(newlim&&dw_copy_from_user(&next,newlim,sizeof next))return -LINUX_EFAULT;
  if(newlim&&next.rlim_cur>next.rlim_max)return -LINUX_EINVAL;
  int pe=pthread_rwlock_wrlock(&proc.lock);
  if(pe)return -darwin_to_linux_errno(pe);
  struct rlimit host;
  int rc=wsl027a_native_limit(resource,&host);
  if(rc)goto out;
  old=(struct l_rlimit){host.rlim_cur==RLIM_INFINITY?UINT64_MAX:host.rlim_cur,
                       host.rlim_max==RLIM_INFINITY?UINT64_MAX:host.rlim_max};
  if(newlim){
    if(next.rlim_max>old.rlim_max){rc=-LINUX_EPERM;goto out;}
    if(resource==RLIMIT_CORE&&next.rlim_cur!=0){rc=-LINUX_EOPNOTSUPP;goto out;}
    if(next.rlim_cur!=old.rlim_cur||next.rlim_max!=old.rlim_max){
      if(proc.nr_tasks!=1){rc=-LINUX_EOPNOTSUPP;goto out;}
      if((next.rlim_cur!=UINT64_MAX&&next.rlim_cur>=(uint64_t)RLIM_INFINITY)||
         (next.rlim_max!=UINT64_MAX&&next.rlim_max>=(uint64_t)RLIM_INFINITY)){
        rc=-LINUX_EINVAL;goto out;
      }
      struct rlimit requested={next.rlim_cur==UINT64_MAX?RLIM_INFINITY:(rlim_t)next.rlim_cur,
                               next.rlim_max==UINT64_MAX?RLIM_INFINITY:(rlim_t)next.rlim_max};
      if(setrlimit(resource,&requested)<0){rc=-darwin_to_linux_errno(errno);goto out;}
      struct rlimit actual;
      rc=wsl027a_native_limit(resource,&actual);
      if(!rc&&(actual.rlim_cur!=requested.rlim_cur||actual.rlim_max!=requested.rlim_max))
        rc=-LINUX_EIO; /* Do not report a clamped change as exact success. */
    }
  }
out:
  pthread_rwlock_unlock(&proc.lock);
  if(rc)return rc;
  if(oldlim&&dw_copy_to_user(oldlim,&old,sizeof old))return -LINUX_EFAULT;
  return 0;
}
DEFINE_SYSCALL(getrlimit, int, l_resource, gaddr_t, rl_ptr)
{
  if(l_resource==LINUX_RLIMIT_NOFILE && dw_modern_enabled()){
    if(!rl_ptr)return -LINUX_EFAULT;
    return wsl026c_nofile(0,rl_ptr);
  }
  if(dw_modern_enabled()&&(l_resource==LINUX_RLIMIT_CORE||l_resource==LINUX_RLIMIT_NPROC)){
    if(!rl_ptr)return -LINUX_EFAULT;
    return wsl027a_resource(l_resource==LINUX_RLIMIT_CORE?RLIMIT_CORE:RLIMIT_NPROC,0,rl_ptr);
  }
  struct rlimit rl;
  struct l_rlimit l_rl;

  int resource = 0;
  switch (l_resource) {
  case LINUX_RLIMIT_CPU: resource = RLIMIT_CPU; break;
  case LINUX_RLIMIT_FSIZE: resource = RLIMIT_FSIZE; break;
  case LINUX_RLIMIT_DATA: resource = RLIMIT_DATA; break;
  case LINUX_RLIMIT_STACK: resource = RLIMIT_STACK; break;
  case LINUX_RLIMIT_CORE: resource = RLIMIT_CORE; break;
  case LINUX_RLIMIT_RSS: resource = RLIMIT_RSS; break;
  case LINUX_RLIMIT_NPROC: resource = RLIMIT_NPROC; break;
  case LINUX_RLIMIT_NOFILE: resource = RLIMIT_NOFILE; break;
  case LINUX_RLIMIT_MEMLOCK: resource = RLIMIT_MEMLOCK; break;
  case LINUX_RLIMIT_AS: resource = RLIMIT_AS; break;
  default:return -LINUX_EINVAL;
  }

  int r = syswrap(getrlimit(resource, &rl));
  if (r < 0)
    return r;

  darwin_to_linux_rlimit(resource, &rl, &l_rl);
  if(dw_modern_enabled()){
    if(resource!=RLIMIT_NOFILE){if(rl.rlim_cur==RLIM_INFINITY)l_rl.rlim_cur=UINT64_MAX;if(rl.rlim_max==RLIM_INFINITY)l_rl.rlim_max=UINT64_MAX;}
    else if(l_rl.rlim_cur>l_rl.rlim_max)l_rl.rlim_cur=l_rl.rlim_max;
  }
  if (dw_copy_to_user(rl_ptr, &l_rl, sizeof l_rl))
    return -LINUX_EFAULT;

  return r;
}

DEFINE_SYSCALL(setrlimit, unsigned int, resource, gaddr_t, rlim)
{
  if(!dw_modern_enabled())return -LINUX_ENOSYS;
  if(resource>=16)return -LINUX_EINVAL;
  if(!rlim)return -LINUX_EFAULT;
  if(resource==LINUX_RLIMIT_NOFILE)return wsl026c_nofile(rlim,0);
  if(resource==LINUX_RLIMIT_CORE||resource==LINUX_RLIMIT_NPROC)
    return wsl027a_resource(resource==LINUX_RLIMIT_CORE?RLIMIT_CORE:RLIMIT_NPROC,rlim,0);
  return -LINUX_EOPNOTSUPP;
}


/* DARWIN_WSL_CONCURRENT_017E */

static void
dw_clear_thread_tid(void)
{
    gaddr_t address = task.clear_child_tid;

    task.clear_child_tid = 0;

    if (!address)
        return;

    int32_t zero = 0;

    /*
     * A failed user-memory write must
     * not prevent thread termination.
     */

    if (dw_copy_to_user(
            address, &zero, sizeof zero)) {

        dw_host_trace(
            "CLEAR_CHILD_TID_UNAVAILABLE");

        return;
    }

    do_futex_wake(address, 1);
}

#include <time.h>
/* Python join may precede the guest exit syscall. Count the interval
 * between task removal and the final guest clear_child_tid wake as well. */
static pthread_mutex_t drain_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t drain_cv=PTHREAD_COND_INITIALIZER;
static unsigned retiring_tasks;

static void retire_begin(void){
  pthread_mutex_lock(&drain_lock);
  ++retiring_tasks;
  pthread_mutex_unlock(&drain_lock);
}
static void retire_end(void){
  pthread_mutex_lock(&drain_lock);
  --retiring_tasks;
  pthread_cond_broadcast(&drain_cv);
  pthread_mutex_unlock(&drain_lock);
}

int mac_wait_single_task(void){
  int rc=0;
  struct timespec limit;
  pthread_mutex_lock(&drain_lock);
  if(proc.nr_tasks==1 && !retiring_tasks)goto done;
  if(clock_gettime(CLOCK_REALTIME,&limit)){rc=errno;goto done;}
  limit.tv_nsec+=10000000L; if(limit.tv_nsec>=1000000000L){++limit.tv_sec;limit.tv_nsec-=1000000000L;}
  while(proc.nr_tasks!=1 || retiring_tasks){
    rc=pthread_cond_timedwait(&drain_cv,&drain_lock,&limit);
    if(rc)break;
  }
  if(proc.nr_tasks==1 && !retiring_tasks)rc=0;
  else if(rc==ETIMEDOUT)
    fprintf(stderr,"WSL_FORK_REFUSED tasks=%d retiring=%u parallel=off\n",
            (int)proc.nr_tasks,retiring_tasks);
done:
  pthread_mutex_unlock(&drain_lock);
  return rc==ETIMEDOUT ? -LINUX_EOPNOTSUPP : rc ? -darwin_to_linux_errno(rc) : 0;
}

DEFINE_SYSCALL(exit, int, reason)
{
    /*
     * Release the native virtual CPU before
     * notifying guest pthread_join waiters.
     */

    bool admitted=dw9_exit_enter();
    if(dw_threadstage_enabled())dw_robust_exit();
    extern void dw033v_thread_destroy(void);
    dw033v_thread_destroy();

    pthread_rwlock_wrlock(&proc.lock);

    if (proc.nr_tasks == 1) {

        pthread_rwlock_unlock(&proc.lock);

        dw_clear_thread_tid();

        _exit(reason);
    }

    retire_begin();
    proc.nr_tasks--;

    list_del(&task.head);

    pthread_rwlock_unlock(&proc.lock);

    dw_clear_thread_tid();
    dw9_exit_leave(admitted);
    retire_end();

    /*
     * No native pthread_join is expected.
     * Do not return an address belonging
     * to the terminating native stack.
     */

    pthread_exit(NULL);
}

DEFINE_SYSCALL(exit_group, int, reason)
{
    if(dw_threadstage_enabled())dw_robust_exit();
    dw_clear_thread_tid();

    _exit(reason);
}

/* 032b: the current thread is an exact target, unlike a process-wide kill.
 * Other thread groups and multi-task lookup require a guest task registry.
 * Never send a host signal to an unverified external PID. */
DEFINE_SYSCALL(tgkill, l_pid_t, tgid, l_pid_t, tid, int, sig)
{
  if (tgid <= 0 || tid <= 0 || sig < 0 || sig > LINUX_NSIG)
    return -LINUX_EINVAL;
  pthread_rwlock_rdlock(&proc.lock);
  bool single = proc.nr_tasks == 1;
  bool self = (uint64_t)tid == do_gettid();
  pthread_rwlock_unlock(&proc.lock);
  if (!single) return -LINUX_EOPNOTSUPP;
  if (tgid != getpid()) return self ? -LINUX_ESRCH : -LINUX_EOPNOTSUPP;
  if (!self) return -LINUX_ESRCH;
  if (!sig) return 0;
  if (sig >= LINUX_SIGRTMIN || sig == LINUX_SIGSTKFLT || sig == LINUX_SIGPWR)
    return -LINUX_EOPNOTSUPP;
  int native = linux_to_darwin_signal(sig);
  if (native <= 0 || native >= NSIG) return -LINUX_EOPNOTSUPP;
  int rc = pthread_kill(pthread_self(), native);
  return rc ? -darwin_to_linux_errno(rc) : 0;
}

/* Single-task capability ABI, independent of the G5 experiment. */
uint64_t wsl023g2d_caps(gaddr_t hp,gaddr_t dp,int set){
 if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
 uint32_t h[2],d[6]={0};
 if(dw_copy_from_user(h,hp,sizeof h))return -LINUX_EFAULT;
 size_t n;
 switch(h[0]){
 case 0x19980330:n=12;break;
 case 0x20071026:case 0x20080522:n=24;break;
 default:
  h[0]=0x20080522;
  if(dw_copy_to_user(hp,h,4))return -LINUX_EFAULT;
  return !set&&!dp?0:-LINUX_EINVAL;
 }
 int32_t pid=(int32_t)h[1];
 if(set&&pid&&pid!=(int32_t)do_gettid()&&pid!=(int32_t)getpid())return -LINUX_EPERM;
 if(pid<0)return -LINUX_EINVAL;
 if(pid&&pid!=(int32_t)do_gettid()&&pid!=(int32_t)getpid())return -LINUX_EOPNOTSUPP;
 if(!set){
  if(!dp)return 0;
  pthread_rwlock_rdlock(&proc.cred.lock);
  d[0]=wsl_cap_e;d[1]=wsl_cap_p;
  pthread_rwlock_unlock(&proc.cred.lock);
  return dw_copy_to_user(dp,d,n)?-LINUX_EFAULT:0;
 }
 if(dw_copy_from_user(d,dp,n))return -LINUX_EFAULT;
 pthread_rwlock_wrlock(&proc.cred.lock);
 wsl028g6b1_taint();
 int rc=wsl_cap_assign(d);
 pthread_rwlock_unlock(&proc.cred.lock);return rc;
}
DEFINE_SYSCALL(capget, gaddr_t, header_ptr, gaddr_t, data_ptr)
{
  extern uint64_t dwg5_capget(gaddr_t,gaddr_t);
  if(wsl023g2d_caps_enabled())return wsl023g2d_caps(header_ptr,data_ptr,0);
  return dwg5_capget(header_ptr,data_ptr);
}

struct utsname {
  char sysname[65];
  char nodename[65];
  char release[65];
  char version[65];
  char machine[65];
  char domainname[65];
};

static uint64_t dw_e2_base_uname(gaddr_t buf_ptr)
{
  struct utsname buf={0};

  strncpy(buf.sysname, "Linux", sizeof buf.sysname - 1);
  strncpy(buf.release, LINUX_RELEASE, sizeof buf.release - 1);
  strncpy(buf.version, LINUX_VERSION, sizeof buf.version - 1);
  strncpy(buf.machine, "x86_64", sizeof buf.machine - 1);
  strncpy(buf.domainname, "GNU/Linux", sizeof buf.domainname - 1);

  int err = syswrap(gethostname(buf.nodename, sizeof buf.nodename - 1));
  if (err < 0) {
    return err;
  }

  if (copy_to_user(buf_ptr, &buf, sizeof(struct utsname))) {
    return -LINUX_EFAULT;
  }

  return 0;
}

/* Native ABI process.c naming interface adapted for guest TLS.
 * MIT, Takaya Saeki and Yuichi Nishiwaki. See NOTICE. */
static int wsl023c2_no_new_privs;
int wsl023c2_nnp(void){return wsl023c2_no_new_privs;}
DEFINE_SYSCALL(prctl, int, option, gaddr_t, arg, uint64_t, arg3, uint64_t, arg4, uint64_t, arg5)
{
  char name[16]={0};
  if(wsl028g6b1_enabled()&&(option==3||option==4)){
    if(arg3||arg4||arg5||(option==3&&arg)||(option==4&&arg>1))return -LINUX_EINVAL;
    if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    pthread_rwlock_wrlock(&proc.cred.lock);
    int rc=0;
    if(option==3)rc=wsl028g6b1_dumpable;
    else wsl028g6b1_dumpable=(int)arg;
    pthread_rwlock_unlock(&proc.cred.lock);return rc;
  }
  switch(option){
  case 38: /* PR_SET_NO_NEW_PRIVS */
    if(arg!=1||arg3||arg4||arg5)return -LINUX_EINVAL;
    if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    wsl023c2_no_new_privs=1;return 0;
  case 39: /* PR_GET_NO_NEW_PRIVS */
    if(arg||arg3||arg4||arg5)return -LINUX_EINVAL;
    if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    return wsl023c2_no_new_privs;
  case 15:
    if(!arg)return -LINUX_EFAULT;
    for(unsigned i=0;i<15;i++){
      if(arg+i<arg || dw_copy_from_user(name+i,arg+i,1))return -LINUX_EFAULT;
      if(!name[i])break;
    }
    mac_comm_set(name,1);
    return 0;
  case 16:
    if(!arg || arg+15<arg ||
       dw_copy_to_user(arg,task.comm,16))return -LINUX_EFAULT;
    return 0;
  default:
    return -LINUX_EINVAL;
  }
}

/* 028a: four-level x86-64 guest TLS base validation. Linux accepts an
 * unmapped user-range base, but rejects bases at or above TASK_SIZE_MAX.
 * Do not pass an invalid base to Hypervisor.framework. */
DEFINE_SYSCALL(arch_prctl, int, code, gaddr_t, addr)
{
  const uint64_t limit=(1ULL<<47)-4096;
  uint64_t t;
  switch(code){
  case LINUX_ARCH_SET_GS:
  case LINUX_ARCH_SET_FS:
    if(addr>=limit)return -LINUX_EPERM;
    dw_cpu_write_field(code==LINUX_ARCH_SET_GS?DW_FIELD_GS_BASE:DW_FIELD_FS_BASE,addr);
    return 0;
  case LINUX_ARCH_GET_FS:
  case LINUX_ARCH_GET_GS:
    dw_cpu_read_field(code==LINUX_ARCH_GET_FS?DW_FIELD_FS_BASE:DW_FIELD_GS_BASE,&t);
    if(dw_check_user_write(addr,sizeof t)||dw_copy_to_user(addr,&t,sizeof t))return -LINUX_EFAULT;
    return 0;
  default:return -LINUX_EINVAL;
  }
}

DEFINE_SYSCALL(set_tid_address, gaddr_t, tidptr)
{
  task.clear_child_tid = tidptr;
  return do_gettid();
}

DEFINE_SYSCALL(set_robust_list, gaddr_t, head, size_t, len)
{
  if (len != sizeof(struct linux_robust_list_head))
    return -LINUX_EINVAL;
  __atomic_store_n(&task.robust_list,head,__ATOMIC_RELEASE);
  return 0;
}

int linux_to_darwin_waitopts(int options)
{
  int opts = 0;
  if (options & LINUX_WNOHANG) {
    opts |= WNOHANG;
    options &= ~LINUX_WNOHANG;
  }
  if (options & LINUX_WUNTRACED) {
    opts |= WUNTRACED;
    options &= ~LINUX_WUNTRACED;
  }
  if (options & LINUX_WCONTINUED) {
    opts |= WCONTINUED;
    options &= ~LINUX_WCONTINUED;
  }
  if (options & LINUX_WEXITED) {
    opts |= WEXITED;
    options &= ~LINUX_WEXITED;
  }
  if (options != 0) {
    warnk("unknown options given to wait4: 0x%x\n", options);
  }
  return opts;
}

void wsl028e_rusage(struct rusage *, struct l_rusage *);

/* 028b: wait4 consumes a real child event, then publishes Linux-format
 * status before rusage. A failed copy does not resurrect a reaped child. */
DEFINE_SYSCALL(wait4, int, pid, gaddr_t, status_ptr, int, options, gaddr_t, rusage_ptr)
{
  const unsigned supported=LINUX_WNOHANG|LINUX_WUNTRACED|LINUX_WCONTINUED;
  const unsigned linux_extra=0xe0000000u; /* __WNOTHREAD, __WALL, __WCLONE */
  if ((unsigned)options & ~(supported|linux_extra)) return -LINUX_EINVAL;
  if (pid==INT_MIN) return -LINUX_ESRCH;
  /* Do not silently ignore Linux clone/thread-specific child selection. */
  if ((unsigned)options & linux_extra) return -LINUX_EOPNOTSUPP;
  int status=0;
  struct rusage rusage={0};
  int ret=syswrap(dw10_wait4(pid,&status,linux_to_darwin_waitopts(options),
                            rusage_ptr?&rusage:NULL));
  if(ret<=0)return ret;
  if(WIFEXITED(status)||WIFSIGNALED(status))
    (void)wsl028d_child_uid(ret,1,0);
  if(status_ptr){
    int32_t st=0;
    if(WIFCONTINUED(status))st=0xffff;
    else if(WIFEXITED(status))st=WEXITSTATUS(status)<<8;
    else if(WIFSIGNALED(status)){
      st=darwin_to_linux_signal(WTERMSIG(status));
      if(WCOREDUMP(status))st|=0x80;
    }else if(WIFSTOPPED(status))st=(darwin_to_linux_signal(WSTOPSIG(status))<<8)|0x7f;
    if(dw_check_user_write(status_ptr,sizeof st)||dw_copy_to_user(status_ptr,&st,sizeof st))return -LINUX_EFAULT;
  }
  if(rusage_ptr){
    struct l_rusage ru={0};
    wsl028e_rusage(&rusage,&ru);
    if(dw_copy_to_user(rusage_ptr,&ru,sizeof ru))return -LINUX_EFAULT;
  }
  return ret;
}

void
wsl028e_rusage(struct rusage *ru, struct l_rusage *lru)
{
  lru->ru_utime.tv_sec = ru->ru_utime.tv_sec;
  lru->ru_utime.tv_usec = ru->ru_utime.tv_usec;
  lru->ru_stime.tv_sec = ru->ru_stime.tv_sec;
  lru->ru_stime.tv_usec = ru->ru_stime.tv_usec;
  /* Darwin reports bytes; Linux x86-64 reports KiB. */
  lru->ru_maxrss = ru->ru_maxrss / 1024;
  lru->ru_ixrss = 0; /* unmaintained by Linux */
  lru->ru_idrss = 0; /* unmaintained by Linux */
  lru->ru_isrss = 0; /* unmaintained by Linux */
  lru->ru_minflt = ru->ru_minflt;
  lru->ru_majflt = ru->ru_majflt;
  lru->ru_nswap = 0; /* unmaintained by Linux */
  lru->ru_inblock = ru->ru_inblock;
  lru->ru_oublock = ru->ru_oublock;
  lru->ru_msgsnd = 0; /* unmaintained by Linux */
  lru->ru_msgrcv = 0; /* unmaintained by Linux */
  lru->ru_nsignals = 0; /* unmaintained by Linux */
  lru->ru_nvcsw = ru->ru_nvcsw;
  lru->ru_nivcsw = ru->ru_nivcsw;
}

DEFINE_SYSCALL(getrusage, int, who, gaddr_t, rusage_ptr)
{
  /* Keep unsupported per-thread accounting explicit. */
  if (who == 1) return -LINUX_EOPNOTSUPP;
  if (who != 0 && who != -1) return -LINUX_EINVAL;
  struct rusage h_rusage = {0};
  int r;
  if ((r = syswrap(getrusage(who == 0 ? RUSAGE_SELF : RUSAGE_CHILDREN, &h_rusage))) < 0) {
    return r;
  }

  struct l_rusage l_rusage = {0};
  wsl028e_rusage(&h_rusage, &l_rusage);

  if (dw_copy_to_user(rusage_ptr, &l_rusage, sizeof l_rusage)) {
    return -LINUX_EFAULT;
  }
  return 0;
}

/* A Linux PID/UID/group must never be forwarded to the host priority API.
 * This backend currently supports the calling process/thread only. */
static int wsl025c_self(int pid)
{
  if (pid < 0) return -LINUX_ESRCH;
  if (pid == 0 || (uint64_t)pid == do_gettid() || pid == getpid()) return 0;
  return -LINUX_EOPNOTSUPP;
}
static int wsl025c_priority_target(int which, int who)
{
  if (which < 0 || which > 2) return -LINUX_EINVAL;
  if (which != 0) return -LINUX_EOPNOTSUPP;
  return wsl025c_self(who);
}
static int wsl025c_host_nice(int *out)
{
  errno = 0;
  int n = getpriority(PRIO_PROCESS, 0);
  if (errno) return -darwin_to_linux_errno(errno);
  *out = n;
  return 0;
}
DEFINE_SYSCALL(getpriority, int, which, int, who)
{
  int rc = wsl025c_priority_target(which, who), n;
  if (rc) return rc;
  if ((rc = wsl025c_host_nice(&n))) return rc;
  /* Linux raw syscall returns 20 - nice, not the libc nice value. */
  if (n < -20) n = -20;
  if (n > 19) n = 19;
  return 20 - n;
}
DEFINE_SYSCALL(setpriority, int, which, int, who, int, niceval)
{
  int rc = wsl025c_priority_target(which, who), n;
  if (rc) return rc;
  if (niceval < -20) niceval = -20;
  if (niceval > 19) niceval = 19;
  /* Darwin nice is process-wide. Do not silently change other guest threads. */
  pthread_rwlock_rdlock(&proc.lock);
  if (proc.nr_tasks != 1) rc = -LINUX_EOPNOTSUPP;
  else if (!(rc = wsl025c_host_nice(&n))) {
    /* Virtual root does not possess host CAP_SYS_NICE. */
    if (niceval < n) rc = -LINUX_EACCES;
    else if (niceval != n && setpriority(PRIO_PROCESS, 0, niceval))
      rc = -darwin_to_linux_errno(errno);
  }
  pthread_rwlock_unlock(&proc.lock);
  return rc;
}
DEFINE_SYSCALL(sched_getaffinity, l_pid_t, pid, unsigned int, len, gaddr_t, user_mask_ptr)
{
  /* Single virtual CPU: one x86-64 unsigned long, not an arbitrary 32 bytes. */
  if (len < 8 || (len & 7)) return -LINUX_EINVAL;
  int rc = wsl025c_self(pid);
  if (rc) return rc;
  uint64_t mask = 1;
  if (dw_copy_to_user(user_mask_ptr, &mask, sizeof mask)) return -LINUX_EFAULT;
  return sizeof mask;
}


/* DARWIN_WSL_AUTOWNER_014D */

void
wsl_cred_getowner(uint32_t *uid, uint32_t *gid)
{
    pthread_rwlock_rdlock(&proc.cred.lock);

    *uid = proc.cred.euid;
    *gid = wsl_egid;

    pthread_rwlock_unlock(&proc.cred.lock);
}

/* DARWIN_WSL_MESSAGE_CREDENTIALS_019B5B */

void
wsl_cred_getreal(uint32_t cred[3])
{
    pthread_rwlock_rdlock(&proc.cred.lock);

    cred[0] = (uint32_t)getpid();
    cred[1] = proc.cred.uid;
    cred[2] = wsl_gid;

    pthread_rwlock_unlock(&proc.cred.lock);
}



DEFINE_SYSCALL(prlimit64,int,pid,int,resource,gaddr_t,newlim,gaddr_t,oldlim)
{
  if(!dw_modern_enabled())return -LINUX_ENOSYS;
  if(pid<0)return -LINUX_ESRCH;
  if(pid!=0&&pid!=getpid()&&(uint64_t)pid!=do_gettid())return -LINUX_ENOSYS;
  if(resource<0||resource>=LINUX_RLIM_NLIMITS)return -LINUX_EINVAL;
  if(resource==LINUX_RLIMIT_NOFILE)return wsl026c_nofile(newlim,oldlim);
  if(resource==LINUX_RLIMIT_CORE||resource==LINUX_RLIMIT_NPROC)
    return wsl027a_resource(resource==LINUX_RLIMIT_CORE?RLIMIT_CORE:RLIMIT_NPROC,newlim,oldlim);
  if(newlim)return -LINUX_EOPNOTSUPP;
  if(!oldlim)return 0;
  return sys_getrlimit(resource,oldlim);
}
DEFINE_SYSCALL(get_robust_list,int,pid,gaddr_t,head,gaddr_t,len)
{
  if(!dw_modern_enabled())return -LINUX_ENOSYS;
  if(pid<0)return -LINUX_ESRCH;
  uint64_t h=0,n=sizeof(struct linux_robust_list_head);
  if(pid==0||(uint64_t)pid==do_gettid())h=__atomic_load_n(&task.robust_list,__ATOMIC_ACQUIRE);
  else if(dw_threadstage_enabled()){
    bool found=false;struct list_head *p;
    pthread_rwlock_rdlock(&proc.lock);
    list_for_each(p,&proc.tasks){struct task *t=container_of(p,struct task,head);if(t->tid==(uint64_t)pid){h=__atomic_load_n(&t->robust_list,__ATOMIC_ACQUIRE);found=true;break;}}
    pthread_rwlock_unlock(&proc.lock);if(!found)return -LINUX_ESRCH;
  }else return -LINUX_ENOSYS;
  /* Linux writes len first, then head. A fault at head must not undo len;
   * an aliased output ends with the list pointer, not sizeof(list). */
  if(dw_check_user_write(len,sizeof n)||dw_copy_to_user(len,&n,sizeof n))return -LINUX_EFAULT;
  if(dw_check_user_write(head,sizeof h)||dw_copy_to_user(head,&h,sizeof h))return -LINUX_EFAULT;
  return 0;
}
DEFINE_SYSCALL(getcpu,gaddr_t,cpu,gaddr_t,node,gaddr_t,cache)
{
  if(!dw_modern_enabled())return -LINUX_ENOSYS;
  (void)cache;uint32_t zero=0; /* single virtual CPU and NUMA node */
  /* Linux attempts BOTH output stores, even if the first faults.
   * Check each scalar independently; never touch the obsolete cache. */
  int rc=0;
  if(cpu&&(dw_check_user_write(cpu,sizeof zero)||
           dw_copy_to_user(cpu,&zero,sizeof zero)))rc=-LINUX_EFAULT;
  if(node&&(dw_check_user_write(node,sizeof zero)||
            dw_copy_to_user(node,&zero,sizeof zero)))rc=-LINUX_EFAULT;
  return rc;
}


#include "dw_mega5.h"
#include <stdio.h>
static unsigned dw_e2_persona;
DEFINE_SYSCALL(personality,unsigned,requested)
{
    if(!dw5_enabled())return -LINUX_ENOSYS;
    if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    unsigned old=dw_e2_persona;
    if(requested!=UINT32_MAX){
        if(requested!=0 && requested!=0x20000u)return -LINUX_EOPNOTSUPP;
        dw_e2_persona=requested;
    }
    return old;
}
static void dw_e2_release(char *release,size_t size)
{
    if(!(dw_e2_persona & 0x20000u))return;
    unsigned major=0,minor=0;
    if(sscanf(release,"%u.%u",&major,&minor)!=2 || major<3)return;
    snprintf(release,size,"2.6.%u",minor+(major==3?40u:60u));
}

DEFINE_SYSCALL(uname,gaddr_t,out)
{
    extern int dw4_uts_read(gaddr_t);
    uint64_t rc=dw_e2_base_uname(out);
    if(!rc)rc=dw4_uts_read(out);
    if(rc || !(dw_e2_persona & 0x20000u))return rc;
    /* Linux x86-64 new_utsname has six 65-byte fields. */
    char release[65];
    if(out>UINT64_MAX-195 || dw_copy_from_user(release,out+130,65))return -LINUX_EFAULT;
    release[64]=0;
    dw_e2_release(release,sizeof release);
    return dw_copy_to_user(out+130,release,65)?-LINUX_EFAULT:0;
}

/* Only guest identity changes. Validate both fields before committing. */
static int e5reid(bool group,uint32_t real,uint32_t effective){
 wsl028g6b1_taint();
 if(!dw5_enabled())return -LINUX_ENOSYS;
 pthread_rwlock_wrlock(&proc.cred.lock);
 uint32_t r=group?wsl_gid:proc.cred.uid,e=group?wsl_egid:proc.cred.euid;
 uint32_t saved=group?wsl_sgid:proc.cred.suid;
 int rc=0;
 if(proc.cred.euid!=0&&
    ((real!=UINT32_MAX&&real!=r&&real!=e)||
     (effective!=UINT32_MAX&&effective!=r&&effective!=e&&effective!=saved))){
   rc=-LINUX_EPERM;
 }else{
   uint32_t next=effective==UINT32_MAX?e:effective;
   if(real!=UINT32_MAX||(effective!=UINT32_MAX&&effective!=r))saved=next;
   if(real!=UINT32_MAX)r=real;
   if(group){wsl_gid=r;wsl_egid=next;wsl_sgid=saved;dw7gid=UINT32_MAX;}
   else{proc.cred.uid=r;wsl028d_publish_uid(r);proc.cred.euid=next;proc.cred.suid=saved;dw7uid=UINT32_MAX;
     if(wsl023g2d_caps_enabled())wsl_cap_transition(e,r,next,saved);
     wsl028g5_publish_ids(r,saved);
   }
 }
 pthread_rwlock_unlock(&proc.cred.lock);
 return rc;
}
DEFINE_SYSCALL(setreuid,l_uid_t,r,l_uid_t,e){return e5reid(false,r,e);}
DEFINE_SYSCALL(setregid,l_gid_t,r,l_gid_t,e){return e5reid(true,r,e);}

/* Noah exposes exactly one logical CPU. Intersect with its online set.
 * This does not pin a Darwin thread to a physical core. */
DEFINE_SYSCALL(sched_setaffinity,int,pid,unsigned,len,gaddr_t,ptr){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 /* Match the 8-byte virtual sched_getaffinity mask. Linux copies the
  * bounded input before resolving the target, and zero-fills short masks. */
 uint64_t mask=0;
 size_t n=len<sizeof mask?len:sizeof mask;
 if(n&&dw_copy_from_user(&mask,ptr,n))return -LINUX_EFAULT;
 int rc=wsl025c_self(pid);if(rc)return rc;
 return mask&1?0:-LINUX_EINVAL;
}


#include "dw_mega5.h"
void dw7_file_owner(uint32_t *u,uint32_t *g){
 pthread_rwlock_rdlock(&proc.cred.lock);
 *u=dw7uid==UINT32_MAX?proc.cred.euid:dw7uid;
 *g=dw7gid==UINT32_MAX?wsl_egid:dw7gid;
 pthread_rwlock_unlock(&proc.cred.lock);
}
static uint64_t dw7id(uint32_t value,int group){
 wsl028g6b1_taint();
 const char *v=getenv("DARWIN_WSL_LOCAL_ABI_EXPERIMENTAL");
 if(!dw5_enabled()||!v||strcmp(v,"1"))return -LINUX_ENOSYS;
 if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
 pthread_rwlock_wrlock(&proc.cred.lock);
 uint32_t real=group?wsl_gid:proc.cred.uid;
 uint32_t effective=group?wsl_egid:proc.cred.euid;
 uint32_t saved=group?wsl_sgid:proc.cred.suid;
 uint32_t *slot=group?&dw7gid:&dw7uid;
 uint32_t old=*slot==UINT32_MAX?effective:*slot;
 if(value!=UINT32_MAX&&(!proc.cred.euid||value==real||value==effective||value==saved||value==old))
  *slot=value==effective?UINT32_MAX:value;
 pthread_rwlock_unlock(&proc.cred.lock);
 return old;
}
DEFINE_SYSCALL(setfsuid,unsigned,value){return dw7id(value,0);}
DEFINE_SYSCALL(setfsgid,unsigned,value){return dw7id(value,1);}

/* Snapshot real or filesystem credentials under the same lock as set*id. */
void wsl023b6_cred(int real,uint32_t group,uint32_t *uid,bool *member)
{
    pthread_rwlock_rdlock(&proc.cred.lock);
    *uid=real?proc.cred.uid:(dw7uid==UINT32_MAX?proc.cred.euid:dw7uid);
    uint32_t gid=real?wsl_gid:(dw7gid==UINT32_MAX?wsl_egid:dw7gid);
    *member=gid==group;
    for(size_t i=0;i<(size_t)wsl_ngroups;i++)if(wsl_groups[i]==group)*member=true;
    pthread_rwlock_unlock(&proc.cred.lock);
}
