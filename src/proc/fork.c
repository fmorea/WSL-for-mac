#include <errno.h>
#include <stdint.h>
#include <string.h>

/* DARWIN_WSL_MM_VALIDATOR_015F7 */

struct mm;

extern void dw_mm_check(
    const char *, unsigned long long);

extern void dw_mm_check_one(
    struct mm *, const char *);
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

/* DARWIN_WSL_ASSERT_HOOK_015F4 */

extern void dw_assert_rtn(
    const char *, const char *,
    int, const char *)
    __attribute__((noreturn));

extern void dw_host_trace(
    const char *, ...);

#define __assert_rtn dw_assert_rtn

#include <unistd.h>
#include <pthread.h>
#include <strings.h>
#include <sys/mman.h>
#include <signal.h>
#include "linux/errno.h"

#include "common.h"
#include "dw_parallel.h"
#include "dw_threadstage.h"
#include "mm.h"
#include "noah.h"
extern void wsl_proc_publish(void);
#include "guest-task-033d.h"
#include "guest-cpu-032.h"
#include "fork-cpu-033r.h"
#include "thread-cpu-033v.h"

#include "linux/common.h"
#include "linux/misc.h"
#include "linux/signal.h"
#include "wsl028g1_lifetime.h"
#include "wsl028g3b_shared.h"
#include <sys/wait.h>
#include <sys/stat.h>
#include "wsl028g3b3_identity.h"
#include <mach/message.h>
#include <dlfcn.h>
#include <sys/time.h>
#include "wsl028g6b1_responder.h"

/* 028d: private host-only credential ledger, one shared word per fork.
 * The guest cannot map this allocation. Parent records are local to the
 * parent; only the real UID word is shared with its direct child. */
struct wsl028d_child {
    struct wsl028d_child *next;
    pid_t pid;
    uint32_t *uid;
    struct wsl028g1_life life;
    struct wsl028g3b_ref *shared;
    int rpc[2];uint32_t rpc_seq;uint64_t rpc_nonce[2];
};
static struct wsl028d_child *wsl028d_children;
static uint32_t *wsl028d_self;
static struct g6_worker wsl028g6_worker={.sock=-1,.wake={-1,-1}};
extern unsigned char wsl028g6b1_pin(void *,const struct g6_request *,int *,struct g6_meta *);
static int wsl028g6_floor(void){return proc.fileinfo.vkern_fdtable.start+proc.fileinfo.vkern_fdtable.size;}
static void wsl028g6_resume(void){
 if(wsl028g6_worker.sock<0||wsl028g6_worker.running)return;
 if(g6_start(&wsl028g6_worker,wsl028g6_floor())<0){shutdown(wsl028g6_worker.sock,SHUT_RDWR);wsl028g1_close(&wsl028g6_worker.sock);}
}
static void wsl028g6_make(struct wsl028d_child *p,int floor){
 if(!wsl028g6b1_enabled()||!p->shared||proc.nr_tasks!=1||!wsl028g1_room(floor,8))return;
 int pair[2];if(socketpair(AF_UNIX,SOCK_STREAM,0,pair)<0)return;
 int a=fcntl(pair[0],F_DUPFD_CLOEXEC,floor),b=-1;
 if(a>=0)b=fcntl(pair[1],F_DUPFD_CLOEXEC,floor);
 close(pair[0]);close(pair[1]);
 if(a<0||b<0)goto bad;
 int one=1;struct timeval limit={2,0};
 if(setsockopt(a,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof one)||setsockopt(b,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof one)||
    setsockopt(a,SOL_SOCKET,SO_SNDTIMEO,&limit,sizeof limit)||setsockopt(b,SOL_SOCKET,SO_SNDTIMEO,&limit,sizeof limit))goto bad;
 arc4random_buf(p->rpc_nonce,sizeof p->rpc_nonce);p->rpc[0]=a;p->rpc[1]=b;return;
 bad:if(a>=0)close(a);if(b>=0)close(b);
}

static struct wsl028g3b_ref *wsl028g5_self;
/* A separately owned self-lifetime object, lazily allocated in the private
 * FD band. Native fork must close both private ends in the child. */
static struct wsl028g1_life wsl030d_self_life=WSL028G1_LIFE_INIT;
static struct wsl028g3b_ref *wsl030d_self_ref;
void wsl028g5_publish_ids(uint32_t r,uint32_t saved)
{
    if(wsl028g5_self)__atomic_store_n(&wsl028g5_self->word->signal_ids,wsl028g5_pack(r,saved),__ATOMIC_RELEASE);
    if(wsl030d_self_ref)__atomic_store_n(&wsl030d_self_ref->word->signal_ids,wsl028g5_pack(r,saved),__ATOMIC_RELEASE);
}
/* This process owns only its own writer. A native fork must drop the
 * inherited writer before the child can return to guest execution. */
static int wsl028g1_self_writer=-1;
static pthread_mutex_t wsl028d_lock=PTHREAD_MUTEX_INITIALIZER;

void wsl028d_publish_uid(uint32_t uid)
{
    if(wsl028d_self)__atomic_store_n(wsl028d_self,uid,__ATOMIC_RELEASE);
}
static void wsl028d_free(struct wsl028d_child *p)
{
    wsl028g1_dispose(&p->life);
    wsl028g1_close(&p->rpc[0]);wsl028g1_close(&p->rpc[1]);
    wsl028g3b_drop(p->shared);
    munmap(p->uid,sizeof *p->uid);
    free(p);
}
/* Caller holds the local list lock. No lock is shared across processes. */
static void wsl028d_prune(pid_t replacement)
{
    struct wsl028d_child **link=&wsl028d_children;
    while(*link){
        struct wsl028d_child *p=*link;
        if(p->pid==replacement || (kill(p->pid,0)<0&&errno==ESRCH)){
            if(p->pid==replacement&&p->shared)wsl028g3b_mark(p->shared);
            *link=p->next;wsl028d_free(p);
        }else link=&p->next;
    }
}
uint32_t wsl028d_child_uid(pid_t pid,int consume,uint32_t fallback)
{
    pthread_mutex_lock(&wsl028d_lock);
    struct wsl028d_child **link=&wsl028d_children;
    while(*link){
        struct wsl028d_child *p=*link;
        if(p->pid==pid){
            fallback=__atomic_load_n(p->uid,__ATOMIC_ACQUIRE);
            if(consume){
                int state=p->life.r<0?-2:wsl028g1_state(p->life.r);
                dw_host_trace("WSL028G1_LIFE_REAP target=%d state=%d",(int)pid,state);
                if(p->shared)wsl028g3b_mark(p->shared);
                *link=p->next;wsl028d_free(p);
            }
            break;
        }
        link=&p->next;
    }
    pthread_mutex_unlock(&wsl028d_lock);
    return fallback;
}
/* 028g2: acquire a native read alias, not a numeric PID capability.
 * Single guest task only. The caller owns fdtable_lock; this lock owns
 * the ledger until native duplication completes. waitid checks that the
 * record still belongs to a direct, not yet reaped child. No host signal
 * or lookup of arbitrary host process metadata is performed. */
int wsl028g2_pin_child(pid_t pid,struct wsl028g3b_ref **out)
{
    int r=-LINUX_EOPNOTSUPP;
    *out=NULL;
    if(proc.nr_tasks!=1)return r;
    pthread_mutex_lock(&wsl028d_lock);
    for(struct wsl028d_child *p=wsl028d_children;p;p=p->next){
        if(p->pid!=pid)continue;
        if(p->life.r<0||!p->shared)break;
        siginfo_t info;memset(&info,0,sizeof info);
        if(waitid(P_PID,(id_t)pid,&info,WEXITED|WNOHANG|WNOWAIT)<0){
            r=errno==ECHILD?-LINUX_ESRCH:-darwin_to_linux_errno(errno);break;
        }
        /* Only a recorded direct child, checked on both sides of the
         * metadata lookup. Do not bind a recycled numeric PID. */
        struct wsl028g3b3_reply identity;
        int observed=wsl028g3b3_snapshot(pid,&identity);
        if(observed!=0){r=observed==1?-LINUX_ESRCH:-darwin_to_linux_errno(errno);break;}
        if(identity.bsd.pbi_ppid!=(uint32_t)getpid()||
           (p->shared->unique&&p->shared->unique!=identity.ident.unique)){
            r=-LINUX_ESRCH;break;
        }
        memset(&info,0,sizeof info);
        if(waitid(P_PID,(id_t)pid,&info,WEXITED|WNOHANG|WNOWAIT)<0){
            r=errno==ECHILD?-LINUX_ESRCH:-darwin_to_linux_errno(errno);break;
        }
        p->shared->unique=identity.ident.unique;
        r=syswrap(fcntl(p->life.r,F_DUPFD_CLOEXEC,0));
        if(r>=0){
            if(wsl028g3b_retain(p->shared)<0){int e=errno;close(r);r=-darwin_to_linux_errno(e);}
            else { *out=p->shared; if(info.si_pid==pid)wsl028g3b_exit(p->shared); }
        }
        break;
    }
    pthread_mutex_unlock(&wsl028d_lock);
    return r;
}
/* Called with the guest fdtable write lock; the single-task gate prevents
 * credential and native-fork races. Identity is pinned before publication. */
int wsl030d_pin_self(struct wsl028g3b_ref **out)
{
    *out=NULL;
    if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    if(!wsl030d_self_ref){
        struct wsl028g3b3_reply id;
        int observed=wsl028g3b3_snapshot(getpid(),&id);
        if(observed)return observed==1?-LINUX_ESRCH:-darwin_to_linux_errno(errno);
        if(!id.ident.unique)return -LINUX_EIO;
        int floor=wsl028g6_floor();
        if(!wsl028g1_room(floor,8))return -LINUX_EMFILE;
        struct wsl028g3b_ref *ref=wsl028g3b_new();
        if(!ref)return -darwin_to_linux_errno(errno);
        if(wsl028g1_make(&wsl030d_self_life,floor)<0){int e=errno;wsl028g3b_drop(ref);return -darwin_to_linux_errno(e);}
        ref->unique=id.ident.unique;
        pthread_rwlock_rdlock(&proc.cred.lock);
        __atomic_store_n(&ref->word->signal_ids,wsl028g5_pack(proc.cred.uid,proc.cred.suid),__ATOMIC_RELEASE);
        pthread_rwlock_unlock(&proc.cred.lock);
        wsl030d_self_ref=ref;
    }
    int fd=syswrap(fcntl(wsl030d_self_life.r,F_DUPFD_CLOEXEC,0));
    if(fd<0)return fd;
    if(wsl028g3b_retain(wsl030d_self_ref)<0){int e=errno;close(fd);return -darwin_to_linux_errno(e);}
    *out=wsl030d_self_ref;return fd;
}
/* 028g3b3: owner keeps the native wait path; an inherited alias uses
 * immutable uniqueid and zombie-aware metadata only after lifetime EOF.
 * State 0 live, 1 confirmed exit, 2 consumed, 3 transitional EOF. */
int wsl028g3_state(int fd,pid_t target,struct wsl028g3b_ref *ref)
{
    if(!ref)return -LINUX_EIO;
    if(wsl028g3b_reaped(ref))return 2;
    int state=wsl028g1_state(fd);
    if(state<0)return -darwin_to_linux_errno(errno);
    if(!state)return 0;
    struct stat alias;
    if(fstat(fd,&alias)<0)return -darwin_to_linux_errno(errno);
    if(!S_ISFIFO(alias.st_mode))return -LINUX_EIO;
    int rc=-LINUX_EOPNOTSUPP;
    pthread_mutex_lock(&wsl028d_lock);
    for(struct wsl028d_child *p=wsl028d_children;p;p=p->next){
        if(p->pid!=target||p->life.r<0||p->shared!=ref)continue;
        struct stat original;
        if(fstat(p->life.r,&original)<0){rc=-darwin_to_linux_errno(errno);break;}
        if(alias.st_dev!=original.st_dev||alias.st_ino!=original.st_ino){rc=-LINUX_EIO;break;}
        siginfo_t info;memset(&info,0,sizeof info);
        if(waitid(P_PID,(id_t)target,&info,WEXITED|WNOHANG|WNOWAIT)<0){
            rc=errno==ECHILD?2:-darwin_to_linux_errno(errno);
            if(rc==2)wsl028g3b_mark(ref);
        }else{
            rc=info.si_pid==target?1:info.si_pid==0?3:-LINUX_EIO;
            if(rc==1)wsl028g3b_exit(ref);
        }
        break;
    }
    pthread_mutex_unlock(&wsl028d_lock);
    /* The parent can publish while an observer checks its local ledger. */
    if(wsl028g3b_reaped(ref))return 2;
    if(rc==-LINUX_EOPNOTSUPP){
        /* Observation only: do not publish another process's reap marker.
         * The pinned identity survives fork and guest exec with the alias. */
        int observed=wsl028g3b3_observe(target,ref->unique);
        if(wsl028g3b_reaped(ref))return 2;
        if(observed<0)return -darwin_to_linux_errno(errno);
        return observed;
    }
    if(wsl028g3b_exited(ref))return 1;
    return rc;
}
/* Resolve a typed descriptor to a still-owned direct child. Never use
 * the numeric PID alone, and never wait on an inherited non-child alias. */
int wsl028g4_wait_target(int fd,pid_t target,struct wsl028g3b_ref *ref)
{
    if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    if(!ref||!ref->unique)return -LINUX_EIO;
    if(ref->owner!=getpid()||wsl028g3b_reaped(ref))return -LINUX_ECHILD;
    int rc=-LINUX_ECHILD;
    pthread_mutex_lock(&wsl028d_lock);
    for(struct wsl028d_child *p=wsl028d_children;p;p=p->next){
        if(p->pid!=target||p->shared!=ref||p->life.r<0)continue;
        struct stat a,b;
        if(fstat(fd,&a)<0||fstat(p->life.r,&b)<0){rc=-darwin_to_linux_errno(errno);break;}
        if(!S_ISFIFO(a.st_mode)||a.st_dev!=b.st_dev||a.st_ino!=b.st_ino){rc=-LINUX_EIO;break;}
        siginfo_t info={0};
        if(waitid(P_PID,(id_t)target,&info,WEXITED|WNOHANG|WNOWAIT)<0){rc=-darwin_to_linux_errno(errno);break;}
        struct wsl028g3b3_reply id;
        int observed=wsl028g3b3_snapshot(target,&id);
        if(observed){rc=observed==1?-LINUX_ECHILD:-darwin_to_linux_errno(errno);break;}
        if(id.ident.unique!=ref->unique||id.bsd.pbi_ppid!=(uint32_t)getpid())break;
        rc=target;break;
    }
    pthread_mutex_unlock(&wsl028d_lock);
    return rc;
}
/* 028g6b1: direct-child RPC. Only the original parent owns the outbound
 * endpoint. The guest never supplies protocol credentials or nonce. */
int wsl028g6b1_getfd(int fd,pid_t target,struct wsl028g3b_ref *ref,int wanted,struct g6_meta *meta){
 *meta=(struct g6_meta){0};
 if(!ref||!ref->unique)return -LINUX_EIO;
 if(wsl028g3b_reaped(ref))return -LINUX_ESRCH;
 if(ref->owner!=getpid())return -LINUX_EOPNOTSUPP;
 int state=wsl028g3_state(fd,target,ref);
 if(state<0)return state;
 if(state==1||state==2)return -LINUX_ESRCH;
 if(state!=0)return -LINUX_EAGAIN;
 int valid=wsl028g4_wait_target(fd,target,ref);
 if(valid<0)return valid==-LINUX_ECHILD?-LINUX_ESRCH:valid;
 int rc=-LINUX_EOPNOTSUPP;
 pthread_mutex_lock(&wsl028d_lock);
 for(struct wsl028d_child *p=wsl028d_children;p;p=p->next){
  if(p->pid!=target||p->shared!=ref||p->rpc[0]<0)continue;
  if(p->rpc_seq==UINT32_MAX){rc=-LINUX_EOVERFLOW;break;}
  struct g6_request q={.magic=G6_MAGIC,.seq=++p->rpc_seq,.fd=wanted};
  memcpy(q.nonce,p->rpc_nonce,sizeof q.nonce);
  extern void wsl028g6b1_request_cred(struct g6_request *);
  wsl028g6b1_request_cred(&q);
  unsigned char code=0;int received=-1;
  if(g6_request_fd(p->rpc[0],&q,&code,&received,meta)<0){
   int e=errno;shutdown(p->rpc[0],SHUT_RDWR);wsl028g1_close(&p->rpc[0]);
   rc=e==EMFILE?-LINUX_EMFILE:e==ETIMEDOUT?-LINUX_EAGAIN:-LINUX_EIO;
  }else if(code=='R'){
   struct stat st;
   if(!g6_meta_valid(meta)||fstat(received,&st)<0||
      (meta->tag==G6_REGULAR?!S_ISREG(st.st_mode):
       meta->tag==G6_INET?!g6_inet_socket(received,&st):
       g6_peer_tag(meta->tag)?!g6_unix_tag_matches(received,&st,meta->tag):(meta->tag>=G6_REGULAR||!S_ISFIFO(st.st_mode)))){
    close(received);*meta=(struct g6_meta){0};rc=-LINUX_EIO;
   }else rc=received;
  }else rc=code=='D'?-LINUX_EPERM:code=='B'?-LINUX_EBADF:code=='M'?-LINUX_EMFILE:-LINUX_EOPNOTSUPP;
  break;
 }
 pthread_mutex_unlock(&wsl028d_lock);return rc;
}
/* 028g5b: only a previously pinned guest process can be signaled.
 * XNU checks the audit token's PID and exec-generation in the kernel;
 * uniqueid is compared before every attempt. No numeric kill fallback. */
int wsl028g5_signal(int fd,pid_t target,struct wsl028g3b_ref *ref,int sig)
{
    if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    if(!ref||!ref->unique||target<=0)return -LINUX_EIO;
    if(wsl028g3b_reaped(ref))return -LINUX_ESRCH;
    struct stat st;
    if(fstat(fd,&st)<0)return -darwin_to_linux_errno(errno);
    if(!S_ISFIFO(st.st_mode))return -LINUX_EIO;
    if(sig<0||sig>64)return -LINUX_EINVAL;
    if(sig>31||sig==16||sig==30)return -LINUX_EOPNOTSUPP;
    int ds=sig?linux_to_darwin_signal(sig):0;
    if(sig&&(ds<=0||ds>=NSIG))return -LINUX_EOPNOTSUPP;
    typedef int (*signal_fn)(audit_token_t *,int);
    signal_fn send=(signal_fn)dlsym(RTLD_DEFAULT,"proc_signal_with_audittoken");
    extern int wsl023g2d_allowed(unsigned);
    /* The existing virtual capability mask does not include CAP_KILL.
     * Do not turn the host's shared UID into an implicit guest grant. */
    for(int attempt=0;attempt<4;attempt++){
        struct wsl028g3b3_reply id;
        int observed=wsl028g3b3_snapshot(target,&id);
        if(observed)return observed==1?-LINUX_ESRCH:-darwin_to_linux_errno(errno);
        if(id.ident.unique!=ref->unique||wsl028g3b_reaped(ref))return -LINUX_ESRCH;
        if(id.bsd.pbi_ruid!=(uint32_t)getuid()||id.bsd.pbi_uid!=(uint32_t)geteuid())return -LINUX_EPERM;
        pthread_rwlock_rdlock(&proc.cred.lock);
        uint32_t r=proc.cred.uid,e=proc.cred.euid;
        pthread_rwlock_unlock(&proc.cred.lock);
        uint64_t ids=__atomic_load_n(&ref->word->signal_ids,__ATOMIC_ACQUIRE);
        if(!wsl028g5_match(ids,r,e)&&!wsl023g2d_allowed(5)){
            /* Same-session SIGCONT without matching IDs is not modeled. */
            return sig==LINUX_SIGCONT?-LINUX_EOPNOTSUPP:-LINUX_EPERM;
        }
        /* Signal zero and a zombie require no actual delivery. The full
         * identity snapshot supplies the existence check at this instant. */
        if(!sig||id.bsd.pbi_status==SZOMB)return 0;
        if(!send)return -LINUX_EOPNOTSUPP;
        audit_token_t tok={0};tok.val[5]=(uint32_t)target;tok.val[7]=(uint32_t)id.ident.version;
        int rc=send(&tok,ds);
        if(!rc)return 0;
        if(rc!=ESRCH)return -darwin_to_linux_errno(rc);
        /* Re-snapshot only on a stale generation or exit race. */
    }
    return -LINUX_EAGAIN;
}
void wsl028g3b_confirm(pid_t pid)
{
    pthread_mutex_lock(&wsl028d_lock);
    for(struct wsl028d_child *p=wsl028d_children;p;p=p->next)
        if(p->pid==pid){if(p->shared)wsl028g3b_exit(p->shared);break;}
    pthread_mutex_unlock(&wsl028d_lock);
}
/* Called at the existing native fork rendezvous. No guest-visible FD,
 * no external files and no native credential changes. */
static int wsl028d_fork(void)
{
    struct wsl028d_child *p=calloc(1,sizeof *p);
    if(!p)return -LINUX_ENOMEM;
    p->life=(struct wsl028g1_life)WSL028G1_LIFE_INIT;
    p->rpc[0]=p->rpc[1]=-1;
    p->uid=mmap(NULL,sizeof *p->uid,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON,-1,0);
    if(p->uid==MAP_FAILED){int err=errno;free(p);return -darwin_to_linux_errno(err);}
    pthread_rwlock_rdlock(&proc.cred.lock);
    *p->uid=proc.cred.uid;
    uint64_t signal_ids=wsl028g5_pack(proc.cred.uid,proc.cred.suid);
    pthread_rwlock_unlock(&proc.cred.lock);
    /* The fork rendezvous parks other guest tasks. Keep the list lock
     * unowned across fork, so the child inherits no locked mutex. */
    /* Allocate only inside the existing fork rendezvous. No guest slot
     * is consumed; the high band already exists for exec leases. A lack
     * of native capacity must not change Linux fork/credential behavior.
     * Future pidfd_open will refuse a missing lifetime object. */
    const char *lease=getenv("DARWIN_WSL_EXEC_LEASE_023E5");
    int floor=proc.fileinfo.vkern_fdtable.start+proc.fileinfo.vkern_fdtable.size;
    if(!lease||strcmp(lease,"1")){
        dw_host_trace("WSL028G1_LIFE_SKIPPED disabled");
    }else if(!wsl028g1_room(floor,8)){
        dw_host_trace("WSL028G1_LIFE_SKIPPED private-band-margin");
    }else if(wsl028g1_make(&p->life,floor)<0){
        dw_host_trace("WSL028G1_LIFE_SKIPPED errno=%d",errno);
    }
    const char *opt=getenv("DARWIN_WSL_PIDFD_028G2");
    if(p->life.r>=0&&opt&&!strcmp(opt,"1"))p->shared=wsl028g3b_new();
    if(p->shared)__atomic_store_n(&p->shared->word->signal_ids,signal_ids,__ATOMIC_RELEASE);
    wsl028g6_make(p,floor);
    int ret=syswrap(fork());
    if(ret<0){wsl028d_free(p);return ret;}
    if(ret==0){
        /* The responder was joined before fork. Child owns only the new
         * inbound endpoint; inherited outbound ledger endpoints are closed. */
        wsl028g1_close(&wsl028g6_worker.sock);wsl028g1_close(&p->rpc[0]);
        wsl028g6_worker=(struct g6_worker){.sock=p->rpc[1],.wake={-1,-1},.pin=wsl028g6b1_pin};
        memcpy(wsl028g6_worker.nonce,p->rpc_nonce,sizeof p->rpc_nonce);p->rpc[1]=-1;
        wsl028g1_dispose(&wsl030d_self_life);
        wsl028g3b_drop(wsl030d_self_ref);wsl030d_self_ref=NULL;
        int inherited=wsl028g1_self_writer;
        wsl028g1_close(&wsl028g1_self_writer);
        wsl028g1_close(&p->life.r);
        wsl028g1_self_writer=p->life.w;p->life.w=-1;
        dw_host_trace("WSL028G1_LIFE_CHILD inherited=%d writer=%d",inherited,wsl028g1_self_writer);
        if(wsl028d_self)munmap(wsl028d_self,sizeof *wsl028d_self);
        while(wsl028d_children){
            struct wsl028d_child *old=wsl028d_children;
            wsl028d_children=old->next;wsl028d_free(old);
        }
        wsl028d_self=p->uid;
        wsl028g3b_drop(wsl028g5_self);wsl028g5_self=p->shared;free(p);
    }else{
        p->pid=ret;
        wsl028g1_close(&p->rpc[1]);
        wsl028g1_close(&p->life.w);
        dw_host_trace("WSL028G1_LIFE_PARENT target=%d reader=%d",ret,p->life.r);
        pthread_mutex_lock(&wsl028d_lock);
        wsl028d_prune(ret);
        p->next=wsl028d_children;wsl028d_children=p;
        pthread_mutex_unlock(&wsl028d_lock);
    }
    return ret;
}

static void
init_task(unsigned long clone_flags, gaddr_t child_tid, gaddr_t tls)
{
  /* DARWIN_WSL_FORK_MASK_015F3 */

  /*
   * A forked process inherits the parent's
   * signal mask, but not pending signals.
   */
  /* DARWIN_WSL_THREADS_017B:
   * Preserve the inherited signal mask.
   * Pending signals are initialized separately.
   */
  INIT_SIGBIT(&task.sigpending);

  if (clone_flags & LINUX_CLONE_THREAD) {
    pthread_threadid_np(NULL, &task.tid);
  } else {
    task.tid = getpid();
  }

  task.set_child_tid = task.clear_child_tid = 0;
  if (clone_flags & LINUX_CLONE_CHILD_SETTID) {
    task.set_child_tid = child_tid;
  }
  if (clone_flags & LINUX_CLONE_CHILD_CLEARTID) {
    task.clear_child_tid = child_tid;
  }

  if (task.set_child_tid != 0) {
    int tid = do_gettid();
    if (dw_copy_to_user(task.set_child_tid, &tid, sizeof tid)) {
      dw_host_trace("CLONE_CHILD_SETTID_UNAVAILABLE");
    }
  }

  if(dw_threadstage_enabled()) __atomic_store_n(&task.robust_list,0,__ATOMIC_RELEASE);

  if (clone_flags & LINUX_CLONE_SETTLS) {
    dw_cpu_write_field(DW_FIELD_FS_BASE, tls);
  }
}

int
__do_clone_process(unsigned long clone_flags, unsigned long newsp, gaddr_t parent_tid, gaddr_t child_tid, gaddr_t tls)
{
  // Because Apple Hypervisor Framwork won't let us use multiple VMs,
  // we destroy the current vm and restore it later
  if(wsl028g6_worker.running&&g6_stop(&wsl028g6_worker)<0)return -LINUX_EIO;
  int guarded=dw9_fork_begin();if(guarded<0){wsl028g6_resume();return guarded;}
  int bg=dw_bg_fork_prepare();if(bg<0){fprintf(stderr,"WSL_FORK_BROKER_FAILURE linux_rc=%d\n",bg);if(guarded)dw9_fork_parent();wsl028g6_resume();return bg;}
  struct vmm_snapshot snapshot;
  void *portable_snapshot=NULL;
  
  /* DARWIN_WSL_FORK_TRACE_015F4 */

  dw_host_trace("FORK_SNAPSHOT_BEGIN");

  dw_mm_check("fork-before-snapshot", 56);
  dw033r_fork_snapshot(&snapshot,&portable_snapshot);
  dw_mm_check("fork-after-snapshot", 56);


  dw_host_trace("FORK_SNAPSHOT_COMPLETE");

  dw_mm_check("fork-before-destroy", 56);
  dw033r_fork_destroy(portable_snapshot);
  dw_mm_check("fork-after-destroy", 56);


  int ret = wsl028d_fork();
  if(ret<0)fprintf(stderr,"WSL_FORK_NATIVE_FAILURE linux_rc=%d\n",ret);
  if(guarded&&ret==0)dw9_fork_child();
  dw_bg_fork_finish(ret);
  dw_mm_check("fork-native-return", 56);


  
  dw_host_trace(
      "FORK_NATIVE_RETURN result=%d", ret);

  dw033r_fork_reentry(&snapshot,portable_snapshot);
  if(guarded&&ret!=0)dw9_fork_parent();
  dw_mm_check("fork-after-reentry", 56);
  wsl028g6_resume();


  dw_host_trace(
      "FORK_VMM_REENTRY_COMPLETE result=%d",
      ret);


  if (ret < 0) {
    return ret;
  }

  if (ret == 0) {
    /* NB: we don't yet support multi-threaded execve so comment out the following: */
    /* proc.nr_tasks = 1; */
    /* INIT_LIST_HEAD(&proc.tasks); */
    /* list_add(&task.head, &proc.tasks); */
    init_task(clone_flags, child_tid, tls);
    mac_comm_set(task.comm,1);
  } else {
    if (clone_flags & LINUX_CLONE_PARENT_SETTID) {
      if (copy_to_user(parent_tid, &ret, sizeof ret)) {
        return -LINUX_EFAULT;
      }
    }
  }

  return ret;
}

struct clone_thread_arg {
  char inherited[16];

  /* DARWIN_WSL_LIFECYCLE_017D */

  int ready;
  int linux_tid;
  __typeof__(task.sigmask) inherited_sigmask;
  unsigned long clone_flags;
  unsigned long newsp;
  gaddr_t parent_tid;
  gaddr_t child_tid;
  gaddr_t tls;
  pthread_cond_t cond;
  pthread_mutex_t mutex;
  struct vcpu_snapshot vcpu_snapshot;
  void *portable_thread;
};

static void*
__start_thread(void *opaque)
{
  struct clone_thread_arg *arg = opaque;
  uint64_t rip;

  pthread_mutex_lock(&arg->mutex);

  printk("__start_thread\n");

  dw033v_thread_create(&arg->vcpu_snapshot,arg->portable_thread);
  dw_cpu_write_reg(DW_REG_RAX, 0);
  dw_cpu_write_reg(DW_REG_RSP, arg->newsp);
  dw_cpu_read_reg(DW_REG_RIP, &rip);
  dw_cpu_write_reg(DW_REG_RIP, rip + 2);

  memcpy(
      &task.sigmask,
      &arg->inherited_sigmask,
      sizeof task.sigmask);

  INIT_SIGBIT(&task.sigpending);
  memcpy(task.comm,arg->inherited,16);
  init_task(arg->clone_flags, arg->child_tid, arg->tls);
  pthread_rwlock_wrlock(&proc.lock);
  proc.nr_tasks++;
  list_add(&task.head, &proc.tasks);
  pthread_rwlock_unlock(&proc.lock);

  /*
   * Linux pid_t is 32 bits on x86-64.
   * Never copy the native Darwin thread ID
   * using its original storage size.
   */

  int32_t linux_tid = do_gettid();

  if (arg->clone_flags &
      LINUX_CLONE_PARENT_SETTID) {

    (void)dw_copy_to_user(
        arg->parent_tid,
        &linux_tid,
        sizeof linux_tid);
  }

  arg->linux_tid = linux_tid;
  arg->ready = 1;

  pthread_cond_signal(&arg->cond);

  pthread_mutex_unlock(&arg->mutex);

  dw033v_thread_loop();

  return NULL; // hv_vcpu_run failed for some reason
}

int
__do_clone_thread(unsigned long clone_flags, unsigned long newsp, gaddr_t parent_tid, gaddr_t child_tid, gaddr_t tls)
{

  pthread_t threadid;
  pthread_attr_t attr;

  int rc;
  int result;

  struct clone_thread_arg *arg =
      calloc(1, sizeof *arg);

  if (!arg)
    return -LINUX_ENOMEM;

  memcpy(arg->inherited,task.comm,16);
  arg->clone_flags = clone_flags;
  arg->newsp = newsp;
  arg->parent_tid = parent_tid;
  arg->child_tid = child_tid;
  arg->tls = tls;

  memcpy(
      &arg->inherited_sigmask,
      &task.sigmask,
      sizeof task.sigmask);

  rc = pthread_mutex_init(
      &arg->mutex, NULL);

  if (rc != 0) {

    result = -darwin_to_linux_errno(rc);
    goto free_arg;
  }

  rc = pthread_cond_init(
      &arg->cond, NULL);

  if (rc != 0) {

    result = -darwin_to_linux_errno(rc);
    goto destroy_mutex;
  }

  rc = pthread_attr_init(&attr);

  if (rc != 0) {

    result = -darwin_to_linux_errno(rc);
    goto destroy_cond;
  }

  /*
   * Native threads are detached.
   * Linux pthread_join is implemented
   * independently through guest futexes.
   */

  rc = pthread_attr_setdetachstate(
      &attr, PTHREAD_CREATE_DETACHED);

  if (rc != 0) {

    pthread_attr_destroy(&attr);

    result = -darwin_to_linux_errno(rc);
    goto destroy_cond;
  }

  arg->portable_thread=dw033v_thread_snapshot(&arg->vcpu_snapshot);

  pthread_mutex_lock(&arg->mutex);

  rc = pthread_create(
      &threadid,
      &attr,
      __start_thread,
      arg);

  pthread_attr_destroy(&attr);

  if (rc != 0) {

    pthread_mutex_unlock(&arg->mutex);

    result = -darwin_to_linux_errno(rc);

    goto destroy_cond;
  }

  /*
   * Condition variables can wake
   * without the expected notification.
   */

  while (!arg->ready)
    pthread_cond_wait(
        &arg->cond,
        &arg->mutex);

  /*
   * Read the ID published by the child.
   * Do not query a detached pthread
   * that may already have terminated.
   */

  result = arg->linux_tid;

  pthread_mutex_unlock(&arg->mutex);

destroy_cond:

  pthread_cond_destroy(&arg->cond);

destroy_mutex:

  pthread_mutex_destroy(&arg->mutex);

free_arg:

  dw033v_thread_snapshot_free(arg->portable_thread);
  free(arg);

  return result;


}

int
do_clone(unsigned long clone_flags, unsigned long newsp, gaddr_t parent_tid, gaddr_t child_tid, gaddr_t tls)
{
  /* Both private channels are prepared before native fork, after the
   * PIDFD worker has been joined. No new guest threading admission. */
  if(wsl028g6b1_enabled()&&((clone_flags&LINUX_CLONE_THREAD)||proc.nr_tasks!=1||
       (dw_bg_guest_enabled()&&!dw_bg_pidfd_029f1_enabled())))return -LINUX_EOPNOTSUPP;
  if (!dw_bg_guest_enabled() && dw_seq_guest_active()){fprintf(stderr,"WSL_FORK_REFUSED active_seqpacket\n");return -LINUX_EOPNOTSUPP;}
  if(!(clone_flags&LINUX_CLONE_THREAD) && !dw9_enabled()){
    extern int mac_wait_single_task(void);
    int wait_rc=mac_wait_single_task();
    if(wait_rc)return wait_rc;
  }
  if (dw_bg_guest_enabled() && ((clone_flags & LINUX_CLONE_THREAD) || proc.nr_tasks!=1)) return -LINUX_EOPNOTSUPP;
  int sigtype = clone_flags & 0xff;
  if(sigtype != LINUX_SIGCHLD && sigtype != 0)return -LINUX_EINVAL;

  clone_flags &= -0x100;
  unsigned long implemented = LINUX_CLONE_THREAD | LINUX_CLONE_DETACHED | LINUX_CLONE_SETTLS | LINUX_CLONE_CHILD_SETTID | LINUX_CLONE_CHILD_CLEARTID | LINUX_CLONE_PARENT_SETTID;
  unsigned long needed = 0;
  if (clone_flags & LINUX_CLONE_THREAD) {
    needed = LINUX_CLONE_VM | LINUX_CLONE_FS | LINUX_CLONE_FILES | LINUX_CLONE_SIGHAND | LINUX_CLONE_SYSVSEM;
    implemented |= needed;
    if(!dw_threadstage_enabled()) needed=0;
  }
  if ((clone_flags & ~implemented) || (clone_flags & needed) != needed) {
    warnk("unsupported clone_flags: %lx\n", clone_flags);
    return -LINUX_EINVAL;
  }


  if(dw_threadstage_enabled()){
    if((clone_flags&LINUX_CLONE_PARENT_SETTID)&&dw_check_user_write(parent_tid,4))return -LINUX_EFAULT;
    if((clone_flags&LINUX_CLONE_THREAD)&&(clone_flags&LINUX_CLONE_CHILD_SETTID)&&dw_check_user_write(child_tid,4))return -LINUX_EFAULT;
  }
  if (clone_flags & LINUX_CLONE_THREAD) {
    int admission=dw9_start_enter();if(admission<0)return admission;
    int rc=__do_clone_thread(clone_flags,newsp,parent_tid,child_tid,tls);
    dw9_start_leave(admission);return rc;
  } else {
    return __do_clone_process(clone_flags, newsp, parent_tid, child_tid, tls);
  }
}

DEFINE_SYSCALL(clone, unsigned long, clone_flags, unsigned long, newsp, gaddr_t, parent_tid, gaddr_t, child_tid, gaddr_t, tls)
{
  return do_clone(clone_flags, newsp, parent_tid, child_tid, tls);
}

/* Linux clone_args v0/v1/v2. Unsupported forms return ENOSYS to permit libc fallback. */
DEFINE_SYSCALL(clone3,gaddr_t,ptr,size_t,size)
{
  if(!dw_threadstage_enabled())return -LINUX_ENOSYS;
  if(size<64)return -LINUX_EINVAL;
  if(size>4096)return -LINUX_E2BIG;
  if(ptr>UINT64_MAX-size)return -LINUX_EFAULT;
  uint64_t a[11]={0};size_t n=size<sizeof a?size:sizeof a;
  if(dw_copy_from_user(a,ptr,n))return -LINUX_EFAULT;
  if(size>sizeof a){unsigned char tail[64];for(size_t i=sizeof a;i<size;){size_t k=size-i<sizeof tail?size-i:sizeof tail;if(dw_copy_from_user(tail,ptr+i,k))return -LINUX_EFAULT;for(size_t j=0;j<k;j++)if(tail[j])return -LINUX_E2BIG;i+=k;}}
  const uint64_t allowed=LINUX_CLONE_VM|LINUX_CLONE_FS|LINUX_CLONE_FILES|LINUX_CLONE_SIGHAND|LINUX_CLONE_THREAD|LINUX_CLONE_SYSVSEM|LINUX_CLONE_SETTLS|LINUX_CLONE_PARENT_SETTID|LINUX_CLONE_CHILD_SETTID|LINUX_CLONE_CHILD_CLEARTID;
  if((a[0]&~allowed)||a[1]||a[8]||a[9]||a[10])return -LINUX_ENOSYS;
  if(a[4]!=0&&a[4]!=LINUX_SIGCHLD)return -LINUX_EINVAL;
  uint64_t top=0;
  if(a[0]&LINUX_CLONE_THREAD){if(a[4]||!a[5]||!a[6]||__builtin_add_overflow(a[5],a[6],&top))return -LINUX_EINVAL;}
  else if(a[5]||a[6]||(a[0]&(LINUX_CLONE_VM|LINUX_CLONE_FS|LINUX_CLONE_FILES|LINUX_CLONE_SIGHAND|LINUX_CLONE_SYSVSEM)))return -LINUX_ENOSYS;
  /* do_clone checks process admission for both entry points. */
  return do_clone(a[0]|a[4],top,a[3],a[2],a[7]);
}

DEFINE_SYSCALL(fork)
{
  return do_clone(LINUX_SIGCHLD, 0, 0, 0, 0);
}

DEFINE_SYSCALL(vfork)
{
  return do_clone(LINUX_SIGCHLD, 0, 0, 0, 0);
}
