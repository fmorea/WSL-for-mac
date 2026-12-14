#ifndef WSL028G3B_SHARED_H
#define WSL028G3B_SHARED_H
#include <sys/mman.h>
#include <stdint.h>
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdio.h>
/* Local handle/refcount copied by native fork; only the marker is shared.
 * All local operations require the caller's existing serialization.
 * A retained handle keeps its mapping alive independent of other processes. */
struct wsl028g3b_word { uint32_t reaped; uint32_t exited; uint64_t signal_ids; };
/* Real and saved UID must be observed together. The target alone writes
 * its own credential snapshot, at the guest credential commit point. */
static inline uint64_t wsl028g5_pack(uint32_t r,uint32_t saved){return ((uint64_t)saved<<32)|r;}
static inline int wsl028g5_match(uint64_t ids,uint32_t r,uint32_t e){
    uint32_t tr=(uint32_t)ids,ts=(uint32_t)(ids>>32);
    return r==tr||r==ts||e==tr||e==ts;
}
struct wsl028g3b_ref {
    struct wsl028g3b_word *word;
    unsigned refs;
    pid_t owner;
    uint64_t unique; /* immutable once a guest alias is exposed */
    uint32_t *broker_state; /* owner-published, shared with broker and inherited aliases */
    int broker_rd; /* high-band read-only descriptor, never guest registered */
};
static inline struct wsl028g3b_ref *wsl028g3b_new(void) {
    struct wsl028g3b_ref *r=calloc(1,sizeof *r);
    if(!r)return NULL;
    r->word=mmap(NULL,sizeof *r->word,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON,-1,0);
    if(r->word==MAP_FAILED){int e=errno;free(r);errno=e;return NULL;}
    r->refs=1;r->owner=getpid();r->broker_rd=-1;return r;
}
static inline int wsl028g3b_retain(struct wsl028g3b_ref *r) {
    if(!r){errno=EINVAL;return -1;}
    unsigned n=__atomic_load_n(&r->refs,__ATOMIC_RELAXED);
    do { if(!n){errno=EINVAL;return -1;} if(n==~0u){errno=EOVERFLOW;return -1;} }
    while(!__atomic_compare_exchange_n(&r->refs,&n,n+1,0,__ATOMIC_RELAXED,__ATOMIC_RELAXED));
    return 0;
}
static inline void wsl028g3b_drop(struct wsl028g3b_ref *r) {
    if(r&&__atomic_fetch_sub(&r->refs,1,__ATOMIC_ACQ_REL)==1){if(r->broker_state)munmap(r->broker_state,sizeof(uint32_t));if(r->broker_rd>=0)close(r->broker_rd);munmap(r->word,sizeof *r->word);free(r);}
}
static inline unsigned wsl028g3b_exited(const struct wsl028g3b_ref *r) {
    return __atomic_load_n(&r->word->exited,__ATOMIC_ACQUIRE);
}
/* The existing ledger remains authoritative. Create the extra mapping only
 * on first PIDFD open by its owner, before exposing a broker OFD. The
 * broker receives only a read-only FD; the writer is a private mmap. */
static inline int wsl029f671_export(struct wsl028g3b_ref *r,char *path,int floor){
    if(!r||r->owner!=getpid()||floor<3){errno=EINVAL;return -1;}
    if(r->broker_state)return r->broker_rd;
    const char *stage="mkstemp";
    int wr=mkstemp(path),rd=-1,high=-1,linked=1;
    void *m=MAP_FAILED;struct stat a,b;
    if(wr<0){int e=errno;fprintf(stderr,"WSL029F671A_EXPORT_FAIL stage=%s errno=%d\n",stage,e);errno=e;return -1;}
    stage="ftruncate";if(ftruncate(wr,sizeof(uint32_t))<0)goto bad;
    stage="open-readonly";rd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if(rd<0)goto bad;stage="stat";if(fstat(wr,&a)<0||fstat(rd,&b)<0)goto bad;
    stage="identity";if(!S_ISREG(a.st_mode)||a.st_dev!=b.st_dev||a.st_ino!=b.st_ino||a.st_nlink!=1){errno=EIO;goto bad;}
    stage="unlink";if(unlink(path)<0)goto bad;linked=0;
    stage="dup-private";high=fcntl(rd,F_DUPFD_CLOEXEC,floor);if(high<0)goto bad;
    stage="mmap";m=mmap(NULL,sizeof(uint32_t),PROT_READ|PROT_WRITE,MAP_SHARED,wr,0);if(m==MAP_FAILED)goto bad;
    uint32_t v=__atomic_load_n(&r->word->reaped,__ATOMIC_ACQUIRE)?2u:(wsl028g3b_exited(r)?1u:0u);
    __atomic_store_n((uint32_t*)m,v,__ATOMIC_RELEASE);
    close(rd);close(wr);r->broker_rd=high;r->broker_state=m;return high;
 bad:{int e=errno;fprintf(stderr,"WSL029F671A_EXPORT_FAIL stage=%s errno=%d\n",stage,e);if(linked)unlink(path);if(high>=0)close(high);if(rd>=0)close(rd);close(wr);if(m!=MAP_FAILED)munmap(m,sizeof(uint32_t));errno=e;return -1;}
}
static inline void wsl029f671_publish(struct wsl028g3b_ref *r,uint32_t state){
    if(!r->broker_state)return;
    uint32_t old=__atomic_load_n(r->broker_state,__ATOMIC_ACQUIRE);
    while(old<state&&!__atomic_compare_exchange_n(r->broker_state,&old,state,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED)){}
}
static inline int wsl028g3b_exit(struct wsl028g3b_ref *r) {
    if(r->owner!=getpid()){errno=EPERM;return -1;}
    __atomic_store_n(&r->word->exited,1,__ATOMIC_RELEASE);wsl029f671_publish(r,1);return 0;
}
static inline unsigned wsl028g3b_reaped(const struct wsl028g3b_ref *r) {
    return __atomic_load_n(&r->word->reaped,__ATOMIC_ACQUIRE);
}
/* Caller must have consumed the original child's terminal wait event.
 * Owner PID guard is additional defense, NOT a process identity proof. */
static inline int wsl028g3b_mark(struct wsl028g3b_ref *r) {
    if(r->owner!=getpid()){errno=EPERM;return -1;}
    if(wsl028g3b_exit(r)<0)return -1;
    __atomic_store_n(&r->word->reaped,1,__ATOMIC_RELEASE);wsl029f671_publish(r,2);return 0;
}
#endif
