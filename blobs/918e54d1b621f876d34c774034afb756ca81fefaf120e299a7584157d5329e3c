/* Experimental cooperative fork rendezvous. No foreign-thread vCPU access. */
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include <unistd.h>
#include "noah.h"
#include "dw_blockwait.h"
#include "guest-task-033d.h"
#include "dw_threadstage.h"
#include "dw_parallel.h"
#include "linux/errno.h"

struct dw9_gate {
    pthread_mutex_t lock;
    pthread_cond_t cv;
    unsigned starts, exits, parked;
};
static struct dw9_gate gate={PTHREAD_MUTEX_INITIALIZER,PTHREAD_COND_INITIALIZER,0,0,0};
/* phase: 0 running, 1 rendezvous, 2 restoring. Only owner modifies phase. */
static atomic_int phase=0;
static _Thread_local bool owner;
static khash_t(pfutex) *child_queue;

bool dw9_enabled(void)
{
    extern bool dw035e3i_enabled(void);
    return dw035e3i_enabled();
}
bool dw9_requested(void){return atomic_load_explicit(&phase,memory_order_acquire)==1&&!owner;}

/* Thread creation and complete exit (including clear_child_tid) are part of
 * the rendezvous accounting, not just the published task count. */
int dw9_start_enter(void)
{
    if(!dw9_enabled())return 0;
    pthread_mutex_lock(&gate.lock);
    int rc=0;
    /* Intel HVF has no public max-vCPU query in the x86 SDK.
     * This is a software admission limit, not a hardware guarantee. */
    const unsigned limit=4;
    if(atomic_load(&phase)!=0 || (unsigned)atomic_load(&proc.nr_tasks)+gate.starts>=limit)rc=-LINUX_EAGAIN;
    else{gate.starts++;rc=1;}
    pthread_mutex_unlock(&gate.lock);return rc;
}
void dw9_start_leave(int admitted)
{
    if(admitted!=1)return;
    pthread_mutex_lock(&gate.lock);gate.starts--;pthread_cond_broadcast(&gate.cv);pthread_mutex_unlock(&gate.lock);
}
bool dw9_exit_enter(void)
{
    if(!dw9_enabled())return false;
    pthread_mutex_lock(&gate.lock);gate.exits++;pthread_mutex_unlock(&gate.lock);return true;
}
void dw9_exit_leave(bool admitted)
{
    if(!admitted)return;
    pthread_mutex_lock(&gate.lock);gate.exits--;pthread_cond_broadcast(&gate.cv);pthread_mutex_unlock(&gate.lock);
}
void dw9_checkpoint(void)
{
#if defined(DW_UNICORN_ONLY)
    if(!dw9_requested())return;
    extern bool dw035e3i_parkable(void);
    if(!dw035e3i_parkable())return;
    pthread_mutex_lock(&gate.lock);
    if(atomic_load(&phase)==1&&!owner){
        /* CPU remains allocated and stopped; parent-only rehearsal. */
        gate.parked++;pthread_cond_broadcast(&gate.cv);
        while(atomic_load(&phase)==1)pthread_cond_wait(&gate.cv,&gate.lock);
        gate.parked--;pthread_cond_broadcast(&gate.cv);
    }
    pthread_mutex_unlock(&gate.lock);
#else
    if(!dw9_requested())return;
    pthread_mutex_lock(&gate.lock);
    if(atomic_load(&phase)==1&&!owner){
        struct vcpu_snapshot saved;
        vmm_snapshot_vcpu(&saved);
        vmm_destroy_vcpu();
        gate.parked++;pthread_cond_broadcast(&gate.cv);
        while(atomic_load(&phase)==1)pthread_cond_wait(&gate.cv,&gate.lock);
        /* The owner restored EPT and the first vCPU before announcing phase 2. */
        vmm_create_vcpu(&saved);
        gate.parked--;pthread_cond_broadcast(&gate.cv);
    }
    pthread_mutex_unlock(&gate.lock);
#endif
}
static void resume_locked(void)
{
    atomic_store_explicit(&phase,2,memory_order_release);
    pthread_cond_broadcast(&gate.cv);
    while(gate.parked)pthread_cond_wait(&gate.cv,&gate.lock);
    atomic_store_explicit(&phase,0,memory_order_release);
    owner=false;pthread_cond_broadcast(&gate.cv);pthread_mutex_unlock(&gate.lock);
}
int dw9_fork_begin(void)
{
    if(!dw9_enabled())return 0;
    pthread_mutex_lock(&gate.lock);
    if(atomic_load(&phase)!=0){pthread_mutex_unlock(&gate.lock);return -LINUX_EAGAIN;}
    child_queue=kh_init(pfutex);
    if(!child_queue){pthread_mutex_unlock(&gate.lock);return -LINUX_ENOMEM;}
    struct timespec deadline;
    if(clock_gettime(CLOCK_MONOTONIC,&deadline)!=0){kh_destroy(pfutex,child_queue);child_queue=NULL;pthread_mutex_unlock(&gate.lock);return -LINUX_EIO;}
    deadline.tv_sec+=2;
    owner=true;atomic_store_explicit(&phase,1,memory_order_release);
    while(gate.starts||gate.exits||gate.parked+1!=(unsigned)atomic_load(&proc.nr_tasks)){
        struct timespec now,remaining;
        if(clock_gettime(CLOCK_MONOTONIC,&now)!=0)break;
        remaining.tv_sec=deadline.tv_sec-now.tv_sec;remaining.tv_nsec=deadline.tv_nsec-now.tv_nsec;
        if(remaining.tv_nsec<0){remaining.tv_sec--;remaining.tv_nsec+=1000000000L;}
        if(remaining.tv_sec<0 || (!remaining.tv_sec&&!remaining.tv_nsec))break;
        int rc=pthread_cond_timedwait_relative_np(&gate.cv,&gate.lock,&remaining);
        if(rc!=0&&rc!=ETIMEDOUT&&rc!=EINTR)break;
    }
    if(gate.starts||gate.exits||gate.parked+1!=(unsigned)atomic_load(&proc.nr_tasks)){
        kh_destroy(pfutex,child_queue);child_queue=NULL;resume_locked();return -LINUX_EAGAIN;
    }
    /* The lock stays owned until the parent's VM has been recreated. */
    return 1;
}
void dw9_fork_parent(void)
{
    kh_destroy(pfutex,child_queue);child_queue=NULL;resume_locked();
}
void dw9_fork_child(void)
{
    if(dw9_enabled())abort(); /* rehearsal must never cross native fork */
    /* No other host threads survived fork. Do not unlock/destroy a condition
     * variable copied from a process with sleeping waiters. Replace the gate.
     * All proc locks were unowned at the rendezvous; the gate was the only
     * coordination lock held across fork. */
    struct dw9_gate fresh={PTHREAD_MUTEX_INITIALIZER,PTHREAD_COND_INITIALIZER,0,0,0};
    memcpy(&gate,&fresh,sizeof gate);atomic_store(&phase,0);owner=false;
    INIT_LIST_HEAD(&proc.tasks);INIT_LIST_HEAD(&task.head);list_add(&task.head,&proc.tasks);
    atomic_store(&proc.nr_tasks,1);
    if(dw10_enabled())dw10_child_close_pins();
    task.tid=(uint64_t)getpid();
    /* Private wait queues belong to the parent address space. The new map was
     * allocated before fork, so there is no allocation failure in this step. */
    khash_t(pfutex) *old=proc.pfutex;proc.pfutex=child_queue;child_queue=NULL;
    for(khiter_t i=kh_begin(old);i!=kh_end(old);i++)if(kh_exist(old,i)){
        struct list_head *head=kh_value(old,i),*p,*n;
        list_for_each_safe(p,n,head){list_del_init(p);free(container_of(p,struct pfutex_entry,head));}
        free(head);
    }
    kh_destroy(pfutex,old);
}
