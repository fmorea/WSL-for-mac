#ifndef WSL028G3B3_IDENTITY_H
#define WSL028G3B3_IDENTITY_H
#include <stdint.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/proc_info.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <libproc.h>
/* Private XNU flavor 18, arg=1 includes zombies. Reject layout mismatch.
 * pidversion is an exec generation, not a Linux pidfd identity. */
struct wsl028g3b3_ident {
    uint8_t uuid[16]; uint64_t unique, parent_unique;
    int32_t version; uint32_t reserved2; uint64_t reserved3,reserved4;
};
struct wsl028g3b3_reply {struct proc_bsdinfo bsd;struct wsl028g3b3_ident ident;};
_Static_assert(sizeof(struct wsl028g3b3_ident)==56,"XNU identity ABI");
_Static_assert(sizeof(struct proc_bsdinfo)==136,"XNU BSD ABI");
_Static_assert(sizeof(struct wsl028g3b3_reply)==192,"XNU combined ABI");
static inline int wsl028g3b3_snapshot(pid_t pid,struct wsl028g3b3_reply *r)
{
    *r=(struct wsl028g3b3_reply){0};
    errno=0;
    int n=proc_pidinfo(pid,18,1,r,(int)sizeof *r);
    if(n==(int)sizeof *r && r->bsd.pbi_pid==(uint32_t)pid && r->ident.unique)return 0;
    if(n==0&&errno==ESRCH)return 1;
    if(!errno||n>0)errno=EIO;
    return -1;
}
/* Caller has an existing lifetime pipe with EOF and a pinned identity.
 * 1 zombie, 2 original gone, 3 transient. No host signal is sent.
 * Only a full reply with a different uniqueid proves replacement;
 * ESRCH alone is not enough (a second, independent lookup is required). */
static inline int wsl028g3b3_observe(pid_t pid,uint64_t unique)
{
    if(!unique||pid<=0){errno=EINVAL;return -1;}
    struct wsl028g3b3_reply r;
    int rc=wsl028g3b3_snapshot(pid,&r);
    if(rc<0)return -1;
    if(rc==0){if(r.ident.unique!=unique)return 2;return r.bsd.pbi_status==SZOMB?1:3;}
    struct kinfo_proc k={0};size_t len=sizeof k;
    int mib[4]={CTL_KERN,KERN_PROC,KERN_PROC_PID,pid};
    if(sysctl(mib,4,&k,&len,NULL,0)<0)return -1;
    if(len!=0)return 3;
    rc=wsl028g3b3_snapshot(pid,&r);
    if(rc<0)return -1;
    if(rc==1)return 2;
    if(r.ident.unique!=unique)return 2;
    return r.bsd.pbi_status==SZOMB?1:3;
}
#endif
