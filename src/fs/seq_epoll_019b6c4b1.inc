/* Experimental dedicated or mixed epoll instances: single task, CLOEXEC.
 * Native interests use the existing shim; virtual interests never enter it.
 * Mixed instances reserve a bounded batch and rotate across both domains.
 */
#define DW_SEQ_EP_MAX 16
#define DW_SEQ_EP_WATCH 12
#define DW_SEQ_EP_NATIVE 32
#define DW_SEQ_EP_ONESHOT UINT32_C(0x40000000)
#define DW_SEQ_EP_ET UINT32_C(0x80000000)
#define DW_SEQ_EP_MASK UINT32_C(0x215f) /* IN PRI OUT ERR HUP RDNORM WRNORM RDHUP */
struct dw_seq_ep_watch { bool used, armed, pending; int fd; struct dw_seq_guest_slot *slot; uint32_t last_ready; uint64_t read_epoch,write_epoch; struct dw_epoll_event ev; };
/* pending is a coalesced wakeup, not an irrevocable event.  Recheck on delivery. */
struct wsl028g3c_watch { uint64_t token; int fd; bool armed; uint32_t last; struct dw_epoll_event ev; };
struct dw_seq_ep_instance {
    bool pidfd_mode,broker_mixed_029f2; struct wsl028g3c_watch pidwatch[DW_SEQ_EP_WATCH];
    bool used,mixed,prefer_native; int fd; unsigned cursor;uint64_t broker_id;
    struct dw_seq_ep_watch watch[DW_SEQ_EP_WATCH];
    int native[DW_SEQ_EP_NATIVE]; /* fd+1, 0 means vacant */
};
static struct dw_seq_ep_instance dw_seq_eps[DW_SEQ_EP_MAX];
#define DW_SEQ_EP_ALIAS_MAX 64
struct dw_seq_ep_alias {bool used;int fd;struct dw_seq_ep_instance *ep;};
static struct dw_seq_ep_alias dw_seq_ep_aliases[DW_SEQ_EP_ALIAS_MAX];
static struct dw_seq_ep_instance *dw_seq_ep_lookup(int fd) {
    for (unsigned i=0;i<DW_SEQ_EP_MAX;i++)
        if (dw_seq_eps[i].used && dw_seq_eps[i].fd==fd) return &dw_seq_eps[i];
    for(unsigned i=0;i<DW_SEQ_EP_ALIAS_MAX;i++)if(dw_seq_ep_aliases[i].used&&dw_seq_ep_aliases[i].fd==fd)return dw_seq_ep_aliases[i].ep;
    return NULL;
}
bool dw_seq_ep_is(int fd) { return dw_seq_ep_lookup(fd)!=NULL; }
static bool dw_seq_ep_active(void) {
    for (unsigned i=0;i<DW_SEQ_EP_MAX;i++) if (dw_seq_eps[i].used) return true;
    return false;
}
static bool dw_bg_shared_ep_enabled(void){const char *v=getenv("DARWIN_WSL_BROKER_SHARED_EPOLL_EXPERIMENTAL");return dw_bg_readiness()&&dw_bg_dynamic&&v&&!strcmp(v,"1");}
static bool dw_seq_ep_alias_enabled(void){const char *v=getenv("DARWIN_WSL_BROKER_EP_ALIAS_EXPERIMENTAL");return dw_bg_shared_ep_enabled()&&v&&!strcmp(v,"1");}
static bool dw_seq_ep_aliasable(int fd){struct dw_seq_ep_instance *ep=dw_seq_ep_lookup(fd);return ep&&ep->broker_id&&dw_seq_ep_alias_enabled();}
static struct dw_seq_ep_alias *dw_seq_ep_alias_free(void){for(unsigned i=0;i<DW_SEQ_EP_ALIAS_MAX;i++)if(!dw_seq_ep_aliases[i].used)return &dw_seq_ep_aliases[i];return NULL;}
static int dw_seq_ep_fdflags(int fd,bool set,bool cloexec){
    int rc=-LINUX_EBADF;pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    if(dw_seq_ep_aliasable(fd)&&dw_seq_exact_registered_locked(fd)){
        if(set){dw_seq_guest_set_cloexec_locked(fd,cloexec);rc=0;}else rc=dw_seq_guest_get_cloexec_locked(fd)?FD_CLOEXEC:0;
    }pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}
static int dw_seq_ep_dup(int fd,unsigned long minimum,bool cloexec){
    if(minimum>INT_MAX||!in_userfd((int)minimum))return -LINUX_EINVAL;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);int rc=-LINUX_EBADF;
    if(!wsl026c_fd_allowed(minimum)){rc=-LINUX_EINVAL;goto done;}
    struct dw_seq_ep_instance *ep=dw_seq_ep_lookup(fd);struct dw_seq_ep_alias *a=dw_seq_ep_alias_free();
    if(!ep||!ep->broker_id||!dw_seq_exact_registered_locked(fd))goto done;
    if(!a){rc=-LINUX_EMFILE;goto done;}
    int n=syswrap(fcntl(fd,F_DUPFD_CLOEXEC,(int)minimum));if(n<0){rc=n;goto done;}
    if(!in_userfd(n)){close(n);rc=-LINUX_EMFILE;goto done;}
    rc=register_fd(n,cloexec);if(rc<0){close(n);goto done;}
    *a=(struct dw_seq_ep_alias){true,n,ep};rc=n;
 done:pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}
static int dw_seq_ep_replace(int fd,int target,bool cloexec){
    if(!in_userfd(fd)||!in_userfd(target))return -LINUX_EBADF;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);int rc=-LINUX_EBADF;
    if(!wsl026c_fd_allowed((unsigned long)target))goto done;
    struct dw_seq_ep_instance *ep=dw_seq_ep_lookup(fd);if(!ep||!ep->broker_id||!dw_seq_exact_registered_locked(fd))goto done;
    if(dw_seq_ep_lookup(target)==ep&&dw_seq_exact_registered_locked(target)){dw_seq_guest_set_cloexec_locked(target,cloexec);rc=target;goto done;}
    if(dw_seq_exact_registered_locked(target)){rc=-LINUX_EOPNOTSUPP;goto done;}
    errno=0;if(fcntl(target,F_GETFD)>=0||errno!=EBADF){rc=-LINUX_EOPNOTSUPP;goto done;}
    struct dw_seq_ep_alias *a=dw_seq_ep_alias_free();if(!a){rc=-LINUX_EMFILE;goto done;}
    rc=syswrap(dup2(fd,target));if(rc<0)goto done;
    if(fcntl(target,F_SETFD,FD_CLOEXEC)<0){int err=errno;close(target);rc=-darwin_to_linux_errno(err);goto done;}
    rc=register_fd(target,cloexec);if(rc<0){close(target);goto done;}
    *a=(struct dw_seq_ep_alias){true,target,ep};rc=target;
 done:pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}
static bool dw_seq_ep_unshareable(void){for(unsigned j=0;j<DW_SEQ_EP_MAX;j++)if(dw_seq_eps[j].used&&!dw_seq_eps[j].broker_id)return true;return false;}
static bool dw_seq_ep_mixed_requested(void) {
    const char *m=getenv("DARWIN_WSL_SEQEPOLL_MIXED_EXPERIMENTAL");
    const char *s=getenv("DARWIN_WSL_SEQPACKET_EXPERIMENTAL");
    return dw_bg_readiness() || (!dw_bg_mode && m && !strcmp(m,"1") && s && !strcmp(s,"1") && proc.nr_tasks==1);
}
static bool dw_seq_ep_native_watched(int fd) {
    if (fd<0 || fd==INT_MAX) return false;
    for (unsigned i=0;i<DW_SEQ_EP_MAX;i++) if (dw_seq_eps[i].used && dw_seq_eps[i].mixed)
        for (unsigned j=0;j<DW_SEQ_EP_NATIVE;j++) if (dw_seq_eps[i].native[j]==fd+1) return true;
    return false;
}
static bool wsl028g3c_enabled(void);
static bool wsl029f2_enabled(void);
static bool dw_seq_ep_requested(void) {
    if(wsl028g3c_enabled())return true;
    if (dw_seq_ep_mixed_requested()) return true;
    const char *s=getenv("DARWIN_WSL_SEQEPOLL_EXPERIMENTAL");
    return !dw_bg_mode && s && !strcmp(s,"1") && dw_seq_guest_active() && proc.nr_tasks==1;
}
static int dw_seq_ep_track(int fd) {
    for (unsigned i=0;i<DW_SEQ_EP_MAX;i++) if (!dw_seq_eps[i].used) {
        memset(&dw_seq_eps[i],0,sizeof dw_seq_eps[i]);
        if(dw_bg_shared_ep_enabled()){
            struct dw_broker_reply r;int rc=dw_bg_rpc(DW_B_EP_CREATE,0,0,0,0,NULL,NULL,0,&r);if(rc<0)return rc;dw_seq_eps[i].broker_id=r.first;
        }
        dw_seq_eps[i].used=true;dw_seq_eps[i].fd=fd;
        dw_seq_eps[i].broker_mixed_029f2=wsl029f2_enabled()&&!dw_seq_eps[i].broker_id;
        dw_seq_eps[i].pidfd_mode=wsl028g3c_enabled()&&!dw_seq_eps[i].broker_id&&
            (dw_seq_eps[i].broker_mixed_029f2||!dw_seq_ep_mixed_requested());
        dw_seq_eps[i].mixed=!dw_seq_eps[i].broker_id&&(dw_seq_ep_mixed_requested()||dw_seq_eps[i].pidfd_mode);return 0;
    }
    return -LINUX_EMFILE;
}
static void dw_seq_ep_forget_locked(int fd) {
    struct dw_seq_ep_instance *ep=dw_seq_ep_lookup(fd);
    if(ep&&ep->broker_id){
        if(ep->fd!=fd){for(unsigned i=0;i<DW_SEQ_EP_ALIAS_MAX;i++)if(dw_seq_ep_aliases[i].used&&dw_seq_ep_aliases[i].fd==fd){memset(&dw_seq_ep_aliases[i],0,sizeof dw_seq_ep_aliases[i]);return;}}
        for(unsigned i=0;i<DW_SEQ_EP_ALIAS_MAX;i++)if(dw_seq_ep_aliases[i].used&&dw_seq_ep_aliases[i].ep==ep){ep->fd=dw_seq_ep_aliases[i].fd;memset(&dw_seq_ep_aliases[i],0,sizeof dw_seq_ep_aliases[i]);return;}
        (void)dw_bg_close(ep->broker_id);memset(ep,0,sizeof *ep);
    }else if(ep)memset(ep,0,sizeof *ep);
    if (fd>=0 && fd<INT_MAX) {
        for (unsigned i=0;i<DW_SEQ_EP_MAX;i++) if (dw_seq_eps[i].used && dw_seq_eps[i].mixed)
            for (unsigned j=0;j<DW_SEQ_EP_NATIVE;j++) if (dw_seq_eps[i].native[j]==fd+1) {
                /* Existing host-close wrapper is the final cleanup path. */
                (void)dw_native_epoll_ctl(dw_seq_eps[i].fd,2,fd,NULL);
                dw_seq_eps[i].native[j]=0;
            }
    }
    /* Virtual watches are tied to the open file description, not this close. */
}
static void dw_seq_ep_forget_slot_locked(struct dw_seq_guest_slot *slot) {
    for (unsigned i=0;i<DW_SEQ_EP_MAX;i++) if (dw_seq_eps[i].used)
        for (unsigned j=0;j<DW_SEQ_EP_WATCH;j++) {
            struct dw_seq_ep_watch *w=&dw_seq_eps[i].watch[j];
            if (w->used && w->slot==slot) memset(w,0,sizeof *w);
        }
}
/* Called while fdtable_lock is held, only after mutations to the transport.
 * IN activity can wake ET even when another unread record was already present.
 * OUT activity represents return of a protocol credit (not Darwin POLLOUT).
 */
static void dw_seq_ep_refresh_locked(int fd,uint32_t activity) {
    struct dw_seq_guest_slot *slot=dw_seq_lookup_locked(fd);
    if (!slot || dw_seq_slot_is_broker(slot)) return;
    for (unsigned i=0;i<DW_SEQ_EP_MAX;i++) if (dw_seq_eps[i].used)
        for (unsigned j=0;j<DW_SEQ_EP_WATCH;j++) {
            struct dw_seq_ep_watch *w=&dw_seq_eps[i].watch[j];
            if (!w->used || !w->armed || w->slot!=slot || !(w->ev.events&DW_SEQ_EP_ET)) continue;
            short ready=0;
            int ret=dw_seq_guest_poll_locked(fd,(unsigned short)(w->ev.events&DW_SEQ_EP_MASK),&ready);
            if (ret<0) {w->pending=true;continue;}
            uint32_t current=(unsigned short)ready;
            if (current & (~w->last_ready | activity)) w->pending=true;
            w->last_ready=current;
        }
}
static int dw_seq_ep_native_ctl(struct dw_seq_ep_instance *ep,int op,int fd,gaddr_t ptr) {
    if (!ep->mixed || dw_seq_ep_is(fd)) return -LINUX_EOPNOTSUPP;
    if (fd<0 || fd==INT_MAX) return -LINUX_EBADF;
    if (op<1 || op>3) return -LINUX_EINVAL;
    int found=-1,empty=-1;
    for (unsigned i=0;i<DW_SEQ_EP_NATIVE;i++) {
        if (ep->native[i]==fd+1) found=(int)i;
        if (!ep->native[i] && empty<0) empty=(int)i;
    }
    if (op==1 && found>=0) return -LINUX_EEXIST;
    if (op!=1 && found<0) return -LINUX_ENOENT;
    struct dw_epoll_event ev,*p=NULL;
    if (op!=2) {
        if (dw_copy_from_user(&ev,ptr,sizeof ev)) return -LINUX_EFAULT;
        if (ev.events&~(UINT32_C(0x1f)|DW_SEQ_EP_ONESHOT|DW_SEQ_EP_ET)) return -LINUX_EINVAL;
        p=&ev;
    }
    if (op==1 && empty<0) return -LINUX_ENOSPC;
    int ret=syswrap(dw_native_epoll_ctl(ep->fd,op,fd,p));
    if (ret<0) return ret;
    if (op==1) ep->native[empty]=fd+1;
    if (op==2) ep->native[found]=0;
    return ret;
}
#include "wsl028g3c_epoll.inc"
static int dw_seq_ep_ctl(int epfd,int op,int fd,gaddr_t ptr) {
    struct dw_seq_ep_instance *ep=dw_seq_ep_lookup(epfd);
    if (!ep) return -LINUX_EBADF;
    if (epfd==fd) return -LINUX_EINVAL;
    if(wsl029f699m_fd(fd)&&!ep->broker_id)return -LINUX_EOPNOTSUPP;
    if(ep->pidfd_mode&&!(ep->broker_mixed_029f2&&dw_seq_guest_is(fd)))return wsl028g3c_ctl(ep,op,fd,ptr);
    if(ep->broker_id){
        struct dw_seq_guest_slot *slot=dw_seq_lookup_locked(fd);
        uint64_t native_id=dw_bg_native_id_locked(fd);
        if(!native_id&&!dw_seq_slot_is_broker(slot))return -LINUX_EOPNOTSUPP;
        if(op<1||op>3)return -LINUX_EINVAL;struct dw_epoll_event ev={0};
        if(op!=2&&dw_copy_from_user(&ev,ptr,sizeof ev))return -LINUX_EFAULT;
        if(ev.events&~(DW_SEQ_EP_MASK|DW_SEQ_EP_ET|DW_SEQ_EP_ONESHOT))return -LINUX_EINVAL;
        if(native_id){
            uint32_t mask=UINT32_C(0x59);
            struct file *typed=get_file(fd);
            if(typed&&typed->wsl028g2_target){
                if(!wsl029f673_enabled())return -LINUX_EOPNOTSUPP;
                mask=DW_SEQ_EP_MASK|DW_SEQ_EP_ET;
            }else if(dw_bg_stream_029f682_enabled()){
                struct stat st;
                if(fstat(fd,&st)<0)return -darwin_to_linux_errno(errno);
                if(S_ISSOCK(st.st_mode))mask=UINT32_C(0x215d);
                else{
                    const char *write_native=getenv("DARWIN_WSL_BROKER_NATIVE_GUEST_WRITE_029F641");
                    if(write_native&&!strcmp(write_native,"1")){
                        int fl=fcntl(fd,F_GETFL);if(fl<0)return -darwin_to_linux_errno(errno);
                        if((fl&O_ACCMODE)==O_WRONLY)mask=UINT32_C(0x15d);
                    }
                }
            }else{
            const char *write_native=getenv("DARWIN_WSL_BROKER_NATIVE_GUEST_WRITE_029F641");
            if(write_native&&!strcmp(write_native,"1")){
                int fl=fcntl(fd,F_GETFL);if(fl<0)return -darwin_to_linux_errno(errno);
                if((fl&O_ACCMODE)==O_WRONLY)mask=UINT32_C(0x15d);
            }
            }
            if(typed&&typed->wsl029f699b_pipe_role==1)mask|=DW_SEQ_EP_ET;
            if(wsl029f699m_virtual(typed))mask=DW_SEQ_EP_MASK|DW_SEQ_EP_ET;
            if(ev.events&~(mask|DW_SEQ_EP_ONESHOT))return -LINUX_EOPNOTSUPP;
        }
        struct dw_broker_request q={.op=DW_B_EP_CTL,.handle=ep->broker_id,.target=native_id?native_id:dw_bg_slot_id(slot),.flags=(uint32_t)op,.rights={(uint32_t)fd,ev.events,ev.data}};
        struct dw_broker_reply r;return dw_bg_call_request(&q,NULL,&r,NULL,0);
    }
    if (!dw_seq_guest_is(fd)) return dw_seq_ep_native_ctl(ep,op,fd,ptr);
    struct dw_seq_guest_slot *slot=dw_seq_lookup_locked(fd);
    if (!slot) return -LINUX_EBADF;
    if (op<1 || op>3) return -LINUX_EINVAL;
    struct dw_seq_ep_watch *found=NULL,*empty=NULL;
    for (unsigned i=0;i<DW_SEQ_EP_WATCH;i++) {
        struct dw_seq_ep_watch *w=&ep->watch[i];
        if (w->used && w->fd==fd && w->slot==slot) found=w;
        if (!w->used && !empty) empty=w;
    }
    if (op==1 && found) return -LINUX_EEXIST;
    if (op!=1 && !found) return -LINUX_ENOENT;
    if (op==2) { memset(found,0,sizeof *found);return 0; }
    struct dw_epoll_event ev;
    if (dw_copy_from_user(&ev,ptr,sizeof ev)) return -LINUX_EFAULT;
    if (ev.events&~(DW_SEQ_EP_MASK|DW_SEQ_EP_ONESHOT|DW_SEQ_EP_ET)) return -LINUX_EINVAL;
    if (dw_seq_slot_is_broker(slot) && (ev.events&DW_SEQ_EP_ET) && !dw_bg_et_enabled()) return -LINUX_EOPNOTSUPP;
    struct dw_seq_ep_watch *w=found?found:empty;
    if (!w) return -LINUX_ENOSPC;
    short ready=0;uint64_t rd=0,wr=0;
    if (ev.events&DW_SEQ_EP_ET) {
        int ret=dw_seq_slot_is_broker(slot)?dw_bg_et_snapshot(slot,(unsigned short)(ev.events&DW_SEQ_EP_MASK),&ready,&rd,&wr):dw_seq_guest_poll(fd,(unsigned short)(ev.events&DW_SEQ_EP_MASK),&ready);
        if (ret<0) return ret;
    }
    w->used=true;w->armed=true;w->fd=fd;w->slot=slot;w->ev=ev;
    w->last_ready=(unsigned short)ready;w->read_epoch=rd;w->write_epoch=wr;w->pending=ready!=0;
    return 0;
}
static int dw_seq_ep_wait_once(int epfd,gaddr_t ptr,int maxevents,int timeout) {
    struct dw_seq_ep_instance *ep=dw_seq_ep_lookup(epfd);
    if (!ep) return -LINUX_EBADF;
    if (maxevents<=0 || (size_t)maxevents>INT_MAX/sizeof(struct dw_epoll_event)) return -LINUX_EINVAL;
    if (!ptr) return -LINUX_EFAULT;
    struct dw_epoll_event ev[DW_SEQ_EP_WATCH];
    unsigned picked[DW_SEQ_EP_WATCH]={0};
    int n=0;
    for (unsigned k=0;k<DW_SEQ_EP_WATCH && n<maxevents;k++) {
        unsigned i=(ep->cursor+k)%DW_SEQ_EP_WATCH;
        struct dw_seq_ep_watch *w=&ep->watch[i];
        if (!w->used || !w->armed) continue;
        bool remote_et=(w->ev.events&DW_SEQ_EP_ET)&&dw_seq_slot_is_broker(w->slot);
        if ((w->ev.events&DW_SEQ_EP_ET) && !w->pending && !remote_et) continue;
        short ready=0;
        int ret;
        if(remote_et){
            uint64_t rd,wr;
            ret=dw_bg_et_snapshot(w->slot,(unsigned short)(w->ev.events&DW_SEQ_EP_MASK),&ready,&rd,&wr);
            if(ret<0)return ret;
            uint32_t current=(unsigned short)ready,activity=0;
            if(rd!=w->read_epoch)activity|=0x2041;
            if(wr!=w->write_epoch)activity|=0x0104;
            if(current&(~w->last_ready|activity))w->pending=true;
            w->read_epoch=rd;w->write_epoch=wr;w->last_ready=current;
            if(!w->pending)continue;
        }else ret=dw_seq_guest_poll(dw_seq_slot_fd(w->slot),(unsigned short)(w->ev.events&DW_SEQ_EP_MASK),&ready);
        if (ret<0) return ret;
        if (!ready) {w->pending=false;w->last_ready=0;continue;}
        ev[n].events=(uint32_t)(unsigned short)ready;
        ev[n].data=w->ev.data;picked[n++]=i;
    }
    int nv=n,nn=0;
    bool native=false;
    if (ep->mixed) for (unsigned i=0;i<DW_SEQ_EP_NATIVE;i++) if (ep->native[i]) {native=true;break;}
    if (native) {
        int cap=maxevents>DW_SEQ_EP_WATCH?DW_SEQ_EP_WATCH:maxevents;
        /* If both domains are ready, reserve one slot for native events.
         * maxevents==1 alternates preference. Do not commit virtual events
         * until the packed guest copy has succeeded. */
        if (nv && cap>1 && nv==cap) nv--;
        if (nv && cap==1 && ep->prefer_native) nv=0;
        if (nv<cap) {
            /* Check the writable range before consuming native ET/ONESHOT.
             * No other guest task can remap memory during this syscall. */
            if (dw_check_user_write(ptr,(size_t)cap*sizeof *ev)) return -LINUX_EFAULT;
            struct dw_epoll_event native_ev[DW_SEQ_EP_WATCH];
            nn=syswrap(dw_native_epoll_wait(epfd,native_ev,cap-nv,n?0:(timeout<0?-1:timeout)));
            if (nn<0) return nn;
            if (n && !nv && !nn) nv=1; /* preferred native had no event */
            if (nn) memcpy(ev+nv,native_ev,(size_t)nn*sizeof *ev);
        }
    }
    if (!nv && !nn) {
        /* A mixed native wait already consumed the timeout. */
        if (native) return 0;
        return syswrap(poll(NULL,0,timeout<0?-1:timeout));
    }
    if (dw_copy_to_user(ptr,ev,(size_t)(nv+nn)*sizeof *ev)) return -LINUX_EFAULT;
    for (int i=0;i<nv;i++) {
        struct dw_seq_ep_watch *w=&ep->watch[picked[i]];
        w->pending=false;
        if (w->ev.events&DW_SEQ_EP_ONESHOT) w->armed=false;
    }
    if (nv) ep->cursor=(picked[nv-1]+1)%DW_SEQ_EP_WATCH;
    if (native && maxevents==1) ep->prefer_native=(nv!=0);
    return nv+nn;
}

/* Each instance belongs to one guest process. Fork with a live instance
 * remains gated; other processes may change watched endpoints. */
static int dw_seq_ep_wait(int epfd,gaddr_t ptr,int maxevents,int timeout) {
    struct dw_seq_ep_instance *local=dw_seq_ep_lookup(epfd);
    if(local&&local->pidfd_mode)return wsl028g3c_wait(local,ptr,maxevents,timeout);
    if(!dw_bg_readiness())return dw_seq_ep_wait_once(epfd,ptr,maxevents,timeout);
    struct dw_seq_ep_instance *ep=dw_seq_ep_lookup(epfd);
    if(!ep)return -LINUX_EBADF;
    if(maxevents<=0 || (size_t)maxevents>INT_MAX/sizeof(struct dw_epoll_event))return -LINUX_EINVAL;
    if(!ptr)return -LINUX_EFAULT;
    if(ep->broker_id){
        size_t cap=maxevents>DW_B_EP_WATCH?DW_B_EP_WATCH:(size_t)maxevents;
        struct dw_broker_event events[DW_B_EP_WATCH];
        if(dw_check_user_write(ptr,cap*sizeof *events))return -LINUX_EFAULT;
        struct timespec begin;if(clock_gettime(CLOCK_MONOTONIC,&begin)<0)return -darwin_to_linux_errno(errno);
        for(;;){int wait=timeout<0?-1:timeout;
            if(timeout>0){struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)<0)return -darwin_to_linux_errno(errno);
                struct timespec rem=dw_bg_remaining((struct timespec){timeout/1000,(timeout%1000)*1000000L},begin,now);
                int64_t ms=(int64_t)rem.tv_sec*1000+(rem.tv_nsec+999999)/1000000;wait=ms>DW_BROKER_MAX_WAIT_MS?DW_BROKER_MAX_WAIT_MS:(int)ms;}
            struct dw_broker_reply r;int rc=dw_bg_rpc(DW_B_EP_WAIT,ep->broker_id,0,0,wait,NULL,events,cap*sizeof *events,&r);
            if(rc==-LINUX_EAGAIN){if(timeout<=DW_BROKER_MAX_WAIT_MS)return 0;struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)<0)return -darwin_to_linux_errno(errno);
                struct timespec rem=dw_bg_remaining((struct timespec){timeout/1000,(timeout%1000)*1000000L},begin,now);if(!rem.tv_sec&&!rem.tv_nsec)return 0;continue;}
            if(rc<0)return rc;if(r.result<1||(size_t)r.result>cap||r.length!=(size_t)r.result*sizeof *events)return -LINUX_EIO;
            if(dw_copy_to_user(ptr,events,r.length))return -LINUX_EFAULT;return r.result;
        }
    }
    bool remote=false;
    for(unsigned i=0;i<DW_SEQ_EP_WATCH;i++)if(ep->watch[i].used && ep->watch[i].armed){remote=true;break;}
    if(!remote || timeout==0)return dw_seq_ep_wait_once(epfd,ptr,maxevents,timeout);
    struct timespec begin;
    if(clock_gettime(CLOCK_MONOTONIC,&begin)<0)return -darwin_to_linux_errno(errno);
    for(;;){
        int slice=0,ret=dw_bg_wait_slice(timeout,begin,&slice);if(ret<0)return ret;
        ret=dw_seq_ep_wait_once(epfd,ptr,maxevents,slice);if(ret || !slice)return ret;
    }
}
