/* 028g3c: local mixed epoll. A pidfd interest is keyed by the original
 * guest descriptor number AND its open-file-description token. The watch
 * never owns a hidden pipe or shared-state ref; it resolves a live alias.
 * Last alias close removes the watch lazily, before next ctl/wait. */
#define WSL028G3C_MASK UINT32_C(0x215f)
/* 029f2: local mixed epoll over native, pidfd and broker socketpair
 * interests. Shared epoll and broker ET remain outside this profile. */
static bool wsl029f2_enabled(void)
{
    const char *s=getenv("DARWIN_WSL_BROKER_EPOLL_029F2");
    const char *e=getenv("DARWIN_WSL_PIDFD_EPOLL_028G3C");
    const char *p=getenv("DARWIN_WSL_PIDFD_028G2");
    return s&&!strcmp(s,"1")&&e&&!strcmp(e,"1")&&p&&!strcmp(p,"1")&&
        dw_bg_mode&&dw_bg_readiness()&&dw_bg_pidfd_029f1_enabled();
}
static bool wsl028g3c_enabled(void)
{
    const char *s=getenv("DARWIN_WSL_PIDFD_EPOLL_028G3C");
    const char *p=getenv("DARWIN_WSL_PIDFD_028G2");
    return s&&!strcmp(s,"1")&&p&&!strcmp(p,"1")&&(!dw_bg_mode||wsl029f2_enabled())&&proc.nr_tasks==1;
}
static int wsl028g3c_alias(uint64_t token,int hint)
{
    struct fdtable *t=&proc.fileinfo.fdtable;
    int result=-1;
    pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
    if(hint>=t->start&&hint<t->start+t->size){
        struct file *f=do_get_file(t,hint);
        if(f&&f->wsl028g2_target&&f->wsl028g3c_ofd==token){result=hint;goto done;}
    }
    for(int fd=t->start;fd<t->start+t->size;fd++){
        struct file *f=do_get_file(t,fd);
        if(f&&f->wsl028g2_target&&f->wsl028g3c_ofd==token){result=fd;break;}
    }
done:
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return result;
}
static void wsl028g3c_prune(struct dw_seq_ep_instance *ep)
{
    for(unsigned i=0;i<DW_SEQ_EP_WATCH;i++){
        struct wsl028g3c_watch *w=&ep->pidwatch[i];
        if(w->token&&wsl028g3c_alias(w->token,w->fd)<0)memset(w,0,sizeof *w);
    }
}
static int wsl028g3c_ctl(struct dw_seq_ep_instance *ep,int op,int fd,gaddr_t ptr)
{
    if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    if(op<1||op>3)return -LINUX_EINVAL;
    struct file *f=get_file(fd);
    if(!f)return -LINUX_EBADF;
    wsl028g3c_prune(ep);
    if(!f->wsl028g2_target){
        if(dw_seq_guest_is(fd))return -LINUX_EOPNOTSUPP;
        return dw_seq_ep_native_ctl(ep,op,fd,ptr);
    }
    if(!f->wsl028g3c_ofd)return -LINUX_EIO;
    struct dw_epoll_event ev={0};
    if(op!=2){
        if(dw_copy_from_user(&ev,ptr,sizeof ev))return -LINUX_EFAULT;
        if(ev.events&~(WSL028G3C_MASK|DW_SEQ_EP_ET|DW_SEQ_EP_ONESHOT))return -LINUX_EOPNOTSUPP;
    }
    struct wsl028g3c_watch *found=NULL,*empty=NULL;
    for(unsigned i=0;i<DW_SEQ_EP_WATCH;i++){
        struct wsl028g3c_watch *w=&ep->pidwatch[i];
        if(w->token==f->wsl028g3c_ofd&&w->fd==fd)found=w;
        if(!w->token&&!empty)empty=w;
    }
    if(op==1&&found)return -LINUX_EEXIST;
    if(op!=1&&!found)return -LINUX_ENOENT;
    if(op==2){memset(found,0,sizeof *found);return 0;}
    struct wsl028g3c_watch *w=found?found:empty;
    if(!w)return -LINUX_ENOSPC;
    *w=(struct wsl028g3c_watch){.token=f->wsl028g3c_ofd,.fd=fd,.armed=true,.ev=ev};
    return 0;
}
static int wsl028g3c_wait(struct dw_seq_ep_instance *ep,gaddr_t ptr,int maxevents,int timeout)
{
    if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    if(maxevents<=0||(size_t)maxevents>INT_MAX/sizeof(struct dw_epoll_event))return -LINUX_EINVAL;
    if(!ptr)return -LINUX_EFAULT;
    int cap=maxevents>DW_SEQ_EP_WATCH?DW_SEQ_EP_WATCH:maxevents;
    struct timespec begin;
    if(clock_gettime(CLOCK_MONOTONIC,&begin)<0)return -darwin_to_linux_errno(errno);
    const unsigned span=ep->broker_mixed_029f2?2*DW_SEQ_EP_WATCH:DW_SEQ_EP_WATCH;
    for(;;){
        struct dw_epoll_event events[DW_SEQ_EP_WATCH];
        unsigned picked[DW_SEQ_EP_WATCH];
        int n=0,nn=0,slice;
        bool native=false;
        for(unsigned j=0;j<DW_SEQ_EP_NATIVE;j++)if(ep->native[j]){native=true;break;}
        wsl028g3c_prune(ep);
        /* Round-robin across both virtual domains. Broker polling never
         * consumes records. Native readiness remains delegated below. */
        for(unsigned j=0;j<span&&n<cap;j++){
            unsigned i=(ep->cursor+j)%span;
            if(i>=DW_SEQ_EP_WATCH){
                struct dw_seq_ep_watch *w=&ep->watch[i-DW_SEQ_EP_WATCH];
                if(!w->used||!w->armed)continue;
                if(!dw_seq_slot_is_broker(w->slot))return -LINUX_EOPNOTSUPP;
                short ready=0;
                int rc;
                if(w->ev.events&DW_SEQ_EP_ET){
                    if(!dw_bg_et_enabled())return -LINUX_EOPNOTSUPP;
                    uint64_t rd,wr;
                    rc=dw_bg_et_snapshot(w->slot,(unsigned short)(w->ev.events&DW_SEQ_EP_MASK),&ready,&rd,&wr);
                    if(rc<0)return rc;
                    uint32_t current=(unsigned short)ready,activity=0;
                    if(rd!=w->read_epoch)activity|=0x2041;
                    if(wr!=w->write_epoch)activity|=0x0104;
                    if(current&(~w->last_ready|activity))w->pending=true;
                    w->read_epoch=rd;w->write_epoch=wr;w->last_ready=current;
                    if(!ready){w->pending=false;continue;}
                    if(!w->pending)continue;
                }else{
                    rc=dw_seq_guest_poll(dw_seq_slot_fd(w->slot),(unsigned short)(w->ev.events&DW_SEQ_EP_MASK),&ready);
                    if(rc<0)return rc;
                    if(!ready)continue;
                }
                events[n]=(struct dw_epoll_event){.events=(uint32_t)(unsigned short)ready,.data=w->ev.data};picked[n++]=i;
                continue;
            }
            struct wsl028g3c_watch *w=&ep->pidwatch[i];
            if(!w->token||!w->armed)continue;
            int fd=wsl028g3c_alias(w->token,w->fd);
            struct file *f=get_file(fd);
            if(!f||f->wsl028g3c_ofd!=w->token)return -LINUX_EIO;
            int state=wsl028g3_state(fd,f->wsl028g2_target,f->wsl028g3b_ref);
            if(state<0)return state;
            uint32_t ready=(state==1||state==2)?((w->ev.events&0x41)|(state==2?0x10:0)):0;
            if(!ready||((w->ev.events&DW_SEQ_EP_ET)&&!(ready&~w->last)))continue;
            events[n]=(struct dw_epoll_event){.events=ready,.data=w->ev.data};picked[n++]=i;
        }
        int nv=n;
        if(native&&nv==cap&&(cap>1||ep->prefer_native))nv--;
        int rc=dw_bg_wait_slice(timeout,begin,&slice);if(rc<0)return rc;
        bool expired=slice==0;
        /* Native watches are delegated unchanged. Poll in bounded slices
         * when a virtual interest is armed; never spin on persistent EOF. */
        if(native&&nv<cap){
            int nc=cap-nv;
            if(dw_check_user_write(ptr,(size_t)cap*sizeof *events))return -LINUX_EFAULT;
            struct dw_epoll_event host[DW_SEQ_EP_WATCH];
            nn=syswrap(dw_native_epoll_wait(ep->fd,host,nc,n?0:slice));
            if(nn<0)return nn;
            if(nv==0&&n&&!nn)nv=1;
            if(nn)memcpy(events+nv,host,(size_t)nn*sizeof *events);
        }
        if(nv+nn){
            if(dw_copy_to_user(ptr,events,(size_t)(nv+nn)*sizeof *events))return -LINUX_EFAULT;
            for(int j=0;j<nv;j++){
                if(picked[j]>=DW_SEQ_EP_WATCH){
                    struct dw_seq_ep_watch *w=&ep->watch[picked[j]-DW_SEQ_EP_WATCH];
                    w->pending=false;
                    if(w->ev.events&DW_SEQ_EP_ONESHOT)w->armed=false;
                }else{
                    struct wsl028g3c_watch *w=&ep->pidwatch[picked[j]];
                    w->last=events[j].events;
                    if(w->ev.events&DW_SEQ_EP_ONESHOT)w->armed=false;
                }
            }
            if(nv)ep->cursor=(picked[nv-1]+1)%span;
            if(native&&cap==1)ep->prefer_native=nv!=0;
            return nv+nn;
        }
        if(expired)return 0;
        if(has_sigpending())return -LINUX_EINTR;
        if(dw9_requested())dw9_checkpoint();
        if(!native){
            /* An empty or disarmed instance may still be interrupted. */
            rc=syswrap(poll(NULL,0,slice));if(rc<0)return rc;
        }
    }
}
