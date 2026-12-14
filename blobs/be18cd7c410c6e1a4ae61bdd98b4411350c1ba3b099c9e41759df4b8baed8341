/* Experimental guest socketpair ABI: nonblocking, single task.
 * Initial sockets and native placeholders are CLOEXEC; opt-in guest aliases
 * may clear the guest-only close-on-exec bit.
 * Public fd is an unconnected native socket, never a transport channel.
 * Registry and transport operations use fdtable_lock; no blocking IO here.
 */
#define DW_SEQ_GUEST_SLOTS 12
struct dw_seq_guest_slot {
    bool used;
    int fd;
    uint64_t broker_id;
    struct dw_seq endpoint;
    struct dw_seq_guest_slot *peer;
    /* A named socket is initially unconnected; it owns no private transport. */
    bool named;
    bool pair_029e; /* creation-time metadata for a virtual socketpair */
    uint32_t pair_cred[3]; /* creation-time Linux SO_PEERCRED */
    bool listening;
    unsigned int listen_backlog;
    bool connected;
    unsigned int queued_records; /* Includes zero-length records. */
    int socket_error; /* Linux errno, consumed once per shared OFD. */
    unsigned int pending_count;
    struct dw_seq_guest_slot *pending[DW_SEQ_GUEST_SLOTS];
    unsigned int peer_name_len;
    unsigned char peer_name[110];
    bool name_bound; /* Namespace ownership, not accepted local address. */
    unsigned int name_len;
    unsigned char name[110]; /* Linux sockaddr_un, family included */
};
static struct dw_seq_guest_slot dw_seq_guest_slots[DW_SEQ_GUEST_SLOTS];
/* Aliases own only a public placeholder. All transport state stays in slot. */
#define DW_SEQ_ALIAS_MAX 64
struct dw_seq_alias { bool used; int fd; struct dw_seq_guest_slot *slot; };
static struct dw_seq_alias dw_seq_aliases[DW_SEQ_ALIAS_MAX];
static struct dw_seq_guest_slot *dw_seq_lookup_locked(int fd) {
    if (fd<0) return NULL; /* Pending endpoints have no public descriptor. */
    for (size_t i=0;i<DW_SEQ_GUEST_SLOTS;i++)
        if (dw_seq_guest_slots[i].used && dw_seq_guest_slots[i].fd==fd)
            return &dw_seq_guest_slots[i];
    for (size_t i=0;i<DW_SEQ_ALIAS_MAX;i++)
        if (dw_seq_aliases[i].used && dw_seq_aliases[i].fd==fd)
            return dw_seq_aliases[i].slot;
    return NULL;
}
static int dw_seq_slot_fd(const struct dw_seq_guest_slot *s) { return s->fd; }
static bool dw_seq_slot_is_broker(const struct dw_seq_guest_slot *s) { return s && s->broker_id != 0; }
static uint64_t dw_bg_slot_id(const struct dw_seq_guest_slot *s){return s?s->broker_id:0;}
static int dw_bg_call_request(const struct dw_broker_request *q,const void *in,struct dw_broker_reply *r,void *out,size_t cap){
    if(dw_bg_control[dw_bg_index]<0)return -LINUX_EIO;
    int rc=dw_broker_call(dw_bg_control[dw_bg_index],q,in,r,out,cap);return rc<0?-darwin_to_linux_errno(errno):0;
}
/* One broker control per guest process. Preconnected channels are private. */
static int dw_bg_rpc(uint32_t op,uint64_t id,uint64_t target,uint32_t flags,int wait,
                     const void *in,void *out,size_t len,struct dw_broker_reply *r) {
    struct dw_broker_request q={.op=op,.handle=id,.target=target,.flags=flags,.timeout_ms=wait,.length=(uint32_t)len};
    if(dw_bg_control[dw_bg_index]<0) return -LINUX_EIO;
    int rc=dw_broker_call(dw_bg_control[dw_bg_index],&q,in,r,out,out?len:0);
    return rc<0?-darwin_to_linux_errno(errno):0;
}
static bool dw_bg_et_enabled(void){const char *v=getenv("DARWIN_WSL_BROKER_ET_EXPERIMENTAL");return dw_bg_readiness()&&v&&!strcmp(v,"1");}
static int dw_bg_et_snapshot(const struct dw_seq_guest_slot *s,unsigned short requested,short *out,uint64_t *rd,uint64_t *wr){
    struct dw_broker_reply r;int rc=dw_bg_rpc(DW_B_READY,s->broker_id,0,0,0,NULL,NULL,0,&r);if(rc<0)return rc;
    unsigned short ready=0;
    if(r.result&POLLIN)ready|=0x0041;
    if(r.result&POLLOUT)ready|=0x0104;
    if(r.result&POLLERR)ready|=0x0008;
    if(r.result&POLLHUP)ready|=0x0010;
    if(r.flags)ready|=0x2000;
    *out=(short)(ready&(requested|0x0018));*rd=r.first;*wr=r.second;return 0;
}
static int dw_bg_close(uint64_t id){struct dw_broker_reply r;return dw_bg_rpc(DW_B_CLOSE,id,0,0,0,NULL,NULL,0,&r);}
/* Opt-in bounded pilot: track anonymous pipe read ends at creation, not
 * first watch, so all subsequent aliases and forks inherit identity. */
static int dw_bg_native_track_029f63(int fd){
    const char *v=getenv("DARWIN_WSL_BROKER_NATIVE_GUEST_029F63");
    if(!v||strcmp(v,"1"))return 0;
    if(!dw_bg_mode||!dw_bg_dynamic||!dw_bg_shared_ep_enabled()||
       !dw_bg_pidfd_029f1_enabled()||proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    struct file *f=do_get_file(&proc.fileinfo.fdtable,fd);
    if(!f||f->wsl029f63_native_id||dw_bg_control[dw_bg_index]<0)return -LINUX_EIO;
    uint64_t id=0;
    if(dw_broker_native_open(dw_bg_control[dw_bg_index],fd,&id)<0)return -darwin_to_linux_errno(errno);
    f->wsl029f63_native_id=id;return 0;
}
/* Called with fdtable_lock held before publishing a UNIX stream pair. */
static bool dw_bg_stream_029f682_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_STREAM_GUEST_029F682");
    return v&&!strcmp(v,"1");
}
int dw_bg_stream_track_029f682_locked(int fd){
    if(!dw_bg_stream_029f682_enabled())return 0;
    const char *native=getenv("DARWIN_WSL_BROKER_NATIVE_GUEST_029F63");
    if(!native||strcmp(native,"1"))return -LINUX_EOPNOTSUPP;
    return dw_bg_native_track_029f63(fd);
}
int dw_bg_fork_prepare(void) {
    if(!dw_bg_mode) return 0;
    if(proc.nr_tasks!=1 || (dw_seq_ep_active()&&(!dw_bg_dynamic||dw_seq_ep_unshareable()))) return -LINUX_EOPNOTSUPP;
    if(dw_bg_dynamic){
        uint64_t ids[DW_BROKER_SLOTS];size_t count=0;
        for(size_t j=0;j<DW_SEQ_GUEST_SLOTS;j++)if(dw_seq_guest_slots[j].used){
            uint64_t id=dw_seq_guest_slots[j].broker_id;if(!id)return -LINUX_EOPNOTSUPP;ids[count++]=id;
        }
        for(unsigned j=0;j<DW_SEQ_EP_MAX;j++)if(dw_seq_eps[j].used){if(count>=DW_BROKER_SLOTS||!dw_seq_eps[j].broker_id)return -LINUX_EOPNOTSUPP;ids[count++]=dw_seq_eps[j].broker_id;}
        /* Inherit one reference per native OFD, not per alias. */
        const char *native=getenv("DARWIN_WSL_BROKER_NATIVE_GUEST_029F63");
        if(native&&!strcmp(native,"1")){int rc=dw_bg_native_collect_locked(ids,&count);if(rc<0)return rc;}
        if(dw_bg_child_control>=0)return -LINUX_EBUSY;
        int raw=dw_broker_fork_channel(dw_bg_control[0],ids,count);
        if(raw<0)return -darwin_to_linux_errno(errno);
        int private=dw_abs_internal_dup_locked(raw);close(raw);
        if(private<0)return private;
        dw_bg_child_control=private;return 0;
    }
    if(dw_bg_index!=0)return -LINUX_EOPNOTSUPP;
    int i;for(i=1;i<DW_BROKER_CLIENTS;i++)if(dw_bg_control[i]>=0)break;
    if(i==DW_BROKER_CLIENTS)return -LINUX_EOPNOTSUPP;
    dw_bg_next=i;
    for(size_t j=0;j<DW_SEQ_GUEST_SLOTS;j++)if(dw_seq_guest_slots[j].used){
        struct dw_broker_reply r;uint64_t id=dw_seq_guest_slots[j].broker_id;
        int rc=id?dw_bg_rpc(DW_B_GRANT,id,i,0,0,NULL,NULL,0,&r):-LINUX_EOPNOTSUPP;
        if(rc<0){dw_abs_internal_close_locked(dw_bg_control[i]);dw_bg_control[i]=-1;dw_bg_next=-1;return rc;}
    }
    return 0;
}
void dw_bg_fork_finish(int ret) {
    if(!dw_bg_mode)return;
    if(dw_bg_dynamic){
        if(dw_bg_child_control<0)return;
        if(ret==0){dw_abs_internal_close_locked(dw_bg_control[0]);dw_bg_control[0]=dw_bg_child_control;}
        else dw_abs_internal_close_locked(dw_bg_child_control);
        dw_bg_child_control=-1;return;
    }
    if(dw_bg_next<0)return;
    if(ret==0){dw_bg_index=dw_bg_next;for(int i=0;i<DW_BROKER_CLIENTS;i++)if(i!=dw_bg_index && dw_bg_control[i]>=0){dw_abs_internal_close_locked(dw_bg_control[i]);dw_bg_control[i]=-1;}}
    else{dw_abs_internal_close_locked(dw_bg_control[dw_bg_next]);dw_bg_control[dw_bg_next]=-1;}
    dw_bg_next=-1;
}
/* 029f: opt-in broker-backed socketpairs. The broker owns queue and OFD
 * state; immutable creation credentials stay in the inherited guest slot.
 * Do not enable broker SCM_RIGHTS or named endpoints in this pilot. */
static bool dw_seq_broker_pair_029f_enabled(void) {
    const char *v=getenv("DARWIN_WSL_SEQPAIR_BROKER_029F");
    return dw_bg_mode && dw_bg_dynamic && v && !strcmp(v,"1");
}
static int dw_bg_pair(int type,int protocol,gaddr_t out) {
    bool metadata=dw_seq_broker_pair_029f_enabled();
    if(protocol && !(metadata && protocol==1))return -LINUX_EPROTONOSUPPORT;
    uint32_t cred[3]={0};
    if(metadata){cred[0]=(uint32_t)getpid();wsl_cred_getowner(&cred[1],&cred[2]);}
    if((type&~(LINUX_SOCK_NONBLOCK|LINUX_SOCK_CLOEXEC))!=LINUX_SOCK_SEQPACKET || proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    if(dw_check_user_write(out,2*sizeof(int)))return -LINUX_EFAULT;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *slots[2]={NULL,NULL};int fds[2]={-1,-1};bool reg[2]={false,false};uint64_t ids[2]={0,0};
    int ret=-LINUX_EMFILE;struct dw_broker_reply r;
    for(size_t j=0;j<DW_SEQ_GUEST_SLOTS;j++)if(!dw_seq_guest_slots[j].used){if(!slots[0])slots[0]=&dw_seq_guest_slots[j];else{slots[1]=&dw_seq_guest_slots[j];break;}}
    if(!slots[1])goto done;
    for(int i=0;i<2;i++){
        fds[i]=syswrap(socket(AF_UNIX,SOCK_STREAM,0));if(fds[i]<0){ret=fds[i];goto done;}
        if(!in_userfd(fds[i])){ret=-LINUX_EMFILE;goto done;}
        ret=syswrap(fcntl(fds[i],F_SETFD,FD_CLOEXEC));if(ret<0)goto done;
        ret=register_fd(fds[i],!!(type&LINUX_SOCK_CLOEXEC));if(ret<0)goto done;reg[i]=true;
    }
    ret=dw_bg_rpc(DW_B_PAIR,0,0,!!(type&LINUX_SOCK_NONBLOCK),0,NULL,NULL,0,&r);if(ret<0)goto done;
    ids[0]=r.first;ids[1]=r.second;
    if(dw_copy_to_user(out,fds,sizeof fds)){ret=-LINUX_EFAULT;goto done;}
    for(int i=0;i<2;i++){
        *slots[i]=(struct dw_seq_guest_slot){.used=true,.fd=fds[i],.broker_id=ids[i],.pair_029e=metadata};
        dw_seq_private_init(&slots[i]->endpoint);
        if(metadata)memcpy(slots[i]->pair_cred,cred,sizeof cred);
    }
    ret=0;
done:
    if(ret<0)for(int i=0;i<2;i++){if(ids[i])dw_bg_close(ids[i]);if(fds[i]>=0){if(reg[i])dw_close_registered_locked(fds[i]);else close(fds[i]);}}
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return ret;
}
bool dw_seq_guest_extended(void){const char *v=getenv("DARWIN_WSL_BROKER_EXTABI_EXPERIMENTAL");return dw_bg_mode&&v&&!strcmp(v,"1");}
static bool dw_bg_named(void){const char *v=getenv("DARWIN_WSL_BROKER_NAMED_EXPERIMENTAL");return dw_bg_mode&&v&&!strcmp(v,"1");}
static struct dw_seq_guest_slot *dw_bg_named_slot(int fd){struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);return s&&s->broker_id?s:NULL;}
static bool dw_bg_timeout_enabled(void){const char *v=getenv("DARWIN_WSL_BROKER_TIMEOUT_EXPERIMENTAL");return dw_bg_mode&&v&&!strcmp(v,"1");}
static int dw_bg_wait_from_flags(const struct dw_broker_reply *r,bool sending){
    if(r->result)return 0;
    uint64_t ms=sending?r->second:r->first;
    return dw_bg_timeout_enabled()&&ms&&ms<=DW_BROKER_MAX_WAIT_MS?(int)ms:-1;
}
static int dw_bg_named_wait(struct dw_seq_guest_slot *s,int *wait,bool sending){struct dw_broker_reply r;int rc=dw_bg_rpc(DW_B_GETFL,s->broker_id,0,0,0,NULL,NULL,0,&r);if(rc<0)return rc;*wait=dw_bg_wait_from_flags(&r,sending);return 0;}
struct dw_bg_timeval {int64_t sec,usec;};
int dw_seq_guest_timeout(int fd,bool sending,bool set,gaddr_t val,uint64_t lenarg){
    if(!dw_bg_timeout_enabled())return -LINUX_EOPNOTSUPP;
    struct dw_bg_timeval tv={0};uint32_t used=0;uint64_t ms=0;
    if(set){
        if(lenarg<sizeof tv)return -LINUX_EINVAL;
        if(dw_copy_from_user(&tv,val,sizeof tv))return -LINUX_EFAULT;
        if(tv.usec<0||tv.usec>=1000000)return -darwin_to_linux_errno(EDOM);
        if(tv.sec<0||tv.sec>DW_BROKER_MAX_WAIT_MS/1000)return -LINUX_EINVAL;
        ms=(uint64_t)tv.sec*1000+(uint64_t)(tv.usec+999)/1000;
        if(ms>DW_BROKER_MAX_WAIT_MS)return -LINUX_EINVAL;
    }else{
        int32_t cap;
        if(dw_copy_from_user(&cap,(gaddr_t)lenarg,sizeof cap))return -LINUX_EFAULT;
        if(cap<0)return -LINUX_EINVAL;
        used=(uint32_t)cap<sizeof tv?(uint32_t)cap:sizeof tv;
        if(dw_check_user_write((gaddr_t)lenarg,sizeof used)||(used&&dw_check_user_write(val,used)))return -LINUX_EFAULT;
    }
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_bg_named_slot(fd);int rc=-LINUX_EOPNOTSUPP;
    if(s){
        struct dw_broker_reply r;rc=dw_bg_rpc(set?DW_B_SETTIMEO:DW_B_GETTIMEO,s->broker_id,ms,sending,0,NULL,NULL,0,&r);
        if(rc>=0&&!set){tv.sec=r.result/1000;tv.usec=(r.result%1000)*1000;
            if((used&&dw_copy_to_user(val,&tv,used))||dw_copy_to_user((gaddr_t)lenarg,&used,sizeof used))rc=-LINUX_EFAULT;}
    }
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}
static int dw_bg_newfd(bool ce,struct dw_seq_guest_slot **slot){
    *slot=NULL;
    for(size_t j=0;j<DW_SEQ_GUEST_SLOTS;j++)if(!dw_seq_guest_slots[j].used){*slot=&dw_seq_guest_slots[j];break;}
    if(!*slot)return -LINUX_EMFILE;
    int fd=syswrap(socket(AF_UNIX,SOCK_STREAM,0));if(fd<0)return fd;
    int rc=!in_userfd(fd)?-LINUX_EMFILE:syswrap(fcntl(fd,F_SETFD,FD_CLOEXEC));
    if(rc>=0)rc=register_fd(fd,ce);
    if(rc<0){close(fd);return rc;}return fd;
}
static void dw_bg_publish(struct dw_seq_guest_slot *s,int fd,uint64_t id){*s=(struct dw_seq_guest_slot){.used=true,.fd=fd,.named=true,.broker_id=id};dw_seq_private_init(&s->endpoint);}
static int dw_bg_named_socket(int type,int protocol){
    if(protocol)return -LINUX_EPROTONOSUPPORT;
    if(proc.nr_tasks!=1||(type&~(LINUX_SOCK_NONBLOCK|LINUX_SOCK_CLOEXEC))!=LINUX_SOCK_SEQPACKET)return -LINUX_EOPNOTSUPP;
    struct dw_seq_guest_slot *s;struct dw_broker_reply r;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    int fd=dw_bg_newfd(!!(type&LINUX_SOCK_CLOEXEC),&s),rc=fd;
    if(fd>=0){rc=dw_bg_rpc(DW_B_SOCKET,0,0,!!(type&LINUX_SOCK_NONBLOCK),0,NULL,NULL,0,&r);if(rc<0)dw_close_registered_locked(fd);else{dw_bg_publish(s,fd,r.first);rc=fd;}}
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}
static int dw_bg_named_address(int fd,gaddr_t addr,uint64_t len,bool connect){
    struct dw_seq_guest_slot *s=dw_bg_named_slot(fd);if(!s)return -LINUX_EBADF;if(!s->named)return -LINUX_EOPNOTSUPP;
    unsigned char name[110];if(len<2||len>sizeof name)return -LINUX_EINVAL;
    if(dw_copy_from_user(name,addr,(size_t)len))return -LINUX_EFAULT;
    if(name[0]!=1||name[1])return -LINUX_EINVAL;
    if(len<4||name[2])return -LINUX_EOPNOTSUPP;
    int wait=0,rc;if(connect&&(rc=dw_bg_named_wait(s,&wait,true))<0)return rc;
    struct dw_broker_reply r;return dw_bg_rpc(connect?DW_B_CONNECT:DW_B_BIND,s->broker_id,0,0,wait,name,NULL,(size_t)len,&r);
}
static int dw_bg_named_getname(int fd,gaddr_t addr,gaddr_t lenptr,bool peer){
    struct dw_seq_guest_slot *s=dw_bg_named_slot(fd);if(!s)return -LINUX_EBADF;if(!s->named&&!dw_seq_guest_extended())return -LINUX_EOPNOTSUPP;
    int32_t cap; if(dw_copy_from_user(&cap,lenptr,sizeof cap))return -LINUX_EFAULT;if(cap<0)return -LINUX_EINVAL;
    struct dw_broker_reply r;unsigned char name[110];int rc=dw_bg_rpc(DW_B_NAME,s->broker_id,0,peer,0,NULL,name,sizeof name,&r);if(rc<0)return rc;
    size_t n=(unsigned)cap<r.length?(unsigned)cap:r.length;
    return (n&&dw_copy_to_user(addr,name,n))||dw_copy_to_user(lenptr,&r.length,sizeof r.length)?-LINUX_EFAULT:0;
}
static int dw_bg_named_listen(int fd,int backlog){struct dw_seq_guest_slot *s=dw_bg_named_slot(fd);if(!s)return -LINUX_EBADF;struct dw_broker_reply r;return dw_bg_rpc(DW_B_LISTEN,s->broker_id,(unsigned)backlog,0,0,NULL,NULL,0,&r);}
static int dw_bg_named_accept(int fd,gaddr_t addr,gaddr_t lenptr,int flags){
    if(flags&~(LINUX_SOCK_NONBLOCK|LINUX_SOCK_CLOEXEC))return -LINUX_EINVAL;
    struct dw_seq_guest_slot *s=dw_bg_named_slot(fd),*dst;if(!s)return -LINUX_EBADF;
    if(!s->named)return -LINUX_EOPNOTSUPP;
    int32_t cap=0;int wait,rc;unsigned char name[110];struct dw_broker_reply r;
    if(addr){if(dw_copy_from_user(&cap,lenptr,sizeof cap))return -LINUX_EFAULT;if(cap<0)return -LINUX_EINVAL;
        size_t n=(unsigned)cap<sizeof name?(unsigned)cap:sizeof name;
        if(dw_check_user_write(lenptr,sizeof cap)||(n&&dw_check_user_write(addr,n)))return -LINUX_EFAULT;}
    if((rc=dw_bg_named_wait(s,&wait,false))<0)return rc;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    int nfd=dw_bg_newfd(!!(flags&LINUX_SOCK_CLOEXEC),&dst);
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);if(nfd<0)return nfd;
    rc=dw_bg_rpc(DW_B_ACCEPT,s->broker_id,0,!!(flags&LINUX_SOCK_NONBLOCK),wait,NULL,name,sizeof name,&r);
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    if(rc>=0&&addr){size_t n=(unsigned)cap<r.length?(unsigned)cap:r.length;if((n&&dw_copy_to_user(addr,name,n))||dw_copy_to_user(lenptr,&r.length,sizeof r.length)){dw_bg_close(r.first);rc=-LINUX_EFAULT;}}
    if(rc<0)dw_close_registered_locked(nfd);else{dw_bg_publish(dst,nfd,r.first);rc=nfd;}
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}
static int dw_bg_inq(int fd,gaddr_t addr){
    const char *opt=getenv("DARWIN_WSL_BROKER_INQ_EXPERIMENTAL");
    if(!opt||strcmp(opt,"1"))return -LINUX_EOPNOTSUPP;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);int rc=-LINUX_EBADF;
    if(s&&s->broker_id){struct dw_broker_reply r;rc=dw_bg_rpc(DW_B_INQ,s->broker_id,0,0,0,NULL,NULL,0,&r);
        if(rc>=0){int32_t n=r.result;rc=dw_copy_to_user(addr,&n,sizeof n)?-LINUX_EFAULT:0;}}
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}
static int dw_bg_flags(int fd,bool set,bool nonblock){
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);if(!s||!s->broker_id)return -LINUX_EOPNOTSUPP;
    struct dw_broker_reply r;int ret=dw_bg_rpc(set?DW_B_SETFL:DW_B_GETFL,s->broker_id,0,nonblock,0,NULL,NULL,0,&r);
    return ret<0?ret:set?0:LINUX_O_RDWR|(r.result?LINUX_O_NONBLOCK:0);
}
static int dw_bg_io(struct dw_seq_guest_slot *s,bool send,void *buf,size_t len,int flags,int *output){
    if(len>DW_SEQ_MAX){if(send)return -LINUX_EMSGSIZE;len=DW_SEQ_MAX;}
    struct dw_broker_reply r;int wait=0,rc;
    if(!(flags&LINUX_MSG_DONTWAIT)){rc=dw_bg_rpc(DW_B_GETFL,s->broker_id,0,0,0,NULL,NULL,0,&r);if(rc<0)return rc;wait=dw_bg_wait_from_flags(&r,send);}
    rc=dw_bg_rpc(send?DW_B_SEND:DW_B_RECV,s->broker_id,0,(!send&&(flags&LINUX_MSG_PEEK))?MSG_PEEK:0,wait,send?buf:NULL,send?NULL:buf,len,&r);
    if(rc<0)return rc;
    if(!send){*output=(r.flags&MSG_TRUNC?LINUX_MSG_TRUNC:0)|(r.flags&MSG_CTRUNC?LINUX_MSG_CTRUNC:0);if(flags&LINUX_MSG_TRUNC)return (int)r.reserved;}
    return r.result;
}

bool dw_seq_guest_rights_enabled(void){const char *v=getenv("DARWIN_WSL_BROKER_RIGHTS_EXPERIMENTAL");return dw_bg_mode&&v&&!strcmp(v,"1");}
int dw_seq_guest_send_right(int fd,const void *buf,size_t len,int flags,int source){
    if(!dw_seq_guest_rights_enabled()||proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    if(flags&~(LINUX_MSG_DONTWAIT|LINUX_MSG_NOSIGNAL|LINUX_MSG_EOR))return -LINUX_EOPNOTSUPP;
    if(len>DW_SEQ_MAX)return -LINUX_EMSGSIZE;
    if(!dw_guest_fd_registered(source))return -LINUX_EBADF;
    pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_bg_named_slot(fd),*right=dw_bg_named_slot(source);
    uint64_t id=s?s->broker_id:0,target=right?right->broker_id:0;
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    if(!id||!target)return -LINUX_EOPNOTSUPP;
    struct dw_broker_reply r;int wait=0,rc;
    if(!(flags&LINUX_MSG_DONTWAIT)){rc=dw_bg_rpc(DW_B_GETFL,id,0,0,0,NULL,NULL,0,&r);if(rc<0)return rc;wait=dw_bg_wait_from_flags(&r,true);}
    const char *gc=getenv("DARWIN_WSL_BROKER_RIGHTS_GC_EXPERIMENTAL");
    rc=dw_bg_rpc(DW_B_SEND_RIGHT,id,target,gc&&!strcmp(gc,"1")?DW_B_RIGHT_CYCLES:0,wait,buf,NULL,len,&r);return rc<0?rc:r.result;
}
int dw_seq_guest_recv_right(int fd,void *buf,size_t len,int flags,int *output,bool want,int *received){
    *received=-1;
    if(!dw_seq_guest_rights_enabled()||proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    if(flags&~(LINUX_MSG_DONTWAIT|LINUX_MSG_PEEK|LINUX_MSG_TRUNC|LINUX_MSG_CMSG_CLOEXEC))return -LINUX_EOPNOTSUPP;
    if(len>DW_SEQ_MAX)len=DW_SEQ_MAX;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_bg_named_slot(fd),*dst=NULL;uint64_t id=s?s->broker_id:0;
    int nfd=-1;
    if(id&&want)nfd=dw_bg_newfd(!!(flags&LINUX_MSG_CMSG_CLOEXEC),&dst);
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    if(!id)return -LINUX_EOPNOTSUPP;
    struct dw_broker_reply r;int wait=0,rc=0;
    if(!(flags&LINUX_MSG_DONTWAIT)){rc=dw_bg_rpc(DW_B_GETFL,id,0,0,0,NULL,NULL,0,&r);if(rc>=0)wait=dw_bg_wait_from_flags(&r,false);}
    if(rc>=0)rc=dw_bg_rpc(DW_B_RECV_RIGHT,id,nfd>=0,!!(flags&LINUX_MSG_PEEK)?MSG_PEEK:0,wait,NULL,buf,len,&r);
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    if(rc>=0){
        *output=(r.flags&MSG_TRUNC?LINUX_MSG_TRUNC:0)|(r.flags&MSG_CTRUNC?LINUX_MSG_CTRUNC:0);
        if(r.first){
            struct dw_seq_guest_slot *same=NULL;
            for(size_t j=0;j<DW_SEQ_GUEST_SLOTS;j++)if(dw_seq_guest_slots[j].used&&dw_seq_guest_slots[j].broker_id==r.first){same=&dw_seq_guest_slots[j];break;}
            if(nfd>=0&&!same){dw_bg_publish(dst,nfd,r.first);dst->named=!!r.second;*received=nfd;nfd=-1;}
            else if(nfd>=0&&same){
                /* Existing local OFD already owns a broker reference. */
                for(size_t j=0;j<DW_SEQ_ALIAS_MAX;j++)if(!dw_seq_aliases[j].used){
                    dw_seq_aliases[j]=(struct dw_seq_alias){.used=true,.fd=nfd,.slot=same};*received=nfd;nfd=-1;break;
                }
                (void)dw_bg_close(r.first);
            }else (void)dw_bg_close(r.first);
            if(*received<0)*output|=LINUX_MSG_CTRUNC;
        }
        rc=(flags&LINUX_MSG_TRUNC)?(int)r.reserved:r.result;
    }
    if(nfd>=0)dw_close_registered_locked(nfd);
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;
}

_Static_assert(DW_GUEST_MULTI_RIGHTS==DW_BROKER_RIGHTS_MAX,"rights vector ABI");
bool dw_seq_guest_multi_rights(void){const char *v=getenv("DARWIN_WSL_BROKER_MULTI_RIGHTS_EXPERIMENTAL");return dw_seq_guest_rights_enabled()&&v&&!strcmp(v,"1");}
bool dw_seq_guest_batch_time(void){const char *v=getenv("DARWIN_WSL_BROKER_BATCH_TIME_EXPERIMENTAL");return dw_seq_guest_extended()&&v&&!strcmp(v,"1");}
int dw_seq_guest_send_rights(int fd,const void *buf,size_t len,int flags,const int *fds,size_t count){
    if(!dw_seq_guest_multi_rights()||proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    if(!count||count>DW_GUEST_MULTI_RIGHTS)return -LINUX_EINVAL;
    if(flags&~(LINUX_MSG_DONTWAIT|LINUX_MSG_NOSIGNAL|LINUX_MSG_EOR))return -LINUX_EOPNOTSUPP;
    if(len>DW_SEQ_MAX)return -LINUX_EMSGSIZE;
    for(size_t j=0;j<count;j++)if(!dw_guest_fd_registered(fds[j]))return -LINUX_EBADF;
    struct dw_broker_request q={.op=DW_B_SEND_RIGHTS,.target=count,.length=(uint32_t)len};struct dw_broker_reply r;
    pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_bg_named_slot(fd);q.handle=s?s->broker_id:0;
    for(size_t j=0;j<count;j++){struct dw_seq_guest_slot *x=dw_bg_named_slot(fds[j]);q.rights[j]=x?x->broker_id:0;}
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    if(!q.handle)return -LINUX_EOPNOTSUPP;
    for(size_t j=0;j<count;j++)if(!q.rights[j])return -LINUX_EOPNOTSUPP;
    if(!(flags&LINUX_MSG_DONTWAIT)){int rc=dw_bg_rpc(DW_B_GETFL,q.handle,0,0,0,NULL,NULL,0,&r);if(rc<0)return rc;q.timeout_ms=dw_bg_wait_from_flags(&r,true);}
    const char *gc=getenv("DARWIN_WSL_BROKER_RIGHTS_GC_EXPERIMENTAL");if(gc&&!strcmp(gc,"1"))q.flags=DW_B_RIGHT_CYCLES;
    if(dw_broker_call(dw_bg_control[dw_bg_index],&q,buf,&r,NULL,0)<0)return -darwin_to_linux_errno(errno);
    return r.result;
}
int dw_seq_guest_recv_rights(int fd,void *buf,size_t len,int flags,int *output,int *fds,size_t cap,size_t *count){
    *count=0;
    if(!dw_seq_guest_multi_rights()||proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    if(flags&~(LINUX_MSG_DONTWAIT|LINUX_MSG_PEEK|LINUX_MSG_TRUNC|LINUX_MSG_CMSG_CLOEXEC))return -LINUX_EOPNOTSUPP;
    if(cap>DW_GUEST_MULTI_RIGHTS)cap=DW_GUEST_MULTI_RIGHTS;
    if(len>DW_SEQ_MAX)len=DW_SEQ_MAX;
    pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_bg_named_slot(fd);uint64_t id=s?s->broker_id:0;
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    if(!id)return -LINUX_EOPNOTSUPP;
    struct dw_broker_request q={.op=DW_B_RECV_RIGHTS,.handle=id,.target=cap,.length=(uint32_t)len,.flags=(flags&LINUX_MSG_PEEK)?MSG_PEEK:0};struct dw_broker_reply r;
    if(!(flags&LINUX_MSG_DONTWAIT)){int rc=dw_bg_rpc(DW_B_GETFL,id,0,0,0,NULL,NULL,0,&r);if(rc<0)return rc;q.timeout_ms=dw_bg_wait_from_flags(&r,false);}
    if(dw_broker_call(dw_bg_control[dw_bg_index],&q,NULL,&r,buf,len)<0)return -darwin_to_linux_errno(errno);
    if(r.right_count>cap||r.right_count>DW_GUEST_MULTI_RIGHTS)return -LINUX_EIO;
    *output=(r.flags&MSG_TRUNC?LINUX_MSG_TRUNC:0)|(r.flags&MSG_CTRUNC?LINUX_MSG_CTRUNC:0);
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    bool truncated=false;
    for(size_t j=0;j<r.right_count;j++){
        uint64_t target=r.rights[j];struct dw_seq_guest_slot *same=NULL,*dst=NULL;
        for(size_t k=0;k<DW_SEQ_GUEST_SLOTS;k++)if(dw_seq_guest_slots[k].used&&dw_seq_guest_slots[k].broker_id==target){same=&dw_seq_guest_slots[k];break;}
        if(!truncated){
            if(same){
                struct dw_seq_alias *alias=NULL;for(size_t k=0;k<DW_SEQ_ALIAS_MAX;k++)if(!dw_seq_aliases[k].used){alias=&dw_seq_aliases[k];break;}
                if(alias){int n=syswrap(fcntl(same->fd,F_DUPFD_CLOEXEC,0));if(n>=0){int rc=in_userfd(n)?register_fd(n,!!(flags&LINUX_MSG_CMSG_CLOEXEC)):-LINUX_EMFILE;if(rc>=0){*alias=(struct dw_seq_alias){.used=true,.fd=n,.slot=same};fds[(*count)++]=n;}else{close(n);truncated=true;}}else truncated=true;}else truncated=true;
                (void)dw_bg_close(target);
            }else{
                int n=dw_bg_newfd(!!(flags&LINUX_MSG_CMSG_CLOEXEC),&dst);
                if(n>=0){dw_bg_publish(dst,n,target);dst->named=!!(r.named_mask&(1u<<j));fds[(*count)++]=n;}
                else{truncated=true;(void)dw_bg_close(target);}
            }
        }else (void)dw_bg_close(target);
    }
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    if(truncated)*output|=LINUX_MSG_CTRUNC;
    return (flags&LINUX_MSG_TRUNC)?(int)r.reserved:r.result;
}
/* An event-driven, bounded read wait. No extra guest-visible descriptor. */
int dw_seq_guest_wait_read(int fd,int ms){
    if(!dw_seq_guest_batch_time()||proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
    if(ms<0||ms>DW_BROKER_MAX_WAIT_MS)return -LINUX_EINVAL;
    pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_bg_named_slot(fd);uint64_t id=s?s->broker_id:0;
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    if(!id)return -LINUX_EOPNOTSUPP;
    struct dw_broker_reply r;int rc=dw_bg_rpc(DW_B_GETFL,id,0,0,0,NULL,NULL,0,&r);if(rc<0)return rc;
    if(r.result)return -LINUX_EAGAIN;
    bool socket_limit=dw_bg_timeout_enabled()&&r.first&&r.first<(uint64_t)ms;
    if(socket_limit)ms=(int)r.first;
    rc=dw_bg_rpc(DW_B_WAIT_READ,id,0,0,ms,NULL,NULL,0,&r);
    return rc==-LINUX_EAGAIN?(socket_limit?-LINUX_EAGAIN:0):rc<0?rc:1;
}
static int dw_seq_guest_dup_flags(int fd,unsigned long minimum,bool cloexec) {
    if (minimum>INT_MAX || !in_userfd((int)minimum)) return -LINUX_EINVAL;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);
    int ret=-LINUX_EBADF;
    if(!wsl026c_fd_allowed(minimum)){ret=-LINUX_EINVAL;goto done;}
    if (!s) goto done;
    struct dw_seq_alias *a=NULL;
    for (size_t i=0;i<DW_SEQ_ALIAS_MAX;i++) if (!dw_seq_aliases[i].used) {a=&dw_seq_aliases[i];break;}
    if (!a) {ret=-LINUX_EMFILE;goto done;}
    int n=syswrap(fcntl(fd,F_DUPFD_CLOEXEC,(int)minimum));
    if (n<0) {ret=n;goto done;}
    if (!in_userfd(n)) {close(n);ret=-LINUX_EMFILE;goto done;}
    ret=register_fd(n,cloexec);
    if (ret<0) {close(n);goto done;}
    *a=(struct dw_seq_alias){true,n,s};ret=n;
done:
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
static int dw_seq_guest_dup_cloexec(int fd,unsigned long minimum) {
    return dw_seq_guest_dup_flags(fd,minimum,true);
}
static bool dw_seq_guest_inherit_enabled(void) {
    const char *s=getenv("DARWIN_WSL_SEQFD_INHERIT_EXPERIMENTAL");
    return s && !strcmp(s,"1");
}
static int dw_seq_guest_fdflags(int fd,bool set,bool cloexec) {
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    int ret=-LINUX_EBADF;
    if (dw_seq_lookup_locked(fd) && dw_seq_exact_registered_locked(fd)) {
        if (set) { dw_seq_guest_set_cloexec_locked(fd,cloexec); ret=0; }
        else ret=dw_seq_guest_get_cloexec_locked(fd)?FD_CLOEXEC:0;
    }
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
bool dw_seq_guest_is_locked(int fd) { return dw_seq_lookup_locked(fd)!=NULL; }
static bool dw_seq_pair_029e_enabled(void) {
    const char *v=getenv("DARWIN_WSL_SEQPAIR_029E");
    return !dw_bg_mode && v && !strcmp(v,"1");
}
static bool dw_seq_guest_enabled(void) {
    const char *s=getenv("DARWIN_WSL_SEQPACKET_EXPERIMENTAL");
    return dw_seq_pair_029e_enabled() || (s && !strcmp(s,"1"));
}
/* No concurrent guest task can access this registry in this experiment.
 * Do not reacquire fdtable_lock in predicates (dup already holds it). */
bool dw_seq_guest_is(int fd) {
    return dw_seq_guest_enabled() && proc.nr_tasks==1 && dw_seq_guest_is_locked(fd);
}
bool dw_seq_guest_active(void) {
    if (dw_seq_ep_active()) return true;
    if (!dw_seq_guest_enabled()) return false;
    for (size_t i=0;i<DW_SEQ_GUEST_SLOTS;i++) if (dw_seq_guest_slots[i].used) return true;
    return false;
}
static bool dw_seq_reset_enabled(void) {
    const char *opt=getenv("DARWIN_WSL_SEQRESET_EXPERIMENTAL");
    return opt && !strcmp(opt,"1");
}
static void dw_seq_mark_reset_locked(struct dw_seq_guest_slot *s) {
    if (s && dw_seq_reset_enabled()) s->socket_error=darwin_to_linux_errno(ECONNRESET);
}
static int dw_seq_take_error_locked(struct dw_seq_guest_slot *s) {
    int e=s->socket_error;
    s->socket_error=0;
    return e;
}
/* SO_ERROR copyout must succeed before consuming the pending error. */
int dw_seq_guest_so_error(int fd,gaddr_t val,gaddr_t lenptr) {
    if (!dw_seq_reset_enabled() && !dw_bg_mode) return -LINUX_EOPNOTSUPP;
    int32_t cap;
    if (dw_copy_from_user(&cap,lenptr,sizeof cap)) return -LINUX_EFAULT;
    if (cap<0) return -LINUX_EINVAL;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);
    int ret=-LINUX_EBADF;
    if (s) {
        int32_t value=s->socket_error;
        uint32_t used=(uint32_t)cap<sizeof value?(uint32_t)cap:sizeof value;
        if(s->broker_id){
            struct dw_broker_reply r;
            if(dw_check_user_write(lenptr,sizeof used)||(used&&dw_check_user_write(val,used)))ret=-LINUX_EFAULT;
            else if((ret=dw_bg_rpc(DW_B_ERROR,s->broker_id,0,0,0,NULL,NULL,0,&r))==0){value=r.result?darwin_to_linux_errno(r.result):0;if((used&&dw_copy_to_user(val,&value,used))||dw_copy_to_user(lenptr,&used,sizeof used))ret=-LINUX_EFAULT;}
            pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return ret;
        }
        if (dw_check_user_write(lenptr,sizeof used) || (used && dw_check_user_write(val,used)) ||
            (used && dw_copy_to_user(val,&value,used)) || dw_copy_to_user(lenptr,&used,sizeof used)) ret=-LINUX_EFAULT;
        else { (void)dw_seq_take_error_locked(s); dw_seq_ep_refresh_locked(s->fd,0); ret=0; }
    }
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
static void dw_seq_guest_forget_locked(int fd) {
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);
    if (s) {
        /* An alias close must not change the open file description. */
        if (s->fd!=fd) {
            for (size_t i=0;i<DW_SEQ_ALIAS_MAX;i++)
                if (dw_seq_aliases[i].used && dw_seq_aliases[i].fd==fd) {
                    memset(&dw_seq_aliases[i],0,sizeof dw_seq_aliases[i]);return;
                }
        }
        for (size_t i=0;i<DW_SEQ_ALIAS_MAX;i++)
            if (dw_seq_aliases[i].used && dw_seq_aliases[i].slot==s) {
                s->fd=dw_seq_aliases[i].fd;
                memset(&dw_seq_aliases[i],0,sizeof dw_seq_aliases[i]);return;
            }
        /* Last public reference: remove watches before slot reuse. */
        dw_seq_ep_forget_slot_locked(s);
        if(s->broker_id){(void)dw_bg_close(s->broker_id);memset(s,0,sizeof *s);return;}
        /* Pending server endpoints belong to the listener until accept.
           Drop them only when the last listener alias closes. */
        for (unsigned int i=0;i<s->pending_count;i++) {
            struct dw_seq_guest_slot *pending=s->pending[i];
            struct dw_seq_guest_slot *client=pending->peer;
            if (client) { dw_seq_mark_reset_locked(client); client->peer=NULL; }
            pending->peer=NULL;
            dw_seq_private_close_locked(&pending->endpoint);
            pending->used=false;
            if (client) dw_seq_ep_refresh_locked(client->fd,0);
        }
        s->pending_count=0;
        /* Remove the reciprocal association before either slot is reusable. */
        struct dw_seq_guest_slot *peer=s->peer;
        if (peer) { if (s->queued_records) dw_seq_mark_reset_locked(peer); peer->peer=NULL; }
        s->peer=NULL;
        dw_seq_private_close_locked(&s->endpoint);
        s->used=false;
        if (peer) dw_seq_ep_refresh_locked(peer->fd,0);
    }
}
/* Exact public-number replacement, single guest task; host CLOEXEC always.
 * All capacity/ownership checks precede the destructive host dup2.
 * Do not overwrite an ordinary native descriptor or an unregistered host fd.
 */
static int dw_seq_guest_replace_flags(int oldfd,int newfd,bool cloexec) {
    if (oldfd==newfd) return -LINUX_EINVAL;
    if (!in_userfd(oldfd)||!in_userfd(newfd)) return -LINUX_EBADF;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    int ret=-LINUX_EBADF;
    if(!wsl026c_fd_allowed((unsigned long)newfd))goto done;
    struct dw_seq_guest_slot *src=dw_seq_lookup_locked(oldfd);
    struct dw_seq_guest_slot *dst=dw_seq_lookup_locked(newfd);
    if (!src || fcntl(oldfd,F_GETFD)<0) goto done;
    bool occupied=dw_seq_exact_registered_locked(newfd);
    if (dst && !occupied) goto done;
    if (occupied && !dst) {ret=-LINUX_EOPNOTSUPP;goto done;}
    if (!occupied) {
        errno=0;
        if (fcntl(newfd,F_GETFD)>=0 || errno!=EBADF) {ret=-LINUX_EOPNOTSUPP;goto done;}
    }
    if (src==dst) {dw_seq_guest_set_cloexec_locked(newfd,cloexec);ret=newfd;goto done;}
    struct dw_seq_alias *a=NULL;
    for (size_t i=0;i<DW_SEQ_ALIAS_MAX;i++)
        if (!dw_seq_aliases[i].used) {a=&dw_seq_aliases[i];break;}
    if (!a && dst) {
        /* Closing a secondary alias, or promoting one for the primary,
           frees its record. Match exactly the order used by forget. */
        for (size_t i=0;i<DW_SEQ_ALIAS_MAX;i++)
            if (dw_seq_aliases[i].used &&
                (dst->fd==newfd ? dw_seq_aliases[i].slot==dst : dw_seq_aliases[i].fd==newfd)) {
                a=&dw_seq_aliases[i];break;
            }
    }
    if (!a) {ret=-LINUX_EMFILE;goto done;}
    ret=syswrap(dup2(oldfd,newfd));
    if (ret<0) goto done;
    /* The guest cannot fork or create threads while a virtual endpoint lives.
       Host dup2 does not set CLOEXEC; keep the two calls under the table lock. */
    ret=syswrap(fcntl(newfd,F_SETFD,FD_CLOEXEC));
    if (ret<0) {
        if (occupied) dw_close_registered_locked(newfd); else close(newfd);
        goto done;
    }
    if (occupied) {
        /* Host dup2 already closed the old public placeholder. Never close
           newfd again. Keep the existing table entry; update the guest CLOEXEC bit. */
        dw_seq_exact_forget_metadata_locked(newfd);
        dw_seq_guest_forget_locked(newfd);
        dw_seq_guest_set_cloexec_locked(newfd,cloexec);
    } else {
        ret=register_fd(newfd,cloexec);
        if (ret<0) {close(newfd);goto done;}
    }
    *a=(struct dw_seq_alias){true,newfd,src};
    ret=newfd;
done:
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
static int dw_seq_guest_replace_cloexec(int oldfd,int newfd) {
    return dw_seq_guest_replace_flags(oldfd,newfd,true);
}
int dw_seq_guest_pair(int type,int protocol,gaddr_t out) {
    if (!dw_seq_guest_enabled()) return -LINUX_EPROTONOSUPPORT;
    if (protocol && !((dw_seq_pair_029e_enabled() || dw_seq_broker_pair_029f_enabled()) && protocol==1)) return -LINUX_EPROTONOSUPPORT;
    if(dw_bg_mode)return dw_bg_pair(type,protocol,out);
    if (type!=(LINUX_SOCK_SEQPACKET|LINUX_SOCK_NONBLOCK|LINUX_SOCK_CLOEXEC))
        return -LINUX_EOPNOTSUPP;
    /* This first ABI deliberately does not support creating threads/forking
       while endpoints exist. Existing multithreaded guests cannot opt in. */
    if (proc.nr_tasks!=1) return -LINUX_EOPNOTSUPP;
    bool pair_029e=dw_seq_pair_029e_enabled();
    uint32_t pair_cred[3]={0};
    if(pair_029e){
        pair_cred[0]=(uint32_t)getpid();
        wsl_cred_getowner(&pair_cred[1],&pair_cred[2]);
    }
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *slots[2]={NULL,NULL};
    for (size_t i=0;i<DW_SEQ_GUEST_SLOTS;i++) if (!dw_seq_guest_slots[i].used) {
        if (!slots[0]) slots[0]=&dw_seq_guest_slots[i];
        else {slots[1]=&dw_seq_guest_slots[i];break;}
    }
    int ret=-LINUX_EMFILE, fds[2]={-1,-1};
    bool registered[2]={false,false};
    struct dw_seq a,b;
    dw_seq_private_init(&a); dw_seq_private_init(&b);
    if (!slots[1]) goto done;
    ret=dw_seq_private_pair_locked(&a,&b);
    if (ret<0) goto done;
    for (int i=0;i<2;i++) {
        fds[i]=syswrap(socket(AF_UNIX,SOCK_STREAM,0));
        if (fds[i]<0) {ret=fds[i];goto done;}
        if (!in_userfd(fds[i])) {ret=-LINUX_EMFILE;goto done;}
        ret=syswrap(fcntl(fds[i],F_SETFD,FD_CLOEXEC));
        if (ret<0) goto done;
        ret=syswrap(fcntl(fds[i],F_SETFL,O_NONBLOCK));
        if (ret<0) goto done;
        ret=register_fd(fds[i],true);
        if (ret<0) goto done;
        registered[i]=true;
    }
    if (dw_copy_to_user(out,fds,sizeof fds)) {ret=-LINUX_EFAULT;goto done;}
    *slots[0]=(struct dw_seq_guest_slot){.used=true,.fd=fds[0],.endpoint=a};
    *slots[1]=(struct dw_seq_guest_slot){.used=true,.fd=fds[1],.endpoint=b};
    slots[0]->peer=slots[1];slots[1]->peer=slots[0];
    if(pair_029e)for(unsigned i=0;i<2;i++){
        slots[i]->pair_029e=true;
        memcpy(slots[i]->pair_cred,pair_cred,sizeof pair_cred);
    }
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return 0;
done:
    for (int i=0;i<2;i++) if (fds[i]>=0) {
        if (registered[i]) dw_close_registered_locked(fds[i]);
        else close(fds[i]);
    }
    dw_seq_private_close_locked(&a);dw_seq_private_close_locked(&b);
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
/* Named namespace stage 1: binary abstract names, per engine, single task.
 * No host pathname or native abstract registry entry is created. */
bool dw_seq_named_enabled(void) {
    const char *s=getenv("DARWIN_WSL_SEQNAMED_EXPERIMENTAL");
    return dw_bg_mode || (s && !strcmp(s,"1"));
}
int dw_seq_named_socket(int type,int protocol) {
    if(dw_bg_named())return dw_bg_named_socket(type,protocol);
    if (!dw_seq_guest_enabled() || protocol) return -LINUX_EPROTONOSUPPORT;
    if (dw_bg_mode || !dw_seq_named_enabled() || proc.nr_tasks!=1 ||
        type!=(LINUX_SOCK_SEQPACKET|LINUX_SOCK_NONBLOCK|LINUX_SOCK_CLOEXEC))
        return -LINUX_EOPNOTSUPP;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=NULL;
    for (size_t i=0;i<DW_SEQ_GUEST_SLOTS;i++) if (!dw_seq_guest_slots[i].used) {s=&dw_seq_guest_slots[i];break;}
    int ret=-LINUX_EMFILE,fd=-1;
    if (!s) goto done;
    fd=syswrap(socket(AF_UNIX,SOCK_STREAM,0));
    if (fd<0) {ret=fd;goto done;}
    if (!in_userfd(fd)) goto done;
    ret=syswrap(fcntl(fd,F_SETFD,FD_CLOEXEC));if(ret<0) goto done;
    ret=syswrap(fcntl(fd,F_SETFL,O_NONBLOCK));if(ret<0) goto done;
    ret=register_fd(fd,true);if(ret<0) goto done;
    *s=(struct dw_seq_guest_slot){.used=true,.fd=fd,.named=true};
    dw_seq_private_init(&s->endpoint);
    ret=fd;fd=-1;
done:
    if(fd>=0) close(fd);
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
int dw_seq_named_bind(int fd,gaddr_t addr,int len) {
    if(dw_bg_named())return dw_bg_named_address(fd,addr,(uint64_t)len,false);
    pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *initial=dw_seq_lookup_locked(fd);
    int gate=!initial?-LINUX_EBADF:!initial->named?-LINUX_EOPNOTSUPP:0;
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    if(gate) return gate;
    unsigned char name[110];
    /* Autobind, pathname sockets and zero-length names are not enabled. */
    if (len<2 || len>(int)sizeof name) return -LINUX_EINVAL;
    if (dw_copy_from_user(name,addr,(size_t)len)) return -LINUX_EFAULT;
    if (name[0]!=1 || name[1]!=0) return -LINUX_EINVAL;
    if (len<4 || name[2]!=0) return -LINUX_EOPNOTSUPP;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);
    int ret=-LINUX_EBADF;
    if (!s) goto done;
    if (!s->named || s->connected) {ret=-LINUX_EOPNOTSUPP;goto done;}
    if (s->name_len) {ret=-LINUX_EINVAL;goto done;}
    for (size_t i=0;i<DW_SEQ_GUEST_SLOTS;i++) {
        struct dw_seq_guest_slot *other=&dw_seq_guest_slots[i];
        if(other->used && other->name_bound && other->name_len==(unsigned)len &&
            !memcmp(other->name,name,(size_t)len)) {ret=-LINUX_EADDRINUSE;goto done;}
    }
    memcpy(s->name,name,(size_t)len);s->name_len=(unsigned)len;s->name_bound=true;ret=0;
done:
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
/* Options are attached to the virtual OFD, never inferred from the native
 * placeholder. An alias and a disconnected surviving endpoint retain them. */
int dw_seq_pair_getsockopt_029e(int fd,int opt,gaddr_t addr,gaddr_t lenptr) {
    uint32_t data[3]={0};uint32_t size=sizeof data[0];
    pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);
    int rc=-LINUX_ENOSYS;
    if(s && s->pair_029e && (!s->broker_id || dw_seq_broker_pair_029f_enabled())){
        switch(opt){
        case 17: memcpy(data,s->pair_cred,sizeof data);size=sizeof data;rc=0;break;
        case 38: data[0]=0;rc=0;break; /* SO_PROTOCOL */
        case 39: data[0]=1;rc=0;break; /* SO_DOMAIN */
        case LINUX_SO_ACCEPTCONN: data[0]=0;rc=0;break;
        }
    }
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    if(rc)return rc;
    int32_t cap;
    if(dw_copy_from_user(&cap,lenptr,sizeof cap))return -LINUX_EFAULT;
    if(cap<0)return -LINUX_EINVAL;
    uint32_t used=(uint32_t)cap<size?(uint32_t)cap:size;
    if(used && dw_copy_to_user(addr,data,used))return -LINUX_EFAULT;
    return dw_copy_to_user(lenptr,&used,sizeof used)?-LINUX_EFAULT:0;
}
int dw_seq_named_getname(int fd,gaddr_t addr,gaddr_t lenptr,bool peer) {
    if(dw_bg_named()||dw_seq_guest_extended())return dw_bg_named_getname(fd,addr,lenptr,peer);
    unsigned char name[110]={1,0};
    unsigned int len=2;
    pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);
    int ret=!s?-LINUX_EBADF:(!s->named&&!s->pair_029e)?-LINUX_EOPNOTSUPP:(peer && !s->connected && !s->pair_029e)?-LINUX_ENOTCONN:0;
    if (!ret && peer && s->peer_name_len) {len=s->peer_name_len;memcpy(name,s->peer_name,len);}
    if (!ret && !peer && s->name_len) {len=s->name_len;memcpy(name,s->name,len);}
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    if (ret) return ret;
    int32_t cap;
    if (dw_copy_from_user(&cap,lenptr,sizeof cap)) return -LINUX_EFAULT;
    if (cap<0) return -LINUX_EINVAL;
    size_t n=(unsigned)cap<len?(unsigned)cap:len;
    if (n && dw_copy_to_user(addr,name,n)) return -LINUX_EFAULT;
    return dw_copy_to_user(lenptr,&len,sizeof len)?-LINUX_EFAULT:0;
}
/* Stage 2a: listener state is attached to the OFD, never the alias. */
bool dw_seq_listener_enabled(void) {
    const char *s=getenv("DARWIN_WSL_SEQLISTEN_EXPERIMENTAL");
    return dw_bg_named() || (dw_seq_named_enabled() && s && !strcmp(s,"1"));
}
int dw_seq_listener_listen(int fd,int backlog) {
    if(dw_bg_named())return dw_bg_named_listen(fd,backlog);
    if (!dw_seq_listener_enabled()) return -LINUX_EOPNOTSUPP;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);
    int ret=!s?-LINUX_EBADF:(!s->named || !s->name_len || s->connected)?-LINUX_EINVAL:0;
    if (!ret) {
        /* Match Linux's unsigned backlog clamp, with a local cap.
           Admission also checks actual free endpoint and private FD capacity. */
        unsigned int cap=(unsigned int)backlog;
        if (cap>DW_SEQ_GUEST_SLOTS-1) cap=DW_SEQ_GUEST_SLOTS-1;
        s->listen_backlog=cap;
        s->listening=true;
        dw_seq_ep_refresh_locked(s->fd,0);
    }
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
int dw_seq_listener_accept_empty(int fd) {
    if (!dw_seq_listener_enabled()) return -LINUX_EOPNOTSUPP;
    pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);
    int ret=!s?-LINUX_EBADF:!s->listening?-LINUX_EINVAL:s->pending_count?-LINUX_EOPNOTSUPP:-LINUX_EAGAIN;
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
int dw_seq_listener_acceptconn(int fd) {
    if(dw_bg_named()){struct dw_seq_guest_slot *s=dw_bg_named_slot(fd);if(!s)return -LINUX_EBADF;struct dw_broker_reply r;int rc=dw_bg_rpc(DW_B_ACCEPTCONN,s->broker_id,0,0,0,NULL,NULL,0,&r);return rc<0?rc:r.result;}
    pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);
    int ret=!s?-LINUX_EBADF:(int)s->listening;
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
/* Stage 2b: successful connect owns a transport pair. The server half is
 * held in the listener FIFO with no guest FD; accept is deliberately gated.
 * All allocation and publication are under the same fdtable lock. */
static bool dw_seq_queue_enabled(void) {
    const char *s=getenv("DARWIN_WSL_SEQQUEUE_EXPERIMENTAL");
    return dw_seq_listener_enabled() && s && !strcmp(s,"1");
}
int dw_seq_named_connect(int fd,gaddr_t addr,uint64_t len) {
    if(dw_bg_named())return dw_bg_named_address(fd,addr,len,true);
    if (!dw_seq_queue_enabled()) return -LINUX_EOPNOTSUPP;
    unsigned char name[110];
    if (len<2 || len>sizeof name) return -LINUX_EINVAL;
    if (dw_copy_from_user(name,addr,(size_t)len)) return -LINUX_EFAULT;
    if (name[0]!=1 || name[1]!=0) return -LINUX_EINVAL;
    if (len<4 || name[2]!=0) return -LINUX_EOPNOTSUPP;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd),*listener=NULL,*pending=NULL;
    int ret=-LINUX_EBADF;
    if (!s) goto done;
    if (!s->named) {ret=-LINUX_EOPNOTSUPP;goto done;}
    if (s->connected) {ret=-LINUX_EISCONN;goto done;}
    if (s->listening) {ret=-LINUX_EINVAL;goto done;}
    for (unsigned int i=0;i<DW_SEQ_GUEST_SLOTS;i++) {
        struct dw_seq_guest_slot *v=&dw_seq_guest_slots[i];
        if (!v->used && !pending) pending=v;
        if (v->used && v->name_bound && v->name_len==len && !memcmp(v->name,name,(size_t)len)) listener=v;
    }
    if (!listener || !listener->listening) {ret=-LINUX_ECONNREFUSED;goto done;}
    /* Linux AF_UNIX admits backlog+1 pending records, including backlog=0. */
    if (listener->pending_count>listener->listen_backlog || listener->pending_count>=DW_SEQ_GUEST_SLOTS) {ret=-LINUX_EAGAIN;goto done;}
    if (!pending) {ret=-LINUX_EMFILE;goto done;}
    struct dw_seq a,b;
    ret=dw_seq_private_pair_locked(&a,&b);
    if (ret<0) goto done;
    *pending=(struct dw_seq_guest_slot){.used=true,.fd=-1,.endpoint=b,.peer=s,.named=true,.connected=true};
    s->endpoint=a;s->peer=pending;s->connected=true;
    s->peer_name_len=(unsigned int)len;memcpy(s->peer_name,name,(size_t)len);
    pending->peer_name_len=s->name_len;memcpy(pending->peer_name,s->name,s->name_len);
    pending->name_len=listener->name_len;
    memcpy(pending->name,listener->name,listener->name_len);
    listener->pending[listener->pending_count++]=pending;
    dw_seq_ep_refresh_locked(s->fd,0x104);
    dw_seq_ep_refresh_locked(listener->fd,0x41);
    ret=0;
done:
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
/* Stage 3a: publish a pending endpoint without reallocating its transport.
 * Only nonblocking accepted sockets are supported. Guest CLOEXEC may be
 * cleared under the independently validated inheritance gate. */
int dw_seq_named_accept4(int fd,gaddr_t addr,gaddr_t lenptr,int flags) {
    if(dw_bg_named())return dw_bg_named_accept(fd,addr,lenptr,flags);
    const char *opt=getenv("DARWIN_WSL_SEQACCEPT_EXPERIMENTAL");
    if (!dw_seq_queue_enabled() || !opt || strcmp(opt,"1")) return -LINUX_EOPNOTSUPP;
    if (flags & ~(LINUX_SOCK_NONBLOCK|LINUX_SOCK_CLOEXEC)) return -LINUX_EINVAL;
    bool ce=(flags&LINUX_SOCK_CLOEXEC)!=0;
    if (!(flags&LINUX_SOCK_NONBLOCK) || (!ce && !dw_seq_guest_inherit_enabled())) return -LINUX_EOPNOTSUPP;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);
    int ret=-LINUX_EBADF,n=-1;
    if (!s) goto done;
    if (!s->listening) {ret=-LINUX_EINVAL;goto done;}
    if (!s->pending_count) {ret=-LINUX_EAGAIN;goto done;}
    struct dw_seq_guest_slot *p=s->pending[0];
    unsigned char name[110]={1,0};
    unsigned int len=2; size_t used=0;
    if (addr) {
        int32_t cap;
        if (p->peer_name_len) {len=p->peer_name_len;memcpy(name,p->peer_name,len);}
        if (dw_copy_from_user(&cap,lenptr,sizeof cap)) {ret=-LINUX_EFAULT;goto done;}
        if (cap<0) {ret=-LINUX_EINVAL;goto done;}
        used=(unsigned)cap<len?(unsigned)cap:len;
        if (dw_check_user_write(lenptr,sizeof len) || (used && dw_check_user_write(addr,used))) {ret=-LINUX_EFAULT;goto done;}
    }
    n=syswrap(socket(AF_UNIX,SOCK_STREAM,0));
    if (n<0) {ret=n;goto done;}
    if (!in_userfd(n)) {ret=-LINUX_EMFILE;goto done;}
    ret=syswrap(fcntl(n,F_SETFD,FD_CLOEXEC));if(ret<0)goto done;
    ret=syswrap(fcntl(n,F_SETFL,O_NONBLOCK));if(ret<0)goto done;
    ret=register_fd(n,ce);if(ret<0)goto done;
    if (addr && ((used && dw_copy_to_user(addr,name,used)) || dw_copy_to_user(lenptr,&len,sizeof len))) {
        dw_close_registered_locked(n);n=-1;ret=-LINUX_EFAULT;goto done;
    }
    p->fd=n;
    --s->pending_count;
    memmove(s->pending,s->pending+1,s->pending_count*sizeof s->pending[0]);
    s->pending[s->pending_count]=NULL;
    dw_seq_ep_refresh_locked(s->fd,0);
    ret=n;n=-1;
done:
    if (n>=0) close(n);
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
int dw_seq_guest_send(int fd,const void *buf,size_t len,int flags) {
    if (flags & ~(LINUX_MSG_DONTWAIT|LINUX_MSG_NOSIGNAL|LINUX_MSG_EOR)) return -LINUX_EOPNOTSUPP;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);
    if(s&&s->broker_id){pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return dw_bg_io(s,true,(void*)buf,len,flags,NULL);}
    int ret=!s ? -LINUX_EBADF : (s->named && !s->connected) ? -LINUX_ENOTCONN : s->socket_error ? -dw_seq_take_error_locked(s) : !s->peer ? -LINUX_EPIPE :
        syswrap(dw_seq_send(&s->endpoint,buf,len,NULL,0));
    if (s) {
        dw_seq_ep_refresh_locked(s->fd,0);
        if (ret>=0 && s->peer) { ++s->peer->queued_records; dw_seq_ep_refresh_locked(s->peer->fd,0x41); }
    }
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
int dw_seq_guest_recv(int fd,void *buf,size_t len,int flags,int *output) {
    if (flags & ~(LINUX_MSG_DONTWAIT|LINUX_MSG_PEEK|LINUX_MSG_TRUNC|LINUX_MSG_CMSG_CLOEXEC)) return -LINUX_EOPNOTSUPP;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);
    int ret=-LINUX_EBADF;
    if(s&&s->broker_id){pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return dw_bg_io(s,false,buf,len,flags,output);}
    if (s && s->named && !s->connected) ret=-LINUX_ENOTCONN;
    else if (s && s->socket_error) ret=-dw_seq_take_error_locked(s);
    else if (s) {
        struct dw_seq_result r;
        ret=syswrap(dw_seq_recv(&s->endpoint,buf,len,!!(flags&LINUX_MSG_PEEK),0,&r));
        if (!ret) {
            *output=(r.flags&MSG_TRUNC?LINUX_MSG_TRUNC:0)|(r.flags&MSG_CTRUNC?LINUX_MSG_CTRUNC:0);
            /* Data was consumed; an internal credit fault is not an ordinary
               receive error. Flag it diagnostically; do not retry consumed data. */
            if (r.credit_error) fprintf(stderr,"SEQ_GUEST_CREDIT_ERROR=%d\n",r.credit_error);
            ret=(int)((flags&LINUX_MSG_TRUNC)?r.length:r.copied);
            if (!(flags&LINUX_MSG_PEEK) && !r.eof) {
                if (s->queued_records) --s->queued_records;
                if (s->peer) dw_seq_ep_refresh_locked(s->peer->fd,(r.credit_error || r.credit_abandoned)?0:0x104);
            }
        }
    }
    if (s) dw_seq_ep_refresh_locked(s->fd,0);
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
int dw_seq_guest_shutdown(int fd,int how) {
    bool extended=dw_seq_guest_extended();
    if(extended){if(how<0||how>2)return -LINUX_EINVAL;}else if(how!=SHUT_WR)return -LINUX_EOPNOTSUPP;
    pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);
    if(s&&s->broker_id){struct dw_broker_reply r;int rc=dw_bg_rpc(extended?DW_B_SHUT_RDWR:DW_B_SHUT_WR,s->broker_id,0,extended?(uint32_t)how:0,0,NULL,NULL,0,&r);pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);return rc;}
    bool already_closed=s && s->endpoint.tx_closed;
    int ret=!s ? -LINUX_EBADF : (s->named && !s->connected) ? -LINUX_EOPNOTSUPP : syswrap(dw_seq_shutdown_write(&s->endpoint));
    if (s && ret>=0) {
        dw_seq_ep_refresh_locked(s->fd,already_closed?0:0x104);
        if (s->peer) dw_seq_ep_refresh_locked(s->peer->fd,already_closed?0:0x2041);
    }
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
/* Linux event bits are explicit: the host POLL* ABI is not identical.
 * In this single-task, non-transferable experiment all peer state is local.
 * Readiness queries must never consume payloads or credit tokens. */
static int dw_seq_guest_poll_locked(int fd,unsigned short requested,short *out) {
    enum { IN=0x0001, OUT=0x0004, ERR=0x0008, HUP=0x0010,
           RDNORM=0x0040, WRNORM=0x0100, RDHUP=0x2000 };
    struct dw_seq_guest_slot *s=dw_seq_lookup_locked(fd);
    int ret=0;
    unsigned short ready=0;
    if (!s) {ret=-LINUX_EBADF;goto done;}
    if(s->broker_id){uint64_t rd,wr;return dw_bg_et_snapshot(s,requested,out,&rd,&wr);}
    if (s->named && !s->connected) {ready=s->listening?(s->pending_count?IN|RDNORM:0):OUT|WRNORM|HUP;goto report;}
    bool closed=!s->peer;
    bool read_eof=closed || s->peer->endpoint.tx_closed;
    bool write_eof=s->endpoint.tx_closed;
    struct pollfd data={s->endpoint.data,POLLIN,0};
    int n=poll(&data,1,0);
    if (n<0) {ret=-darwin_to_linux_errno(errno);goto done;}
    if (data.revents&POLLNVAL) {ready|=ERR;goto report;}
    if (read_eof || (data.revents&POLLIN)) ready|=IN|RDNORM;
    if (read_eof) ready|=RDHUP;
    if (closed || (read_eof && write_eof)) ready|=HUP;
    if (closed || write_eof) ready|=OUT|WRNORM; /* send fails immediately */
    else if (requested&(OUT|WRNORM)) {
        n=dw_seq_credit_ready(&s->endpoint);
        if (n<0) {ret=-darwin_to_linux_errno(errno);goto done;}
        if (n) ready|=OUT|WRNORM;
    }
    if (s->socket_error || (!closed && (data.revents&(POLLERR|POLLHUP)))) ready|=ERR;
report:
    *out=(short)(ready&(requested|ERR|HUP));
done:
    return ret;
}
static int dw_seq_guest_poll(int fd,unsigned short requested,short *out) {
    pthread_rwlock_rdlock(&proc.fileinfo.fdtable_lock);
    int ret=dw_seq_guest_poll_locked(fd,requested,out);
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
    return ret;
}
static int dw_seq_guest_iov(int fd,const struct iovec *iov,size_t count,bool sending) {
    size_t total=0;
    for (size_t i=0;i<count;i++) {
        if (iov[i].iov_len>SIZE_MAX-total) return -LINUX_EINVAL;
        total+=iov[i].iov_len;
    }
    if (sending && total>DW_SEQ_MAX) return -LINUX_EMSGSIZE;
    if (!sending && !total) return 0;
    size_t cap=total>DW_SEQ_MAX?DW_SEQ_MAX:total;
    unsigned char *buf=malloc(cap?cap:1);
    if (!buf) return -LINUX_ENOMEM;
    size_t pos=0;
    if (sending) for (size_t i=0;i<count;i++) {
        if (iov[i].iov_len) memcpy(buf+pos,iov[i].iov_base,iov[i].iov_len);
        pos+=iov[i].iov_len;
    }
    int output=0;
    int ret=sending?dw_seq_guest_send(fd,buf,total,0):dw_seq_guest_recv(fd,buf,cap,0,&output);
    if (!sending && ret>0) {
        pos=0;
        for (size_t i=0;i<count && pos<(size_t)ret;i++) {
            size_t n=iov[i].iov_len;
            if (n>(size_t)ret-pos) n=(size_t)ret-pos;
            if (n) memcpy(iov[i].iov_base,buf+pos,n);
            pos+=n;
        }
    }
    free(buf); return ret;
}

bool dw_bg_guest_enabled(void){return dw_bg_mode;}
/* 029f1: only the reviewed dynamic, unnamed socketpair profile. The
 * broker's objects and native PIDFD exports remain different domains. */
bool dw_bg_pidfd_029f1_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_PIDFD_029F1");
    if(!v||strcmp(v,"1")||!dw_seq_broker_pair_029f_enabled()||proc.nr_tasks!=1)return false;
    /* 029f51: opt in only to the dynamic, readiness-enabled shared epoll
     * profile with aliases. The existing fork handoff grants broker IDs;
     * local mixed epoll still fails dw_seq_ep_unshareable(), and virtual
     * descriptors still fail the native PIDFD export guard. */
    const char *shared=getenv("DARWIN_WSL_BROKER_SHARED_EPOLL_EXPERIMENTAL");
    const char *alias=getenv("DARWIN_WSL_BROKER_EP_ALIAS_EXPERIMENTAL");
    const char *pilot=getenv("DARWIN_WSL_BROKER_SHARED_PIDFD_029F51");
    bool shared_on=shared&&!strcmp(shared,"1");
    bool alias_on=alias&&!strcmp(alias,"1");
    bool pilot_on=pilot&&!strcmp(pilot,"1");
    if(shared_on||alias_on||pilot_on){
        if(!shared_on||!alias_on||!pilot_on||!dw_bg_readiness())return false;
    }
    static const char *const excluded[]={
        "DARWIN_WSL_BROKER_NAMED_EXPERIMENTAL",
        "DARWIN_WSL_BROKER_RIGHTS_EXPERIMENTAL",
        "DARWIN_WSL_BROKER_MULTI_RIGHTS_EXPERIMENTAL",
        "DARWIN_WSL_BROKER_RIGHTS_GC_EXPERIMENTAL",
        "DARWIN_WSL_BROKER_VECTOR_WAIT_EXPERIMENTAL",
        "DARWIN_WSL_BROKER_EXTABI_EXPERIMENTAL",
        "DARWIN_WSL_SEQFD_INHERIT_EXPERIMENTAL",
        "DARWIN_WSL_SEQPAIR_029E"
    };
    for(size_t i=0;i<sizeof excluded/sizeof excluded[0];i++){
        const char *s=getenv(excluded[i]);if(s&&!strcmp(s,"1"))return false;
    }
    return true;
}
