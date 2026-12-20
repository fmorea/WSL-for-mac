/* Fixed guest ABI: one Linux int descriptor in an 8-byte aligned cmsghdr. */
_Static_assert(sizeof(l_ulong)==8, "Linux x86_64 ancillary alignment");
_Static_assert(sizeof(struct l_cmsghdr)==16, "Linux x86_64 cmsghdr size");
_Static_assert(offsetof(struct l_cmsghdr,cmsg_level)==8 &&
               offsetof(struct l_cmsghdr,cmsg_type)==12, "Linux cmsghdr offsets");
_Static_assert(sizeof(int)==4 && sizeof(l_int)==4, "Linux SCM_RIGHTS descriptor width");
enum {
    DW_SEQ_RIGHTS_CMSG_LEN = sizeof(struct l_cmsghdr)+sizeof(l_int),
    DW_SEQ_RIGHTS_CMSG_SPACE = (DW_SEQ_RIGHTS_CMSG_LEN+7u)&~7u
};
_Static_assert(DW_SEQ_RIGHTS_CMSG_LEN==20 && DW_SEQ_RIGHTS_CMSG_SPACE==24,
               "Linux SCM_RIGHTS wire size");

/* One aggregate Linux SCM_RIGHTS result; input may contain several headers. */
#define DW_MULTI_CMSG_MAX (16u+4u*DW_GUEST_MULTI_RIGHTS)
#define DW_MULTI_INPUT_MAX (24u*DW_GUEST_MULTI_RIGHTS)
static int dw_seq_parse_rights(const struct l_msghdr *msg,int *fds,size_t *count){
    *count=0;size_t n=msg->msg_controllen;
    if(n>DW_MULTI_INPUT_MAX)return -LINUX_EOPNOTSUPP;
    if(!n)return 0;
    if(msg->msg_control>UINT64_MAX-n)return -LINUX_EFAULT;
    unsigned char wire[DW_MULTI_INPUT_MAX];if(dw_copy_from_user(wire,msg->msg_control,n))return -LINUX_EFAULT;
    size_t off=0;
    while(off<n){
        struct l_cmsghdr c;if(n-off<sizeof c)return -LINUX_EINVAL;memcpy(&c,wire+off,sizeof c);
        if(c.cmsg_level!=1||c.cmsg_type!=LINUX_SCM_RIGHTS)return -LINUX_EOPNOTSUPP;
        if(c.cmsg_len<sizeof c+sizeof(int)||c.cmsg_len>n-off||(c.cmsg_len-sizeof c)%sizeof(int))return -LINUX_EINVAL;
        size_t m=(c.cmsg_len-sizeof c)/sizeof(int);if(m>DW_GUEST_MULTI_RIGHTS-*count)return -LINUX_EOPNOTSUPP;
        memcpy(fds+*count,wire+off+sizeof c,m*sizeof(int));for(size_t j=0;j<m;j++)if(fds[*count+j]<0)return -LINUX_EBADF;
        *count+=m;size_t step=(c.cmsg_len+7u)&~7u;if(step>=n-off)break;off+=step;
    }
    return 0;
}
static int dw_seq_sendmsg_multi(int fd,const struct l_msghdr *msg,int flags){
    if(msg->msg_namelen)return -LINUX_EOPNOTSUPP;
    int fds[DW_GUEST_MULTI_RIGHTS];size_t count;int rc=dw_seq_parse_rights(msg,fds,&count);if(rc<0)return rc;
    struct dw_ipc_buffers b={0};rc=dw_ipc_prepare_buffers(&b,msg,true);
    if(!rc)rc=count?dw_seq_guest_send_rights(fd,b.data,b.total,flags,fds,count):dw_seq_guest_send(fd,b.data,b.total,flags);
    dw_ipc_free_buffers(&b);return rc;
}
static int dw_seq_recvmsg_multi(int fd,gaddr_t ptr,struct l_msghdr *msg,int flags){
    if(msg->msg_namelen)return -LINUX_EOPNOTSUPP;
    struct dw_ipc_buffers b={0};int received[DW_GUEST_MULTI_RIGHTS],output=0;size_t count=0,used=0,cap=0;
    int rc=dw_ipc_prepare_buffers(&b,msg,false);if(rc<0)goto done;
    if(dw_check_user_write(ptr,sizeof *msg)){rc=-LINUX_EFAULT;goto done;}
    for(size_t j=0;j<b.count;j++)if(b.guest[j].iov_len&&dw_check_user_write(b.guest[j].iov_base,b.guest[j].iov_len)){rc=-LINUX_EFAULT;goto done;}
    if(msg->msg_controllen>=20){cap=(msg->msg_controllen-16)/4;if(cap>DW_GUEST_MULTI_RIGHTS)cap=DW_GUEST_MULTI_RIGHTS;
        size_t check=(16+4*cap+7u)&~7u;if(check>msg->msg_controllen)check=msg->msg_controllen;
        if(dw_check_user_write(msg->msg_control,check)){rc=-LINUX_EFAULT;goto done;}}
    rc=dw_seq_guest_recv_rights(fd,b.data,b.total,flags,&output,received,cap,&count);if(rc<0)goto done;
    size_t left=(size_t)rc<b.total?(size_t)rc:b.total,offset=0;
    for(size_t j=0;j<b.count&&left;j++){size_t n=b.guest[j].iov_len<left?b.guest[j].iov_len:left;if(n&&dw_copy_to_user(b.guest[j].iov_base,b.data+offset,n)){rc=-LINUX_EFAULT;goto done;}left-=n;offset+=n;}
    if(count){unsigned char wire[DW_MULTI_CMSG_MAX]={0};struct l_cmsghdr c={.cmsg_len=16+4*count,.cmsg_level=1,.cmsg_type=LINUX_SCM_RIGHTS};
        used=(c.cmsg_len+7u)&~7u;if(used>msg->msg_controllen)used=msg->msg_controllen;
        memcpy(wire,&c,sizeof c);memcpy(wire+sizeof c,received,4*count);if(dw_copy_to_user(msg->msg_control,wire,used)){rc=-LINUX_EFAULT;goto done;}}
    msg->msg_namelen=0;msg->msg_controllen=used;msg->msg_flags=output;if(dw_copy_to_user(ptr,msg,sizeof *msg))rc=-LINUX_EFAULT;
done:
    if(rc<0&&count){pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);for(size_t j=0;j<count;j++)dw_close_registered_locked(received[j]);pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);}
    dw_ipc_free_buffers(&b);return rc;
}
static int dw_seq_sendmsg_guest(int fd,const struct l_msghdr *msg,int flags) {
    if(dw_seq_guest_multi_rights())return dw_seq_sendmsg_multi(fd,msg,flags);
    if(msg->msg_namelen)return -LINUX_EOPNOTSUPP;
    int right=-1;
    if(msg->msg_controllen){
        if(!dw_seq_guest_rights_enabled())return -LINUX_EOPNOTSUPP;
        struct l_cmsghdr c;
        if(msg->msg_controllen<sizeof c+sizeof(int))return -LINUX_EINVAL;
        if(msg->msg_controllen>DW_SEQ_RIGHTS_CMSG_SPACE)return -LINUX_EOPNOTSUPP;
        if(dw_copy_from_user(&c,msg->msg_control,sizeof c))return -LINUX_EFAULT;
        if(c.cmsg_level!=1||c.cmsg_type!=LINUX_SCM_RIGHTS)return -LINUX_EOPNOTSUPP;
        if(c.cmsg_len!=DW_SEQ_RIGHTS_CMSG_LEN)return -LINUX_EOPNOTSUPP;
        if(dw_copy_from_user(&right,msg->msg_control+sizeof c,sizeof right))return -LINUX_EFAULT;
        if(right<0)return -LINUX_EBADF;
    }
    struct dw_ipc_buffers b={0};
    int ret=dw_ipc_prepare_buffers(&b,msg,true);
    if (!ret) ret=right>=0?dw_seq_guest_send_right(fd,b.data,b.total,flags,right):dw_seq_guest_send(fd,b.data,b.total,flags);
    dw_ipc_free_buffers(&b); return ret;
}
static int dw_seq_recvmsg_guest(int fd,gaddr_t ptr,struct l_msghdr *msg,int flags) {
    if(dw_seq_guest_multi_rights())return dw_seq_recvmsg_multi(fd,ptr,msg,flags);
    if (msg->msg_namelen) return -LINUX_EOPNOTSUPP;
    struct dw_ipc_buffers b={0};
    int received=-1,output=0;
    size_t control_used=0;
    bool rights=dw_seq_guest_rights_enabled(),want=false;
    int ret=dw_ipc_prepare_buffers(&b,msg,false);
    if (ret<0) goto done;
    if(rights){
        if(dw_check_user_write(ptr,sizeof *msg)){ret=-LINUX_EFAULT;goto done;}
        for(size_t i=0;i<b.count;i++)if(b.guest[i].iov_len&&dw_check_user_write(b.guest[i].iov_base,b.guest[i].iov_len)){ret=-LINUX_EFAULT;goto done;}
        want=msg->msg_controllen>=DW_SEQ_RIGHTS_CMSG_LEN;
        if(want){control_used=msg->msg_controllen<DW_SEQ_RIGHTS_CMSG_SPACE?msg->msg_controllen:DW_SEQ_RIGHTS_CMSG_SPACE;
            if(dw_check_user_write(msg->msg_control,control_used)){ret=-LINUX_EFAULT;goto done;}}
    }
    ret=rights?dw_seq_guest_recv_right(fd,b.data,b.total,flags,&output,want,&received):dw_seq_guest_recv(fd,b.data,b.total,flags,&output);
    if (ret<0) goto done;
    size_t left=(size_t)ret<b.total?(size_t)ret:b.total;
    size_t offset=0;
    for (size_t i=0;i<b.count && left;i++) {
        size_t n=b.guest[i].iov_len<left?b.guest[i].iov_len:left;
        if (n && dw_copy_to_user(b.guest[i].iov_base,b.data+offset,n)) {ret=-LINUX_EFAULT;goto done;}
        offset+=n;left-=n;
    }
    if(received>=0){
        unsigned char control[DW_SEQ_RIGHTS_CMSG_SPACE]={0};
        struct l_cmsghdr c={.cmsg_len=DW_SEQ_RIGHTS_CMSG_LEN,.cmsg_level=1,.cmsg_type=LINUX_SCM_RIGHTS};
        memcpy(control,&c,sizeof c);memcpy(control+sizeof c,&received,sizeof received);
        if(dw_copy_to_user(msg->msg_control,control,control_used)){ret=-LINUX_EFAULT;goto done;}
    }else control_used=0;
    msg->msg_namelen=0;msg->msg_controllen=control_used;msg->msg_flags=output;
    if (dw_copy_to_user(ptr,msg,sizeof *msg)) ret=-LINUX_EFAULT;
done:
    if(ret<0&&received>=0){pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);dw_close_registered_locked(received);pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);}
    dw_ipc_free_buffers(&b); return ret;
}
