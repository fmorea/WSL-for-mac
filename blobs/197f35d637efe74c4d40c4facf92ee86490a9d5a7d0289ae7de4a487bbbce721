/* Called only for an experimental virtual endpoint. No control messages yet. */
static int dw_seq_sendto_guest(int fd,gaddr_t ptr,int len,int flags,gaddr_t addr,socklen_t addrlen) {
    if (addr || addrlen) return -LINUX_EOPNOTSUPP;
    if (len<0) return -LINUX_EINVAL;
    if (len>65536) return -LINUX_EMSGSIZE;
    void *buf=malloc(len?len:1);
    if (!buf) return -LINUX_ENOMEM;
    int ret=(len && dw_copy_from_user(buf,ptr,len))?-LINUX_EFAULT:dw_seq_guest_send(fd,buf,len,flags);
    free(buf); return ret;
}
static int dw_seq_recvfrom_guest(int fd,gaddr_t ptr,int len,int flags,gaddr_t addr,gaddr_t addrlen) {
    if (len<0) return -LINUX_EINVAL;
    if (addr) return -LINUX_EOPNOTSUPP;
    (void)addrlen;
    size_t cap=len>65536?65536:len;
    void *buf=malloc(cap?cap:1);
    if (!buf) return -LINUX_ENOMEM;
    int output=0,ret=dw_seq_guest_recv(fd,buf,cap,flags,&output);
    if (ret>0) {
        size_t copied=(size_t)ret<cap?(size_t)ret:cap;
        if (copied && dw_copy_to_user(ptr,buf,copied)) ret=-LINUX_EFAULT;
    }
    free(buf); return ret;
}
