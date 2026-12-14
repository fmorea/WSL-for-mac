/* DARWIN_WSL_SEQ_PRIVATE_019B6C1: native selftest only, not a guest ABI. */
static void dw_seq_private_init(struct dw_seq *s)
{
    *s = (struct dw_seq){-1,-1,-1,-1,-1,0};
}

/* The caller holds fdtable_lock. A destination owns all five refs or none. */
static void dw_seq_private_close_locked(struct dw_seq *s)
{
    int fds[] = {s->data,s->life,s->tx,s->restore,s->give};
    for (size_t i=0; i<sizeof fds/sizeof fds[0]; i++)
        if (fds[i]>=0) dw_abs_internal_close_locked(fds[i]);
    dw_seq_private_init(s);
}

static int dw_seq_private_dup_locked(const struct dw_seq *s, struct dw_seq *out)
{
    if (s==out) return -LINUX_EINVAL;
    dw_seq_private_init(out);
    int fds[] = {s->data,s->life,s->tx,s->restore,s->give};
    int *dest[] = {&out->data,&out->life,&out->tx,&out->restore,&out->give};
    for (size_t i=0; i<sizeof fds/sizeof fds[0]; i++) {
        int fd=dw_abs_internal_dup_locked(fds[i]);
        if (fd<0) {
            dw_seq_private_close_locked(out);
            return fd;
        }
        *dest[i]=fd;
    }
    out->tx_closed=s->tx_closed;
    return 0;
}

static int dw_seq_private_pair_locked(struct dw_seq *a, struct dw_seq *b)
{
    struct dw_seq x,y;
    dw_seq_private_init(a);
    dw_seq_private_init(b);
    if (dw_seq_pair(&x,&y)<0) return _syswrap(-1);
    int ret=dw_seq_private_dup_locked(&x,a);
    if (ret==0) ret=dw_seq_private_dup_locked(&y,b);
    dw_seq_close(&x);
    dw_seq_close(&y);
    if (ret<0) {
        dw_seq_private_close_locked(a);
        dw_seq_private_close_locked(b);
    }
    return ret;
}

/* Isolated native entry point: no guest execution or normal runtime hooks. */
#define DW_SEQ_CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr,"SEQ_PRIVATE_FAIL line=%d expr=%s errno=%d\n",__LINE__,#expr,errno); \
    return 1; } } while (0)

static int dw_seq_native_count(int limit)
{
    int n=0;
    for (int i=0;i<limit;i++) {
        if (fcntl(i,F_GETFD)>=0) n++;
        else if (errno!=EBADF) return -1;
    }
    return n;
}

static int dw_seq_private_valid(const struct dw_seq *s)
{
    struct fdtable *t=&proc.fileinfo.vkern_fdtable;
    int fds[]={s->data,s->life,s->tx,s->restore,s->give};
    for (size_t i=0;i<sizeof fds/sizeof fds[0];i++) {
        int fd=fds[i];
        if (fd<t->start || fd-t->start>=t->size ||
            !test_fdbit(t,t->open_fds,fd) ||
            !test_fdbit(t,t->cloexec_fds,fd) ||
            fcntl(fd,F_GETFD)<0 || !(fcntl(fd,F_GETFD)&FD_CLOEXEC) || in_userfd(fd)) return 0;
        for (size_t j=0;j<i;j++) if (fds[j]==fd) return 0;
    }
    return 1;
}

int dw_seq_private_selftest(void)
{
    struct rlimit rl;
    DW_SEQ_CHECK(getrlimit(RLIMIT_NOFILE,&rl)==0);
    /* Bound the isolated process's scan. No change to system/guest limits. */
    if (rl.rlim_cur>1024) { rl.rlim_cur=1024; DW_SEQ_CHECK(setrlimit(RLIMIT_NOFILE,&rl)==0); }
    DW_SEQ_CHECK(rl.rlim_cur>=128);
    int limit=(int)rl.rlim_cur;
    struct fdtable *t=&proc.fileinfo.vkern_fdtable;
    t->start=limit-vkern_fdtable_maxsize;
    DW_SEQ_CHECK(dw12_init_fdtable_lock()==0);
    puts("DW12_NATIVE_FDTABLE_LOCK_INIT_OK");
    DW_SEQ_CHECK(alloc_fdtable(t,vkern_fdtable_maxsize)==0);
    DW_SEQ_CHECK(alloc_fdtable(&proc.fileinfo.fdtable,user_fdtable_initsize)==0);
    int base=dw_seq_native_count(limit);
    DW_SEQ_CHECK(base>=0);
    DW_SEQ_CHECK(pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock)==0);
    int source=open("/dev/null",O_RDONLY);
    DW_SEQ_CHECK(source>=0 && source<t->start);
    int sentinel=dw_abs_internal_dup_locked(source);
    DW_SEQ_CHECK(sentinel>=t->start);
    uint64_t baseline=t->open_fds[0];
    uint64_t baseclo=t->cloexec_fds[0];
    struct dw_seq a,b,c;
    DW_SEQ_CHECK(dw_seq_private_pair_locked(&a,&b)==0);
    DW_SEQ_CHECK(dw_seq_private_valid(&a) && dw_seq_private_valid(&b));
    DW_SEQ_CHECK(__builtin_popcountll(t->open_fds[0])==11);
    DW_SEQ_CHECK(dw_seq_native_count(limit)==base+12);
    puts("PRIVATE_PAIR_10_FDS_OK");
    DW_SEQ_CHECK(pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock)==0);
    DW_SEQ_CHECK(get_file(a.data)==NULL && get_file(b.data)==NULL && get_file(a.tx)==NULL);
    DW_SEQ_CHECK(!dw_guest_fd_registered(a.data) && !dw_guest_fd_registered(b.data));
    DW_SEQ_CHECK(!dw_guest_fd_registered(source)); /* native-only low fd */
    puts("GUEST_BITMAP_ISOLATION_OK");
    DW_SEQ_CHECK(pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock)==0);
    DW_SEQ_CHECK(dw_seq_private_dup_locked(&a,&c)==0 && dw_seq_private_valid(&c));
    DW_SEQ_CHECK(__builtin_popcountll(t->open_fds[0])==16);
    unsigned char *in=malloc(DW_SEQ_MAX), *out=malloc(DW_SEQ_MAX);
    DW_SEQ_CHECK(in && out);
    memset(in,0x51,DW_SEQ_MAX);
    struct dw_seq_result r;
    DW_SEQ_CHECK(dw_seq_send(&a,in,DW_SEQ_MAX,NULL,0)==DW_SEQ_MAX);
    DW_SEQ_CHECK(dw_seq_send(&c,in,DW_SEQ_MAX,NULL,0)==DW_SEQ_MAX);
    DW_SEQ_CHECK(dw_seq_credit_ready(&a)==0 && dw_seq_credit_ready(&c)==0);
    dw_seq_private_close_locked(&a);
    DW_SEQ_CHECK(dw_seq_recv(&b,out,DW_SEQ_MAX,0,0,&r)==0 && !r.eof && !r.credit_error && r.copied==DW_SEQ_MAX && !memcmp(in,out,DW_SEQ_MAX));
    DW_SEQ_CHECK(dw_seq_credit_ready(&c)==1);
    DW_SEQ_CHECK(dw_seq_recv(&b,out,DW_SEQ_MAX,0,0,&r)==0 && !r.eof && !r.credit_error && r.copied==DW_SEQ_MAX && !memcmp(in,out,DW_SEQ_MAX));
    puts("PRIVATE_DUP_CREDIT_LIFETIME_OK");
    DW_SEQ_CHECK(dw_seq_send(&c,in,1,&source,1)==1);
    DW_SEQ_CHECK(dw_seq_recv(&b,out,1,0,1,&r)==0 && !r.eof && !r.credit_error && r.nrights==1 && r.copied==1 && out[0]==in[0]);
    DW_SEQ_CHECK(fcntl(r.rights[0],F_GETFD)>=0);
    close(r.rights[0]);
    puts("PRIVATE_SCM_RIGHTS_OK");
    dw_seq_private_close_locked(&c);
    dw_seq_private_close_locked(&b);
    DW_SEQ_CHECK(t->open_fds[0]==baseline && t->cloexec_fds[0]==baseclo);
    DW_SEQ_CHECK(dw_seq_native_count(limit)==base+2);
    puts("PRIVATE_CLOSE_BITMAP_OK");
    /* Leave 7 slots: first endpoint succeeds; second must roll back. */
    int held[64], nheld=0;
    while (__builtin_popcountll(t->open_fds[0])<57) {
        int fd=dw_abs_internal_dup_locked(source);
        DW_SEQ_CHECK(fd>=t->start && nheld<64);
        held[nheld++]=fd;
    }
    uint64_t full=t->open_fds[0], fullclo=t->cloexec_fds[0];
    int fullcount=dw_seq_native_count(limit);
    DW_SEQ_CHECK(dw_seq_private_pair_locked(&a,&b)==-LINUX_EMFILE);
    DW_SEQ_CHECK(a.data==-1 && b.data==-1);
    DW_SEQ_CHECK(t->open_fds[0]==full && t->cloexec_fds[0]==fullclo);
    DW_SEQ_CHECK(dw_seq_native_count(limit)==fullcount);
    puts("PRIVATE_EMFILE_ROLLBACK_OK");
    for (int i=0;i<nheld;i++) dw_abs_internal_close_locked(held[i]);
    DW_SEQ_CHECK(dw_seq_private_pair_locked(&a,&b)==0);
    dw_seq_private_close_locked(&a);
    dw_seq_private_close_locked(&b);
    DW_SEQ_CHECK(t->open_fds[0]==baseline && t->cloexec_fds[0]==baseclo);
    puts("PRIVATE_RECOVERY_OK");
    /* Pure bitmap test; do not mutate the real descriptor table. */
    uint64_t bits[2] = {UINT64_MAX, UINT64_C(0xffffffff)};
    struct fdtable fake = {0};
    fake.start=128; fake.size=128; fake.open_fds=bits;
    DW_SEQ_CHECK(find_emptyfd(&fake)==224);
    bits[1]=UINT64_MAX ^ (UINT64_C(1)<<63);
    DW_SEQ_CHECK(find_emptyfd(&fake)==255);
    bits[1]=UINT64_MAX;
    DW_SEQ_CHECK(find_emptyfd(&fake)==-1);
    bits[0]=UINT64_C(0xffffffff);
    DW_SEQ_CHECK(find_emptyfd(&fake)==160);
    puts("PRIVATE_BITMAP_64BIT_OK");

    dw_abs_internal_close_locked(sentinel);
    close(source);
    free(in); free(out);
    DW_SEQ_CHECK(t->open_fds[0]==0 && t->cloexec_fds[0]==0);
    DW_SEQ_CHECK(dw_seq_native_count(limit)==base);
    DW_SEQ_CHECK(pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock)==0);
    printf("PRIVATE_NATIVE_FD_BEFORE=%d AFTER=%d\n",base,dw_seq_native_count(limit));
    DW_SEQ_CHECK(dw11_native_borrow_test(limit)==0);
    DW_SEQ_CHECK(dw_seq_native_count(limit)==base);
    puts("SEQ_PRIVATE_ABI_FOUNDATION_OK");
    return 0;
}
#undef DW_SEQ_CHECK
