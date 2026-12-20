/* WSL 0.24.1 - trusted initial-process identity provisioning.
 * Included in fs.c to share its private metadata store and DAC checks.
 * Only the first host entry point invokes this; never guest execve/fork.
 * Requires the managed private image contract. No host privilege change. */
#include <pwd.h>
#include "identity0241_parser.h"
#define I24_MAX_FILE (1024*1024)
static int i24_errno(void){return -darwin_to_linux_errno(errno);}
static int i24_dir(int parent,const char *name,struct wsl_owner *o){
    int fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return i24_errno();
    struct stat s;int rc=0;
    if(fstat(fd,&s)<0)rc=i24_errno();
    else if(!wsl_owner_scope(fd)||!S_ISDIR(s.st_mode))rc=-LINUX_EPERM;
    else rc=wsl023d1_dir_record(&s,o);
    if(rc<0){close(fd);return rc;}return fd;
}
static int i24_read(int d,const char *name,char **buf,size_t *len,struct stat *st,struct wsl_owner *o){
    int fd=openat(d,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);if(fd<0)return i24_errno();
    int rc=0;char *p=NULL;size_t off=0;
    if(fstat(fd,st)<0){rc=i24_errno();goto out;}
    if(!S_ISREG(st->st_mode)||st->st_nlink!=1||st->st_size<0||st->st_size>I24_MAX_FILE||!wsl_owner_scope(fd)){rc=-LINUX_EINVAL;goto out;}
    rc=wsl023b6_regular(st,o);if(rc<0)goto out;
    if(o->uid!=0||(o->mode&07022)||(st->st_mode&07777)!=wsl023b6_backing(o->mode)){rc=-LINUX_EPERM;goto out;}
    p=malloc((size_t)st->st_size+1);if(!p){rc=-LINUX_ENOMEM;goto out;}
    while(off<(size_t)st->st_size){ssize_t n=read(fd,p+off,(size_t)st->st_size-off);if(n<0&&errno==EINTR)continue;if(n<=0){rc=n<0?i24_errno():-LINUX_EIO;goto out;}off+=(size_t)n;}
    if(memchr(p,0,off)){rc=-LINUX_EINVAL;goto out;}p[off]=0;*buf=p;*len=off;p=NULL;
 out:free(p);close(fd);return rc;
}
static int i24_writeall(int fd,const char *p,size_t n){
    while(n){ssize_t z=write(fd,p,n);if(z<0&&errno==EINTR)continue;if(z<=0)return z<0?i24_errno():-LINUX_EIO;p+=z;n-=(size_t)z;}return 0;
}
/* Atomic replacement, preserving virtual owner/mode. Metadata is committed
 * before publishing the name. An interrupted attempt can leave an unused
 * inode-sidecar; it cannot expose a passwd record without metadata. */
static int i24_append(int d,const char *name,const char *old,size_t len,const char *entry,const struct stat *before,const struct wsl_owner *o){
    char tmp[80];int fd=-1,rc=0;struct stat st,now;
    for(int k=0;k<16;k++){snprintf(tmp,sizeof tmp,".wsl-id-%ld-%08x",(long)getpid(),arc4random());fd=openat(d,tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);if(fd>=0||errno!=EEXIST)break;}
    if(fd<0)return i24_errno();
    if(fchmod(fd,wsl023b6_backing(o->mode))<0){rc=i24_errno();goto out;}
    if((rc=i24_writeall(fd,old,len))<0)goto out;
    if(*entry&&len&&old[len-1]!='\n'&&(rc=i24_writeall(fd,"\n",1))<0)goto out;
    if((rc=i24_writeall(fd,entry,strlen(entry)))<0)goto out;
    if(fsync(fd)<0||fstat(fd,&st)<0){rc=i24_errno();goto out;}
    if((rc=wsl023b5_write(&st,o))<0)goto out;
    if(fstatat(d,name,&now,AT_SYMLINK_NOFOLLOW)<0){rc=i24_errno();goto out;}
    if(!wsl023b6_same(before,&now)||now.st_size!=before->st_size){rc=-LINUX_EAGAIN;goto out;}
    if(renameat(d,tmp,d,name)<0){rc=i24_errno();goto out;}
    close(fd);return 0;
 out:close(fd);unlinkat(d,tmp,0);return rc;
}
static int i24_home(int parent,const char *name,uint32_t uid,uint32_t gid,int *created){
    struct wsl_owner o;int fd=i24_dir(parent,name,&o);
    if(fd>=0){if(o.uid!=uid||o.gid!=gid||(o.mode&0700)!=0700||(o.mode&0022)){close(fd);return -LINUX_EPERM;}return fd;}
    if(fd!=-LINUX_ENOENT)return fd;
    if(mkdirat(parent,name,0700)<0)return i24_errno();
    *created=1;fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return i24_errno();
    struct stat s;int rc=0;
    if(fchmod(fd,0700)<0||fstat(fd,&s)<0)rc=i24_errno();
    else if(!wsl_owner_scope(fd))rc=-LINUX_EPERM;
    else {struct wsl_owner n={.version=2,.uid=uid,.gid=gid,.mode=0700};rc=wsl023b5_write(&s,&n);}
    if(rc<0){close(fd);return rc;}return fd;
}
/* Build the initial ELF environment without changing the engine's own environ.
 * Later guest execve keeps precisely the caller-supplied environment. */
/* Select a unique existing local passwd entry by the stable guest UID.
 * Names can differ from Darwin; UID/GID and canonical home are preserved. */
/* One-time migration of our historical /Users/<name> guest passwd field.
 * Only called from the managed initial-process identity path under its lock.
 * The host home is never opened, copied or renamed. */
static int i347_legacy_home(char *text,size_t *len,uint32_t uid,uint32_t gid,const char *host_name){
    char *scan=strdup(text);if(!scan)return -LINUX_ENOMEM;
    char *p=scan,*line;size_t offset=0,oldlen=0;int found=0,rc=0;
    char legacy[64],canonical[64];
    snprintf(legacy,sizeof legacy,"/Users/%s",host_name);
    snprintf(canonical,sizeof canonical,"/home/%s",host_name);
    while((line=strsep(&p,"\n"))!=NULL){
        if(!*line||*line=='#')continue;
        char *f[7],*q=line;
        for(int i=0;i<7;i++){f[i]=strsep(&q,":");if(!f[i]){rc=-LINUX_EINVAL;goto done;}}
        uint32_t u,g;
        if(q||!*f[0]||i24_num(f[2],&u)||i24_num(f[3],&g)){rc=-LINUX_EINVAL;goto done;}
        if(u!=uid)continue;
        if(found++){rc=-LINUX_EINVAL;goto done;}
        if(strcmp(f[5],legacy))continue;
        if(strcmp(f[0],host_name)||!i24_name(f[0])||!strcmp(f[0],"root")||g!=gid||strcmp(f[6],"/bin/bash")){rc=-LINUX_EINVAL;goto done;}
        offset=(size_t)(f[5]-scan);oldlen=strlen(f[5]);
    }
    if(oldlen){
        size_t n=strlen(canonical);
        if(n>oldlen||offset+oldlen>*len){rc=-LINUX_EINVAL;goto done;}
        memcpy(text+offset,canonical,n);
        memmove(text+offset+n,text+offset+oldlen,*len-offset-oldlen+1);
        *len-=oldlen-n;rc=1;
    }
 done:free(scan);return rc;
}

static int i27c_select(const char *text,uint32_t uid,uint32_t gid,char name[33],char home[64]){
    char *buf=strdup(text);if(!buf)return -LINUX_ENOMEM;
    char *p=buf,*line;int found=0,rc=0;
    while((line=strsep(&p,"\n"))!=NULL){
        if(!*line||*line=='#')continue;
        char *f[7],*q=line;for(int i=0;i<7;i++){f[i]=strsep(&q,":");if(!f[i]){rc=-LINUX_EINVAL;goto done;}}
        uint32_t u,g;if(q||i24_num(f[2],&u)||i24_num(f[3],&g)){rc=-LINUX_EINVAL;goto done;}
        if(u!=uid)continue;
        char expected[64];
        if(found||g!=gid||!i24_name(f[0])||!strcmp(f[0],"root")){rc=-LINUX_EINVAL;goto done;}
        snprintf(expected,sizeof expected,"/home/%s",f[0]);
        if(strcmp(expected,f[5])||strcmp(f[6],"/bin/bash")){rc=-LINUX_EINVAL;goto done;}
        strcpy(name,f[0]);strcpy(home,expected);found=1;
    }
 done:free(buf);return rc<0?rc:found;
}
static int i27c_groups(const char *text,const char *name,uint32_t gid){
    char *buf=strdup(text);if(!buf)return -LINUX_ENOMEM;
    uint32_t *ids=calloc(65536,sizeof *ids);if(!ids){free(buf);return -LINUX_ENOMEM;}
    size_t n=1;ids[0]=gid;char *p=buf,*line;int rc=0;
    while((line=strsep(&p,"\n"))!=NULL){
        if(!*line||*line=='#')continue;
        char *f[4],*q=line;for(int i=0;i<4;i++){f[i]=strsep(&q,":");if(!f[i]){rc=-LINUX_EINVAL;goto done;}}
        uint32_t g;if(q||i24_num(f[2],&g)){rc=-LINUX_EINVAL;goto done;}
        char *m=f[3],*member;while((member=strsep(&m,","))!=NULL){
            if(strcmp(member,name))continue;
            size_t k=0;while(k<n&&ids[k]!=g)k++;
            if(k==n){if(n==65536){rc=-LINUX_EINVAL;goto done;}ids[n++]=g;}
        }
    }
    extern int wsl027c_initial_groups(const uint32_t *,size_t);
    rc=wsl027c_initial_groups(ids,n);
 done:free(ids);free(buf);return rc;
}
static int i24_env(char ***envp,const char *name,const char *home,const char *cwd){
    static const char *keys[]={"HOME","USER","LOGNAME","PWD","OLDPWD"};
    const char *vals[]={home,name,name,cwd};size_t n=0,k=0;char **old=*envp;while(old[n])n++;
    char **out=calloc(n+5,sizeof *out);if(!out)return -LINUX_ENOMEM;
    for(size_t i=0;i<n;i++){int skip=0;for(size_t j=0;j<5;j++){size_t z=strlen(keys[j]);if(!strncmp(old[i],keys[j],z)&&old[i][z]=='=')skip=1;}if(!skip)out[k++]=old[i];}
    size_t base=k;
    for(size_t j=0;j<4;j++){char *value=NULL;if(asprintf(&value,"%s=%s",keys[j],vals[j])<0){while(k>base)free(out[--k]);free(out);return -LINUX_ENOMEM;}out[k++]=value;}
    *envp=out;return 0;
}
int wsl0241_identity_bootstrap(const char *root,int argc,char **argv,char ***envp){
    const char *scope=getenv("DARWIN_WSL_GUEST_ROOT"),*own=getenv("DARWIN_WSL_OWNERSHIP"),*db=getenv("DARWIN_WSL_OWNER_DB"),*dev=getenv("DARWIN_WSL_DEVFS_023F2");
    if(!scope||strcmp(scope,root)||!own||strcmp(own,"1")||!db||!*db||!dev||strcmp(dev,"1"))return 0;
    uint32_t ids[4];extern void wsl023c_auxids(uint32_t *);wsl023c_auxids(ids);
    char cwd[PATH_MAX];int rc=vfs_getcwd(cwd,sizeof cwd);if(rc<0)return rc;
    if(!ids[0]&&!ids[1])return i24_env(envp,"root","/root",cwd);
    if(ids[0]!=ids[1]||ids[2]!=ids[3]||ids[0]!=(uint32_t)getuid()||ids[2]!=(uint32_t)getgid())return -LINUX_EPERM;
    struct passwd pw,*result=NULL;char lookup[16384],name[33],home[64],entry[256];
    int pe=getpwuid_r(getuid(),&pw,lookup,sizeof lookup,&result);
    if(pe||!result||!pw.pw_name||!i24_name(pw.pw_name)||!strcmp(pw.pw_name,"root")){fprintf(stderr,"WSL identity: host account lookup unavailable or unsupported\n");return -LINUX_EINVAL;}
    strcpy(name,pw.pw_name);snprintf(home,sizeof home,"/home/%s",name);
    int lock=wsl023b5_lock();if(lock<0)return i24_errno();
    int etc=-1,hd=-1,h=-1,created=0,published=0;char *pass=NULL,*group=NULL,*parse=NULL;size_t plen=0,glen=0;struct stat ps,gs;struct wsl_owner po,go,dir;
    etc=i24_dir(proc.fileinfo.rootfd,"etc",&dir);if(etc<0){rc=etc;goto done;}
    if(dir.uid!=0||(dir.mode&0022)){rc=-LINUX_EPERM;goto done;}
    hd=i24_dir(proc.fileinfo.rootfd,"home",&dir);if(hd<0){rc=hd;goto done;}
    if(dir.uid!=0||(dir.mode&0022)){rc=-LINUX_EPERM;goto done;}
    rc=i24_read(etc,"passwd",&pass,&plen,&ps,&po);if(rc<0)goto done;
    rc=i24_read(etc,"group",&group,&glen,&gs,&go);if(rc<0)goto done;
    /* i24_group tokenizes its input in place. Keep the original group
     * database for the subsequent supplementary membership lookup. */
    parse=strdup(group);if(!parse){rc=-LINUX_ENOMEM;goto done;}
    int primary=i24_group(parse,ids[2]);free(parse);parse=NULL;
    if(primary!=1){fprintf(stderr,"WSL identity: missing or ambiguous guest primary GID %u\n",ids[2]);rc=-LINUX_EINVAL;goto done;}
    int legacy=0;
    const char *migration=getenv("DARWIN_WSL_034A7_MIGRATE_LEGACY_HOME");
    if(migration&&!strcmp(migration,"1")){
        legacy=i347_legacy_home(pass,&plen,ids[0],ids[2],name);
        if(legacy<0){rc=legacy;goto done;}
    }
    rc=i27c_select(pass,ids[0],ids[2],name,home);if(rc<0){fprintf(stderr,"WSL identity: UNIX account selection failed (%d)\n",rc);goto done;}
    parse=strdup(pass);if(!parse){rc=-LINUX_ENOMEM;goto done;}
    int match=i24_passwd(parse,name,ids[0],ids[2],home);
    if(match<0){fprintf(stderr,"WSL identity: passwd collision or unsupported local record\n");rc=-LINUX_EINVAL;goto done;}
    h=i24_home(hd,name,ids[0],ids[2],&created);if(h<0){rc=h;goto done;}
    if(legacy){
        if(match!=1){rc=-LINUX_EINVAL;goto done;}
        rc=i24_append(etc,"passwd",pass,plen,"",&ps,&po);if(rc<0)goto done;
        published=1;
        fprintf(stderr,"WSL034A7_NATIVE_HOME_MIGRATED %s %s\n",name,home);
    }
    if(!match){
        /* Password is explicitly locked; never import a Darwin password/hash.
         * This account is for the host-authenticated WSL session, not PAM login. */
        snprintf(entry,sizeof entry,"%s:!:%u:%u:WSL local user:%s:/bin/bash\n",name,ids[0],ids[2],home);
        rc=i24_append(etc,"passwd",pass,plen,entry,&ps,&po);if(rc<0)goto done;published=1;
    }
    /* Change cwd only for a bare Bash entry, not arbitrary explicit commands.
     * The unmodified launcher supplies /bin/bash or /bin/bash -i by default. */
    if(!strcmp(cwd,"/")&&!strcmp(argv[0],"/bin/bash")&&(argc==1||(argc==2&&!strcmp(argv[1],"-i")))){
        rc=wsl023c9_chdir_fd(h,true);if(rc<0)goto done;
        rc=vfs_getcwd(cwd,sizeof cwd);if(rc<0)goto done;
    }
    rc=i27c_groups(group,name,ids[2]);if(rc<0){fprintf(stderr,"WSL identity: supplementary group selection failed (%d)\n",rc);goto done;}
    rc=i24_env(envp,name,home,cwd);
 done:
    if(h>=0)close(h);
    if(rc<0&&created&&!published&&hd>=0)unlinkat(hd,name,AT_REMOVEDIR);
    if(hd>=0)close(hd);
    if(etc>=0)close(etc);
    free(pass);free(group);free(parse);close(lock);
    return rc;
}
