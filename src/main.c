#include "dw_mega5.h"
/* DARWIN_WSL_EPT_017E2 */

/* DARWIN_WSL_MM_VALIDATOR_015F7 */

struct mm;

extern void dw_mm_check(
    const char *, unsigned long long);

extern void dw_mm_check_one(
    struct mm *, const char *);
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

/* DARWIN_WSL_ASSERT_HOOK_015F4 */

extern void dw_assert_rtn(
    const char *, const char *,
    int, const char *)
    __attribute__((noreturn));

extern void dw_host_trace(
    const char *, ...);

#define __assert_rtn dw_assert_rtn

#include <getopt.h>
#include <string.h>
#include <sys/syslimits.h>
#include <libgen.h>
#include <strings.h>
#include <fcntl.h>

#include "common.h"
#include "abi-cycle-032.h"
#include "dw_parallel.h"
#include "noah-execution-033e.h"
#include "mm.h"
#include "noah.h"
#include "syscall.h"
#include "linux/errno.h"
#include <sys/sysctl.h>

#include <mach-o/dyld.h>

/* Shared original Noah syscall lifecycle. */
static void dw032c_before(void *ctx,const struct dw_abi_frame *f)
{
  if (*(const bool *)ctx) {
    uint64_t rip = 0;
    dw_cpu_read_reg(DW_REG_RIP, &rip);
    dw_host_trace("SC_ENTER nr=%llu rip=0x%llx "
        "a0=0x%llx a1=0x%llx a2=0x%llx a3=0x%llx a4=0x%llx a5=0x%llx",
        (unsigned long long)f->number,(unsigned long long)rip,
        (unsigned long long)f->arg[0],(unsigned long long)f->arg[1],
        (unsigned long long)f->arg[2],(unsigned long long)f->arg[3],
        (unsigned long long)f->arg[4],(unsigned long long)f->arg[5]);
  }
  dw_mm_check("syscall-before",f->number);
}
static void dw032c_tick(void *ctx)
{
  (void)ctx;
  extern void dw_c3_tick(void);
  dw_c3_tick();
}
static bool dw032c_intercept(void *ctx,const struct dw_abi_frame *f,uint64_t *ret)
{
  (void)ctx;
  extern bool dw_e2_dispatch(uint64_t,const uint64_t *,uint64_t *);
  return (f->number==192 || f->number==191 || f->number==188) &&
      dw5_enabled() && dw_e2_dispatch(f->number,f->arg,ret);
}
static void dw032c_after(void *ctx,const struct dw_abi_frame *f,uint64_t ret)
{
  dw_mm_check("syscall-after",f->number);
  if (*(const bool *)ctx) {
    uint64_t rip=0;
    dw_cpu_read_reg(DW_REG_RIP,&rip);
    dw_host_trace("SC_EXIT nr=%llu ret=%lld rip=0x%llx",
        (unsigned long long)f->number,(long long)ret,(unsigned long long)rip);
  }
}
static void dw032c_publish(void *ctx,uint64_t ret)
{
  (void)ctx;
  dw_cpu_write_reg(DW_REG_RAX,ret);
}
static int handle_syscall(void)
{
  struct dw_abi_frame f;
  dw_cpu_capture_syscall(&f);
  bool trace_syscalls=getenv("DARWIN_WSL_SYSCALL_TRACE") != NULL;
  static const struct dw_abi_cycle_ops ops={dw032c_before,dw032c_tick,
      dw032c_intercept,dw032c_after,dw032c_publish};
  return dw_abi_cycle(&f,sc_handler_table,NR_SYSCALLS,
      (uint64_t)(int64_t)-LINUX_ENOSYS,LSYS_rt_sigreturn,&ops,&trace_syscalls);
}

/* Shared syscall trap, preserving the original Intel RIP convention. */
int dw_noah_syscall_trap(void)
{
  uint64_t rip;
  int result = handle_syscall();
  dw_cpu_read_reg(DW_REG_RIP, &rip);
  dw_cpu_write_reg(DW_REG_RIP, rip + 2);
  return result;
}

#if defined(__x86_64__) && !defined(DW_UNICORN_ONLY)
#include "main-intel-033e.inc"
#endif

static void
init_first_proc(const char *root)
{
  proc = (struct proc) {
    .nr_tasks = 1,
    .lock = PTHREAD_RWLOCK_INITIALIZER,
    .mm = malloc(sizeof(struct mm)),
  };
  INIT_LIST_HEAD(&proc.tasks);
  list_add(&task.head, &proc.tasks);
  init_mm(proc.mm);
  init_signal();
  int rootfd = open(root, O_RDONLY | O_DIRECTORY);
  if (rootfd < 0) {
    perror("could not open initial root directory");
    exit(1);
  }
  init_fileinfo(rootfd);
  close(rootfd);
  proc.pfutex = kh_init(pfutex);
  pthread_mutex_init(&proc.futex_mutex, NULL);
  proc.cred = (struct cred) {
    .lock = PTHREAD_RWLOCK_INITIALIZER,
    .uid = getuid(),
    .euid = geteuid(),
    .suid = geteuid(),
  };
  extern void wsl_cred_init(void);
  wsl_cred_init();

  task.tid = getpid();
}

static void
init_vkernel(const char *root)
{
  dw_host_trace("BOOT_STAGE init_mm(&vkern_mm) BEGIN");
  init_mm(&vkern_mm);
  dw_host_trace("BOOT_STAGE init_mm(&vkern_mm) OK");
  dw_host_trace("BOOT_STAGE init_shm_malloc() BEGIN");
  init_shm_malloc();
  dw_host_trace("BOOT_STAGE init_shm_malloc() OK");
#if !defined(DW_UNICORN_ONLY)
  if (!getenv("DARWIN_WSL_033Y_UNICORN")) dw_cpu_boot();
#endif

  dw_host_trace("BOOT_STAGE init_first_proc(root) BEGIN");
  init_first_proc(root);
  dw_host_trace("BOOT_STAGE init_first_proc(root) OK");
}

void
drop_privilege(void)
{
  if (seteuid(getuid()) != 0) {
    panic("drop_privilege");
  }
}

int sys_setresuid(int, int, int);
void
elevate_privilege(void)
{

    /* Never elevate Darwin privileges for a Linux ELF. */

}

noreturn void
die_with_forcedsig(int sig)
{

  dw_host_trace("FORCED_GUEST_SIGNAL sig=%d",
                sig);


  // TODO: Termination processing

  /* Force default signal action */
  int dsig = linux_to_darwin_signal(sig);
  sigset_t mask;
  sigfillset(&mask);
  sigdelset(&mask, dsig);
  sigprocmask(SIG_SETMASK, &mask, NULL);
  struct sigaction act;
  act.sa_handler = SIG_DFL;
  act.sa_flags = 0;
  sigaction(dsig, &act, NULL);
  raise(dsig);
  assert(false); // sig should be one that can terminate procs
}

#include <spawn.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <unistd.h>
#include <pwd.h>
#include <errno.h>

/* Host entry only, before creating the hypervisor. The child is another
 * invocation of this very engine, with Linux virtual root, not Darwin root.
 * The launcher holds its image lock throughout the sequence. */
static int wsl027c_first_run(const char *root,int argc,char **argv,char **envp)
{
  const char *vr=getenv("DARWIN_WSL_VROOT"),*scope=getenv("DARWIN_WSL_GUEST_ROOT");
  const char *own=getenv("DARWIN_WSL_OWNERSHIP"),*dev=getenv("DARWIN_WSL_DEVFS_023F2");
  if(!vr||strcmp(vr,"0")||!scope||strcmp(scope,root)||!own||strcmp(own,"1")||!dev||strcmp(dev,"1")||getuid()==0)return 0;
  if(argc!=2||strcmp(argv[0],"/bin/bash")||strcmp(argv[1],"-i")||!isatty(0)||!isatty(1))return 0;
  int r=open(root,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  if(r<0)return -1;
  int e=openat(r,"etc",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);close(r);if(e<0)return -1;
  int m=openat(e,"wsl-account-initialized",O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);int me=errno;close(e);
  if(m>=0){char b[64];struct stat st;ssize_t n=read(m,b,sizeof b);int ok=fstat(m,&st)==0&&S_ISREG(st.st_mode)&&n==19&&!memcmp(b,"WSL027C_ACCOUNT_V1\n",19);close(m);return ok?0:-1;}
  if(me!=ENOENT)return -1;
  /* Do not attempt interactive authentication without a controlling tty. */
  int tty=open("/dev/tty",O_RDWR|O_NOCTTY|O_CLOEXEC);
  if(tty<0){perror("WSL account: controlling terminal");return -1;}close(tty);
  char executable[PATH_MAX],self[PATH_MAX];uint32_t len=sizeof executable;
  if(_NSGetExecutablePath(executable,&len)||!realpath(executable,self))return -1;
  struct passwd pw,*result=NULL;char pbuf[16384];
  if(getpwuid_r(getuid(),&pw,pbuf,sizeof pbuf,&result)||!result||!pw.pw_name)return -1;
  char uid[32],gid[32];snprintf(uid,sizeof uid,"%u",(unsigned)getuid());snprintf(gid,sizeof gid,"%u",(unsigned)getgid());
  static const char setup[] =
  "set -eu\n"
  "export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C\n"
  "uid=$1; gid=$2; host=$3\n"
  "valid_name() { case \"$1\" in ''|root|[!a-z_]*|*[!a-z0-9_-]*) return 1;; esac; [ \"${#1}\" -le 32 ]; }\n"
  "[ \"$(id -u)\" = 0 ]\n"
  "[ -x /usr/bin/sudo ] && [ -x /usr/bin/passwd ] && [ -x /usr/sbin/usermod ] || { echo 'Install sudo and passwd in the guest first (wsl --root).'; exit 1; }\n"
  "getent group sudo >/dev/null\n"
  "/usr/sbin/visudo -c >/dev/null\n"
  "record=$(getent passwd \"$uid\" || :)\n"
  "old=\n"
  "default=$host\n"
  "if [ -n \"$record\" ]; then\n"
  "    old=$(printf '%s\\n' \"$record\" | cut -d: -f1)\n"
  "    oldhome=$(printf '%s\\n' \"$record\" | cut -d: -f6)\n"
  "    oldgid=$(printf '%s\\n' \"$record\" | cut -d: -f4)\n"
  "    valid_name \"$old\" && [ \"$oldhome\" = \"/home/$old\" ] && [ \"$oldgid\" = \"$gid\" ] || { echo 'Unsupported existing UNIX account; use wsl --root to review it.'; exit 1; }\n"
  "    default=$old\n"
  "fi\n"
  "printf '\\nWelcome to WSL for Mac\\nCreate your default UNIX account (independent of macOS).\\n'\n"
  "if [ -n \"$old\" ]; then printf 'Existing account %s: choosing another name migrates its home and keeps UID %s.\\n' \"$old\" \"$uid\"; fi\n"
  "while :; do\n"
  "    printf 'Enter new UNIX username [%s]: ' \"$default\"\n"
  "    IFS= read -r chosen || exit 1\n"
  "    chosen=${chosen:-$default}\n"
  "    if ! valid_name \"$chosen\"; then echo 'Use 1-32 lowercase letters, digits, underscores or hyphens; start with a letter or underscore.'; continue; fi\n"
  "    if [ \"$chosen\" != \"$old\" ]; then\n"
  "        if getent passwd \"$chosen\" >/dev/null || [ -e \"/home/$chosen\" ] || [ -L \"/home/$chosen\" ]; then echo 'That name or home already exists.'; continue; fi\n"
  "    fi\n"
  "    break\n"
  "done\n"
  "if [ -z \"$old\" ]; then\n"
  "    /usr/sbin/useradd -u \"$uid\" -g \"$gid\" -m -d \"/home/$chosen\" -s /bin/bash \"$chosen\"\n"
  "elif [ \"$chosen\" != \"$old\" ]; then\n"
  "    /usr/sbin/usermod -l \"$chosen\" -d \"/home/$chosen\" -m \"$old\"\n"
  "fi\n"
  "[ \"$(id -u \"$chosen\")\" = \"$uid\" ]\n"
  "[ \"$(stat -c '%u:%g' \"/home/$chosen\")\" = \"$uid:$gid\" ]\n"
  "/usr/sbin/usermod -aG sudo \"$chosen\"\n"
  "# Password handled by the real guest passwd/PAM. No plaintext in arguments/files.\n"
  "/usr/bin/passwd \"$chosen\"\n"
  "# Remove only the exact temporary rule installed during the earlier test.\n"
  "p=/etc/sudoers.d/wsl-test\n"
  "if [ -f \"$p\" ] && [ ! -L \"$p\" ] && [ \"$(cat \"$p\")\" = \"$host ALL=(root) NOPASSWD: /usr/bin/id, /usr/bin/apt update\" ]; then\n"
  "    rm -- \"$p\"\n"
  "fi\n"
  "/usr/sbin/visudo -c >/dev/null\n"
  "/usr/bin/sudo -l -U \"$chosen\" >/dev/null\n"
  "# A successful setup is recorded only after all steps pass.\n"
  "umask 077\n"
  "tmp=$(mktemp /etc/.wsl-account.XXXXXX)\n"
  "trap 'rm -f -- \"$tmp\"' EXIT\n"
  "printf 'WSL027C_ACCOUNT_V1\\n' > \"$tmp\"\n"
  "chmod 0600 \"$tmp\"\n"
  "mv -f -- \"$tmp\" /etc/wsl-account-initialized\n"
  "printf 'UNIX account configured successfully.\\n'\n";
  char *args[]={self,"-m",(char *)root,"/bin/sh","-ec",(char *)setup,"wsl-account",uid,gid,pw.pw_name,NULL};
  size_t count=0,k=0;while(envp[count])count++;
  char **env=calloc(count+2,sizeof *env);if(!env)return -1;
  for(size_t i=0;i<count;i++)if(strncmp(envp[i],"DARWIN_WSL_VROOT=",17))env[k++]=envp[i];
  env[k++]="DARWIN_WSL_VROOT=1";
  pid_t child;int rc=posix_spawn(&child,self,NULL,NULL,args,env);free(env);
  if(rc){errno=rc;perror("WSL account setup spawn");return -1;}
  int status;pid_t got;do{got=waitpid(child,&status,0);}while(got<0&&errno==EINTR);
  return got==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0?0:-1;
}

/* Host-only test of the original dispatch table and wrappers. This does
 * not initialize a guest, VMM or rootfs, nor claim guest runtime coverage. */
static int dw033e_dispatch_probe(void)
{
  struct { uint64_t nr, arg, expected; } cases[] = {
    {LSYS_getpid, 0, (uint64_t)getpid()},
    {LSYS_getppid, 0, (uint64_t)getppid()},
    {LSYS_getpgrp, 0, (uint64_t)getpgrp()},
    {LSYS_getpgid, 0, (uint64_t)getpgid(0)},
    {LSYS_getsid, 0, (uint64_t)getsid(0)},
    {LSYS_sched_yield, 0, 0},
    {NR_SYSCALLS, 0, (uint64_t)(int64_t)-LINUX_ENOSYS},
    {UINT64_MAX, 0, (uint64_t)(int64_t)-LINUX_ENOSYS},
  };
  for (size_t i=0; i<sizeof cases/sizeof cases[0]; ++i) {
    struct dw_abi_frame f={cases[i].nr,{cases[i].arg,0,0,0,0,0}};
    uint64_t got=dw_abi_dispatch(&f,sc_handler_table,NR_SYSCALLS,
                              (uint64_t)(int64_t)-LINUX_ENOSYS);
    if(got!=cases[i].expected) {
      fprintf(stderr,"NOAH033E_DISPATCH_FAIL nr=%llu got=%lld want=%lld\n",
          (unsigned long long)f.number,(long long)got,(long long)cases[i].expected);
      return 1;
    }
  }
  puts("NOAH033E_REAL_DISPATCH_OK 8/8");
  return 0;
}

#include "cpu-bridge-033f.inc"

int
main(int argc, char *argv[], char **envp)
{
  if (argc == 3 && !strcmp(argv[1], "--dw-033x-pthread-probe"))
    return dw033x_pthread_probe(argv[2]);
  if (argc == 3 && !strcmp(argv[1], "--dw-033v-thread-probe"))
    return dw033v_thread_probe(argv[2],false);
  if (argc == 3 && !strcmp(argv[1], "--dw-033w-thread-probe"))
    return dw033v_thread_probe(argv[2],true);
  if (argc == 3 && !strcmp(argv[1], "--dw-033u-signal-probe"))
    return dw033u_signal_probe(argv[2],false);
  if (argc == 3 && !strcmp(argv[1], "--dw-033u-altstack-probe"))
    return dw033u_signal_probe(argv[2],true);
  if (argc == 3 && !strcmp(argv[1], "--dw-033t-bashprocess-probe"))
    return dw033t_bash_process_probe(argv[2],false);
  if (argc == 3 && !strcmp(argv[1], "--dw-033t-bashpipeline-probe"))
    return dw033t_bash_process_probe(argv[2],true);
  if (argc == 3 && !strcmp(argv[1], "--dw-033s-exec-probe"))
    return dw033s_exec_probe(argv[2],false);
  if (argc == 3 && !strcmp(argv[1], "--dw-033s-forkexec-probe"))
    return dw033s_exec_probe(argv[2],true);
  if (argc == 3 && !strcmp(argv[1], "--dw-033r-process-probe"))
    return dw033r_process_probe(argv[2]);
  if (argc == 3 && !strcmp(argv[1], "--dw-033m-verify-probe"))
    return dw033m_glibc_probe(argv[2],0);
  if (argc == 3 && !strcmp(argv[1], "--dw-033m-true-probe"))
    return dw033m_glibc_probe(argv[2],1);
  if (argc == 3 && !strcmp(argv[1], "--dw-033m-false-probe"))
    return dw033m_glibc_probe(argv[2],2);
  if (argc == 3 && !strcmp(argv[1], "--dw-033m-echo-probe"))
    return dw033m_glibc_probe(argv[2],3);
  if (argc == 3 && !strcmp(argv[1], "--dw-033m-uname-probe"))
    return dw033m_glibc_probe(argv[2],4);
  if (argc == 3 && !strcmp(argv[1], "--dw-033m-bashversion-probe"))
    return dw033m_glibc_probe(argv[2],5);
  if (argc == 3 && !strcmp(argv[1], "--dw-033m-bashbuiltin-probe"))
    return dw033m_glibc_probe(argv[2],6);
  if (argc == 3 && !strcmp(argv[1], "--dw-033l-exec-probe"))
    return dw033l_elf_probe(argv[2],false);
  if (argc == 3 && !strcmp(argv[1], "--dw-033l-pie-probe"))
    return dw033l_elf_probe(argv[2],true);
  if (argc == 3 && !strcmp(argv[1], "--dw-033k-elf-probe"))
    return dw033k_elf_probe(argv[2]);
  if (argc == 3 && !strcmp(argv[1], "--dw-033j-elf-probe"))
    return dw033j_elf_probe(argv[2]);
  if (argc == 3 && !strcmp(argv[1], "--dw-033i-elf-probe"))
    return dw033i_elf_probe(argv[2]);
  if (argc == 3 && !strcmp(argv[1], "--dw-033h-elf-probe"))
    return dw033h_elf_probe(argv[2]);
  if (argc == 3 && !strcmp(argv[1], "--dw-033f-cpu-probe"))
    return dw033f_cpu_probe(argv[2]);
  if (argc == 2 && !strcmp(argv[1], "--dw-033e-dispatch-probe"))
    return dw033e_dispatch_probe();

  dw_host_trace("BOOT_ENTER");
  drop_privilege();
  dw_host_trace("BOOT_PRIVILEGE_OK");

  /* Explicit native diagnostic; not a guest syscall. */
  if (argc == 2 && !strcmp(argv[1], "--dw-seqcore-selftest-019b6c1")) {
    extern int dw_seq_private_selftest(void);
    return dw_seq_private_selftest();
  }

  if (argc == 2 && !strcmp(argv[1], "--dw-seq-handoff-selftest-019f1")) {
    extern int dw_seq_handoff_selftest(void);
    return dw_seq_handoff_selftest();
  }

#if defined(DW_UNICORN_ONLY)
  if(!dw033y_selected()){fprintf(stderr,"Unicorn candidate: explicit library selection required\n");return 98;}
#else
  if (!dw033y_selected()) dw_cpu_check_platform();
#endif
  dw_host_trace("BOOT_PLATFORM_OK");

  char root[PATH_MAX] = {};

  int c;
  enum {PRINTK_PATH, WARNK_PATH, STRACE_PATH, MAX_DEBUG_PATH};
  char debug_paths[3][PATH_MAX] = {};
  struct option long_options[] = {
    { "output", required_argument, NULL, 'o'},
    { "strace", required_argument, NULL, 's'},
    { "warning", required_argument, NULL, 'w'},
    { "mnt", required_argument, NULL, 'm' },
    { 0, 0, 0, 0 }
  };

  while ((c = getopt_long(argc, argv, "+o:w:s:m:", long_options, NULL)) != -1) {
    switch (c) {
    case 'o':
      strncpy(debug_paths[PRINTK_PATH], optarg, PATH_MAX);
      break;
    case 'w':
      strncpy(debug_paths[WARNK_PATH], optarg, PATH_MAX);
      break;
    case 's':
      strncpy(debug_paths[STRACE_PATH], optarg, PATH_MAX);
      break;
    case 'm':
      if (realpath(optarg, root) == NULL) {
        perror("Invalid --mnt flag: ");
        exit(1);
      }
      argv[optind - 1] = root;
      break;
    }
  }

  argc -= optind;
  argv += optind;

  if (argc == 0) {
    abort();
  }

  int host_session=0;
#if defined(DW_UNICORN_ONLY)
  host_session=dw034b1_host_session(root,argc,argv);
  if(host_session<0){dw_host_trace("NOAH034B1_HOST_SESSION_REJECTED");return 98;}
  if(host_session)dw_host_trace("NOAH034B1_HOST_SESSION_SELECTED password_setup_not_run");
#endif
  if(!host_session && wsl027c_first_run(root,argc,argv,envp)<0){
    fprintf(stderr,"WSL UNIX account setup incomplete; retry wsl or recover with wsl --root.\n");
    return 1;
  }
  dw_host_trace("BOOT_VMM_CREATE_BEGIN");
  if (dw033y_selected()) { if(dw033y_boot(root,argc,argv))return 98; }
#if !defined(DW_UNICORN_ONLY)
  else vmm_create();
#endif
  dw_host_trace("BOOT_VMM_CREATE_OK");

  init_vkernel(root);
  if(dw033y_selected() && pthread_rwlock_init(&proc.sig_lock,NULL))return 98;
  extern int mac_mount_session(void);
  int mount_rc=mac_mount_session();
  if(mount_rc<0){fprintf(stderr,"mount session failed %d\n",mount_rc);exit(1);}
  dw_host_trace("BOOT_VKERNEL_OK");

  for (int i = PRINTK_PATH; i < MAX_DEBUG_PATH; i++) {
    static void (* init_funcs[3])(const char *path) = {
      [PRINTK_PATH] = init_printk,
      [STRACE_PATH] = init_meta_strace,
      [WARNK_PATH]  = init_warnk
    };
    if (debug_paths[i][0] != '\0') {
      init_funcs[i](debug_paths[i]);
    }
  }

  extern int wsl0241_identity_bootstrap(const char *,int,char **,char ***);
  int identity_rc=wsl0241_identity_bootstrap(root,argc,argv,&envp);
  if(identity_rc<0){
    fprintf(stderr,"WSL native identity bootstrap failed: Linux errno %d\n",-identity_rc);
    exit(1);
  }
  dw_host_trace("BOOT_EXEC_BEGIN");
  int err;
  if ((err = do_exec(argv[0], argc, argv, envp)) < 0) {
    errno = linux_to_darwin_errno(-err);
    perror("Error");
    exit(1);
  }

  dw_host_trace("BOOT_EXEC_OK");
  if(dw033y_selected()){dw_host_trace("NOAH033Y_NORMAL_MAIN_LOOP");dw033y_run();return 98;}
#if defined(DW_UNICORN_ONLY)
  return 98;
#else
  main_loop(0);
  dw_host_trace("BOOT_MAIN_LOOP_RETURN");
  vmm_destroy();
#endif

  return 0;
}


/* DARWIN_WSL_HOST_RECORDER_015F4 */

#include <stdarg.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>

/*
 * Host-only diagnostics.
 * No persistent guest-visible descriptor.
 */

void
dw_host_trace(const char *format, ...)
{
    int saved_errno = errno;

    const char *path =
        getenv("DARWIN_WSL_HOST_TRACE");

    if (!path || !*path) {
        errno = saved_errno;
        return;
    }

    char message[2048];

    va_list args;

    va_start(args, format);

    vsnprintf(message, sizeof message,
              format, args);

    va_end(args);

    int fd = open(
        path,
        O_WRONLY | O_APPEND |
        O_CREAT | O_CLOEXEC,
        0600);

    if (fd >= 0) {

        dprintf(fd, "pid=%d %s\n",
                getpid(), message);

        close(fd);
    }

    errno = saved_errno;
}

/*
 * Darwin assert() expands to __assert_rtn().
 * Record the assertion before aborting.
 *
 * Do not suppress or bypass assertions.
 */

__attribute__((noreturn))
void
dw_assert_rtn(const char *function,
              const char *file,
              int line,
              const char *expression)
{
    dw_host_trace(
        "HOST_ASSERT file=%s line=%d "
        "function=%s expression=%s",
        file, line, function, expression);

    fprintf(stderr,
        "DW_HOST_ASSERT %s:%d %s: %s\n",
        file, line, function, expression);

    abort();
}
