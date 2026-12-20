#include "common.h"
#include "linux/signal.h"

#include "noah.h"

#include "guest-cpu-032.h"
#include "mm.h"

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <assert.h>

/* DARWIN_WSL_ASSERT_HOOK_015F4 */

extern void dw_assert_rtn(
    const char *, const char *,
    int, const char *)
    __attribute__((noreturn));

extern void dw_host_trace(
    const char *, ...);

#define __assert_rtn dw_assert_rtn

#include <stdatomic.h>
#include <pthread.h>

#define SET_SIGBIT(sigbits, lsig) (atomic_fetch_or((sigbits), (1UL << ((lsig) - 1))))
#define CLEAR_SIGBIT(sigbits, lsig) (atomic_fetch_and((sigbits), ~(1UL << ((lsig) - 1))))

static void
__host_signal_handler(int signum, siginfo_t *info, ucontext_t *context)
{
  /* actually no need to do it atomically */
  SET_SIGBIT(&task.sigpending, darwin_to_linux_signal(signum));
}

int
send_signal(pid_t pid, int signum)
{

  /* DARWIN_WSL_SIGNAL_TRACE_015F5 */

  if (getenv("DARWIN_WSL_SYSCALL_TRACE")) {

    dw_host_trace(
        "GUEST_SIGNAL_SEND target=%d sig=%d",
        pid, signum);
  }


  if (signum >= LINUX_SIGRTMIN) {
    warnk("RT signal is raised: %d\n", signum);
    return 0;
  }
  int dsignum = (signum == 0) ? 0 : linux_to_darwin_signal(signum);
  return syswrap(kill(pid, dsignum));
}

bool
has_sigpending()
{
  return task.sigpending & ~LINUX_SIGSET_TO_UI64(&task.sigmask);
}

/* called only once at the boot time */
void
init_signal(void)
{
#ifndef ATOMIC_INT_LOCK_FREE // Workaround of the incorrect atomic macro name bug of Clang
#define __GCC_ATOMIC_INT_T_LOCK_FREE __GCC_ATOMIC_INT_LOCK_FREE
#define ATOMIC_INT_LOCK_FREE ATOMIC_INT_T_LOCK_FREE
#endif
  static_assert(ATOMIC_INT_LOCK_FREE == 2, "The compiler must support lock-free atomic int");

  /* import signal handlers registered on the host */
  
  /* DARWIN_WSL_SIGNAL_INIT_015F6E */

  /*
   * Initialize the entire Linux signal table.
   * Import only supported Darwin dispositions.
   */

  for (int i = 0; i < LINUX_NSIG; i++) {

    proc.sigaction[i] = (l_sigaction_t) {
        .lsa_handler = LINUX_SIG_DFL,
        .lsa_flags = 0,
        .lsa_restorer = 0,
        .lsa_mask = {0}
    };

    int lsig = i + 1;

    if (lsig >= LINUX_SIGRTMIN ||
        lsig == LINUX_SIGSTKFLT ||
        lsig == LINUX_SIGPWR ||
        lsig == LINUX_SIGKILL ||
        lsig == LINUX_SIGSTOP)
      continue;

    int dsig = linux_to_darwin_signal(lsig);

    if (dsig <= 0 || dsig >= NSIG)
      continue;

    struct sigaction oact = {0};

    if (sigaction(dsig, NULL, &oact) < 0) {

      dw_host_trace(
          "SIGNAL_IMPORT_FAILED "
          "linux=%d darwin=%d errno=%d",
          lsig, dsig, errno);

      perror("signal import");

      exit(1);
    }

    /*
     * Do not interpret a host function pointer
     * as a Linux guest signal handler.
     */

    if (oact.sa_handler != SIG_IGN &&
        oact.sa_handler != SIG_DFL) {

      dw_host_trace(
          "UNEXPECTED_HOST_HANDLER "
          "linux=%d darwin=%d",
          lsig, dsig);

      fprintf(stderr,
          "Unexpected host signal handler: "
          "Linux=%d Darwin=%d\n",
          lsig, dsig);

      abort();
    }

    if (oact.sa_handler == SIG_IGN)
      proc.sigaction[i].lsa_handler =
          LINUX_SIG_IGN;
  }

  /* import signal mask from the hsot */
  assert(proc.nr_tasks == 1);
  sigset_t set;
  sigprocmask(0, NULL, &set);
  darwin_to_linux_sigset(&set, &task.sigmask);
  task.sigpending = ATOMIC_VAR_INIT(0);
}

static void
reset_sas()
{
  task.sas = (l_stack_t) {
    .ss_sp = 0,
    .ss_flags = LINUX_SS_DISABLE,
    .ss_size = 0
  };
}

void
reset_signal_state()
{
  for (int i = 0; i < NSIG - 1 && i < LINUX_NSIG; i++) {
    if (proc.sigaction[i].lsa_handler == LINUX_SIG_DFL || proc.sigaction[i].lsa_handler == LINUX_SIG_IGN) {
      continue;
    }
    proc.sigaction[i] = (l_sigaction_t) {
      .lsa_handler = LINUX_SIG_DFL,
      .lsa_flags = 0,
      .lsa_restorer= 0,
      .lsa_mask = {0}
    };
    struct sigaction dact;
    linux_to_darwin_sigaction(&proc.sigaction[i], &dact, SIG_DFL);
    int dsig = linux_to_darwin_signal(i + 1);

    if (dsig > 0 && dsig < NSIG)
      sigaction(dsig, &dact, NULL);
  }
  reset_sas();
}

static int32_t dw7info[32][32];
static pid_t dw7owner[32];
static inline int
pop_signal()
{
  uint64_t pending = task.sigpending;
  pending &= ~LINUX_SIGSET_TO_UI64(&task.sigmask);
  if (pending == 0)
    return 0;
  int sig = __builtin_ffs(pending);
  assert(0 < sig && sig < 32);
  dw7owner[sig]=0; CLEAR_SIGBIT(&task.sigpending, sig);
  return sig;
}

static void
setup_sigcontext(struct l_sigcontext *mcontext)
{
  dw_cpu_read_reg(DW_REG_R8, &mcontext->sc_r8);
  dw_cpu_read_reg(DW_REG_R9, &mcontext->sc_r9);
  dw_cpu_read_reg(DW_REG_R10, &mcontext->sc_r10);
  dw_cpu_read_reg(DW_REG_R11, &mcontext->sc_r11);
  dw_cpu_read_reg(DW_REG_R12, &mcontext->sc_r12);
  dw_cpu_read_reg(DW_REG_R13, &mcontext->sc_r13);
  dw_cpu_read_reg(DW_REG_R14, &mcontext->sc_r14);
  dw_cpu_read_reg(DW_REG_R15, &mcontext->sc_r15);
  dw_cpu_read_reg(DW_REG_RDI, &mcontext->sc_rdi);
  dw_cpu_read_reg(DW_REG_RSI, &mcontext->sc_rsi);
  dw_cpu_read_reg(DW_REG_RBP, &mcontext->sc_rbp);
  dw_cpu_read_reg(DW_REG_RBX, &mcontext->sc_rbx);
  dw_cpu_read_reg(DW_REG_RDX, &mcontext->sc_rdx);
  dw_cpu_read_reg(DW_REG_RAX, &mcontext->sc_rax);
  dw_cpu_read_reg(DW_REG_RCX, &mcontext->sc_rcx);
  dw_cpu_read_reg(DW_REG_RSP, &mcontext->sc_rsp);
  dw_cpu_read_reg(DW_REG_RIP, &mcontext->sc_rip);
  dw_cpu_read_reg(DW_REG_RFLAGS, &mcontext->sc_rflags);
  uint64_t cs, gs, fs, ss;
  dw_cpu_read_selector(DW_SELECTOR_CS, &cs); // Does saving segment indices really suffice? Manipulating base, limit may be needed.
  dw_cpu_read_selector(DW_SELECTOR_GS, &gs);
  dw_cpu_read_selector(DW_SELECTOR_FS, &fs);
  dw_cpu_read_selector(DW_SELECTOR_SS, &ss);
  mcontext->sc_cs = cs;
  mcontext->sc_gs = gs;
  mcontext->sc_fs = fs;
  mcontext->sc_ss = ss;
  // TODO: err, trapno
  mcontext->sc_mask = task.sigmask;
  // TODO: cr2
  // TODO: save FPU state
}

static void
restore_sigcontext(struct l_sigcontext *mcontext)
{
  dw_cpu_write_reg(DW_REG_R8, mcontext->sc_r8);
  dw_cpu_write_reg(DW_REG_R9, mcontext->sc_r9);
  dw_cpu_write_reg(DW_REG_R10, mcontext->sc_r10);
  dw_cpu_write_reg(DW_REG_R11, mcontext->sc_r11);
  dw_cpu_write_reg(DW_REG_R12, mcontext->sc_r12);
  dw_cpu_write_reg(DW_REG_R13, mcontext->sc_r13);
  dw_cpu_write_reg(DW_REG_R14, mcontext->sc_r14);
  dw_cpu_write_reg(DW_REG_R15, mcontext->sc_r15);
  dw_cpu_write_reg(DW_REG_RDI, mcontext->sc_rdi);
  dw_cpu_write_reg(DW_REG_RSI, mcontext->sc_rsi);
  dw_cpu_write_reg(DW_REG_RBP, mcontext->sc_rbp);
  dw_cpu_write_reg(DW_REG_RBX, mcontext->sc_rbx);
  dw_cpu_write_reg(DW_REG_RDX, mcontext->sc_rdx);
  dw_cpu_write_reg(DW_REG_RAX, mcontext->sc_rax);
  dw_cpu_write_reg(DW_REG_RCX, mcontext->sc_rcx);
  dw_cpu_write_reg(DW_REG_RSP, mcontext->sc_rsp);
  dw_cpu_write_reg(DW_REG_RIP, mcontext->sc_rip);
  dw_cpu_write_reg(DW_REG_RFLAGS, mcontext->sc_rflags); // TODO: fix some flags after implementing proper rflags initialization
  // TODO: set user mode bits
  dw_cpu_write_selector(DW_SELECTOR_CS, mcontext->sc_cs);
  dw_cpu_write_selector(DW_SELECTOR_GS, mcontext->sc_gs);
  dw_cpu_write_selector(DW_SELECTOR_FS, mcontext->sc_fs);
  dw_cpu_write_selector(DW_SELECTOR_SS, mcontext->sc_ss); // TODO: handle ss register more carefully if you want to support software such as DOSEMU

  // TODO: restore FPU state
}

static l_int
sas_ss_flags(uint64_t rsp)
{
  if (task.sas.ss_flags & LINUX_SS_DISABLE || task.sas.ss_size == 0) {
    return LINUX_SS_DISABLE;
  }
  if (rsp > task.sas.ss_sp && rsp - task.sas.ss_sp < task.sas.ss_size) {
    return LINUX_SS_ONSTACK | task.sas.ss_flags;
  }
  return task.sas.ss_flags;
}

static int
setup_sigframe(int signum)
{
  /* DARWIN_WSL_SIGFRAME_015F1 */
  struct l_rt_sigframe frame = {0};

  assert(signum <= LINUX_NSIG);
  static_assert(is_aligned(sizeof frame, sizeof(uint64_t)), "signal frame size should be aligned");

  uint64_t rsp;
  dw_cpu_read_reg(DW_REG_RSP, &rsp);
  uint64_t original_rsp = rsp;
  if ((proc.sigaction[signum - 1].lsa_flags & LINUX_SA_ONSTACK) && (sas_ss_flags(rsp) & ~LINUX_SS_AUTODISARM) == 0) {
    rsp = task.sas.ss_sp + task.sas.ss_size;
  }

  /* Setup sigframe */
  if (proc.sigaction[signum - 1].lsa_flags & LINUX_SA_RESTORER) {
    frame.sf_pretcode = (gaddr_t) proc.sigaction[signum - 1].lsa_restorer;
  } else {
    // x86_64 should always use SA_RESTORER
    return -LINUX_EFAULT;
  }
  bzero(&frame.sf_si, sizeof(l_siginfo_t));
  frame.sf_si.lsi_signo = signum;

  /* Setup ucontext */
  frame.sf_sc.uc_flags = LINUX_UC_FP_XSTATE | LINUX_UC_SIGCONTEXT_SS | LINUX_UC_STRICT_RESTORE_SS; // Handle more carefully if you want to support DOSEMU
  frame.sf_sc.uc_link = 0;
  frame.sf_sc.uc_sigmask = task.sigmask;
  frame.sf_sc.uc_stack = task.sas;
  if (task.sas.ss_flags & LINUX_SS_AUTODISARM) {
    reset_sas();
  }
  setup_sigcontext(&frame.sf_sc.uc_mcontext);

  sigset_t dset;
  frame.sf_sc.uc_mcontext.sc_mask = task.sigmask;
  l_sigset_t newmask = proc.sigaction[signum - 1].lsa_mask;

  /* DARWIN_WSL_SIGNAL_MASK_015F3 */

  /*
   * Preserve the interrupted task's mask
   * in addition to the handler's mask.
   */
  LINUX_SIGSET_ADD(&newmask, &task.sigmask);

  if (!(proc.sigaction[signum - 1].lsa_flags & LINUX_SA_NOMASK)) {
    LINUX_SIGADDSET(&newmask, signum);
  }
  task.sigmask = newmask;
  linux_to_darwin_sigset(&newmask, &dset);
  sigprocmask(SIG_SETMASK, &dset, NULL);

  /* OK, push them then... */
  
  /*
   * Preserve the AMD64 red zone on the
   * interrupted stack.
   *
   * A newly selected alternate stack
   * does not contain that red zone.
   */
  uint64_t reserve =
      rsp == original_rsp ? 128 : 0;

  if (rsp < reserve + sizeof frame + 16)
    return -LINUX_EFAULT;

  rsp -= reserve;

  /*
   * System V AMD64 function entry:
   * (RSP + 8) must be 16-byte aligned.
   */

  rsp = ((rsp - sizeof frame)
         & ~(uint64_t)15) - 8;

  dw_cpu_write_reg(DW_REG_RSP, rsp);
  if (copy_to_user(rsp, &frame, sizeof frame)) {
    return -LINUX_EFAULT;
  }

  /* Setup registers */
  dw_cpu_write_reg(DW_REG_RDI, signum);
  dw_cpu_write_reg(DW_REG_RSI, rsp + offsetof(struct l_rt_sigframe, sf_si));
  dw_cpu_write_reg(DW_REG_RDX, rsp + offsetof(struct l_rt_sigframe, sf_sc));

  dw_cpu_write_reg(DW_REG_RAX, 0);
  dw_cpu_write_reg(DW_REG_RIP, proc.sigaction[signum - 1].lsa_handler);

  return 0;
}

static void
wake_sighandler()
{
  pthread_rwlock_rdlock(&proc.sig_lock);

  int sig;
  while ((sig = pop_signal()) != 0) {

    meta_strace_sigdeliver(sig);
    switch (proc.sigaction[sig - 1].lsa_handler) {
      case LINUX_SIG_DFL:
        //warnk("Handling default signal in Noah is not implemented yet\n");
        /* fall through */
      case LINUX_SIG_IGN:
        continue;

      default:
        if (setup_sigframe(sig) < 0) {
          die_with_forcedsig(LINUX_SIGSEGV);
        }
        if (proc.sigaction[sig - 1].lsa_flags & LINUX_SA_ONESHOT) {
          proc.sigaction[sig - 1].lsa_handler = LINUX_SIG_DFL;
          // Host signal handler must be set to SIG_DFL already by Darwin kernel
        }
        goto out;
    }
  }

out:
  pthread_rwlock_unlock(&proc.sig_lock);
}

void
dw_prepare_pending_signal(void)
{
  wake_sighandler();
}

void
handle_signal()
{
  dw_prepare_pending_signal();
  main_loop(1);
}

DEFINE_SYSCALL(alarm, unsigned int, seconds)
{
  return syswrap(alarm(seconds));
}

DEFINE_SYSCALL(rt_sigaction, int, sig, gaddr_t, act, gaddr_t, oact, size_t, size)
{
  if (sig <= 0 || sig > LINUX_NSIG || size != sizeof(l_sigset_t) ||
      (act && (sig == LINUX_SIGKILL || sig == LINUX_SIGSTOP)))
    return -LINUX_EINVAL;
  l_sigaction_t lact, old;
  struct sigaction dact, doact;
  if (act && dw_copy_from_user(&lact, act, sizeof lact)) return -LINUX_EFAULT;
  int err = 0;
  pthread_rwlock_wrlock(&proc.sig_lock);
  old = proc.sigaction[sig - 1];
  if (act) {
    LINUX_SIGDELSET(&lact.lsa_mask, LINUX_SIGKILL);
    LINUX_SIGDELSET(&lact.lsa_mask, LINUX_SIGSTOP);
    void *handler;
    if (lact.lsa_handler == LINUX_SIG_DFL || lact.lsa_handler == LINUX_SIG_IGN)
      handler = lact.lsa_handler == LINUX_SIG_DFL ? SIG_DFL : SIG_IGN;
    else handler = __host_signal_handler;
    /* Host trampoline requires SA_SIGINFO; guest action must retain its ABI. */
    linux_to_darwin_sigaction(&lact, &dact, handler);
    if (lact.lsa_handler != LINUX_SIG_DFL && lact.lsa_handler != LINUX_SIG_IGN)
      dact.sa_flags |= SA_SIGINFO;
    int dsig = linux_to_darwin_signal(sig);
    err = syswrap(sigaction(dsig, &dact, &doact));
    if (err >= 0) proc.sigaction[sig - 1] = lact;
  }
  pthread_rwlock_unlock(&proc.sig_lock);
  if (err < 0) return err;
  /* Linux commits the action before copying the previous one out. */
  if (oact && dw_copy_to_user(oact, &old, sizeof old)) return -LINUX_EFAULT;
  return 0;
}

DEFINE_SYSCALL(rt_sigprocmask, int, how, gaddr_t, nset, gaddr_t, oset, size_t, size)
{
  if (size != sizeof(l_sigset_t)) return -LINUX_EINVAL;
  l_sigset_t old = task.sigmask, next = old, lset;
  if (nset) {
    if (dw_copy_from_user(&lset, nset, sizeof lset)) return -LINUX_EFAULT;
    LINUX_SIGDELSET(&lset, LINUX_SIGKILL);
    LINUX_SIGDELSET(&lset, LINUX_SIGSTOP);
    switch (how) {
      case LINUX_SIG_BLOCK: LINUX_SIGSET_ADD(&next, &lset); break;
      case LINUX_SIG_UNBLOCK: LINUX_SIGSET_DEL(&next, &lset); break;
      case LINUX_SIG_SETMASK: LINUX_SIGSET_SET(&next, &lset); break;
      default: return -LINUX_EINVAL;
    }
    sigset_t dset;
    linux_to_darwin_sigset(&next, &dset);
    int err = pthread_sigmask(SIG_SETMASK, &dset, NULL);
    if (err) return -darwin_to_linux_errno(err);
    task.sigmask = next;
  }
  if (oset && dw_copy_to_user(oset, &old, sizeof old)) return -LINUX_EFAULT;
  return 0;
}

DEFINE_SYSCALL(rt_sigsuspend, gaddr_t, nset, size_t, size)
{
  if (size != sizeof(l_sigset_t)) {
    return -LINUX_EINVAL;
  }

  l_sigset_t lnset, loset = task.sigmask;

  if (dw_copy_from_user(&lnset, nset, sizeof(l_sigset_t))) {
    return -LINUX_EFAULT;
  }
  LINUX_SIGDELSET(&lnset, LINUX_SIGKILL);
  LINUX_SIGDELSET(&lnset, LINUX_SIGSTOP);

  sigset_t dwset, doset;
  linux_to_darwin_sigset(&lnset, &dwset);
  int err = pthread_sigmask(SIG_SETMASK, &dwset, &doset);
  if (err) return -darwin_to_linux_errno(err);
  
  task.sigmask = lnset;

  while (1) {
    /* NB: macOS's sleep is implemented using nanosleep. That's why we can use
       sleep to implement sugsuspend without worrying about alarm(2). */
    sleep(114514);
    if (has_sigpending()) {
      break;
    }
  }
  handle_signal();
  warnk("signal handled\n");
  pthread_sigmask(SIG_SETMASK, &doset, NULL);
  task.sigmask = loset;
  return -LINUX_EINTR;          /* returns -EINTR when its execution ends NORMALLY */
}

DEFINE_SYSCALL(rt_sigpending, gaddr_t, set, size_t, size)
{
  if (size > sizeof(l_sigset_t)) {
    return -LINUX_EINVAL;
  }
  int ret = 0;

  pthread_rwlock_rdlock(&proc.sig_lock);
  uint64_t combined=task.sigpending;
  sigset_t pending_native;
  if(sigpending(&pending_native)==0){
    for(int ds=1;ds<NSIG;ds++)if(sigismember(&pending_native,ds)==1){
      int ls=darwin_to_linux_signal(ds);
      if(ls>0&&ls<=64)combined|=UINT64_C(1)<<(ls-1);
    }
  }
  combined&=LINUX_SIGSET_TO_UI64(&task.sigmask);
  if (size && dw_copy_to_user(set, &combined, size)) {
    ret = -LINUX_EFAULT;
  }
  pthread_rwlock_unlock(&proc.sig_lock);

  return ret;
}

DEFINE_SYSCALL(rt_sigreturn)
{
  uint64_t rsp;
  dw_cpu_read_reg(DW_REG_RSP, &rsp);

  struct l_rt_sigframe frame;
  if (copy_from_user(&frame, rsp - sizeof frame.sf_pretcode, sizeof frame)) {
    die_with_forcedsig(LINUX_SIGSEGV);
  }

  restore_sigcontext(&frame.sf_sc.uc_mcontext);
  sigset_t dset;
  task.sigmask = frame.sf_sc.uc_mcontext.sc_mask;
  linux_to_darwin_sigset(&task.sigmask, &dset);
  sigprocmask(SIG_SETMASK, &dset, NULL);

  uint64_t rip;
  dw_cpu_read_reg(DW_REG_RIP, &rip);
  dw_cpu_write_reg(DW_REG_RIP, rip - 2); // Because syshandler add 2 when returning to guest

  uint64_t ret;
  dw_cpu_read_reg(DW_REG_RAX, &ret);
  return ret;
}

DEFINE_SYSCALL(sigaltstack, gaddr_t, uss, gaddr_t, uoss)
{
  uint64_t rsp;
  dw_cpu_read_reg(DW_REG_RSP, &rsp);
  l_stack_t ss, oss = {0};
  oss.ss_sp = task.sas.ss_sp;
  oss.ss_size = task.sas.ss_size;
  oss.ss_flags = sas_ss_flags(rsp);
  if (uss) {
    if (dw_copy_from_user(&ss, uss, sizeof ss)) return -LINUX_EFAULT;
    if (oss.ss_flags & LINUX_SS_ONSTACK) return -LINUX_EPERM;
    unsigned mode = (unsigned)ss.ss_flags & ~LINUX_SS_AUTODISARM;
    if (mode != LINUX_SS_DISABLE && mode != LINUX_SS_ONSTACK && mode != 0)
      return -LINUX_EINVAL;
    if (mode == LINUX_SS_DISABLE) {
      task.sas = (l_stack_t){.ss_flags=LINUX_SS_DISABLE};
    } else {
      if (ss.ss_size < LINUX_MINSIGSTKSZ) return -LINUX_ENOMEM;
      task.sas = ss;
      task.sas.ss_flags = (unsigned)ss.ss_flags & LINUX_SS_AUTODISARM;
    }
  }
  if (uoss && dw_copy_to_user(uoss, &oss, sizeof oss)) return -LINUX_EFAULT;
  return 0;
}

DEFINE_SYSCALL(kill, l_pid_t, pid, int, sig)
{
  return send_signal(pid, sig);
}

#include "dw_mega5.h"
#include "mm.h"
#include <time.h>
/* Wait for already blocked standard signals. Only one guest task can
 * consume them. Sender identity is unavailable through Darwin sigwait. */
DEFINE_SYSCALL(rt_sigtimedwait,gaddr_t,set,gaddr_t,info,gaddr_t,timeout,size_t,size){
 if(!dw5_enabled())return -LINUX_ENOSYS;
 if(size!=8)return -LINUX_EINVAL;
 if(proc.nr_tasks!=1)return -LINUX_EOPNOTSUPP;
 uint64_t mask;int64_t t[2]={0};
 if(dw_copy_from_user(&mask,set,8))return -LINUX_EFAULT;
 if(timeout&&dw_copy_from_user(t,timeout,16))return -LINUX_EFAULT;
 if(t[0]<0||t[1]<0||t[1]>=1000000000)return -LINUX_EINVAL;
 mask&=~((UINT64_C(1)<<8)|(UINT64_C(1)<<18));
 if(mask&~UINT64_C(0x7fffffff))return -LINUX_EOPNOTSUPP;
 if(mask&~LINUX_SIGSET_TO_UI64(&task.sigmask))return -LINUX_EOPNOTSUPP;
 if(info&&dw_check_user_write(info,128))return -LINUX_EFAULT;
 struct timespec start,now;
 if(clock_gettime(CLOCK_MONOTONIC,&start))return -darwin_to_linux_errno(errno);
 for(;;){
   sigset_t pending;
   if(sigpending(&pending))return -darwin_to_linux_errno(errno);
   for(int s=1;s<=31;s++)if(mask&(UINT64_C(1)<<(s-1))){
     if(s==LINUX_SIGSTKFLT||s==LINUX_SIGPWR)return -LINUX_EOPNOTSUPP;
     int ds=linux_to_darwin_signal(s);
     if(ds<=0||ds>=NSIG)return -LINUX_EOPNOTSUPP;
     if(task.sigpending&(UINT64_C(1)<<(s-1)))CLEAR_SIGBIT(&task.sigpending,s);
     else if(sigismember(&pending,ds)==1){
       sigset_t one;sigemptyset(&one);sigaddset(&one,ds);
       int got=0,err=sigwait(&one,&got);
       if(err)return -darwin_to_linux_errno(err<0?errno:err);
     }else continue;
     int32_t result[32]={0};result[0]=s;
     if(dw7owner[s]==getpid())memcpy(result,dw7info[s],128);
     dw7owner[s]=0;
     if(info&&dw_copy_to_user(info,result,sizeof result))return -LINUX_EFAULT;
     return s;
   }
   if(has_sigpending())return -LINUX_EINTR;
   struct timespec delay={0,1000000};
   if(timeout){
     if(clock_gettime(CLOCK_MONOTONIC,&now))return -darwin_to_linux_errno(errno);
     int64_t sec=now.tv_sec-start.tv_sec,ns=now.tv_nsec-start.tv_nsec;
     if(ns<0){sec--;ns+=1000000000;}
     if(sec>t[0]||(sec==t[0]&&ns>=t[1]))return -LINUX_EAGAIN;
     if(sec==t[0]&&t[1]-ns<delay.tv_nsec)delay.tv_nsec=t[1]-ns;
   }
   if(nanosleep(&delay,NULL))return -darwin_to_linux_errno(errno);
 }
}


/* Standard signals coalesce. Preserve the first SI_QUEUE payload for
 * synchronous consumption by the sole task. Never signal another PID. */
extern void wsl_cred_getreal(uint32_t cred[3]);
static int dw7queue(int pid,int tid,int sig,gaddr_t ptr){
 const char *v=getenv("DARWIN_WSL_LOCAL_ABI_EXPERIMENTAL");
 if(!dw5_enabled()||!v||strcmp(v,"1"))return -LINUX_ENOSYS;
 if(proc.nr_tasks!=1||pid!=getpid()||(tid&&tid!=(int)do_gettid()))return -LINUX_EOPNOTSUPP;
 if(sig!=10&&sig!=12)return -LINUX_EOPNOTSUPP;
 uint64_t bit=UINT64_C(1)<<(sig-1);
 if(!(LINUX_SIGSET_TO_UI64(&task.sigmask)&bit))return -LINUX_EOPNOTSUPP;
 int32_t in[32];if(dw_copy_from_user(in,ptr,sizeof in))return -LINUX_EFAULT;
 if(in[2]!=-1)return -LINUX_EINVAL;
 if(task.sigpending&bit)return 0;
 uint32_t cred[3];wsl_cred_getreal(cred);
 int32_t *out=dw7info[sig];memset(out,0,128);
 out[0]=sig;out[1]=in[1];out[2]=-1;out[4]=getpid();out[5]=cred[1];
 memcpy(out+6,in+6,8);dw7owner[sig]=getpid();
 SET_SIGBIT(&task.sigpending,sig);return 0;
}
DEFINE_SYSCALL(rt_sigqueueinfo,int,pid,int,sig,gaddr_t,ptr){return dw7queue(pid,0,sig,ptr);}
DEFINE_SYSCALL(rt_tgsigqueueinfo,int,pid,int,tid,int,sig,gaddr_t,ptr){
 if(tid<=0)return -LINUX_EINVAL;
 return dw7queue(pid,tid,sig,ptr);
}

int dw9mq_signal(int sig,uint64_t value,int deliver){
 if(sig!=10&&sig!=12)return -LINUX_EOPNOTSUPP;
 uint64_t bit=UINT64_C(1)<<(sig-1);
 if(!(LINUX_SIGSET_TO_UI64(&task.sigmask)&bit))return -LINUX_EOPNOTSUPP;
 if(!deliver||(task.sigpending&bit))return 0;
 uint32_t cred[3];wsl_cred_getreal(cred);
 int32_t *out=dw7info[sig];memset(out,0,128);
 out[0]=sig;out[2]=-3;out[4]=getpid();out[5]=cred[1];
 memcpy(out+6,&value,8);dw7owner[sig]=getpid();
 SET_SIGBIT(&task.sigpending,sig);return 0;
}
