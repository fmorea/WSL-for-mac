/* Intel-only execution implementation. This file is included exactly once. */
#include <cpuid.h>
#include "vmm.h"
#include "cpu-intel-032.inc"
#include "mm-intel-033c.h"
#include "memory-intel-032.inc"
extern bool dw_ept_addr_ok(gaddr_t, int);
#include "x86/irq_vectors.h"
#include "x86/specialreg.h"
#include "x86/vm.h"
#include "x86/vmx.h"

static bool
is_avx(int instlen, uint64_t rip)
{
  uint8_t op;
  if (copy_from_user(&op, rip, sizeof op))
    return false;
  return op == 0xc4 || op == 0xc5;
}

static bool
is_syscall(int instlen, uint64_t rip)
{
  static const ushort OP_SYSCALL = 0x050f;
  if (instlen != 2)
    return false;
  ushort op;
  if (copy_from_user(&op, rip, sizeof op))
    return false;
  return op == OP_SYSCALL;
}

int
task_run()
{
  /* handle pending signals */
  if (has_sigpending()) {
    handle_signal();
  }
  
  /* DARWIN_WSL_VMM_ERROR_015F5 */

  int run_result = vmm_run();

  if (run_result != 0) {

    dw_host_trace(
        "VMM_RUN_FAILED result=%d hex=0x%x",
        run_result,
        (unsigned int)run_result);

    fprintf(stderr,
        "DW_VMM_RUN_FAILED result=%d hex=0x%x\n",
        run_result,
        (unsigned int)run_result);
  }

  return run_result;

}

void
main_loop(int return_on_sigret)
{
  /* main_loop returns only if return_on_sigret == 1 && rt_sigreturn is invoked.
     see also: rt_sigsuspend */

  for (;;) {
    if(!return_on_sigret)dw9_checkpoint();
    if(task_run()!=0)break;

    /* dump_instr(); */
    /* print_regs(); */

    uint64_t exit_reason;
    vmm_read_vmcs(VMCS_RO_EXIT_REASON, &exit_reason);

    switch (exit_reason) {
    case VMX_REASON_VMCALL:
      printk("reason: vmcall\n");
      assert(false);
      break;

    case VMX_REASON_EXC_NMI: {
      /* References:
       * - Intel SDM 27.2.2, Table 24-15: Information for VM Exits Due to Vectored Events
       */
      uint64_t exc_info;
      vmm_read_vmcs(VMCS_RO_VMEXIT_IRQ_INFO, &exc_info);

      int int_type = (exc_info & 0x700) >> 8;
      switch (int_type) {
      default:
        assert(false);
      case VMCS_EXCTYPE_EXTERNAL_INTERRUPT:
      case VMCS_EXCTYPE_NONMASKTABLE_INTERRUPT:
        /* nothing we can do, host os handles it */
        continue;
      case VMCS_EXCTYPE_HARDWARE_EXCEPTION: /* including invalid opcode */
      case VMCS_EXCTYPE_SOFTWARE_EXCEPTION: /* including break points, overflows */
        break;
      }

      int exc_vec = exc_info & 0xff;

      /* DARWIN_WSL_EXCEPTION_ENTRY_015F5 */

      /*
       * Exclude ordinary syscall traps.
       */

      if (getenv("DARWIN_WSL_SYSCALL_TRACE")) {

        uint64_t exception_rip = 0;
        uint64_t exception_len = 0;

        dw_cpu_read_reg(
            DW_REG_RIP, &exception_rip);

        vmm_read_vmcs(
            VMCS_RO_VMEXIT_INSTR_LEN,
            &exception_len);

        if (exc_vec != X86_VEC_UD ||
            !is_syscall(exception_len,
                        exception_rip)) {

          dw_host_trace(
              "CPU_EXCEPTION_ENTRY "
              "vector=%d rip=0x%llx "
              "length=%llu",
              exc_vec,
              (unsigned long long)
                  exception_rip,
              (unsigned long long)
                  exception_len);
        }
      }


      switch (exc_vec) {
      case X86_VEC_PF: {
        /* FIXME */
        uint64_t gladdr;
        vmm_read_vmcs(VMCS_RO_EXIT_QUALIFIC, &gladdr);
        printk("page fault: caused by guest linear address 0x%llx\n", gladdr);
        send_signal(getpid(), LINUX_SIGSEGV);
      }
      case X86_VEC_UD: {
        uint64_t instlen, rip;
        vmm_read_vmcs(VMCS_RO_VMEXIT_INSTR_LEN, &instlen);
        dw_cpu_read_reg(DW_REG_RIP, &rip);
        if (is_syscall(instlen, rip)) {
          int r = dw_noah_syscall_trap();
          if (return_on_sigret && r < 0) {
            return;
          }
          continue;
        } else if (is_avx(instlen, rip)) {
	  uint64_t xcr0;
	  vmm_read_register(HV_X86_XCR0, &xcr0);
	  if ((xcr0 & XCR0_AVX_STATE) == 0) {
	    uint64_t eax;
	    asm ("cpuid" : "=a" (eax) : "a" (0x0d), "c" (0));
	    if (eax & XCR0_AVX_STATE) {
	      vmm_write_register(HV_X86_XCR0, xcr0 | XCR0_AVX_STATE);
	      continue;
	    }
	  }
	}
        /* FIXME */
        warnk("invalid opcode! (rip = %p): ", (void *) rip);
        unsigned char inst[instlen];
        if (copy_from_user(inst, rip, instlen))
          assert(false);
        for (uint64_t i = 0; i < instlen; ++i)
          fprintf(stderr, "%02x ", inst[i] & 0xff);
        fprintf(stderr, "\n");
        send_signal(getpid(), LINUX_SIGILL);
      }
      case X86_VEC_DE:
      case X86_VEC_DB:
      case X86_VEC_BP:
      case X86_VEC_OF:
      case X86_VEC_BR:
      case X86_VEC_NM:
      case X86_VEC_DF:
      case X86_VEC_TS:
      case X86_VEC_NP:
      case X86_VEC_SS:
      case X86_VEC_GP:
      case X86_VEC_MF:
      case X86_VEC_AC:
      case X86_VEC_MC:
      case X86_VEC_XM:
      case X86_VEC_VE:
      case X86_VEC_SX:
      default:
        /* FIXME */
        warnk("exception thrown: %d\n", exc_vec);
        uint64_t instlen, rip;
        vmm_read_vmcs(VMCS_RO_VMEXIT_INSTR_LEN, &instlen);
        dw_cpu_read_reg(DW_REG_RIP, &rip);
        
        /* DARWIN_WSL_EXCEPTION_015F1 */

        uint64_t fault_rsp = 0;
        uint64_t fault_qual = 0;

        dw_cpu_read_reg(
            DW_REG_RSP, &fault_rsp);

        vmm_read_vmcs(
            VMCS_RO_EXIT_QUALIFIC,
            &fault_qual);

        fprintf(stderr,
            "\nDW_CPU_EXCEPTION "
            "pid=%d vector=%d "
            "rip=0x%llx rsp=0x%llx "
            "qualification=0x%llx "
            "length=%llu\n",
            getpid(),
            exc_vec,
            (unsigned long long)rip,
            (unsigned long long)fault_rsp,
            (unsigned long long)fault_qual,
            (unsigned long long)instlen);


        
        /* DARWIN_WSL_FAULT_REGION_015F3 */

        struct mm_region *fault_region =
            find_region(rip, proc.mm);

        if (fault_region) {

          fprintf(stderr,
              "DW_FAULT_REGION "
              "start=0x%llx end=0x%llx "
              "prot=0x%x flags=0x%x "
              "fd=%d offset=0x%llx\n",
              (unsigned long long)
                  fault_region->gaddr,
              (unsigned long long)
                  (fault_region->gaddr +
                   fault_region->size),
              fault_region->prot,
              fault_region->mm_flags,
              fault_region->mm_fd,
              (unsigned long long)
                  fault_region->pgoff);

        } else {

          fprintf(stderr,
                  "DW_FAULT_REGION_UNMAPPED\n");
        }

        uint64_t fault_flags = 0;
        uint64_t fault_fs = 0;
        uint64_t fault_xcr = 0;

        dw_cpu_read_reg(
            DW_REG_RFLAGS, &fault_flags);

        vmm_read_vmcs(
            VMCS_GUEST_FS_BASE, &fault_fs);

        vmm_read_register(
            HV_X86_XCR0, &fault_xcr);

        fprintf(stderr,
            "DW_FAULT_STATE "
            "rflags=0x%llx fsbase=0x%llx "
            "xcr0=0x%llx\n",
            (unsigned long long)fault_flags,
            (unsigned long long)fault_fs,
            (unsigned long long)fault_xcr);

        fprintf(stderr,
                "DW_FAULT_BYTES:");

        for (int i = -16; i < 32; i++) {

          unsigned char byte = 0;

          if (i == 0)
            fprintf(stderr, " [RIP]");

          if (copy_from_user(
                  &byte, rip + i, 1) == 0)

            fprintf(stderr, " %02x", byte);

          else

            fprintf(stderr, " ??");
        }

        fprintf(stderr, "\n");


        /* DARWIN_WSL_FAULT_TRACE_015F4 */

        dw_host_trace(
            "CPU_FAULT vector=%d "
            "rip=0x%llx rsp=0x%llx",
            exc_vec,
            (unsigned long long)rip,
            (unsigned long long)fault_rsp);

fprintf(stderr, "inst: \n");
        unsigned char inst[instlen];
        if (copy_from_user(inst, rip, instlen))
          assert(false);
        for (uint64_t i = 0; i < instlen; ++i)
          fprintf(stderr, "%02x ", inst[i] & 0xff);
        fprintf(stderr, "\n");
        exit(1);                /* TODO */
      }
      break;
    }

    case VMX_REASON_EPT_VIOLATION:
      printk("reason: ept_violation\n");

      uint64_t gpaddr;
      vmm_read_vmcs(VMCS_GUEST_PHYSICAL_ADDRESS, &gpaddr);
      printk("guest-physical address = 0x%llx\n", gpaddr);

      uint64_t qual;

      vmm_read_vmcs(VMCS_RO_EXIT_QUALIFIC, &qual);
      printk("exit qualification = 0x%llx\n", qual);

      if (qual & (1 << 7)) {
        uint64_t gladdr;
        vmm_read_vmcs(VMCS_RO_GUEST_LIN_ADDR, &gladdr);
        printk("guest linear address = 0x%llx\n", gladdr);

        int verify = 0;
        if (qual & (1 << 0)) {
          verify = VERIFY_READ;
        } else if (qual & (1 << 1)) {
          verify = VERIFY_WRITE;
        } else if (qual & (1 << 2)) {
          verify = VERIFY_EXEC;
        }

        if (!dw_ept_addr_ok(gladdr, verify)) {

          /* DARWIN_WSL_EPT_FAULT_015F6 */

          uint64_t fault_ip = 0;

          dw_cpu_read_reg(
              DW_REG_RIP, &fault_ip);

          dw_host_trace(
              "EPT_ACCESS_DENIED "
              "rip=0x%llx "
              "linear=0x%llx "
              "physical=0x%llx "
              "qualification=0x%llx "
              "access=%d",
              (unsigned long long)fault_ip,
              (unsigned long long)gladdr,
              (unsigned long long)gpaddr,
              (unsigned long long)qual,
              verify);


          printk("page fault: caused by guest linear address 0x%llx\n", gladdr);
          send_signal(getpid(), LINUX_SIGSEGV);
        }
      } else {
        printk("guest linear address = (unavailable)\n");
      }
      break;

    case VMX_REASON_CPUID: {
      uint64_t rax;
      dw_cpu_read_reg(DW_REG_RAX, &rax);
      unsigned eax, ebx, ecx, edx;
      __get_cpuid(rax, &eax, &ebx, &ecx, &edx);

      dw_cpu_write_reg(DW_REG_RAX, eax);
      dw_cpu_write_reg(DW_REG_RBX, ebx);
      dw_cpu_write_reg(DW_REG_RCX, ecx);
      dw_cpu_write_reg(DW_REG_RDX, edx);

      uint64_t rip;
      dw_cpu_read_reg(DW_REG_RIP, &rip);
      dw_cpu_write_reg(DW_REG_RIP, rip + 2);

      break;
    }

    case VMX_REASON_IRQ: {
      break;
    }

    case VMX_REASON_HLT: {
      break;
    }

    default:
      printk("other reason: %llu\n", exit_reason);
    }
  }

  
  /*
   * vmm_run() returned an error.
   * Never execute an unreachable-code path.
   */
  dw_host_trace("MAIN_LOOP_VMM_FAILURE");
  exit(1);

}

void
init_vmcs()
{
  uint64_t vmx_cap_pinbased, vmx_cap_procbased, vmx_cap_procbased2, vmx_cap_entry, vmx_cap_exit;

  hv_vmx_read_capability(HV_VMX_CAP_PINBASED, &vmx_cap_pinbased);
  hv_vmx_read_capability(HV_VMX_CAP_PROCBASED, &vmx_cap_procbased);
  hv_vmx_read_capability(HV_VMX_CAP_PROCBASED2, &vmx_cap_procbased2);
  hv_vmx_read_capability(HV_VMX_CAP_ENTRY, &vmx_cap_entry);
  hv_vmx_read_capability(HV_VMX_CAP_EXIT, &vmx_cap_exit);

  /* set up vmcs misc */

#define cap2ctrl(cap,ctrl) (((ctrl) | ((cap) & 0xffffffff)) & ((cap) >> 32))

  vmm_write_vmcs(VMCS_CTRL_PIN_BASED, cap2ctrl(vmx_cap_pinbased, 0));
  vmm_write_vmcs(VMCS_CTRL_CPU_BASED, cap2ctrl(vmx_cap_procbased,
                                               CPU_BASED_HLT |
                                               CPU_BASED_CR8_LOAD |
                                               CPU_BASED_CR8_STORE));
  vmm_write_vmcs(VMCS_CTRL_CPU_BASED2, cap2ctrl(vmx_cap_procbased2, 0));
  vmm_write_vmcs(VMCS_CTRL_VMENTRY_CONTROLS,  cap2ctrl(vmx_cap_entry,
                                                       VMENTRY_LOAD_EFER |
                                                       VMENTRY_GUEST_IA32E));
  vmm_write_vmcs(VMCS_CTRL_VMEXIT_CONTROLS, cap2ctrl(vmx_cap_exit, VMEXIT_LOAD_EFER));
  vmm_write_vmcs(VMCS_CTRL_EXC_BITMAP, 0xffffffff);
  vmm_write_vmcs(VMCS_CTRL_CR0_SHADOW, 0);
  vmm_write_vmcs(VMCS_CTRL_CR4_MASK, 0);
  vmm_write_vmcs(VMCS_CTRL_CR4_SHADOW, 0);
}

void
init_special_regs()
{
  uint64_t cr0;
  vmm_read_vmcs(VMCS_GUEST_CR0, &cr0);
  vmm_write_vmcs(VMCS_GUEST_CR0, (cr0 & ~CR0_EM) | CR0_MP);

  uint64_t cr4;
  vmm_read_vmcs(VMCS_GUEST_CR4, &cr4);
  vmm_write_vmcs(VMCS_GUEST_CR4, cr4 | CR4_PAE | CR4_OSFXSR | CR4_OSXMMEXCPT | CR4_VMXE | CR4_OSXSAVE);

  uint64_t efer;
  vmm_read_vmcs(VMCS_GUEST_IA32_EFER, &efer);
  vmm_write_vmcs(VMCS_GUEST_IA32_EFER, efer | EFER_LME | EFER_LMA);
}

struct gate_desc idt[256] __page_aligned;
gaddr_t idt_ptr;

void
init_idt()
{
  idt_ptr = kmap(idt, 0x1000, HV_MEMORY_READ | HV_MEMORY_WRITE);

  vmm_write_vmcs(VMCS_GUEST_IDTR_BASE, idt_ptr);
  vmm_write_vmcs(VMCS_GUEST_IDTR_LIMIT, sizeof idt);
}

void
init_regs()
{
  /* set up cpu regs */
  dw_cpu_write_reg(DW_REG_RFLAGS, 0x2);
  uint64_t eax;
  asm ("cpuid" : "=a" (eax) : "a" (0x0d), "c" (0));
  if (eax & XCR0_SSE_STATE) {
    uint64_t xcr0;
    vmm_read_register(HV_X86_XCR0, &xcr0);
    vmm_write_register(HV_X86_XCR0, xcr0 | XCR0_SSE_STATE);
  }
}

void
init_msr()
{
  vmm_enable_native_msr(MSR_TIME_STAMP_COUNTER, 1);
  vmm_enable_native_msr(MSR_TSC_AUX, 1);
  vmm_enable_native_msr(MSR_KERNEL_GS_BASE, 1);
}

void
init_fpu()
{
  struct fxregs_state {
    uint16_t cwd; /* Control Word                    */
    uint16_t swd; /* Status Word                     */
    uint16_t twd; /* Tag Word                        */
    uint16_t fop; /* Last Instruction Opcode         */
    union {
      struct {
        uint64_t rip; /* Instruction Pointer             */
        uint64_t rdp; /* Data Pointer                    */
      };
      struct {
        uint32_t fip; /* FPU IP Offset                   */
        uint32_t fcs; /* FPU IP Selector                 */
        uint32_t foo; /* FPU Operand Offset              */
        uint32_t fos; /* FPU Operand Selector            */
      };
    };
    uint32_t mxcsr;       /* MXCSR Register State */
    uint32_t mxcsr_mask;  /* MXCSR Mask           */
    uint32_t st_space[32]; /* 8*16 bytes for each FP-reg = 128 bytes */
    uint32_t xmm_space[64]; /* 16*16 bytes for each XMM-reg = 256 bytes */
    uint32_t __padding[12];
    union {
      uint32_t __padding1[12];
      uint32_t sw_reserved[12];
    };
  } __attribute__((aligned(16))) fx;

  /* emulate 'fninit'
   * - http://www.felixcloutier.com/x86/FINIT:FNINIT.html
   */
  fx.cwd = 0x037f;
  fx.swd = 0;
  fx.twd = 0xffff;
  fx.fop = 0;
  fx.rip = 0;
  fx.rdp = 0;

  /* default configuration for the SIMD core */
  fx.mxcsr = 0x1f80;
  fx.mxcsr_mask = 0;

  vmm_write_fpstate(&fx, sizeof fx);
}

void
dw_cpu_check_platform(void)
{
  int32_t b;
  size_t len = sizeof b;

  if (sysctlbyname("kern.hv_support", &b, &len, NULL, 0) < 0) {
    perror("sysctl kern.hv_support");
  }
  if (b == 0) {
    fprintf(stderr, "Your cpu seems too old. Buy a new mac!\n");
    exit(1);
  }
}

void
dw_cpu_boot(void)
{
  dw_host_trace("BOOT_STAGE init_vmcs() BEGIN");
  init_vmcs();
  dw_host_trace("BOOT_STAGE init_vmcs() OK");
  dw_host_trace("BOOT_STAGE init_msr() BEGIN");
  init_msr();
  dw_host_trace("BOOT_STAGE init_msr() OK");
  dw_host_trace("BOOT_STAGE init_page() BEGIN");
  init_page();
  dw_host_trace("BOOT_STAGE init_page() OK");
  dw_host_trace("BOOT_STAGE init_special_regs() BEGIN");
  init_special_regs();
  dw_host_trace("BOOT_STAGE init_special_regs() OK");
  dw_host_trace("BOOT_STAGE init_segment() BEGIN");
  init_segment();
  dw_host_trace("BOOT_STAGE init_segment() OK");
  dw_host_trace("BOOT_STAGE init_idt() BEGIN");
  init_idt();
  dw_host_trace("BOOT_STAGE init_idt() OK");
  dw_host_trace("BOOT_STAGE init_regs() BEGIN");
  init_regs();
  dw_host_trace("BOOT_STAGE init_regs() OK");
  dw_host_trace("BOOT_STAGE init_fpu() BEGIN");
  init_fpu();
  dw_host_trace("BOOT_STAGE init_fpu() OK");

}
