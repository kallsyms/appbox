use crate::applevisor as av;
use crate::exec::ExecRequest;
use crate::fds::GuestFds;
use crate::hyperpom::crash::ExitKind;
use crate::hyperpom::memory::VirtMemAllocator;
use crate::layout::AddressSpaceConflict;
use crate::loader::Loader;
use crate::mach::{
    mach_vm_allocate, mach_vm_deallocate, mach_vm_map, mach_vm_read_overwrite, VM_FLAGS_FIXED,
    VM_FLAGS_OVERWRITE,
};
use crate::syscalls;
use crate::threading::ThreadingModel;
use crate::threads::{
    Forwarded, PickThread, Registers, ThreadId, ThreadSwitch, Threads, MAIN_THREAD,
};
use crate::vm::VmManager;
use crate::workq::{WorkqReturn, Workqueue, KEVENT_FLAG_WORKQ};
use anyhow::{Context, Result};
use log::{debug, error, trace, warn};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CStr;
use std::io;
use std::sync::OnceLock;

const KERN_SUCCESS: u64 = 0;
const KERN_DENIED: u64 = 53;
const KERN_NOT_FOUND: u64 = 56;
pub(crate) const SVC_ESR: u64 = 0x5600_0080;
const PAGE_ALIGN: u64 = 0x4000;
// macOS 27 reserves 0x1_8000_0000..~0x70_0000_0000 in every process (shared region).
pub(crate) const FIXED_MAP_BASE: u64 = 0x80_0000_0000;
pub(crate) const FIXED_MAP_SIZE: u64 = 0x10_0000_0000;
// Guest memory is mapped into the VM as RWX regardless of host protections. A page the host
// has mapped executable is typed XNU_USER_EXEC by SPTM, and handing one to hv_vm_map panics the
// kernel (VIOLATION_ILLEGAL_MAPPING_TYPE). The host never executes guest memory, so drop
// execute permission from host-side mappings made on the guest's behalf.
const PROT_EXEC: u64 = nix::libc::PROT_EXEC as u64;

const MACH_MSG_TYPE_MOVE_SEND: u8 = 17;
const VM_FLAGS_ANYWHERE: i32 = 0x1;
/// `mach_vm_remap` and `mach_vm_remap_new`'s MIG request ids (mach_vm.defs).
const MACH_VM_REMAP: u64 = 4813;
const MACH_VM_REMAP_NEW: u64 = 4821;

static FIXED_MAP_POOL: OnceLock<std::result::Result<(), i32>> = OnceLock::new();

#[derive(Clone, Copy)]
#[repr(C)]
struct MachMsgHeader {
    msgh_bits: u32,
    msgh_size: u32,
    msgh_remote_port: u32,
    msgh_local_port: u32,
    msgh_reserved: u32,
    msgh_id: u32,
}

#[derive(Clone, Copy)]
#[repr(C, packed(4))]
struct MigReplyError {
    hdr: MachMsgHeader,
    ndr: u64,
    ret_code: u32,
}
const _: () = assert!(std::mem::size_of::<MigReplyError>() == 36);

#[derive(Clone, Copy)]
#[repr(C, packed(4))]
struct MachMsgPortDescriptor {
    name: u32,
    _pad1: u32,
    _pad2: u16,
    disposition: u8,
    type_: u8,
}

// MIG request/reply layouts for mach_vm_map (mach_vm.defs), which MIG packs to 4 bytes.
#[derive(Clone, Copy)]
#[repr(C, packed(4))]
struct KernelRpcMachVmMapRequest {
    head: MachMsgHeader,
    descriptor_count: u32,
    object: MachMsgPortDescriptor,
    ndr: [u8; 8],
    address: u64,
    size: u64,
    mask: u64,
    flags: i32,
    offset: u64,
    copy: i32,
    cur_protection: i32,
    max_protection: i32,
    inheritance: i32,
}
const _: () = assert!(std::mem::size_of::<KernelRpcMachVmMapRequest>() == 100);

#[derive(Clone, Copy)]
#[repr(C, packed(4))]
struct KernelRpcMachVmMapReply {
    head: MachMsgHeader,
    ndr: [u8; 8],
    ret_code: u32,
    address: u64,
}
const _: () = assert!(std::mem::size_of::<KernelRpcMachVmMapReply>() == 44);

pub struct SyscallContext {
    pub num: u64,
    pub args: [u64; 16],
    pub elr: u64,
    pub esr: u64,
}

pub struct SyscallResult {
    pub ret0: u64,
    pub ret1: u64,
    pub cflags: u64,
    pub exit: ExitKind,
    pub write_back: bool,
    /// Set if a different guest thread is now on the vCPU (whose registers are already in
    /// place, so there's nothing to write back).
    pub thread_switch: Option<ThreadSwitch>,
    /// In parallel: the thread can't run until woken, which its host thread waits for (see
    /// [`crate::runner::GuestThread::handle_syscall`]).
    pub(crate) waiting: bool,
    /// The thread isn't where the syscall returns to: its registers were put elsewhere (e.g.
    /// sigreturn, or the syscall is to be made again).
    pub(crate) moved: bool,
}

impl SyscallResult {
    pub fn cont(ret0: u64, ret1: u64, cflags: u64) -> Self {
        Self {
            ret0,
            ret1,
            cflags,
            exit: ExitKind::Continue,
            write_back: true,
            thread_switch: None,
            waiting: false,
            moved: false,
        }
    }

    /// The thread's registers were put elsewhere than the syscall's return (see
    /// [`Self::moved`]); `ret0`, `ret1` and `cflags` are what the syscall itself returned.
    pub(crate) fn moved(ret0: u64, ret1: u64, cflags: u64) -> Self {
        Self {
            write_back: false,
            moved: true,
            ..Self::cont(ret0, ret1, cflags)
        }
    }

    /// A thread's syscall returned while it waited, and its registers are already in place.
    pub fn resumed(ret0: u64, ret1: u64, cflags: u64) -> Self {
        Self {
            write_back: false,
            ..Self::cont(ret0, ret1, cflags)
        }
    }

    pub(crate) fn waiting() -> Self {
        Self {
            waiting: true,
            ..Self::cont(0, 0, 0)
        }
    }

    pub fn exit(exit: ExitKind) -> Self {
        Self {
            ret0: 0,
            ret1: 0,
            cflags: 0,
            exit,
            write_back: false,
            thread_switch: None,
            waiting: false,
            moved: false,
        }
    }

    pub fn switched(switch: ThreadSwitch) -> Self {
        Self {
            ret0: 0,
            ret1: 0,
            cflags: 0,
            exit: ExitKind::Continue,
            write_back: false,
            thread_switch: Some(switch),
            waiting: false,
            moved: false,
        }
    }
}

pub trait TrapHandler {
    fn handle_syscall(
        &mut self,
        ctx: &SyscallContext,
        vm: &mut VmManager,
        loader: &Loader,
    ) -> Result<SyscallResult>;
}

pub fn read_syscall_context(vcpu: &mut av::Vcpu) -> Result<SyscallContext> {
    let elr = vcpu.get_sys_reg(av::SysReg::ELR_EL1)?;
    let esr = vcpu.get_sys_reg(av::SysReg::ESR_EL1)?;
    let mut num = vcpu.get_reg(av::Reg::X16)?;
    if num <= 0xffff_ffff && (num & 0x8000_0000) != 0 && num != 0x8000_0000 {
        num |= 0xffff_ffff_0000_0000;
    }
    let args = [
        vcpu.get_reg(av::Reg::X0)?,
        vcpu.get_reg(av::Reg::X1)?,
        vcpu.get_reg(av::Reg::X2)?,
        vcpu.get_reg(av::Reg::X3)?,
        vcpu.get_reg(av::Reg::X4)?,
        vcpu.get_reg(av::Reg::X5)?,
        vcpu.get_reg(av::Reg::X6)?,
        vcpu.get_reg(av::Reg::X7)?,
        vcpu.get_reg(av::Reg::X8)?,
        vcpu.get_reg(av::Reg::X9)?,
        vcpu.get_reg(av::Reg::X10)?,
        vcpu.get_reg(av::Reg::X11)?,
        vcpu.get_reg(av::Reg::X12)?,
        vcpu.get_reg(av::Reg::X13)?,
        vcpu.get_reg(av::Reg::X14)?,
        vcpu.get_reg(av::Reg::X15)?,
    ];

    Ok(SyscallContext {
        num,
        args,
        elr,
        esr,
    })
}

pub fn write_syscall_result(
    vcpu: &mut av::Vcpu,
    elr: u64,
    ret0: u64,
    ret1: u64,
    cflags: u64,
) -> Result<()> {
    let cpsr = (vcpu.get_sys_reg(av::SysReg::SPSR_EL1)? & !(0b1111 << 28)) | cflags;
    vcpu.set_reg(av::Reg::X0, ret0)?;
    vcpu.set_reg(av::Reg::X1, ret1)?;
    vcpu.set_reg(av::Reg::CPSR, cpsr)?;
    vcpu.set_reg(av::Reg::PC, elr)?;
    Ok(())
}

pub fn forward_syscall(num: u64, args: &[u64; 16]) -> (u64, u64, u64) {
    let ret0: u64;
    let ret1: u64;
    let cflags: u64;

    trace!("Forwarding syscall 0x{:x}(0x{:x?})", num, args);
    // The kernel may read the shared cache pages they point to.
    crate::dyld::rebase_pending_args(args);
    unsafe {
        // The results stay in x0 and x1: copying them out to other registers would let the
        // compiler pick x1 for ret0, clobbering ret1 before it's read.
        std::arch::asm!(
            "svc #0x80",
            "mrs {cflags}, NZCV",
            inlateout("x0") args[0] => ret0,
            inlateout("x1") args[1] => ret1,
            in("x2") args[2],
            in("x3") args[3],
            in("x4") args[4],
            in("x5") args[5],
            in("x6") args[6],
            in("x7") args[7],
            in("x8") args[8],
            in("x9") args[9],
            in("x10") args[10],
            in("x11") args[11],
            in("x12") args[12],
            in("x13") args[13],
            in("x14") args[14],
            in("x15") args[15],
            in("x16") num,
            cflags = lateout(reg) cflags,
        );
    }

    if num == syscalls::TRAP_mach_msg2 {
        // SAFETY: the kernel just read (and wrote) the message.
        for (addr, size) in unsafe { crate::mach::received_ool_memory(args, ret0) } {
            trace!("1:1 map of {:x} {:x} due to out-of-line mach_msg2 memory", addr, size);
            crate::vm::map_before_next_run(addr, size);
        }
    }

    (ret0, ret1, cflags)
}

pub struct DefaultTrapHandler {
    pub(crate) map_fixed_next: u64,
    pub(crate) mappings: Vec<(u64, usize)>,
    pub(crate) threads: Threads,
    pub(crate) pthread: Option<PthreadRegistration>,
    pub(crate) workq: Workqueue,
    pub(crate) fds: GuestFds,
    pub(crate) signals: [GuestSigaction; NSIG],
    pub(crate) exit_status: Option<i32>,
    /// See [`crate::checkpoint`]: oldest first.
    pub(crate) checkpoints: Vec<crate::checkpoint::HandlerInterval>,
    pub(crate) next_checkpoint: u64,
    /// See [`Self::take_guest_memory_changes`].
    guest_memory_changes: GuestMemoryChanges,
    /// Time-shared: picks the thread to switch to (by default, the next in turn).
    pub(crate) pick_thread: Option<Box<PickThread>>,
    /// In parallel, once running (see [`crate::runner`]): what starting threads' host threads
    /// takes.
    pub(crate) runtime: Option<crate::runner::Runtime>,
    /// Whether sigreturn checks its token (see crate::signals).
    pub(crate) sigreturn_validation: crate::signals::SigreturnValidation,
    /// Where sigreturn tokens' secrets come from.
    pub(crate) token_secrets: crate::signals::TokenSecrets,
    /// Whether the host catches the signals the guest has handlers for, to deliver them (see
    /// crate::signals). If not, only an embedder delivers them (e.g. replaying a recording).
    pub(crate) catch_host_signals: bool,
}

/// Changes appbox made to guest memory itself while handling syscalls, which record/replay needs
/// as well as whatever the syscalls' arguments point to.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct GuestMemoryChanges {
    /// Memory allocated (as address and size), in order, e.g. workqueue threads' stacks (see
    /// [`crate::guest::ThreadCx::allocate_guest_memory`]).
    pub allocations: Vec<(u64, u64)>,
    /// Memory written (as address and length) that the syscall's arguments don't necessarily
    /// point to, e.g. kevents delivered onto a workqueue thread's stack.
    pub writes: Vec<(u64, u64)>,
    /// Host memory (as address and size) the kernel mapped for the guest without it allocating it
    /// through appbox, e.g. out-of-line message memory, memory objects it mapped, or memory found
    /// as it faulted on it (see [`crate::guest::GuestBuilder::report_host_mappings`]). Its contents
    /// can be read with [`crate::guest::ThreadCx::read_host_memory`], and put back with
    /// [`crate::guest::ThreadCx::map_guest_memory`]. With its contents as the guest first saw it.
    pub host_mappings: Vec<(u64, Vec<u8>)>,
    /// Guest memory (as address and size) the kernel deallocated on the guest's behalf, e.g.
    /// out-of-line memory it sent with `deallocate` set, which
    /// [`crate::guest::ThreadCx::deallocate_guest_memory`] does again.
    pub deallocations: Vec<(u64, u64)>,
}

pub(crate) const NSIG: usize = 32;
pub(crate) const PSTATE_MODE_MASK: u64 = 0b1111;
pub(crate) const SIG_DFL: u64 = 0;
pub(crate) const SIG_IGN: u64 = 1;

/// A guest's action for a signal (`struct __sigaction`). Only its `SIG_DFL`/`SIG_IGN` are applied
/// on the host: a handler would be guest code, which the host must never run.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct GuestSigaction {
    pub handler: u64,
    /// libsystem's trampoline that calls `handler` when the kernel delivers the signal.
    pub tramp: u64,
    pub mask: u32,
    /// Only the flags in `SA_USERSPACE_MASK`, as the kernel keeps them.
    pub flags: i32,
    /// `SA_VALIDATE_SIGRETURN_FROM_SIGTRAMP`: sigreturn must come from `tramp`.
    pub validate_sigreturn: bool,
}

/// What libpthread registered with `__bsdthread_register`.
#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct PthreadRegistration {
    pub(crate) thread_start: u64,
    pub(crate) wq_thread: u64,
    pub(crate) pthread_size: u32,
    pub(crate) dispatch_queue_offset: u64,
    pub(crate) tsd_offset: u32,
    pub(crate) mach_thread_self_offset: u32,
    /// The EL0 PSTATE (without condition flags) and FPCR new threads start with: the
    /// registering thread's.
    pub(crate) thread_cpsr: u64,
    pub(crate) thread_fpcr: u64,
}

const PTHREAD_REGISTRATION_DATA_SIZE: usize = 56;

// See libpthread's kern/kern_internal.h and src/pthread.c. Everything the kernel supports but
// the cooperative workqueue.
const PTHREAD_FEATURES: u64 = 0x01 // DISPATCHFUNC
    | 0x02 // FINEPRIO
    | 0x04 // BSDTHREADCTL
    | 0x08 // SETSELF
    | 0x10 // QOS_MAINTENANCE
    | 0x40 // KEVENT
    | 0x80 // WORKLOOP
    | 0x4000_0000; // QOS_DEFAULT
const PTHREAD_START_CUSTOM: u64 = 0x0100_0000;
const PTHREAD_START_TSD_BASE_SET: u64 = 0x1000_0000;
const PTHREAD_START_SUSPENDED: u64 = 0x2000_0000;

fn host_mutex_default_policy() -> u32 {
    let mut value = 0u32;
    let mut len = std::mem::size_of::<u32>();
    unsafe {
        nix::libc::sysctlbyname(
            c"kern.pthread_mutex_default_policy".as_ptr(),
            &mut value as *mut u32 as _,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    value
}

// See bsd/sys/signal.h in xnu.
const SA_USERSPACE_MASK: i32 = 0x7f;
const SA_VALIDATE_SIGRETURN_FROM_SIGTRAMP: i32 = 0x400;

impl DefaultTrapHandler {
    /// A handler running the guest's threads as `threading` says, unless this process was
    /// spawned for a guest, which runs its threads like its spawner.
    pub fn new(threading: ThreadingModel) -> Result<Self> {
        if !cfg!(test) {
            Self::ensure_fixed_map_pool()?;
        }
        let threading = match ThreadingModel::inherited() {
            Some(inherited) if inherited != threading => {
                debug!("running guest threads {inherited:?}, like the spawning process");
                inherited
            }
            _ => threading,
        };
        let map_fixed_next = FIXED_MAP_BASE;
        Ok(Self {
            map_fixed_next,
            mappings: Vec::new(),
            threads: Threads::new(threading)?,
            pthread: None,
            workq: Workqueue::default(),
            fds: GuestFds::new(),
            signals: [GuestSigaction::default(); NSIG],
            exit_status: None,
            guest_memory_changes: GuestMemoryChanges::default(),
            checkpoints: Vec::new(),
            next_checkpoint: 0,
            pick_thread: None,
            runtime: None,
            sigreturn_validation: Default::default(),
            token_secrets: crate::signals::TokenSecrets::random(),
            catch_host_signals: true,
        })
    }

    /// How the guest's threads run.
    pub fn threading(&self) -> ThreadingModel {
        self.threads.model()
    }

    /// The status the guest passed to `exit()`, once it has.
    pub fn exit_status(&self) -> Option<i32> {
        self.exit_status
    }

    fn record_mapping(&mut self, addr: u64, size: usize) {
        self.journal_created(addr, size as u64);
        self.mappings.push((addr, size));
    }

    fn remove_mapping(&mut self, addr: u64, size: u64) {
        let end = addr + size;
        self.mappings = std::mem::take(&mut self.mappings)
            .into_iter()
            .flat_map(|(va, len)| {
                let va_end = va + len as u64;
                if va_end <= addr || end <= va {
                    return vec![(va, len)];
                }
                let mut remaining = vec![];
                if va < addr {
                    remaining.push((va, (addr - va) as usize));
                }
                if end < va_end {
                    remaining.push((end, (va_end - end) as usize));
                }
                remaining
            })
            .collect();
    }

    /// The changes this handler has made to guest memory itself since last asked.
    pub fn take_guest_memory_changes(&mut self) -> GuestMemoryChanges {
        let mut changes = std::mem::take(&mut self.guest_memory_changes);
        changes.host_mappings = crate::vm::take_host_mappings();
        changes
    }

    pub(crate) fn note_guest_write(&mut self, addr: u64, len: u64) {
        if len != 0 {
            self.guest_memory_changes.writes.push((addr, len));
        }
    }

    /// Whether a thread other than the current one could run, or might once kevents arrive.
    pub(crate) fn contended(&self) -> bool {
        self.threads.others_alive() || self.workq.has_event_sources()
    }

    /// Time-shared: takes the current thread off the vCPU for another that's ready, if there's
    /// one (and it can be, which isn't the case in appbox's exception vectors, on the way to a
    /// syscall), returning the switch.
    pub(crate) fn preempt(
        &mut self,
        vcpu: &av::Vcpu,
        vma: &mut VirtMemAllocator,
    ) -> Result<Option<ThreadSwitch>> {
        self.threads.poll();
        // In appbox's exception vectors on the way to a syscall, the thread's state is partly in
        // EL1 registers that aren't saved, so it runs on to the syscall.
        let at_el0 = vcpu.get_reg(av::Reg::CPSR)? & PSTATE_MODE_MASK == 0;
        let id = self.threads.current();
        if at_el0 && self.threads.preempt_current(vcpu)? {
            return Ok(self.schedule(vcpu, vma, Some(id))?.thread_switch);
        }
        Ok(None)
    }

    /// The guest thread currently on the vCPU.
    pub fn current_thread(&self) -> ThreadId {
        self.threads.current()
    }

    /// Resets state the guest image owns, for replacing it on exec (see [`crate::exec`]).
    pub fn prepare_for_exec(&mut self) {
        self.release_guest_memory();
        self.threads.retain_only_current();
        self.reset_workq();
        self.fds.close_on_exec();
        // They're of the old image.
        self.checkpoints.clear();
        self.pthread = None;
        // Like the kernel: caught signals revert to their default action, ignored ones stay so.
        for (sig, action) in self.signals.iter_mut().enumerate().skip(1) {
            if action.handler != SIG_IGN {
                if action.handler != SIG_DFL {
                    unsafe { nix::libc::signal(sig as i32, nix::libc::SIG_DFL) };
                }
                *action = GuestSigaction::default();
            }
        }
        self.update_restarting_signals();
        // Like xnu's execsigs: the next sigaction decides on sigreturn tokens again, and the
        // thread's back on its stack, with none alternate.
        self.sigreturn_validation = Default::default();
        let id = self.threads.current();
        if let Some(state) = self.threads.thread_signals_mut(id) {
            state.altstack = Default::default();
            state.suspended = None;
            state.pending_sigreturns = 0;
        }
    }

    /// Leaves only what the child of a fork has: the forking thread (the current one), and none
    /// of the workqueue's host side (its kqueues, which a child doesn't inherit, or the thread
    /// watching them). See [`crate::fork`].
    pub(crate) fn prepare_for_fork_child(&mut self) -> Result<()> {
        crate::signals::after_fork_child()?;
        self.threads.fork_child()?;
        self.fds.retain_thread(self.threads.current());
        // Like the threads' (see Threads::fork_child), it's left alone rather than dropped.
        std::mem::forget(std::mem::take(&mut self.workq));
        // They're the parent's to go back to.
        self.checkpoints.clear();
        Ok(())
    }

    /// In a fork's child, with no VM: forgets the guest memory the child didn't inherit, as the
    /// kernel left it out (e.g. what the guest mapped `VM_INHERIT_NONE`, like libtrace's buffer).
    pub(crate) fn forget_uninherited_memory(&mut self, vma: &mut VirtMemAllocator) -> Result<()> {
        for (addr, size) in self.mappings.clone() {
            for (start, len) in crate::mach::unmapped_ranges(addr, size as u64) {
                debug!("forked child didn't inherit guest memory {start:#x}+{len:#x}");
                vma.forget_1to1(start, len as usize)?;
                self.remove_mapping(start, len);
            }
        }
        Ok(())
    }

    /// Releases the host memory backing everything the guest has mapped through this handler.
    fn release_guest_memory(&mut self) {
        for (addr, size) in self.mappings.drain(..) {
            unsafe { mach_vm_deallocate(nix::libc::mach_task_self(), addr, size as u64) };
        }
        self.threads.set_tsd(0);
    }

    fn align_size(size: u64) -> u64 {
        (size + (PAGE_ALIGN - 1)) & !(PAGE_ALIGN - 1)
    }

    /// Reserves the pool for the guest's mappings as the process starts (see
    /// [`crate::guest::prepare`]), before anything else (e.g. a replay's recording, loaded
    /// first) can take its place.
    pub(crate) fn reserve_fixed_map_pool_at_start() {
        if let Err(e) = Self::ensure_fixed_map_pool() {
            warn!("{e:#}");
        }
    }

    fn ensure_fixed_map_pool() -> Result<()> {
        let reservation = FIXED_MAP_POOL.get_or_init(|| {
            let mut addr = FIXED_MAP_BASE;
            let kr = unsafe {
                mach_vm_allocate(nix::libc::mach_task_self(), &mut addr, FIXED_MAP_SIZE, 0)
            };
            if kr == KERN_SUCCESS as i32 && addr == FIXED_MAP_BASE {
                crate::vm::reserved_for_guest(FIXED_MAP_BASE, FIXED_MAP_SIZE);
                Ok(())
            } else {
                Err(if kr == KERN_SUCCESS as i32 {
                    nix::libc::KERN_NO_SPACE
                } else {
                    kr
                })
            }
        });

        match reservation {
            Ok(()) => Ok(()),
            Err(kr) => Err(anyhow::Error::new(AddressSpaceConflict {
                what: "the fixed mapping pool",
            }))
            .context(format!(
                "failed to reserve fixed mapping pool at {:#x} size {:#x}: kern_return_t={}",
                FIXED_MAP_BASE, FIXED_MAP_SIZE, kr
            )),
        }
    }

    fn release_fixed_map_range(&self, addr: u64, size: u64) -> Result<()> {
        let kr = unsafe { mach_vm_deallocate(nix::libc::mach_task_self(), addr, size) };
        if kr == KERN_SUCCESS as i32 {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "failed to release fixed mapping pool range {:#x}..{:#x}: kern_return_t={}",
                addr,
                addr + size,
                kr
            ))
        }
    }

    pub(crate) fn restore_fixed_map_range(&self, addr: u64, size: u64) -> Result<()> {
        let mut requested = addr;
        let kr = unsafe { mach_vm_allocate(nix::libc::mach_task_self(), &mut requested, size, 0) };
        if kr == KERN_SUCCESS as i32 && requested == addr {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "failed to restore fixed mapping pool range {:#x}..{:#x}: kern_return_t={} actual={:#x}",
                addr,
                addr + size,
                kr,
                requested
            ))
        }
    }

    fn reserve_fixed_address(&mut self, size: u64, mask: Option<u64>) -> u64 {
        if let Some(mask) = mask {
            if mask > PAGE_ALIGN - 1 {
                self.map_fixed_next = (self.map_fixed_next + mask) & !mask;
            }
        }
        let addr = self.map_fixed_next;
        self.map_fixed_next += size;
        addr
    }

    fn forward_to_completion(
        &mut self,
        vcpu: &av::Vcpu,
        num: u64,
        args: &[u64; 16],
    ) -> Result<(u64, u64, u64)> {
        match self.threads.forward(vcpu, num, args, false)? {
            Forwarded::Returned(ret) => Ok(ret),
            Forwarded::Blocked => unreachable!("forwarding without blocking"),
        }
    }

    /// Allocates `size` bytes of guest memory (on the host, mapped into the VM) on the guest's
    /// behalf, like thread stacks the kernel would allocate. Addresses come from the same pool as
    /// the guest's own mappings, so replaying a guest means repeating these in the same order.
    pub fn allocate_guest_memory(
        &mut self,
        vma: &mut VirtMemAllocator,
        size: u64,
    ) -> Result<u64> {
        let size = Self::align_size(size);
        let addr = self.reserve_fixed_address(size, None);
        self.release_fixed_map_range(addr, size)?;
        let mut allocated = addr;
        let kr = unsafe {
            mach_vm_allocate(nix::libc::mach_task_self(), &mut allocated, size, VM_FLAGS_FIXED)
        };
        if kr != KERN_SUCCESS as i32 {
            self.restore_fixed_map_range(addr, size)?;
            anyhow::bail!("allocating {size:#x} bytes of guest memory: kern_return_t={kr}");
        }
        vma.map_1to1(addr, size as usize, av::MemPerms::RWX)?;
        self.record_mapping(addr, size as usize);
        self.guest_memory_changes.allocations.push((addr, size));
        Ok(addr)
    }

    /// Maps `contents` at `addr` (host page aligned) as guest memory, replacing what was there:
    /// memory the kernel mapped for the guest when it was recorded (see
    /// [`GuestMemoryChanges::host_mappings`]), which nothing maps when it's replayed.
    pub fn map_guest_memory(
        &mut self,
        vma: &mut VirtMemAllocator,
        addr: u64,
        contents: &[u8],
    ) -> Result<()> {
        let size = Self::align_size(contents.len() as u64);
        // Over the guest's memory, or none, never the host's (e.g. a replay's own).
        let guests = vma.one_to_one_host_pages(addr, size as usize);
        let mut at = addr;
        while at < addr + size {
            let next = (at + PAGE_ALIGN).min(addr + size);
            anyhow::ensure!(
                guests.contains(&at) || crate::layout::free_for_guest(at, next - at),
                "can't map guest memory at {addr:#x}+{size:#x}: the host has {at:#x} ({:x?}; see \
                 guest::LowReservation)",
                crate::mach::region_info(at)
            );
            at = next;
        }
        self.journal_removing(vma, addr, size);
        let mut allocated = addr;
        let kr = unsafe {
            mach_vm_allocate(
                nix::libc::mach_task_self(),
                &mut allocated,
                size,
                VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
            )
        };
        anyhow::ensure!(
            kr == KERN_SUCCESS as i32,
            "mapping {size:#x} bytes of guest memory at {addr:#x}: kern_return_t={kr}"
        );
        unsafe {
            std::ptr::copy_nonoverlapping(contents.as_ptr(), addr as *mut u8, contents.len())
        };
        vma.map_1to1(addr, size as usize, av::MemPerms::RWX)?;
        self.record_mapping(addr, size as usize);
        Ok(())
    }

    /// Takes the current thread (which blocked, parked or exited: `from`, unless it exited) off
    /// the vCPU. Time-shared, puts the next thread to run on it, waiting for one to become
    /// runnable if needed; in parallel, the caller's host thread waits for its own thread to
    /// become runnable instead (see [`crate::runner`]). Ends the process if no thread can ever
    /// run again.
    fn schedule(
        &mut self,
        vcpu: &av::Vcpu,
        vma: &mut VirtMemAllocator,
        from: Option<ThreadId>,
    ) -> Result<SyscallResult> {
        loop {
            for source in self.threads.take_kevents_pending() {
                self.kevents_pending(vma, source)?;
            }
            // As with the kernel, the process ends with its last thread. Parked workqueue threads
            // only count while something could wake them.
            let ended = !self.threads.any_alive() && !self.workq.has_event_sources();
            if self.threads.model() == ThreadingModel::Parallel && !ended {
                return Ok(match from {
                    Some(_) => SyscallResult::waiting(),
                    None => SyscallResult::exit(ExitKind::ThreadExit),
                });
            }
            let mut in_turn = |_: Option<ThreadId>, runnable: &[ThreadId]| runnable[0];
            let pick: &mut PickThread = match &mut self.pick_thread {
                Some(pick) => pick.as_mut(),
                None => &mut in_turn,
            };
            if let Some(switch) = self.threads.switch_to_next(vcpu, from, pick)? {
                if !self.switched_in(vcpu, vma, switch.to)? {
                    continue;
                }
                return Ok(SyscallResult::switched(switch));
            }
            if ended {
                self.exit_status = Some(0);
                return Ok(SyscallResult::exit(ExitKind::Exit));
            }
            self.threads.wait()?;
        }
    }

    /// Finishes putting thread `to` on `vcpu`, whose registers are now its: delivers any kevents
    /// due to it, and completes what it blocked in. Returns false if it had nothing to do after
    /// all, and is parked again.
    pub(crate) fn switched_in(
        &mut self,
        vcpu: &av::Vcpu,
        vma: &mut VirtMemAllocator,
        to: ThreadId,
    ) -> Result<bool> {
        vcpu.set_sys_reg(av::SysReg::TPIDRRO_EL0, self.threads.tsd())?;
        if !self.deliver_kevents(vcpu, vma, to)? {
            return Ok(false);
        }
        if self.fds.is_pending(to) {
            let ret = (
                vcpu.get_reg(av::Reg::X0)?,
                vcpu.get_reg(av::Reg::X1)?,
                vcpu.get_reg(av::Reg::CPSR)?,
            );
            let created = self.fds.resumed(vma, to, ret);
            if self.checkpointing() {
                self.journal_opened(created);
            }
        }
        Ok(true)
    }

    /// Adds a guest thread with signal mask `sigmask`, runnable with the registers `regs` gets
    /// from its thread port, and in parallel starts its host thread.
    pub(crate) fn spawn_thread(
        &mut self,
        sigmask: u32,
        regs: impl FnOnce(u32) -> Registers,
    ) -> Result<ThreadId> {
        let id = self.threads.spawn(sigmask, regs)?;
        if self.threads.model() == ThreadingModel::Parallel {
            crate::runner::start_host_thread(self, id)?;
        }
        Ok(id)
    }

    /// `__bsdthread_register(threadstart, wqthread, pthsize, data, data_size, dq_offset)`:
    /// records libpthread's entry points and offsets. Returns the supported features.
    fn bsdthread_register(
        &mut self,
        vcpu: &av::Vcpu,
        vma: &mut VirtMemAllocator,
        args: &[u64; 16],
    ) -> Result<std::result::Result<u64, i32>> {
        if self.pthread.is_some() {
            return Ok(Err(nix::libc::EINVAL));
        }
        let (data, data_size) = (args[3], args[4] as usize);
        let registering = Registers::save_at_syscall(vcpu)?;
        let registration = PthreadRegistration {
            thread_start: args[0],
            wq_thread: args[1],
            pthread_size: args[2] as u32,
            dispatch_queue_offset: args[5],
            thread_cpsr: registering.cpsr & !(0b1111 << 28),
            thread_fpcr: registering.fpcr,
            ..Default::default()
        };
        Ok(self.register_pthread(vma, registration, data, data_size))
    }

    fn register_pthread(
        &mut self,
        vma: &mut VirtMemAllocator,
        mut registration: PthreadRegistration,
        data: u64,
        data_size: usize,
    ) -> std::result::Result<u64, i32> {
        if data != 0 {
            // struct _pthread_registration_data (packed); see libpthread's kern_internal.h.
            let mut raw = [0u8; PTHREAD_REGISTRATION_DATA_SIZE];
            let size = data_size.min(raw.len());
            read_guest(vma, data, &mut raw[..size]).ok_or(nix::libc::EFAULT)?;
            let u64_at = |at: usize| u64::from_le_bytes(raw[at..at + 8].try_into().unwrap());
            let u32_at = |at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
            if u64_at(0) as usize != data_size {
                return Err(nix::libc::EINVAL);
            }
            registration.dispatch_queue_offset = u64_at(8);
            registration.tsd_offset = u32_at(24);
            registration.mach_thread_self_offset = u32_at(32);

            let mut out = raw;
            out[0..8].copy_from_slice(&(PTHREAD_REGISTRATION_DATA_SIZE as u64).to_le_bytes());
            // main_qos: unspecified, stack_addr_hint: none.
            out[16..24].copy_from_slice(&0u64.to_le_bytes());
            out[36..44].copy_from_slice(&0u64.to_le_bytes());
            out[44..48].copy_from_slice(&host_mutex_default_policy().to_le_bytes());
            vma.write(data, &out[..size])
                .map_err(|_| nix::libc::EFAULT)?;
        }
        self.pthread = Some(registration);
        Ok(PTHREAD_FEATURES)
    }

    /// `__bsdthread_create(func, arg, stack, pthread, flags)`: adds a guest thread starting at
    /// libpthread's `thread_start`, as the kernel would.
    fn bsdthread_create(
        &mut self,
        vcpu: &av::Vcpu,
        vma: &mut VirtMemAllocator,
        args: &[u64; 16],
    ) -> Result<std::result::Result<u64, i32>> {
        let Some(registration) = self.pthread else {
            return Ok(Err(nix::libc::EINVAL));
        };
        let (func, arg, stack, pthread, flags) = (args[0], args[1], args[2], args[3], args[4]);
        if flags & PTHREAD_START_CUSTOM == 0 {
            return Ok(Err(nix::libc::EINVAL));
        }
        if flags & PTHREAD_START_SUSPENDED != 0 {
            return Ok(Err(nix::libc::ENOTSUP));
        }
        let tsd = pthread + registration.tsd_offset as u64;
        let creator = Registers::save_at_syscall(vcpu)?;
        // Like the kernel, the creator's.
        let sigmask = self.threads.sigmask(self.threads.current());
        let id = self.spawn_thread(sigmask, |port| {
            let mut regs = Registers {
                pc: registration.thread_start,
                sp: stack,
                // The creator's EL0 mode, without its condition flags.
                cpsr: creator.cpsr & !(0b1111 << 28),
                fpcr: creator.fpcr,
                tpidrro: tsd,
                ..Default::default()
            };
            regs.x[..6].copy_from_slice(&[
                pthread,
                port as u64,
                func,
                arg,
                stack,
                flags | PTHREAD_START_TSD_BASE_SET,
            ]);
            regs
        })?;
        if registration.mach_thread_self_offset != 0 {
            let port = self.threads.port(id);
            let addr = tsd + registration.mach_thread_self_offset as u64;
            vma.write_qword(addr, port as u64)?;
            self.note_guest_write(addr, 8);
        }
        debug!("created guest thread {} at {:#x}", id, func);
        Ok(Ok(pthread))
    }

    /// `__bsdthread_terminate(stack, size, kport, sem)`: frees the thread's stack, wakes its
    /// joiner and removes it, switching to another thread.
    fn bsdthread_terminate(
        &mut self,
        vcpu: &av::Vcpu,
        vma: &mut VirtMemAllocator,
        loader: &Loader,
        args: &[u64; 16],
    ) -> Result<SyscallResult> {
        let (stack, size, kport, sem) = (args[0], args[1], args[2] as u32, args[3] as u32);
        // The kernel keeps the main thread's stack around (as reusable memory).
        if stack != 0 && size != 0 && self.threads.current() != MAIN_THREAD {
            unsafe { mach_vm_deallocate(nix::libc::mach_task_self(), stack, size) };
            self.unmap_from_vm(vma, loader, stack, size)?;
        }
        if sem != 0 {
            let mut signal_args = [0u64; 16];
            signal_args[0] = sem as u64;
            self.forward_to_completion(vcpu, syscalls::TRAP_semaphore_signal, &signal_args)?;
        }
        if kport != 0 {
            unsafe { crate::mach::mach_port_deallocate(nix::libc::mach_task_self(), kport) };
        }
        self.threads.exit_current();
        self.schedule(vcpu, vma, None)
    }

    /// `__sigaction(sig, nsa, osa)`: records the guest's action, applying only `SIG_DFL` or
    /// `SIG_IGN` to the host (a guest handler reverts the host to the default action).
    fn emulate_sigaction(
        &mut self,
        vma: &mut VirtMemAllocator,
        sig: u64,
        nsa: u64,
        osa: u64,
    ) -> std::result::Result<(), i32> {
        let sig = sig as usize;
        // As xnu's: not even reading SIGKILL's or SIGSTOP's.
        if sig == 0
            || sig >= NSIG
            || sig == nix::libc::SIGKILL as usize
            || sig == nix::libc::SIGSTOP as usize
        {
            return Err(nix::libc::EINVAL);
        }
        let new = if nsa != 0 {
            let mut raw = [0u8; 24];
            read_guest(vma, nsa, &mut raw).ok_or(nix::libc::EFAULT)?;
            let raw_flags = i32::from_le_bytes(raw[20..24].try_into().unwrap());
            Some(GuestSigaction {
                handler: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
                tramp: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
                mask: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
                flags: raw_flags & SA_USERSPACE_MASK,
                validate_sigreturn: raw_flags & SA_VALIDATE_SIGRETURN_FROM_SIGTRAMP != 0,
            })
        } else {
            None
        };
        if osa != 0 {
            self.report_sigaction(vma, sig, osa)?;
        }
        let Some(new) = new else {
            return Ok(());
        };

        let handled = new.handler != SIG_DFL && new.handler != SIG_IGN;
        let applied = if handled
            && self.catch_host_signals
            && crate::signals::caught_by_host(sig as i32)
        {
            // Delivered to the guest's handler, see crate::signals.
            crate::signals::catch(sig as i32, new.flags)
        } else {
            // A fault's signal (or SIG_DFL) stays the host's default, since appbox's own faults
            // must still kill it.
            let host_handler = if new.handler == SIG_IGN {
                SIG_IGN
            } else {
                SIG_DFL
            };
            let host_action = nix::libc::sigaction {
                sa_sigaction: host_handler as usize,
                sa_mask: new.mask,
                sa_flags: new.flags & !nix::libc::SA_SIGINFO,
            };
            match unsafe { nix::libc::sigaction(sig as i32, &host_action, std::ptr::null_mut()) } {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            }
        };
        if let Err(err) = applied {
            return Err(err.raw_os_error().unwrap_or(nix::libc::EINVAL));
        }
        self.signals[sig] = new;
        self.sigaction_changed(sig as i32, new.validate_sigreturn);
        Ok(())
    }

    fn unmap_from_vm(
        &mut self,
        vma: &mut VirtMemAllocator,
        loader: &Loader,
        addr: u64,
        size: u64,
    ) -> Result<()> {
        let start = addr & !(PAGE_ALIGN - 1);
        let size = Self::align_size(addr + size) - start;
        trace!("1:1 unmap of {:x} {:x}", start, size);
        // TODO: handle partial unmapping
        self.remove_mapping(start, size);
        loader.leak_mappings_overlapping(start, size);
        vma.unmap_1to1(start, size as usize)?;
        Ok(())
    }

    /// Makes the `mach_vm_remap` (or `mach_vm_remap_new`, per `msgh_id`) request into this task
    /// at `request`, and writes its reply over it. Returns its return code and the reply's size.
    ///
    /// # Safety
    ///
    /// `request` must be the guest's (readable, writable) message.
    unsafe fn remap(
        &mut self,
        vma: &mut VirtMemAllocator,
        loader: &Loader,
        request: u64,
        msgh_id: u64,
    ) -> Result<(i32, usize)> {
        // mach_vm_remap(target_task, inout target_address, size, mask, flags, src_task,
        // src_address, copy, out cur_protection, out max_protection, inheritance), and
        // mach_vm_remap_new, whose protections are inout: after the header, descriptor count,
        // src_task's port descriptor and NDR record (MIG packs to 4 bytes).
        let read_u64 = |offset: u64| std::ptr::read_unaligned((request + offset) as *const u64);
        let read_i32 = |offset: u64| std::ptr::read_unaligned((request + offset) as *const i32);
        let new = msgh_id == MACH_VM_REMAP_NEW;
        let src_task = read_i32(28) as u32;
        let (target, size, mask, flags) = (read_u64(48), read_u64(56), read_u64(64), read_i32(72));
        let (src_address, copy) = (read_u64(76), read_i32(84));
        let (mut cur, mut max, inheritance) = if new {
            (read_i32(88), read_i32(92), read_i32(96))
        } else {
            (0, 0, read_i32(88))
        };
        let size = Self::align_size(size);
        let mut addr = target;
        let mut flags = flags;
        let mut released = None;
        if flags & VM_FLAGS_ANYWHERE != 0 {
            addr = self.reserve_fixed_address(size, Some(mask));
            self.release_fixed_map_range(addr, size)?;
            flags &= !VM_FLAGS_ANYWHERE;
            released = Some(addr);
        } else if flags & VM_FLAGS_OVERWRITE != 0 {
            self.journal_removing(vma, addr, size);
        }
        let kr = crate::mach::mach_vm_remap(
            nix::libc::mach_task_self(),
            &mut addr,
            size,
            mask,
            flags,
            src_task,
            src_address,
            copy,
            &mut cur,
            &mut max,
            inheritance as u32,
        );
        if kr != KERN_SUCCESS as i32 {
            if let Some(addr) = released {
                self.restore_fixed_map_range(addr, size)?;
            }
            let reply = request as *mut MigReplyError;
            let mut error = std::ptr::read_unaligned(reply);
            error.ret_code = kr as u32;
            std::ptr::write_unaligned(reply, error);
            return Ok((kr, std::mem::size_of::<MigReplyError>()));
        }
        loader.leak_mappings_overlapping(addr, size);
        crate::vm::map_host_range(vma, addr, addr + size);
        self.record_mapping(addr, size as usize);
        // The reply: the header, NDR record and return code, then target_address,
        // cur_protection and max_protection.
        std::ptr::write_unaligned((request + 32) as *mut i32, KERN_SUCCESS as i32);
        std::ptr::write_unaligned((request + 36) as *mut u64, addr);
        std::ptr::write_unaligned((request + 44) as *mut i32, cur);
        std::ptr::write_unaligned((request + 48) as *mut i32, max);
        Ok((KERN_SUCCESS as i32, 52))
    }

    /// Takes out of the VM out-of-line memory a message the guest sent had the kernel deallocate
    /// (see [`crate::mach::sent_ool_deallocations`]), as for `mach_vm_deallocate`.
    fn forget_sent_memory(
        &mut self,
        vma: &mut VirtMemAllocator,
        loader: &Loader,
        deallocations: &[(u64, u64)],
    ) -> Result<()> {
        for &(addr, size) in deallocations {
            trace!("1:1 unmap of {:x} {:x}, sent out of line and deallocated", addr, size);
            self.unmap_from_vm(vma, loader, addr, size)?;
            self.guest_memory_changes.deallocations.push((addr, size));
        }
        Ok(())
    }

    /// Deallocates guest memory at `addr..addr + size` (host page aligned), as the kernel did on
    /// the guest's behalf when it was recorded (see [`GuestMemoryChanges::deallocations`]).
    pub fn deallocate_guest_memory(
        &mut self,
        vma: &mut VirtMemAllocator,
        loader: &Loader,
        addr: u64,
        size: u64,
    ) -> Result<()> {
        self.journal_removing(vma, addr, size);
        unsafe { mach_vm_deallocate(nix::libc::mach_task_self(), addr, size) };
        self.unmap_from_vm(vma, loader, addr, size)
    }

    /// Journals what a syscall about to be forwarded will remove, for checkpoints to undo.
    fn journal_before_forwarding(&mut self, vma: &VirtMemAllocator, num: u64, args: &[u64; 16]) {
        let task_self = unsafe { nix::libc::mach_task_self() } as u64;
        let overwrites = |flags: u64| flags & VM_FLAGS_OVERWRITE as u64 != 0;
        match num {
            // mmap is always MAP_FIXED by now, which replaces whatever was there.
            syscalls::SYS_munmap | syscalls::SYS_mmap => {
                self.journal_removing(vma, args[0], args[1])
            }
            syscalls::TRAP_mach_vm_deallocate if args[0] == task_self => {
                self.journal_removing(vma, args[1], args[2])
            }
            syscalls::TRAP_mach_vm_allocate if overwrites(args[3]) => {
                let addr = unsafe { *(args[1] as *const u64) };
                self.journal_removing(vma, addr, args[2]);
            }
            syscalls::TRAP_mach_vm_map if overwrites(args[4]) => {
                let addr = unsafe { *(args[1] as *const u64) };
                self.journal_removing(vma, addr, args[2]);
            }
            _ => self.journal_closing_fds(num, args),
        }
    }

    /// Journals the guest's descriptors syscall `num` is about to close (or replace).
    fn journal_closing_fds(&mut self, num: u64, args: &[u64; 16]) {
        match num {
            syscalls::SYS_dup2 if args[0] != args[1] => self.journal_closing(args[1] as i32),
            _ if crate::fds::closes_fd(num) => self.journal_closing(args[0] as i32),
            _ => {}
        }
    }

    /// Makes syscall `num` on the host as the guest would, there and then, keeping track of the
    /// descriptors it opens and closes as the guest's (so e.g. restoring a checkpoint undoes
    /// them). For embedders making a syscall for the guest themselves, e.g. replaying one that
    /// blocked when recorded. Not for syscalls that change memory mappings, which the VM must
    /// follow.
    pub(crate) fn forward_for_guest(
        &mut self,
        vma: &VirtMemAllocator,
        num: u64,
        args: &[u64; 16],
    ) -> crate::threads::SyscallReturn {
        self.journal_closing_fds(num, args);
        let ret = forward_syscall(num, args);
        if self.checkpointing() {
            self.journal_opened(crate::fds::created_fds(vma, num, args, ret));
        }
        self.fds.track(vma, num, args, ret);
        ret
    }

    /// Counts descriptors `fds`, which the embedder opened, as the guest's.
    pub(crate) fn adopt_descriptors(&mut self, fds: &[i32]) {
        if self.checkpointing() {
            self.journal_opened(fds.to_vec());
        }
        self.fds.adopt(fds);
    }

    /// Closes the guest's descriptor `fd` for the embedder, as the guest closing it would.
    pub(crate) fn close_descriptor(&mut self, fd: i32) -> nix::Result<()> {
        self.journal_closing(fd);
        self.fds.forget(fd);
        nix::unistd::close(fd)
    }

    fn write_out_address(&self, out_addr: u64, value: u64) {
        unsafe { *(out_addr as *mut u64) = value };
    }
}

impl TrapHandler for DefaultTrapHandler {
    fn handle_syscall(
        &mut self,
        ctx: &SyscallContext,
        vm: &mut VmManager,
        loader: &Loader,
    ) -> Result<SyscallResult> {
        let shared = vm.shared().clone();
        let result = self.syscall(ctx, &mut vm.vcpu, &mut shared.vma(), loader);
        result
    }
}

impl DefaultTrapHandler {
    fn syscall(
        &mut self,
        ctx: &SyscallContext,
        vcpu: &mut av::Vcpu,
        vma: &mut VirtMemAllocator,
        loader: &Loader,
    ) -> Result<SyscallResult> {
        let _elr = ctx.elr;
        let esr = ctx.esr;
        if esr != SVC_ESR {
            error!("Unhandled ESR_EL1 value: {:#x}", esr);
            return Ok(SyscallResult::exit(ExitKind::Crash(
                "Unhandled fault".to_string(),
            )));
        }
        // What the arguments point to in the shared cache, which emulating the syscall (as well
        // as the kernel) may read directly.
        crate::dyld::rebase_pending_args(&ctx.args);
        // Reporting what the guest sees, shadowed host memory is refreshed here rather than as
        // the guest runs, and what changed reported with this syscall: the guest sees it when the
        // syscall returns, which is when a replay puts it back. Synced memory also gets what the
        // guest wrote to it, for the syscall to see (and is synced again as it returns).
        if crate::vm::reporting_host_mappings() {
            for (addr, len) in vma.refresh_shadows() {
                self.note_guest_write(addr, len);
            }
        }

        let num = ctx.num;
        let mut args = ctx.args;
        // Out of any sigsuspend it was in.
        {
            let id = self.threads.current();
            let state = self.threads.thread_signals_mut(id);
            if let Some(state) = state.filter(|state| state.suspended.is_some()) {
                state.suspended = None;
                crate::signals::suspending(id, None);
            }
        }
        debug!(
            "Incoming syscall ({}) {:x}(x{:x?})",
            syscalls::syscall_name(num).unwrap_or("<unknown>"),
            num,
            args
        );

        // The host (the kernel, or this handler) writes guest memory the arguments point to
        // directly, which checkpoints must hear about first.
        if vma.checkpointing() {
            for page in pages_syscall_may_write(vma, num, &args) {
                vma.log_host_write(page, 0x1000);
            }
        }

        let mut ret0: u64 = 0;
        let mut ret1: u64 = 0;
        let mut cflags: u64 = 0;
        let mut handled = false;
        let mut released_fixed_map_range: Option<(u64, u64)> = None;

        // Stage 1: handle syscalls that need special handling.
        // Optionally also useful for tossing in debugging statements on specific syscalls.
        //
        // See https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/syscalls.master
        // and https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/syscall_sw.c#L105
        // for numbering.
        // See https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/osfmk/arm64/sleh.c#L1686
        // for dispatch code.
        match num {
            syscalls::SYS_posix_spawn => match read_posix_spawn(vma, &args) {
                // Replacing the calling process: an exec.
                Ok(spawn) if spawn.flags & POSIX_SPAWN_SETEXEC != 0 => {
                    if spawn.file_actions.is_some() {
                        ret0 = nix::libc::ENOTSUP as u64;
                        cflags = 1 << 29;
                    } else {
                        return Ok(SyscallResult::exit(ExitKind::Exec(spawn.request)));
                    }
                    handled = true;
                }
                // A new process, which gets its own host process and VM.
                Ok(spawn) => {
                    match crate::respawn::spawn_guest(&spawn, self.threads.model()) {
                        Ok(pid) => {
                            if args[0] != 0 {
                                vma.write_dword(args[0], pid.as_raw() as u32)?;
                            }
                            ret0 = 0;
                        }
                        Err(err) => {
                            warn!("failed to spawn guest process: {:#}", err);
                            ret0 = err
                                .downcast_ref::<io::Error>()
                                .and_then(io::Error::raw_os_error)
                                .unwrap_or(nix::libc::EAGAIN)
                                as u64;
                            cflags = 1 << 29;
                        }
                    }
                    handled = true;
                }
                Err(errno) => {
                    ret0 = errno as u64;
                    cflags = 1 << 29;
                    handled = true;
                }
            },
            // vfork's child may as well be a fork's: it can't tell.
            syscalls::SYS_fork | syscalls::SYS_vfork => {
                self.threads.forking(vcpu)?;
                return Ok(SyscallResult::exit(ExitKind::Fork));
            }
            syscalls::SYS_execve | syscalls::SYS___mac_execve => {
                let request = read_exec_args(vma, args[0], args[1], args[2])
                    .map_or(Err(nix::libc::EFAULT), |(path, argv, envp)| {
                        ExecRequest::resolve(path, argv, envp)
                    });
                match request {
                    Ok(request) => return Ok(SyscallResult::exit(ExitKind::Exec(request))),
                    Err(errno) => {
                        ret0 = errno as u64;
                        ret1 = 0;
                        cflags = 1 << 29;
                        handled = true;
                    }
                }
            }
            syscalls::SYS_bsdthread_register => {
                match self.bsdthread_register(vcpu, vma, &args)? {
                    Ok(features) => ret0 = features,
                    Err(errno) => {
                        ret0 = errno as u64;
                        cflags = 1 << 29;
                    }
                }
                handled = true;
            }
            syscalls::SYS_bsdthread_create => {
                match self.bsdthread_create(vcpu, vma, &args)? {
                    Ok(pthread) => ret0 = pthread,
                    Err(errno) => {
                        ret0 = errno as u64;
                        cflags = 1 << 29;
                    }
                }
                handled = true;
            }
            // Forwarding these would have the host kernel start real host threads running the
            // host's libdispatch.
            syscalls::SYS_workq_open => {
                ret0 = 0;
                handled = true;
            }
            syscalls::SYS_workq_kernreturn => {
                let id = self.threads.current();
                match self.workq_kernreturn(vma, &args)? {
                    WorkqReturn::Done(Ok(ret)) => ret0 = ret,
                    WorkqReturn::Done(Err(errno)) => {
                        ret0 = errno as u64;
                        cflags = 1 << 29;
                    }
                    WorkqReturn::Descheduled => return self.schedule(vcpu, vma, Some(id)),
                }
                handled = true;
            }
            syscalls::SYS_kevent_qos => {
                if args[7] & KEVENT_FLAG_WORKQ != 0 {
                    args[0] = self.workq_kqueue()? as u64;
                    args[7] &= !KEVENT_FLAG_WORKQ;
                }
            }
            syscalls::SYS_kevent_id => {
                let id = self.threads.current();
                match self.kevent_id(vcpu, vma, &args)? {
                    WorkqReturn::Done(Ok(ret)) => ret0 = ret,
                    WorkqReturn::Done(Err(errno)) => {
                        ret0 = errno as u64;
                        cflags = 1 << 29;
                    }
                    WorkqReturn::Descheduled => return self.schedule(vcpu, vma, Some(id)),
                }
                handled = true;
            }
            syscalls::SYS_bsdthread_terminate => {
                return self.bsdthread_terminate(vcpu, vma, loader, &args);
            }
            syscalls::SYS_sigprocmask | syscalls::SYS___pthread_sigmask => {
                match self.emulate_sigmask(vma, args[0], args[1], args[2])? {
                    Ok(()) => ret0 = 0,
                    Err(errno) => {
                        ret0 = errno as u64;
                        cflags = 1 << 29;
                    }
                }
                handled = true;
            }
            syscalls::SYS_sigpending => {
                match self.emulate_sigpending(vma, args[0])? {
                    Ok(()) => ret0 = 0,
                    Err(errno) => {
                        ret0 = errno as u64;
                        cflags = 1 << 29;
                    }
                }
                handled = true;
            }
            syscalls::SYS_sigsuspend | syscalls::SYS_sigsuspend_nocancel => {
                // Forwarded (it waits on the proxy, with this mask), but appbox's pump needs to
                // know, to hand it signals held for the process (see crate::signals). Cleared on
                // its next syscall.
                let id = self.threads.current();
                let mask = args[0] as u32 & !crate::signals::CANT_MASK;
                if let Some(state) = self.threads.thread_signals_mut(id) {
                    state.suspended = Some(mask);
                }
                crate::signals::suspending(id, Some(mask));
                // One appbox already holds that this lets through ends it at once, as natively.
                let thread = self.threads.signals(id).map_or(0, |signals| signals.bits());
                if (thread | crate::signals::PROCESS.bits()) & !mask != 0 {
                    ret0 = nix::libc::EINTR as u64;
                    cflags = 1 << 29;
                    handled = true;
                } else {
                    // In case one was caught for the process just before it registered.
                    crate::signals::poke_pump();
                }
            }
            syscalls::SYS_sigreturn => {
                match self.emulate_sigreturn(vcpu, vma, args[0], args[1], args[2])? {
                    // Back where the handler interrupted it (or, for only the alternate stack
                    // flag, returning 0).
                    Ok(()) if args[1] == crate::signals::UC_SET_ALT_STACK
                        || args[1] == crate::signals::UC_RESET_ALT_STACK =>
                    {
                        ret0 = 0
                    }
                    Ok(()) => return Ok(SyscallResult::moved(0, 0, 0)),
                    Err(errno) => {
                        ret0 = errno as u64;
                        cflags = 1 << 29;
                    }
                }
                handled = true;
            }
            syscalls::SYS_sigaltstack => {
                match self.emulate_sigaltstack(vma, args[0], args[1]) {
                    Ok(()) => ret0 = 0,
                    Err(errno) => {
                        ret0 = errno as u64;
                        cflags = 1 << 29;
                    }
                }
                handled = true;
            }
            syscalls::SYS_sigaction => {
                match self.emulate_sigaction(vma, args[0], args[1], args[2]) {
                    Ok(()) => ret0 = 0,
                    Err(errno) => {
                        ret0 = errno as u64;
                        cflags = 1 << 29;
                    }
                }
                handled = true;
            }
            syscalls::SYS_exit => {
                self.exit_status = Some(args[0] as i32);
                return Ok(SyscallResult::exit(ExitKind::Exit));
            }
            syscalls::SYS_mprotect => {
                ret0 = 0;
                ret1 = 0;
                cflags = 0;
                handled = true;
            }
            syscalls::SYS_mmap => {
                args[2] &= !PROT_EXEC;
                // Nor does the host need JIT memory, which can't be MAP_FIXED (as below).
                args[3] &= !(nix::libc::MAP_JIT as u64);
                // Shared file mappings can't be copied into the VM page by page like private
                // ones (see below), and hv_vm_map can refuse (or panic on) their pages. A
                // read-only one is mapped privately instead: the only difference the guest could
                // see is that other processes' later writes to the file don't show up.
                let flags = args[3] as i32;
                if flags & nix::libc::MAP_ANON == 0
                    && flags & nix::libc::MAP_SHARED != 0
                    && args[2] & nix::libc::PROT_WRITE as u64 == 0
                {
                    args[3] = ((flags & !nix::libc::MAP_SHARED) | nix::libc::MAP_PRIVATE) as u64;
                }
                // page align size
                args[1] = Self::align_size(args[1]);
                // fake fixed address
                if args[3] & nix::libc::MAP_FIXED as u64 == 0 {
                    args[3] |= nix::libc::MAP_FIXED as u64;
                    let chosen = self.reserve_fixed_address(args[1], None);
                    trace!("Fixing mmap address to {:x}", chosen);
                    self.release_fixed_map_range(chosen, args[1])?;
                    args[0] = chosen;
                    released_fixed_map_range = Some((chosen, args[1]));
                }
            }
            syscalls::TRAP_mach_vm_allocate => {
                // TODO: ensure task is ourselves
                // page align size
                args[2] = Self::align_size(args[2]);
                // fake fixed address
                // Check for VM_FLAGS_ANYWHERE being set
                if args[3] & 1 != 0 {
                    args[3] &= !1;
                    let chosen = self.reserve_fixed_address(args[2], None);
                    trace!("Fixing mach_vm_allocate address to {:x}", chosen);
                    self.release_fixed_map_range(chosen, args[2])?;
                    self.write_out_address(args[1], chosen);
                    (ret0, ret1, cflags) = self.forward_to_completion(vcpu, num, &args)?;
                    if ret0 != KERN_SUCCESS {
                        self.restore_fixed_map_range(chosen, args[2])?;
                    }
                    handled = true;
                }
            }
            syscalls::TRAP_mach_vm_map => {
                // cur_protection
                args[5] &= !PROT_EXEC;
                // TODO: ensure task is ourselves
                // page align size
                args[2] = Self::align_size(args[2]);
                // fake fixed address
                // Check for VM_FLAGS_ANYWHERE being set
                if args[4] & 1 != 0 {
                    args[4] &= !1;
                    let chosen = self.reserve_fixed_address(args[2], Some(args[3]));
                    trace!("Fixing mach_vm_map address to {:x}", chosen);
                    self.release_fixed_map_range(chosen, args[2])?;
                    self.write_out_address(args[1], chosen);
                    (ret0, ret1, cflags) = self.forward_to_completion(vcpu, num, &args)?;
                    if ret0 != KERN_SUCCESS {
                        self.restore_fixed_map_range(chosen, args[2])?;
                    }
                    handled = true;
                } else {
                    let addr = unsafe { *(args[1] as *const u64) };
                    if let Some(reservation) = loader.take_guest_malloc_reservation(addr, args[2])
                    {
                        self.journal_reservation_taken(reservation);
                        args[4] |= VM_FLAGS_OVERWRITE as u64;
                    }
                }
            }
            syscalls::TRAP_mach_vm_protect => {
                ret0 = 0;
                ret1 = 0;
                cflags = 0;
                handled = true;
            }
            syscalls::SYS_shm_open => {
                // TODO: why was this needed?
                // Maybe shm isn't allowed to be mapped into VM?
                let name = unsafe { CStr::from_ptr(args[0] as _) };
                trace!("shm_open({})", name.to_string_lossy());
                ret0 = KERN_DENIED;
                ret1 = 0;
                cflags = 1 << 29;
                handled = true;
            }
            syscalls::SYS_shared_region_check_np => {
                // Return where we loaded the dyld shared cache.
                // https://github.com/apple-oss-distributions/xnu/blob/5c2921b07a2480ab43ec66f5b9e41cb872bc554f/bsd/vm/vm_unix.c#L2017
                if args[0] != u64::MAX {
                    debug!(
                        "Returning {:x} for shared_region_check_np",
                        loader.shared_cache.base_address() as u64
                    );
                    unsafe {
                        *(args[0] as *mut u64) = loader.shared_cache.base_address() as u64;
                    }
                }
                ret0 = 0;
                ret1 = 0;
                cflags = 0;
                handled = true;
            }
            syscalls::SYS_proc_info => {
                // This should be ignored by the host anyways
                // (https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/osfmk/kern/task.c#L740)
                // but stub it out for good measure.
                if args[0] == 0xf {
                    debug!("Stubbing out proc_info for PROC_INFO_CALL_SET_DYLD_IMAGES");
                    ret0 = 0;
                    ret1 = 0;
                    cflags = 0;
                    handled = true;
                }
            }
            syscalls::TRAP_mach_msg2 => {
                // We need to stub a few messages here.
                // See https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/osfmk/mach/mach_traps.h#L465
                // for trap argument layout.
                let header = unsafe { &*(args[0] as *const MachMsgHeader) };
                let msgh_id = header.msgh_id as u64;
                let msgh_size = header.msgh_size as usize;
                match msgh_id {
                    3405 => {
                        // task_info with TASK_DYLD_INFO. Return NOT_FOUND.
                        // Subsystem task (3400), 6th routine so id 3405.
                        // https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/osfmk/mach/task.defs#L69
                        let flavor: u32 = unsafe { *((args[0] + 0x20) as *const u32) };
                        if flavor == 0x11 {
                            debug!("Returning NOT_FOUND for task_info flavor TASK_DYLD_INFO");
                            ret0 = KERN_NOT_FOUND;
                            ret1 = 0;
                            cflags = 1 << 29;
                            handled = true;
                        }
                    }
                    4811 => unsafe {
                        // mach_vm_map
                        // https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/osfmk/mach/mach_vm.defs#L352
                        if msgh_size < std::mem::size_of::<KernelRpcMachVmMapRequest>() {
                            ret0 = KERN_DENIED;
                            ret1 = 0;
                            cflags = 1 << 29;
                            return Ok(SyscallResult::cont(ret0, ret1, cflags));
                        }
                        let req_ptr = args[0] as *mut KernelRpcMachVmMapRequest;
                        let mut req = std::ptr::read_unaligned(req_ptr);
                        // In macOS 14, the above does not work for some reason (returning MACH_SEND_INVALID_REPLY), but only on replay.
                        // To get around this, perform the map ourselves and fake the reply.
                        req.size = Self::align_size(req.size);
                        let released_fixed_range = if req.flags & 1 != 0 {
                            Some(req.size)
                        } else {
                            None
                        };
                        if req.flags & 1 != 0 {
                            let chosen = self.reserve_fixed_address(req.size, Some(req.mask));
                            trace!("Fixing kernelrpc_mach_vm_map address to {:x}", chosen);
                            self.release_fixed_map_range(chosen, req.size)?;
                            req.address = chosen;
                        }
                        std::ptr::write_unaligned(req_ptr, req);

                        let address = req.address;
                        if address & (PAGE_ALIGN - 1) != 0 {
                            ret0 = KERN_DENIED;
                            ret1 = 0;
                            cflags = 1 << 29;
                            return Ok(SyscallResult::cont(ret0, ret1, cflags));
                        }
                        // Going through the kernel (rather than e.g. mmap(MAP_FIXED)) preserves
                        // mach_vm_map semantics, notably that a fixed mapping without
                        // VM_FLAGS_OVERWRITE fails instead of clobbering host memory.
                        // max_protection is widened since the guest's mprotect and
                        // mach_vm_protect are no-ops on the host.
                        let mut flags = req.flags;
                        if flags & 1 == 0 {
                            if let Some(reservation) =
                                loader.take_guest_malloc_reservation(address, req.size)
                            {
                                self.journal_reservation_taken(reservation);
                                flags |= VM_FLAGS_OVERWRITE;
                            }
                        }
                        if flags & VM_FLAGS_OVERWRITE != 0 {
                            self.journal_removing(vma, address, req.size);
                        }
                        // A memory object (e.g. a memory entry another task sent, for shared
                        // memory) is mapped as asked, its name being the same in the host (one
                        // task): its maximum protection can't be widened past the entry's.
                        let object = req.object.name;
                        let (offset, copy, max_protection) = if object != 0 {
                            (req.offset, req.copy, req.max_protection)
                        } else {
                            (0, 0, nix::libc::PROT_READ | nix::libc::PROT_WRITE)
                        };
                        let mut mapped_address = address;
                        let kr = mach_vm_map(
                            nix::libc::mach_task_self(),
                            &mut mapped_address,
                            req.size,
                            req.mask,
                            flags,
                            object,
                            offset,
                            copy,
                            req.cur_protection & !(PROT_EXEC as i32),
                            max_protection,
                            req.inheritance as u32,
                        );
                        // As the kernel would have taken a moved send right with the request.
                        if object != 0 && req.object.disposition == MACH_MSG_TYPE_MOVE_SEND {
                            crate::mach::mach_port_deallocate(nix::libc::mach_task_self(), object);
                        }
                        let reply_ptr = args[0] as *mut KernelRpcMachVmMapReply;
                        let mut reply = std::ptr::read_unaligned(reply_ptr);
                        reply.head.msgh_bits = 0x1200;
                        reply.head.msgh_size = std::mem::size_of::<KernelRpcMachVmMapReply>() as _;
                        reply.head.msgh_remote_port = 0;
                        reply.head.msgh_id += 100;
                        if kr != KERN_SUCCESS as i32 {
                            if let Some(size) = released_fixed_range {
                                self.restore_fixed_map_range(address, size)?;
                            }
                            // MIG servers reply to failures with a bare mig_reply_error_t.
                            reply.head.msgh_size = std::mem::size_of::<MigReplyError>() as _;
                            reply.ret_code = kr as _;
                            ret0 = KERN_SUCCESS;
                        } else {
                            if object == 0 {
                                vma.map_1to1(mapped_address, req.size as _, av::MemPerms::RWX)?;
                            } else {
                                let mapped = crate::mach::region_info(mapped_address)
                                    .ok_or_else(|| anyhow::anyhow!("no host region"))
                                    .and_then(|(_, _, info)| {
                                        crate::vm::map_host_region(
                                            vma,
                                            mapped_address,
                                            req.size as _,
                                            &info,
                                        )
                                    });
                                crate::vm::note_host_mapping_seen(vma, mapped_address, req.size);
                                // Left out of the VM, as memory the guest can't touch.
                                if let Err(e) = mapped {
                                    debug!(
                                        "not mapping memory object {object:#x} at \
                                         {mapped_address:#x}+{:#x} into the VM: {e}",
                                        { req.size }
                                    );
                                }
                            }
                            self.record_mapping(mapped_address, req.size as _);
                            reply.ret_code = KERN_SUCCESS as _;
                            reply.address = mapped_address;
                            ret0 = KERN_SUCCESS;
                        }
                        std::ptr::write_unaligned(reply_ptr, reply);
                        handled = true;
                    },
                    // mach_vm_remap and mach_vm_remap_new, into this task: made here, as for
                    // mach_vm_map (its reply port isn't real when replaying), and "anywhere"
                    // placed in the pool, rather than wherever the kernel likes (which depends on
                    // what else the host process has, so a replay's couldn't put it back).
                    MACH_VM_REMAP | MACH_VM_REMAP_NEW
                        if args[3] & 0xffff_ffff
                            == unsafe { nix::libc::mach_task_self() } as u64 =>
                    unsafe {
                        let (_, reply_size) = self.remap(vma, loader, args[0], msgh_id)?;
                        let reply = args[0] as *mut MachMsgHeader;
                        let mut head = std::ptr::read_unaligned(reply);
                        head.msgh_bits = 0x1200;
                        head.msgh_size = reply_size as u32;
                        head.msgh_remote_port = 0;
                        head.msgh_id += 100;
                        std::ptr::write_unaligned(reply, head);
                        ret0 = KERN_SUCCESS;
                        handled = true;
                    },
                    8000 => {
                        // task_restartable_ranges_register. Fake return SUCCESS.
                        // Subsystem task_restartable (8000), 0th routine.
                        debug!("Returning KERN_SUCCESS for task_restartable_ranges_register");
                        unsafe {
                            let reply_ptr = args[0] as *mut MigReplyError;
                            let mut reply = std::ptr::read_unaligned(reply_ptr);
                            // Incoming msgh_bits is 0x1513.
                            // On a real system, reply is 0x1200.
                            // idk, maybe the remote bits (0x13=MACH_MSG_TYPE_COPY_SEND) gets reduced to
                            // MACH_MSG_TYPE_PORT_SEND (0x12)?
                            reply.hdr.msgh_bits = 0x1200;
                            reply.hdr.msgh_size = std::mem::size_of::<MigReplyError>() as _;
                            reply.hdr.msgh_remote_port = 0;
                            reply.hdr.msgh_reserved = 0;
                            reply.hdr.msgh_id += 100;
                            reply.ndr = 0x100000000;
                            reply.ret_code = KERN_SUCCESS as _;
                            std::ptr::write_unaligned(reply_ptr, reply);
                        }
                        ret0 = KERN_SUCCESS;
                        ret1 = 0;
                        cflags = 0;
                        handled = true;
                    }
                    // mach_vm_deferred_reclamation_buffer_allocate (4822) is forwarded as is, and
                    // fails: the host's malloc already has the task's only reclamation ring, so
                    // the guest's xzone malloc goes without one (and says so on a terminal). See
                    // docs/tricks.md for why that's left alone.
                    _ => {}
                }
            }
            0x8000_0000 => {
                // platform_syscall
                let code = args[3];
                match code {
                    2 => {
                        self.threads.set_tsd(args[0]);
                        handled = true;
                    }
                    3 => {
                        ret0 = self.threads.tsd();
                        handled = true;
                    }
                    _ => {
                        warn!("Unknown platform syscall {}", code);
                    }
                }
            }
            _ => {}
        }

        // Out-of-line memory a message sent has the kernel deallocate (see `forget_sent_memory`).
        let sent_deallocations = if !handled && num == syscalls::TRAP_mach_msg2 {
            // SAFETY: the guest is about to send the message.
            unsafe { crate::mach::sent_ool_deallocations(&args) }
        } else {
            Vec::new()
        };
        if !handled && self.checkpointing() {
            self.journal_before_forwarding(vma, num, &args);
            for &(addr, size) in &sent_deallocations {
                self.journal_removing(vma, addr, size);
            }
        }
        if !handled {
            // The VM side of (un)mapping below has to follow its host side immediately.
            let may_block = !matches!(
                num,
                syscalls::SYS_mmap
                    | syscalls::SYS_munmap
                    | syscalls::TRAP_mach_vm_allocate
                    | syscalls::TRAP_mach_vm_map
                    | syscalls::TRAP_mach_vm_deallocate
            );
            let id = self.threads.current();
            match self.threads.forward(vcpu, num, &args, may_block)? {
                Forwarded::Returned(ret) => {
                    if self.threads.restarts(id, num, ret) {
                        // Made again once the handler of the signal that interrupted it returns,
                        // as the guest asked (SA_RESTART).
                        vcpu.set_reg(av::Reg::PC, ctx.elr - 4)?;
                        vcpu.set_reg(av::Reg::CPSR, vcpu.get_sys_reg(av::SysReg::SPSR_EL1)?)?;
                        let (ret0, ret1, cflags) = ret;
                        return Ok(SyscallResult::moved(ret0, ret1, cflags));
                    }
                    if self.checkpointing() {
                        self.journal_opened(crate::fds::created_fds(vma, num, &args, ret));
                    }
                    self.fds.track(vma, num, &args, ret);
                    if crate::mach::sent(ret.0) {
                        self.forget_sent_memory(vma, loader, &sent_deallocations)?;
                    }
                    (ret0, ret1, cflags) = ret;
                }
                Forwarded::Blocked => {
                    // Blocked receiving the reply, so sent. (If it was sending, and fails, the
                    // memory's still there, and mapped again as the guest faults on it.)
                    self.forget_sent_memory(vma, loader, &sent_deallocations)?;
                    self.fds.blocked(id, num, &args);
                    return self.schedule(vcpu, vma, Some(id));
                }
            }
            if matches!(
                num,
                syscalls::TRAP_swtch_pri | syscalls::TRAP_swtch | syscalls::TRAP_thread_switch
            ) {
                if self.threads.yield_current(vcpu, (ret0, ret1, cflags))? {
                    return self.schedule(vcpu, vma, Some(id));
                }
            }
            if let Some((addr, size)) = released_fixed_map_range {
                if cflags & (1 << 29) != 0 {
                    self.restore_fixed_map_range(addr, size)?;
                }
            }
        }

        // Stage 2.5: map newly allocated memory into the VM as necessary.
        match num {
            syscalls::SYS_munmap => {
                if cflags & (1 << 29) == 0 {
                    self.unmap_from_vm(vma, loader, args[0], args[1])?;
                }
            }
            syscalls::TRAP_mach_vm_deallocate => {
                if ret0 == KERN_SUCCESS && args[0] == unsafe { nix::libc::mach_task_self() } as u64
                {
                    self.unmap_from_vm(vma, loader, args[1], args[2])?;
                }
            }
            syscalls::SYS_mmap => {
                if cflags & (1 << 29) == 0 {
                    trace!("1:1 map of {:x} {:x} due to mmap", ret0, args[1]);
                    let flags = args[3] as i32;
                    // An unwritten page of a file mapping is the file's page-cache page, shared
                    // with every other mapping of that file. If any process (including us) has
                    // the file mapped executable, e.g. a dylib outside the shared cache, SPTM
                    // types the page XNU_USER_EXEC, and handing it to hv_vm_map panics the kernel.
                    // For private mappings, map lazily so pages get copied before reaching the VM.
                    // Shared file mappings can't be copied without breaking sharing, so an
                    // executable file mapped MAP_SHARED and writable by the guest can still panic.
                    if flags & nix::libc::MAP_ANON == 0 && flags & nix::libc::MAP_PRIVATE != 0 {
                        // Lazy fault-in writes each page to force the copy.
                        let ret = unsafe {
                            nix::libc::mprotect(
                                ret0 as _,
                                args[1] as _,
                                nix::libc::PROT_READ | nix::libc::PROT_WRITE,
                            )
                        };
                        if ret == 0 {
                            vma.map_1to1_lazy(ret0, args[1] as _, av::MemPerms::RWX)?;
                        } else {
                            // E.g. code the kernel won't let become writable (EACCES), which the
                            // guest couldn't make writable either: the VM gets a copy instead.
                            debug!(
                                "private file mapping {:#x}+{:#x} can't be made writable ({}), \
                                 so it's mapped as a copy",
                                ret0,
                                args[1],
                                io::Error::last_os_error()
                            );
                            let start = ret0 & !(PAGE_ALIGN - 1);
                            let end = (ret0 + args[1]).next_multiple_of(PAGE_ALIGN);
                            crate::vm::map_host_range(vma, start, end);
                        }
                    } else {
                        vma.map_1to1(ret0, args[1] as _, av::MemPerms::RWX)?;
                    }
                    self.record_mapping(ret0, args[1] as _);
                }
            }
            syscalls::TRAP_mach_vm_allocate => {
                if ret0 == KERN_SUCCESS {
                    let addr: u64 = unsafe { *(args[1] as *const u64) };
                    trace!(
                        "1:1 map of {:x} {:x} due to mach_vm_allocate",
                        addr,
                        args[2]
                    );
                    vma.map_1to1(addr, args[2] as usize, av::MemPerms::RWX)?;
                    self.record_mapping(addr, args[2] as usize);
                }
            }
            syscalls::TRAP_mach_vm_map => {
                if ret0 == KERN_SUCCESS {
                    let addr: u64 = unsafe { *(args[1] as *const u64) };
                    trace!("1:1 map of {:x} {:x} due to mach_vm_map", addr, args[2]);
                    vma.map_1to1(addr, args[2] as usize, av::MemPerms::RWX)?;
                    self.record_mapping(addr, args[2] as usize);
                }
            }
            _ => {}
        }

        vcpu.set_sys_reg(av::SysReg::TPIDRRO_EL0, self.threads.tsd())?;
        Ok(SyscallResult::cont(ret0, ret1, cflags))
    }
}

// Explore from the given set of potential pointers, returning a set of pages that are
// accessible from the set of pointers.
// Currently recurses up to 2 levels deep, as I can't think of any syscalls which would
// pointer chase more than that.
pub fn explore_pointers(vma: &VirtMemAllocator, entry_points: &[u64]) -> HashSet<u64> {
    explore_pointers_to(vma, entry_points, 3)
}

/// The most a syscall's specification can say it writes that's believable: more is an argument
/// that isn't what the specification took it for.
const MAX_SYSCALL_WRITE: u64 = 1 << 30;

/// The guest pages a syscall `num` with `args` may write (that the host writes, so the VM doesn't
/// see), at 4 KiB granularity: exactly what its specification says it writes, if
/// [`crate::syscall_writes`] knows it, or what its arguments point to, and what pointers found
/// there point to in turn ([`explore_pointers`]). Exploring reaches much of the stack and what
/// it points to: over a hundred pages, which recording (or checkpointing) snapshots and compares
/// around every syscall.
pub fn pages_syscall_may_write(
    vma: &VirtMemAllocator,
    num: u64,
    args: &[u64; 16],
) -> HashSet<u64> {
    const PAGE: u64 = 0x1000;
    let Some(ranges) = crate::syscall_writes::syscall_writes(vma, num, args) else {
        debug!(
            "exploring what {} may write",
            syscalls::syscall_name(num).unwrap_or("<unknown>")
        );
        return explore_pointers(vma, &args[..]);
    };
    let mut readable = PageMap::default();
    let mut pages = HashSet::new();
    for (addr, len) in ranges {
        if len > MAX_SYSCALL_WRITE {
            debug!(
                "{} writing {len:#x} bytes at {addr:#x}? Not snapshotting that",
                syscalls::syscall_name(num).unwrap_or("<unknown>")
            );
            continue;
        }
        // Up to the top of the address space at most (e.g. dyld's shared_region_check_np(-1)).
        let end = addr.saturating_add(len);
        let mut page = addr & !(PAGE - 1);
        while page < end {
            if readable_page(vma, page, &mut readable) {
                pages.insert(page);
            }
            let Some(next) = page.checked_add(PAGE) else {
                break;
            };
            page = next;
        }
    }
    pages
}

/// [`explore_pointers`], following up to `hops` pointers found in what `entry_points` point to
/// (0: only the pages those point to, a window's worth).
fn explore_pointers_to(vma: &VirtMemAllocator, entry_points: &[u64], hops: u32) -> HashSet<u64> {
    /// How far past each pointer to look for more (arbitrary).
    const WINDOW: u64 = 0x200;
    /// Pointers in memory are at least this aligned (MIG packs messages to 4 bytes).
    const ALIGN: u64 = 4;
    const PAGE: u64 = 0x1000;
    let mut readable_pages = PageMap::default();
    let mut queue = entry_points
        .iter()
        .filter_map(|&addr| {
            if check_ptr(vma, addr, &mut readable_pages) {
                Some((addr, 0))
            } else {
                None
            }
        })
        .collect::<VecDeque<_>>();
    let mut pages: PageSet = queue.iter().map(|&(addr, _)| addr & !(PAGE - 1)).collect();

    let mut window = vec![0u8; (WINDOW + 8) as usize];
    while let Some((start_addr, depth)) = queue.pop_front() {
        // The window, up to the first page that isn't readable, read at once.
        let first = start_addr.next_multiple_of(ALIGN);
        let mut end = first;
        let mut page = first & !(PAGE - 1);
        while end < start_addr + WINDOW + 8 {
            if !readable_page(vma, page, &mut readable_pages) {
                break;
            }
            pages.insert(page);
            page += PAGE;
            end = page.min(start_addr + WINDOW + 8);
        }
        if end < first + 8 {
            continue;
        }
        if depth >= hops {
            continue;
        }
        let len = (end - first) as usize;
        if vma.read(first, &mut window[..len]).is_err() {
            continue;
        }
        for offset in (0..=len - 8).step_by(ALIGN as usize) {
            let maybe_ptr = u64::from_le_bytes(window[offset..offset + 8].try_into().unwrap());
            let ptr_page_addr = maybe_ptr & !(PAGE - 1);
            if pages.contains(&ptr_page_addr)
                || !readable_page(vma, ptr_page_addr, &mut readable_pages)
            {
                continue;
            }
            pages.insert(ptr_page_addr);
            if depth + 1 < hops {
                queue.push_back((maybe_ptr, depth + 1));
            }
        }
    }

    pages.into_iter().collect()
}

/// Hashes page addresses cheaply: they're spread enough above the page offset.
#[derive(Default)]
struct PageHasher(u64);

impl std::hash::Hasher for PageHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = (self.0 << 8 | byte as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
    }

    fn write_u64(&mut self, page: u64) {
        self.0 = (page >> 12).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

type PageSet = HashSet<u64, std::hash::BuildHasherDefault<PageHasher>>;
type PageMap = HashMap<u64, bool, std::hash::BuildHasherDefault<PageHasher>>;

fn check_ptr(vma: &VirtMemAllocator, ptr: u64, readable_pages: &mut PageMap) -> bool {
    readable_page(vma, ptr & !0xfff, readable_pages)
        && readable_page(vma, (ptr + 7) & !0xfff, readable_pages)
}

/// Whether `page` is mapped into the guest and readable on the host. Guest mappings can be
/// inaccessible on the host (e.g. PROT_NONE guard ranges), and reading those through the
/// VirtMemAllocator, which dereferences host memory directly, would crash.
fn readable_page(vma: &VirtMemAllocator, page: u64, readable_pages: &mut PageMap) -> bool {
    *readable_pages
        .entry(page)
        .or_insert_with(|| read_guest(vma, page, &mut [0u8]).is_some())
}

/// Copies guest memory at `addr` into `buf`, translating through the guest's page tables and
/// without risking a fault on the host. `None` if any of it isn't mapped into the guest or isn't
/// readable on the host.
pub(crate) fn read_guest(vma: &VirtMemAllocator, addr: u64, buf: &mut [u8]) -> Option<()> {
    let mut done = 0;
    while done < buf.len() {
        let cur = addr.checked_add(done as u64)?;
        let page_end = (cur | 0xfff).checked_add(1)?;
        let len = ((page_end - cur) as usize).min(buf.len() - done);
        let host_addr = vma.host_addr(cur).ok()?;
        let mut read = 0u64;
        let kr = unsafe {
            mach_vm_read_overwrite(
                nix::libc::mach_task_self(),
                host_addr as u64,
                len as u64,
                buf[done..].as_mut_ptr() as u64,
                &mut read,
            )
        };
        if kr != KERN_SUCCESS as i32 {
            return None;
        }
        done += len;
    }
    Some(())
}

// Same as the kernel's ARG_MAX.
const GUEST_STRINGS_MAX: usize = 1 << 20;

fn read_guest_cstring(vma: &VirtMemAllocator, addr: u64) -> Option<String> {
    let mut bytes = Vec::new();
    let mut cur = addr;
    while bytes.len() < GUEST_STRINGS_MAX {
        let mut chunk = vec![0u8; ((cur | 0xfff) + 1 - cur) as usize];
        read_guest(vma, cur, &mut chunk)?;
        if let Some(nul) = chunk.iter().position(|&b| b == 0) {
            bytes.extend_from_slice(&chunk[..nul]);
            return Some(String::from_utf8_lossy(&bytes).into_owned());
        }
        bytes.extend_from_slice(&chunk);
        cur += chunk.len() as u64;
    }
    None
}

/// Reads a NULL-terminated array of C strings like `argv`. A NULL array is empty.
fn read_guest_cstring_array(vma: &VirtMemAllocator, addr: u64) -> Option<Vec<String>> {
    let mut strings = Vec::new();
    if addr == 0 {
        return Some(strings);
    }
    for index in 0..GUEST_STRINGS_MAX / 8 {
        let mut ptr = [0u8; 8];
        read_guest(vma, addr.checked_add(index as u64 * 8)?, &mut ptr)?;
        let ptr = u64::from_le_bytes(ptr);
        if ptr == 0 {
            return Some(strings);
        }
        strings.push(read_guest_cstring(vma, ptr)?);
    }
    None
}

// See bsd/sys/spawn.h, bsd/sys/spawn_internal.h and osfmk/mach/machine.h in xnu.
const POSIX_SPAWN_SETEXEC: i16 = 0x0040;
const CPU_TYPE_ARM64: i32 = 0x0100_000c;
const CPU_TYPE_ANY: i32 = -1;
const EBADARCH: i32 = 86;

/// A guest `posix_spawn()` call, read from guest memory.
pub(crate) struct PosixSpawn {
    pub(crate) request: ExecRequest,
    pub(crate) flags: i16,
    pub(crate) sigdefault: u32,
    pub(crate) sigmask: u32,
    pub(crate) pgroup: i32,
    /// Guest pointer to the `struct _posix_spawn_file_actions`, which is usable as is on the host
    /// since guest memory is mapped 1:1.
    pub(crate) file_actions: Option<u64>,
}

fn read_posix_spawn(vma: &VirtMemAllocator, args: &[u64; 16]) -> Result<PosixSpawn, i32> {
    let (path, argv, envp) =
        read_exec_args(vma, args[1], args[3], args[4]).ok_or(nix::libc::EFAULT)?;
    let read_u64 = |addr: u64| {
        let mut bytes = [0u8; 8];
        read_guest(vma, addr, &mut bytes).map(|_| u64::from_le_bytes(bytes))
    };
    let read_i32 = |addr: u64| {
        let mut bytes = [0u8; 4];
        read_guest(vma, addr, &mut bytes).map(|_| i32::from_le_bytes(bytes))
    };
    // Both action structs start with (alloc, count).
    let action_count = |actions: u64| read_i32(actions + 4).ok_or(nix::libc::EFAULT);

    // struct _posix_spawn_args_desc: (size, pointer) pairs, starting with attributes, file
    // actions and port actions.
    let desc = args[2];
    let mut spawn = PosixSpawn {
        request: ExecRequest { path, argv, envp },
        flags: 0,
        sigdefault: 0,
        sigmask: 0,
        pgroup: 0,
        file_actions: None,
    };
    let mut binprefs = [0i32; 4];
    if desc != 0 {
        let attrs = read_u64(desc + 8).ok_or(nix::libc::EFAULT)?;
        let file_actions = read_u64(desc + 24).ok_or(nix::libc::EFAULT)?;
        let port_actions = read_u64(desc + 40).ok_or(nix::libc::EFAULT)?;
        if port_actions != 0 && action_count(port_actions)? != 0 {
            return Err(nix::libc::ENOTSUP);
        }
        if file_actions != 0 && action_count(file_actions)? != 0 {
            spawn.file_actions = Some(file_actions);
        }
        if attrs != 0 {
            // struct _posix_spawnattr: psa_flags, padding, psa_sigdefault, psa_sigmask,
            // psa_pgroup, psa_binprefs[4].
            let field = |offset: u64| read_i32(attrs + offset).ok_or(nix::libc::EFAULT);
            spawn.flags = field(0)? as i16;
            spawn.sigdefault = field(4)? as u32;
            spawn.sigmask = field(8)? as u32;
            spawn.pgroup = field(12)?;
            for (i, binpref) in binprefs.iter_mut().enumerate() {
                *binpref = field(16 + 4 * i as u64)?;
            }
        }
    }
    let binprefs: Vec<i32> = binprefs.into_iter().take_while(|&p| p != 0).collect();
    if !binprefs.is_empty()
        && !binprefs
            .iter()
            .any(|&p| p == CPU_TYPE_ARM64 || p == CPU_TYPE_ANY)
    {
        return Err(EBADARCH);
    }
    let ExecRequest { path, argv, envp } = spawn.request;
    spawn.request = ExecRequest::resolve(path, argv, envp)?;
    Ok(spawn)
}

fn read_exec_args(
    vma: &VirtMemAllocator,
    path: u64,
    argv: u64,
    envp: u64,
) -> Option<(std::path::PathBuf, Vec<String>, Vec<String>)> {
    Some((
        read_guest_cstring(vma, path)?.into(),
        read_guest_cstring_array(vma, argv)?,
        read_guest_cstring_array(vma, envp)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::VM_TEST_LOCK;
    use crate::vm::VmManager;

    #[test]
    fn align_size_rounds_up_to_guest_page_size() {
        assert_eq!(DefaultTrapHandler::align_size(0), 0);
        assert_eq!(DefaultTrapHandler::align_size(1), PAGE_ALIGN);
        assert_eq!(DefaultTrapHandler::align_size(PAGE_ALIGN), PAGE_ALIGN);
        assert_eq!(
            DefaultTrapHandler::align_size(PAGE_ALIGN + 1),
            PAGE_ALIGN * 2
        );
    }

    #[test]
    fn remove_mapping_handles_partial_unmaps() {
        let mut handler = DefaultTrapHandler::new(ThreadingModel::TimeShared).unwrap();
        handler.record_mapping(0x1000, 0x4000);
        handler.record_mapping(0x8000, 0x1000);

        handler.remove_mapping(0x2000, 0x1000);
        assert_eq!(
            handler.mappings,
            vec![(0x1000, 0x1000), (0x3000, 0x2000), (0x8000, 0x1000)]
        );

        handler.remove_mapping(0x0, 0x4000);
        assert_eq!(handler.mappings, vec![(0x4000, 0x1000), (0x8000, 0x1000)]);

        handler.remove_mapping(0x4000, 0x5000);
        assert!(handler.mappings.is_empty());
    }

    #[test]
    fn explore_pointers_follows_pointer_chains_across_pages() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let mut vm = VmManager::new()?;
        let page1 = 0x1000_0000;
        let page2 = 0x1000_1000;
        let page3 = 0x1000_2000;

        for page in [page1, page2, page3] {
            vm.vma().map(page, 0x1000, av::MemPerms::RWX)?;
        }

        vm.vma().write_qword(page1, page2 + 0x20)?;
        vm.vma().write_qword(page1 + 8, 0xdead_beef)?;
        vm.vma().write_qword(page2 + 0x20, page3 + 0x40)?;

        let pages = explore_pointers(&vm.vma(), &[page1]);

        assert_eq!(pages, HashSet::from([page1, page2, page3]));
        Ok(())
    }

    #[test]
    fn reads_posix_spawn_arguments() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let region = mmap_fixed_fixed::MemoryMap::new(
            PAGE_ALIGN as usize,
            &[
                mmap_fixed_fixed::MapOption::MapReadable,
                mmap_fixed_fixed::MapOption::MapWritable,
            ],
        )?;
        let mut vm = VmManager::new()?;
        let base = region.data() as u64;
        vm.vma().map_1to1(base, region.len(), av::MemPerms::RWX)?;

        let (path, arg0, arg1, argv, attrs, file_actions, desc) = (
            base,
            base + 0x100,
            base + 0x108,
            base + 0x200,
            base + 0x300,
            base + 0x400,
            base + 0x500,
        );
        vm.vma().write(path, b"/bin/echo\0")?;
        vm.vma().write(arg0, b"echo\0")?;
        vm.vma().write(arg1, b"hi\0")?;
        for (i, ptr) in [arg0, arg1, 0].into_iter().enumerate() {
            vm.vma().write_qword(argv + 8 * i as u64, ptr)?;
        }
        for (i, value) in [0x100, attrs, 0x100, file_actions, 0, 0]
            .into_iter()
            .enumerate()
        {
            vm.vma().write_qword(desc + 8 * i as u64, value)?;
        }
        let args = {
            let mut args = [0u64; 16];
            args[1..5].copy_from_slice(&[path, desc, argv, 0]);
            args
        };
        let set_attrs = |vm: &mut VmManager, flags: u32, binpref: u32| -> Result<()> {
            vm.vma().write_dword(attrs, flags)?;
            vm.vma().write_dword(attrs + 16, binpref)?;
            Ok(())
        };
        const CPU_TYPE_X86_64: u32 = 0x0100_0007;

        set_attrs(&mut vm, POSIX_SPAWN_SETEXEC as u32, CPU_TYPE_ARM64 as u32)?;
        let spawn = read_posix_spawn(&vm.vma(), &args).unwrap();
        assert_eq!(spawn.flags, POSIX_SPAWN_SETEXEC);
        assert_eq!(spawn.request.path, std::path::PathBuf::from("/bin/echo"));
        assert_eq!(
            spawn.request.argv,
            vec!["echo".to_string(), "hi".to_string()]
        );
        assert_eq!(spawn.file_actions, None);

        set_attrs(&mut vm, 0, 0)?;
        assert_eq!(read_posix_spawn(&vm.vma(), &args).unwrap().flags, 0);

        set_attrs(&mut vm, POSIX_SPAWN_SETEXEC as u32, CPU_TYPE_X86_64)?;
        assert_eq!(read_posix_spawn(&vm.vma(), &args).err(), Some(EBADARCH));

        set_attrs(&mut vm, 0, 0)?;
        vm.vma().write_dword(file_actions + 4, 1)?;
        assert_eq!(
            read_posix_spawn(&vm.vma(), &args).unwrap().file_actions,
            Some(file_actions)
        );
        Ok(())
    }

    #[test]
    fn sigaction_records_guest_handlers_catching_them_for_the_guest() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let region = mmap_fixed_fixed::MemoryMap::new(
            PAGE_ALIGN as usize,
            &[
                mmap_fixed_fixed::MapOption::MapReadable,
                mmap_fixed_fixed::MapOption::MapWritable,
            ],
        )?;
        let mut vm = VmManager::new()?;
        let (nsa, osa) = (region.data() as u64, region.data() as u64 + 0x100);
        vm.vma().map_1to1(nsa, region.len(), av::MemPerms::RWX)?;
        let mut handler = DefaultTrapHandler::new(ThreadingModel::TimeShared)?;
        let sig = nix::libc::SIGUSR1 as u64;

        // struct __sigaction: handler, tramp, mask, flags.
        vm.vma().write_qword(nsa, 0x1234_5678)?;
        vm.vma().write_qword(nsa + 8, 0x8765_4321)?;
        vm.vma().write_dword(nsa + 16, 0x4)?;
        vm.vma().write_dword(
            nsa + 20,
            (nix::libc::SA_RESTART | SA_VALIDATE_SIGRETURN_FROM_SIGTRAMP) as u32,
        )?;
        handler.emulate_sigaction(&mut vm.vma(), sig, nsa, 0).unwrap();
        assert_eq!(
            handler.signals.get(sig as usize),
            Some(&GuestSigaction {
                handler: 0x1234_5678,
                tramp: 0x8765_4321,
                mask: 0x4,
                flags: nix::libc::SA_RESTART,
                validate_sigreturn: true,
            })
        );

        // Caught by appbox (see crate::signals), never running guest code on the host.
        let mut host_action: nix::libc::sigaction = unsafe { std::mem::zeroed() };
        unsafe { nix::libc::sigaction(sig as i32, std::ptr::null(), &mut host_action) };
        assert_ne!(host_action.sa_sigaction, SIG_DFL as usize);
        assert_ne!(host_action.sa_sigaction, 0x1234_5678);
        assert_ne!(host_action.sa_flags & nix::libc::SA_SIGINFO, 0);
        assert_eq!(host_action.sa_flags & nix::libc::SA_RESTART, 0);
        unsafe { nix::libc::signal(sig as i32, nix::libc::SIG_DFL) };

        handler.emulate_sigaction(&mut vm.vma(), sig, 0, osa).unwrap();
        assert_eq!(vm.vma().read_qword(osa)?, 0x1234_5678);
        assert_eq!(vm.vma().read_dword(osa + 8)?, 0x4);

        assert_eq!(
            handler.emulate_sigaction(&mut vm.vma(), nix::libc::SIGKILL as u64, nsa, 0),
            Err(nix::libc::EINVAL)
        );
        Ok(())
    }

    #[test]
    fn explore_pointers_skips_host_inaccessible_pages() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let mut vm = VmManager::new()?;
        let page = 0x1000_0000;
        vm.vma().map(page, 0x1000, av::MemPerms::RWX)?;

        // Like a guest guard range: mapped into the guest, but PROT_NONE on the host.
        let guard = mmap_fixed_fixed::MemoryMap::new(PAGE_ALIGN as usize, &[])?;
        vm.vma()
            .map_1to1_lazy(guard.data() as u64, guard.len(), av::MemPerms::RWX)?;
        vm.vma().write_qword(page, guard.data() as u64)?;

        assert_eq!(explore_pointers(&vm.vma(), &[page]), HashSet::from([page]));
        Ok(())
    }

    #[test]
    fn explore_pointers_ignores_values_at_the_top_of_the_address_space() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let vm = VmManager::new()?;
        assert!(explore_pointers(&vm.vma(), &[u64::MAX, u64::MAX - 0x800]).is_empty());
        Ok(())
    }
}
