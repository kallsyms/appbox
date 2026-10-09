//! Guest threads, time-shared on the VM's one vCPU, or each on a vCPU of its own (see
//! [`ThreadingModel`]).
//!
//! Time-shared, only one guest thread runs at a time; the others are saved register states. That
//! keeps the guest's execution deterministic apart from where threads are switched, which callers
//! can record. In parallel, each guest thread runs on its own host thread and vCPU, which waits
//! on the thread's mailbox whenever the thread can't run, and takes its registers from here once
//! it can: the same states and transitions, but every runnable thread runs at once.
//!
//! Each guest thread has a host "proxy" thread that runs its forwarded syscalls, so the kernel
//! sees one thread per guest thread: thread ports, ulock ownership, per-thread signal masks, QoS
//! and so on all behave as they would natively, and one guest thread blocking in a syscall only
//! blocks its proxy.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::applevisor as av;
use crate::signals::{Pending, ThreadSignals};
use crate::threading::ThreadingModel;
use crate::trap::forward_syscall;
use crate::workq::EventSource;

/// appbox's own guest thread identifier: 0 is the main thread, and later threads are numbered in
/// creation order, so they're the same in every run of the same guest.
pub type ThreadId = u32;

pub(crate) const MAIN_THREAD: ThreadId = 0;

/// A syscall's return registers: x0, x1 and the NZCV flags (carry set on error).
pub(crate) type SyscallReturn = (u64, u64, u64);

pub(crate) const X_REGS: [av::Reg; 31] = {
    use av::Reg::*;
    [
        X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15, X16, X17, X18, X19,
        X20, X21, X22, X23, X24, X25, X26, X27, X28, X29, X30,
    ]
};

const Q_REGS: [av::SimdFpReg; 32] = {
    use av::SimdFpReg::*;
    [
        Q0, Q1, Q2, Q3, Q4, Q5, Q6, Q7, Q8, Q9, Q10, Q11, Q12, Q13, Q14, Q15, Q16, Q17, Q18, Q19,
        Q20, Q21, Q22, Q23, Q24, Q25, Q26, Q27, Q28, Q29, Q30, Q31,
    ]
};

/// The user (EL0) register state of a guest thread that isn't on the vCPU.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Registers {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub cpsr: u64,
    pub q: [u128; 32],
    pub fpcr: u64,
    pub fpsr: u64,
    pub tpidr: u64,
    pub tpidrro: u64,
}

impl Registers {
    /// Saves the state of the thread on `vcpu`, which is stopped at a syscall (i.e. in the EL1
    /// exception handler), as it will be once the syscall returns.
    pub fn save_at_syscall(vcpu: &av::Vcpu) -> Result<Self> {
        let mut regs = Self {
            sp: vcpu.get_sys_reg(av::SysReg::SP_EL0)?,
            pc: vcpu.get_sys_reg(av::SysReg::ELR_EL1)?,
            cpsr: vcpu.get_sys_reg(av::SysReg::SPSR_EL1)?,
            fpcr: vcpu.get_reg(av::Reg::FPCR)?,
            fpsr: vcpu.get_reg(av::Reg::FPSR)?,
            tpidr: vcpu.get_sys_reg(av::SysReg::TPIDR_EL0)?,
            tpidrro: vcpu.get_sys_reg(av::SysReg::TPIDRRO_EL0)?,
            ..Default::default()
        };
        for (value, reg) in regs.x.iter_mut().zip(X_REGS) {
            *value = vcpu.get_reg(reg)?;
        }
        for (value, reg) in regs.q.iter_mut().zip(Q_REGS) {
            *value = vcpu.get_simd_fp_reg(reg)?;
        }
        Ok(regs)
    }

    /// Saves the state of the thread about to run on `vcpu` (e.g. just switched to).
    pub fn save(vcpu: &av::Vcpu) -> Result<Self> {
        let mut regs = Self::save_at_syscall(vcpu)?;
        regs.pc = vcpu.get_reg(av::Reg::PC)?;
        regs.cpsr = vcpu.get_reg(av::Reg::CPSR)?;
        Ok(regs)
    }

    /// Puts this state on `vcpu`, so that running it resumes the thread in EL0.
    pub fn restore(&self, vcpu: &av::Vcpu) -> Result<()> {
        for (value, reg) in self.x.iter().zip(X_REGS) {
            vcpu.set_reg(reg, *value)?;
        }
        for (value, reg) in self.q.iter().zip(Q_REGS) {
            set_simd_fp_reg(vcpu, reg, *value)?;
        }
        vcpu.set_sys_reg(av::SysReg::SP_EL0, self.sp)?;
        vcpu.set_reg(av::Reg::PC, self.pc)?;
        vcpu.set_reg(av::Reg::CPSR, self.cpsr)?;
        vcpu.set_reg(av::Reg::FPCR, self.fpcr)?;
        vcpu.set_reg(av::Reg::FPSR, self.fpsr)?;
        vcpu.set_sys_reg(av::SysReg::TPIDR_EL0, self.tpidr)?;
        vcpu.set_sys_reg(av::SysReg::TPIDRRO_EL0, self.tpidrro)?;
        Ok(())
    }
}

unsafe extern "C" {
    fn hv_vcpu_set_simd_fp_reg(
        vcpu: applevisor_sys::hv_vcpu_t,
        reg: applevisor_sys::hv_simd_fp_reg_t,
        value: std::arch::aarch64::uint8x16_t,
    ) -> applevisor_sys::hv_return_t;
}

// applevisor's Vcpu::set_simd_fp_reg passes the value as a u128, but Hypervisor.framework takes
// a SIMD vector, which the arm64 calling convention passes in a vector register: it silently
// stores whatever happens to be in q0 instead. (applevisor's simd_nightly feature, which would
// fix this, no longer builds.)
fn set_simd_fp_reg(vcpu: &av::Vcpu, reg: av::SimdFpReg, value: u128) -> Result<()> {
    const _: () = assert!(
        std::mem::size_of::<av::VcpuInstance>() == std::mem::size_of::<applevisor_sys::hv_vcpu_t>()
    );
    // VcpuInstance only wraps the hv_vcpu_t, which it doesn't expose.
    let handle: applevisor_sys::hv_vcpu_t = unsafe { std::mem::transmute(vcpu.get_instance()) };
    let ret = unsafe {
        hv_vcpu_set_simd_fp_reg(handle, reg.into(), std::mem::transmute::<u128, _>(value))
    };
    if ret != applevisor_sys::hv_error_t::HV_SUCCESS as i32 {
        return Err(av::HypervisorError::from(ret).into());
    }
    Ok(())
}

struct Job {
    num: u64,
    args: [u64; 16],
    /// Where to send its [`Message::Completed`].
    reply: Sender<Message>,
}

/// Something the scheduler (or, in parallel, a thread's host thread) waits for.
pub(crate) enum Message {
    /// A proxy finished a syscall.
    Completed(ThreadId, SyscallReturn),
    /// A kqueue backing the guest's workqueue or one of its workloops has events to deliver.
    KeventsPending(EventSource),
    /// In parallel: the thread has been made runnable.
    Runnable,
    /// In parallel: the process is ending, so the thread's host thread should stop.
    Stop,
}

/// A host thread that runs one guest thread's forwarded syscalls.
struct Proxy {
    jobs: Sender<Job>,
    /// The proxy's thread port name, i.e. the guest thread's.
    port: u32,
    id: ThreadId,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        crate::signals::unregister(self.id);
    }
}

impl Proxy {
    /// Starts guest thread `id`'s proxy, with its signal mask `mask`, catching its signals in
    /// `signals` (see crate::signals).
    fn spawn(id: ThreadId, mask: u32, signals: Arc<Pending>) -> Result<Self> {
        let (jobs, pending) = channel::<Job>();
        let (port_tx, port_rx) = channel();
        std::thread::Builder::new()
            .name(format!("appbox-guest-{id}"))
            .spawn(move || {
                crate::signals::set_host_mask(nix::libc::SIG_SETMASK, mask);
                crate::signals::catch_for(&signals);
                crate::signals::register(id, unsafe { nix::libc::pthread_self() }, signals.clone());
                let _ = port_tx.send(unsafe { nix::libc::mach_thread_self() });
                for job in pending {
                    let ret = forward_syscall(job.num, &job.args);
                    let _ = job.reply.send(Message::Completed(id, ret));
                }
            })
            .context("spawning syscall proxy thread")?;
        let port = port_rx.recv().context("syscall proxy thread exited")?;
        Ok(Self { jobs, port, id })
    }
}

enum State {
    /// On the vCPU.
    Running,
    Runnable(Registers),
    /// Waiting for a syscall on its proxy, or one appbox emulates; the registers are as they'll
    /// be once it returns, apart from the return value.
    Blocked(Registers),
    /// An idle workqueue thread, waiting to be given work.
    Parked,
}

struct Thread {
    proxy: Proxy,
    tsd: u64,
    state: State,
    /// Its signal state (its mask is its proxy's too, see crate::signals).
    sig: ThreadSignals,
    /// Signals its proxy caught, to deliver to it.
    signals: Arc<Pending>,
    /// In parallel: where the thread's host thread waits.
    mailbox: Option<Sender<Message>>,
}

/// Picks which of the runnable threads (in round-robin order) to switch to, after the one that
/// was on the vCPU (unless it exited).
pub(crate) type PickThread = dyn FnMut(Option<ThreadId>, &[ThreadId]) -> ThreadId + Send;

/// A change of which guest thread is on the vCPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadSwitch {
    /// `None` if the previous thread exited.
    pub from: Option<ThreadId>,
    pub to: ThreadId,
}

/// The result of forwarding a syscall for the current thread.
pub(crate) enum Forwarded {
    Returned(SyscallReturn),
    /// It's still running, so the thread is now blocked and another must be scheduled.
    Blocked,
}

// How long a syscall can take before its thread is treated as blocked and another thread (if
// any) is run instead (but see `waits_on_others`).
const BLOCKING_THRESHOLD: Duration = Duration::from_millis(1);

/// `mach_absolute_time` and `mach_continuous_time`'s traps, which libsystem makes as the guest's
/// commpage says there's no user timebase.
const MACH_ARM_TRAP_ABSTIME: u64 = -3i64 as u64;
const MACH_ARM_TRAP_CONTTIME: u64 = -4i64 as u64;

/// Syscalls that run on the vCPU's host thread rather than going to the guest thread's proxy and
/// back, which costs two thread wakeups (~4–5 µs), several times what these take: ones that never
/// wait on another thread or an event, and whose effects don't depend on which host thread makes
/// them (as ulock and psynch ownership, thread ports or signal masks do). So task-wide state
/// (ports, timers, identity, time), and quick metadata lookups.
fn runs_inline(num: u64) -> bool {
    use crate::syscalls::*;
    matches!(
        num,
        SYS_getpid
            | SYS_getppid
            | SYS_getuid
            | SYS_geteuid
            | SYS_getgid
            | SYS_getegid
            | SYS_issetugid
            | SYS_getrlimit
            | SYS_gettimeofday
            | SYS_getentropy
            | SYS_csops
            | SYS_csops_audittoken
            | SYS_sysctl
            | SYS_sysctlbyname
            | SYS_stat64
            | SYS_lstat64
            | SYS_fstat64
            | SYS_fstatat64
            | SYS_statfs64
            | SYS_fstatfs64
            | SYS_access
            | SYS_faccessat
            | SYS_readlink
            | SYS_readlinkat
            | SYS_lseek
            | SYS_getattrlist
            | SYS_fgetattrlist
            | SYS_getattrlistat
            | TRAP_task_self
            | TRAP_mach_reply_port
            | TRAP_mach_vm_protect
            | TRAP_mach_port_allocate
            | TRAP_mach_port_deallocate
            | TRAP_mach_port_mod_refs
            | TRAP_mach_port_move_member
            | TRAP_mach_port_insert_right
            | TRAP_mach_port_insert_member
            | TRAP_mach_port_extract_member
            | TRAP_mach_port_construct
            | TRAP_mach_port_destruct
            | TRAP_mach_port_type
            | TRAP_mach_port_get_attributes
            | TRAP_mach_port_guard
            | TRAP_mach_port_unguard
            | TRAP_mach_port_request_notification
            | TRAP_mk_timer_create
            | TRAP_mk_timer_destroy
            | TRAP_mk_timer_arm
            | TRAP_mk_timer_arm_leeway
            | TRAP_mk_timer_cancel
            | TRAP_semaphore_signal
            | TRAP_semaphore_signal_all
            | MACH_ARM_TRAP_ABSTIME
            | MACH_ARM_TRAP_CONTTIME
    )
}

/// Syscalls that usually wait on another thread (or an event): locks, condition variables,
/// semaphores, child processes, kevents, and Mach messages received without one sent first. A
/// time-shared thread making one gives the vCPU up as soon as it's handed to its proxy.
fn waits_on_others(num: u64, args: &[u64; 16]) -> bool {
    use crate::syscalls::*;
    const MACH64_SEND_MSG: u64 = 0x1;
    const MACH64_RCV_MSG: u64 = 0x2;
    match num {
        SYS_ulock_wait
        | SYS_ulock_wait2
        | SYS_psynch_mutexwait
        | SYS_psynch_cvwait
        | SYS_psynch_rw_rdlock
        | SYS_psynch_rw_wrlock
        | SYS___semwait_signal
        | SYS___semwait_signal_nocancel
        | SYS_wait4
        | SYS_wait4_nocancel
        | SYS_select
        | SYS_select_nocancel
        | SYS_pselect
        | SYS_pselect_nocancel
        | SYS_poll
        | SYS_poll_nocancel
        | SYS_kevent
        | SYS_kevent64
        | SYS_kevent_qos
        | SYS_kevent_id
        | TRAP_semaphore_wait
        | TRAP_semaphore_wait_signal
        | TRAP_semaphore_timedwait
        | TRAP_semaphore_timedwait_signal => true,
        // Waiting for a message, rather than a reply to one it sends (which is usually quick).
        TRAP_mach_msg2 => args[1] & (MACH64_SEND_MSG | MACH64_RCV_MSG) == MACH64_RCV_MSG,
        _ => false,
    }
}

pub(crate) struct Threads {
    model: ThreadingModel,
    threads: BTreeMap<ThreadId, Thread>,
    /// `None` between taking the current thread off the vCPU and scheduling another. In
    /// parallel, the thread whose syscall is being handled.
    current: Option<ThreadId>,
    next_id: ThreadId,
    /// `None` once taken by [`Self::take_messages`].
    messages: Option<Receiver<Message>>,
    messages_tx: Sender<Message>,
    kevents_pending: BTreeSet<EventSource>,
    /// In parallel: threads' mailboxes that no host thread has taken yet.
    unclaimed_mailboxes: BTreeMap<ThreadId, Receiver<Message>>,
    /// The signals the guest asked to restart syscalls after (`SA_RESTART`).
    restarting_signals: u32,
}

fn apply_return(regs: &mut Registers, (ret0, ret1, flags): SyscallReturn) {
    regs.x[0] = ret0;
    regs.x[1] = ret1;
    regs.cpsr = (regs.cpsr & !(0b1111 << 28)) | flags;
}

/// Finishes the syscall a thread blocked in (`regs` as it'll be once that returns, see
/// [`State::Blocked`]): it returns `ret`, unless a signal caught for it (in `signals`) interrupted
/// it and the guest asked for such syscalls to be made again (`restarting`, see
/// [`crate::signals::restarts`]), in which case it's back at its `svc` to make it again once the
/// handler returns.
fn finish_syscall(regs: &mut Registers, ret: SyscallReturn, signals: &Pending, restarting: u32) {
    // x16 is still the syscall's number.
    let num = regs.x[16];
    if crate::signals::interrupted(ret)
        && crate::signals::restarts(num)
        && signals.bits() & restarting != 0
    {
        regs.pc -= 4;
        return;
    }
    apply_return(regs, ret);
}

impl Threads {
    /// Starts with the calling thread's signal mask as the guest's (which then blocks every
    /// signal the guest catches, as appbox's threads must, see crate::signals).
    pub(crate) fn new(model: ThreadingModel) -> Result<Self> {
        let mask = crate::signals::block_for_appbox();
        let (messages_tx, messages) = channel();
        let mut threads = Self {
            model,
            threads: BTreeMap::new(),
            current: Some(MAIN_THREAD),
            next_id: MAIN_THREAD + 1,
            messages: Some(messages),
            messages_tx,
            kevents_pending: BTreeSet::new(),
            unclaimed_mailboxes: BTreeMap::new(),
            restarting_signals: 0,
        };
        threads.add(MAIN_THREAD, 0, State::Running, mask)?;
        Ok(threads)
    }

    fn add(&mut self, id: ThreadId, tsd: u64, state: State, sigmask: u32) -> Result<()> {
        let mailbox = self.new_mailbox(id);
        let signals = Arc::new(Pending::new());
        let proxy = Proxy::spawn(id, sigmask, signals.clone())?;
        self.threads.insert(
            id,
            Thread {
                proxy,
                tsd,
                state,
                sig: ThreadSignals::new(sigmask),
                signals,
                mailbox,
            },
        );
        Ok(())
    }

    /// In parallel, gives thread `id` a new mailbox, to be claimed with
    /// [`Self::claim_mailbox`].
    fn new_mailbox(&mut self, id: ThreadId) -> Option<Sender<Message>> {
        if self.model != ThreadingModel::Parallel {
            return None;
        }
        let (sender, receiver) = channel();
        self.unclaimed_mailboxes.insert(id, receiver);
        Some(sender)
    }

    pub(crate) fn model(&self) -> ThreadingModel {
        self.model
    }

    /// In parallel: the mailbox thread `id`'s host thread waits on. One given back (see
    /// [`Self::return_mailbox`]) may hold what was sent as the last host thread stopped (a stop
    /// or a syscall completing), which is dealt with now.
    pub(crate) fn claim_mailbox(&mut self, id: ThreadId) -> Option<Receiver<Message>> {
        let mailbox = self.unclaimed_mailboxes.remove(&id)?;
        while let Ok(message) = mailbox.try_recv() {
            if let Message::Completed(_, ret) = message {
                self.completed(id, ret);
            }
        }
        Some(mailbox)
    }

    /// In parallel: gives the current thread a new mailbox (e.g. to run on another host thread
    /// after an exec), returning it.
    pub(crate) fn rebind_current_mailbox(&mut self) -> Option<Receiver<Message>> {
        let id = self.current();
        let mailbox = self.new_mailbox(id);
        self.current_thread().mailbox = mailbox;
        self.claim_mailbox(id)
    }

    /// In parallel: makes `id` the thread whose syscall is being handled.
    pub(crate) fn set_current(&mut self, id: ThreadId) {
        self.current = Some(id);
    }

    /// Takes the channel kevents (and, time-shared, threads' syscalls) are reported on, for
    /// someone else to wait on (in parallel, where no scheduler does), until they give it back
    /// with [`Self::return_messages`].
    pub(crate) fn take_messages(&mut self) -> Receiver<Message> {
        if let Some(messages) = self.messages.take() {
            return messages;
        }
        // Whoever took it last is gone without giving it back.
        let (messages_tx, messages) = channel();
        self.messages_tx = messages_tx;
        messages
    }

    /// Gives back what [`Self::take_messages`] took, e.g. once the process stopped for a fork:
    /// kevent sources still report on it.
    pub(crate) fn return_messages(&mut self, messages: Receiver<Message>) {
        self.messages = Some(messages);
    }

    /// In parallel: gives back thread `id`'s mailbox, which its host thread waited on until it
    /// stopped, for the next host thread to run it (see [`Self::unclaimed`]): a syscall it's
    /// blocked in still reports there.
    pub(crate) fn return_mailbox(&mut self, id: ThreadId, mailbox: Receiver<Message>) {
        if self.threads.contains_key(&id) {
            self.unclaimed_mailboxes.insert(id, mailbox);
        }
    }

    /// In parallel: the threads (but the current one) with no host thread running them, e.g.
    /// because the process stopped for a fork.
    pub(crate) fn unclaimed(&self) -> Vec<ThreadId> {
        self.unclaimed_mailboxes
            .keys()
            .copied()
            .filter(|&id| Some(id) != self.current)
            .collect()
    }

    /// In parallel: tells every thread's host thread to stop, and whoever took the messages.
    pub(crate) fn stop_all(&self) {
        for mailbox in self.threads.values().filter_map(|thread| thread.mailbox.as_ref()) {
            let _ = mailbox.send(Message::Stop);
        }
        let _ = self.messages_tx.send(Message::Stop);
    }

    /// Thread `id` becomes runnable with `regs`. In parallel, its host thread is told.
    fn make_runnable(&mut self, id: ThreadId, regs: Registers) {
        let thread = self.threads.get_mut(&id).expect("thread exists");
        thread.state = State::Runnable(regs);
        if let Some(mailbox) = &thread.mailbox {
            let _ = mailbox.send(Message::Runnable);
        }
    }

    /// In parallel: puts thread `id` (the caller's) on its vCPU, if it's runnable, returning the
    /// registers it resumes with.
    pub(crate) fn take_runnable(&mut self, id: ThreadId) -> Option<Registers> {
        let thread = self.threads.get_mut(&id)?;
        if !matches!(thread.state, State::Runnable(_)) {
            return None;
        }
        let State::Runnable(regs) = std::mem::replace(&mut thread.state, State::Running) else {
            unreachable!();
        };
        self.current = Some(id);
        Some(regs)
    }

    /// In parallel: thread `id`'s forwarded syscall returned `ret`.
    pub(crate) fn completed(&mut self, id: ThreadId, ret: SyscallReturn) {
        let restarting = self.restarting_signals;
        let Some(thread) = self.threads.get_mut(&id) else {
            return;
        };
        if let State::Blocked(regs) = &mut thread.state {
            let mut regs = std::mem::take(regs);
            finish_syscall(&mut regs, ret, &thread.signals, restarting);
            thread.state = State::Runnable(regs);
        }
    }

    /// Thread `id`'s signal mask.
    pub(crate) fn sigmask(&self, id: ThreadId) -> u32 {
        self.threads.get(&id).map_or(0, |thread| thread.sig.mask)
    }

    /// Sets thread `id`'s signal mask, which its proxy's must be set to as well.
    pub(crate) fn set_sigmask(&mut self, id: ThreadId, mask: u32) {
        if let Some(thread) = self.threads.get_mut(&id) {
            thread.sig.mask = mask & !crate::signals::CANT_MASK;
        }
    }

    /// Thread `id`'s signal state.
    pub(crate) fn thread_signals(&self, id: ThreadId) -> Option<&ThreadSignals> {
        self.threads.get(&id).map(|thread| &thread.sig)
    }

    pub(crate) fn thread_signals_mut(&mut self, id: ThreadId) -> Option<&mut ThreadSignals> {
        self.threads.get_mut(&id).map(|thread| &mut thread.sig)
    }

    /// Every thread's id.
    pub(crate) fn ids(&self) -> Vec<ThreadId> {
        self.threads.keys().copied().collect()
    }

    /// The signals caught for thread `id`.
    pub(crate) fn signals(&self, id: ThreadId) -> Option<Arc<Pending>> {
        self.threads.get(&id).map(|thread| thread.signals.clone())
    }

    /// The signals the guest wants syscalls restarted after (see [`finish_syscall`]).
    pub(crate) fn set_restarting_signals(&mut self, signals: u32) {
        self.restarting_signals = signals;
    }

    /// Whether, having returned `ret` with signals caught for thread `id`, syscall `num` is to be
    /// made again (see [`finish_syscall`]).
    pub(crate) fn restarts(&self, id: ThreadId, num: u64, ret: SyscallReturn) -> bool {
        crate::signals::interrupted(ret)
            && crate::signals::restarts(num)
            && self.threads.get(&id).is_some_and(|thread| {
                thread.signals.bits() & self.restarting_signals != 0
            })
    }

    /// Runs syscall `num` on thread `id`'s proxy (e.g. to set its signal mask), waiting for it,
    /// which must not block. The proxy must be idle, i.e. the thread isn't blocked in a syscall.
    pub(crate) fn run_on_proxy(&self, id: ThreadId, num: u64, args: &[u64; 16]) -> Result<SyscallReturn> {
        let thread = self.threads.get(&id).context("no such thread")?;
        let (reply, replies) = channel();
        thread
            .proxy
            .jobs
            .send(Job { num, args: *args, reply })
            .context("syscall proxy thread exited")?;
        loop {
            match replies.recv().context("syscall proxy thread exited")? {
                Message::Completed(_, ret) => return Ok(ret),
                _ => continue,
            }
        }
    }

    /// The thread on the vCPU.
    pub(crate) fn current(&self) -> ThreadId {
        self.current.expect("a thread is scheduled")
    }

    fn current_thread(&mut self) -> &mut Thread {
        let id = self.current();
        self.threads.get_mut(&id).expect("current thread exists")
    }

    pub(crate) fn tsd(&self) -> u64 {
        self.threads[&self.current()].tsd
    }

    pub(crate) fn set_tsd(&mut self, tsd: u64) {
        self.current_thread().tsd = tsd;
    }

    /// For telling the scheduler about kevents.
    pub(crate) fn message_sender(&self) -> Sender<Message> {
        self.messages_tx.clone()
    }

    /// The kqueues that have had events since last asked.
    pub(crate) fn take_kevents_pending(&mut self) -> BTreeSet<EventSource> {
        std::mem::take(&mut self.kevents_pending)
    }

    /// Adds a thread, runnable with the registers `regs` gets from its thread port.
    /// In parallel, its host thread is to be started with [`Self::claim_mailbox`].
    pub(crate) fn spawn(
        &mut self,
        sigmask: u32,
        regs: impl FnOnce(u32) -> Registers,
    ) -> Result<ThreadId> {
        let id = self.next_id;
        self.add(id, 0, State::Parked, sigmask)?;
        let regs = regs(self.threads[&id].proxy.port);
        self.threads.get_mut(&id).unwrap().tsd = regs.tpidrro;
        self.threads.get_mut(&id).unwrap().state = State::Runnable(regs);
        self.next_id += 1;
        Ok(id)
    }

    /// Makes a parked thread runnable with `regs`.
    pub(crate) fn unpark(&mut self, id: ThreadId, regs: Registers) {
        let thread = self.threads.get_mut(&id).expect("parked thread exists");
        debug_assert!(matches!(thread.state, State::Parked));
        thread.tsd = regs.tpidrro;
        self.make_runnable(id, regs);
    }

    /// A thread's port name.
    pub(crate) fn port(&self, id: ThreadId) -> u32 {
        self.threads[&id].proxy.port
    }

    /// Drops every thread but the current one, as exec does.
    pub(crate) fn retain_only_current(&mut self) {
        let current = self.current;
        // A proxy stuck in a syscall stays so; its completion is ignored once it arrives.
        self.threads.retain(|&id, _| Some(id) == current);
        self.unclaimed_mailboxes.retain(|&id, _| Some(id) == current);
    }

    /// The current thread's state as it calls `fork()` on `vcpu`: blocked in it until the fork is
    /// done (see [`crate::fork`]), and still current.
    pub(crate) fn forking(&mut self, vcpu: &av::Vcpu) -> Result<()> {
        let regs = Registers::save_at_syscall(vcpu)?;
        self.current_thread().state = State::Blocked(regs);
        Ok(())
    }

    /// Has thread `id`, blocked in a syscall that never ran (e.g. a fork while the process was
    /// already ending), make it again once it runs.
    pub(crate) fn restart_syscall(&mut self, id: ThreadId) {
        let Some(thread) = self.threads.get_mut(&id) else {
            return;
        };
        if let State::Blocked(regs) = &mut thread.state {
            let mut regs = std::mem::take(regs);
            // Back to the `svc`.
            regs.pc -= 4;
            self.make_runnable(id, regs);
        }
    }

    /// Takes thread `id`, which was running on `vcpu` until it stopped (see
    /// [`crate::vm::SharedVm::stop`]), off it as runnable, to carry on later.
    pub(crate) fn stopped(&mut self, id: ThreadId, vcpu: &av::Vcpu) -> Result<()> {
        if let Some(thread) = self.threads.get_mut(&id) {
            if matches!(thread.state, State::Running) {
                thread.state = State::Runnable(Registers::save(vcpu)?);
            }
        }
        Ok(())
    }

    /// In the child of a fork: only the current thread is left. It needs a new proxy and (in
    /// parallel) mailbox, since the host threads that served it are the parent's.
    pub(crate) fn fork_child(&mut self) -> Result<()> {
        let id = self.current();
        // What the parent's host threads used is left alone rather than dropped, in case one of
        // them was using it as the process forked (e.g. holding a lock in a channel).
        let mut threads = std::mem::take(&mut self.threads);
        let mut thread = threads.remove(&id).expect("the current thread exists");
        std::mem::forget(threads);
        std::mem::forget(std::mem::take(&mut self.unclaimed_mailboxes));
        let (messages_tx, messages) = channel();
        std::mem::forget(std::mem::replace(&mut self.messages_tx, messages_tx));
        std::mem::forget(self.messages.replace(messages));
        self.kevents_pending.clear();
        // A new process has nothing pending, and the parent's proxy may be catching for it still.
        let signals = Arc::new(Pending::new());
        let proxy = Proxy::spawn(id, thread.sig.mask, signals.clone())?;
        std::mem::forget(std::mem::replace(&mut thread.signals, signals));
        std::mem::forget(std::mem::replace(&mut thread.proxy, proxy));
        let mailbox = self.new_mailbox(id);
        std::mem::forget(std::mem::replace(&mut thread.mailbox, mailbox));
        self.threads.insert(id, thread);
        Ok(())
    }

    /// Runs a syscall on the current thread's proxy. If `may_block` and it doesn't return
    /// promptly while another thread can run (or kevents need delivering), the current thread is
    /// taken off the vCPU as blocked, and its result is delivered into its saved registers once
    /// it returns.
    pub(crate) fn forward(
        &mut self,
        vcpu: &av::Vcpu,
        num: u64,
        args: &[u64; 16],
        may_block: bool,
    ) -> Result<Forwarded> {
        let id = self.current();
        // A syscall that can't block runs on the caller, in either model: the hand-off to the
        // proxy and back costs more than most syscalls themselves.
        if !may_block || runs_inline(num) {
            return Ok(Forwarded::Returned(forward_syscall(num, args)));
        }
        if self.model == ThreadingModel::Parallel {
            // Nothing waits on another thread here: a syscall that can block runs on the thread's
            // proxy, which tells the thread's host thread once it's done.
            let thread = self.current_thread();
            let reply = thread.mailbox.clone().expect("parallel threads have mailboxes");
            thread
                .proxy
                .jobs
                .send(Job { num, args: *args, reply })
                .context("syscall proxy thread exited")?;
            thread.state = State::Blocked(Registers::save_at_syscall(vcpu)?);
            self.current = None;
            return Ok(Forwarded::Blocked);
        }
        let reply = self.messages_tx.clone();
        self.current_thread()
            .proxy
            .jobs
            .send(Job { num, args: *args, reply })
            .context("syscall proxy thread exited")?;

        // One that waits on another thread (or an event) gives the vCPU up right away, rather
        // than after BLOCKING_THRESHOLD: what it waits for is likely another guest thread's doing.
        let threshold = if waits_on_others(num, args) {
            Duration::ZERO
        } else {
            BLOCKING_THRESHOLD
        };
        let mut waited_long = false;
        loop {
            let messages = self.messages.as_ref().expect("time-shared threads keep messages");
            let message = if waited_long {
                Some(messages.recv().context("syscall proxies exited")?)
            } else {
                match messages.recv_timeout(threshold) {
                    Ok(message) => Some(message),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => anyhow::bail!("syscall proxies exited"),
                }
            };
            match message {
                Some(Message::Completed(completed, ret)) if completed == id => {
                    return Ok(Forwarded::Returned(ret))
                }
                Some(message) => self.handle(message),
                None => waited_long = true,
            }
            let others_ready = self.next_runnable().is_some() || !self.kevents_pending.is_empty();
            if waited_long && others_ready {
                let regs = Registers::save_at_syscall(vcpu)?;
                self.current_thread().state = State::Blocked(regs);
                self.current = None;
                return Ok(Forwarded::Blocked);
            }
        }
    }

    fn handle(&mut self, message: Message) {
        match message {
            Message::Completed(id, ret) => {
                let Some(thread) = self.threads.get_mut(&id) else {
                    return;
                };
                if let State::Blocked(regs) = &mut thread.state {
                    let mut regs = std::mem::take(regs);
                    finish_syscall(&mut regs, ret, &thread.signals, self.restarting_signals);
                    self.make_runnable(id, regs);
                }
            }
            Message::KeventsPending(source) => {
                self.kevents_pending.insert(source);
            }
            Message::Runnable | Message::Stop => {}
        }
    }

    /// Takes the current thread off the vCPU as blocked in a syscall appbox emulates, until
    /// [`Self::wake`].
    pub(crate) fn block_current(&mut self, vcpu: &av::Vcpu) -> Result<()> {
        let regs = Registers::save_at_syscall(vcpu)?;
        self.current_thread().state = State::Blocked(regs);
        self.current = None;
        Ok(())
    }

    /// Returns `ret` from the emulated syscall thread `id` is blocked in.
    pub(crate) fn wake(&mut self, id: ThreadId, ret: SyscallReturn) {
        self.handle(Message::Completed(id, ret));
    }

    /// Handles whatever has happened meanwhile (syscalls finishing, kevents arriving), without
    /// waiting.
    pub(crate) fn poll(&mut self) {
        while let Some(Ok(message)) = self.messages.as_ref().map(Receiver::try_recv) {
            self.handle(message);
        }
    }

    /// Waits for a syscall to finish or kevents to arrive.
    pub(crate) fn wait(&mut self) -> Result<()> {
        let messages = self.messages.as_ref().context("messages taken")?;
        let message = messages.recv().context("syscall proxies exited")?;
        self.handle(message);
        Ok(())
    }

    /// The next runnable thread after the last one scheduled, in id order (wrapping around).
    fn next_runnable(&self) -> Option<ThreadId> {
        let after = self.current.unwrap_or(0);
        let runnable = |(&id, thread): (&ThreadId, &Thread)| {
            matches!(thread.state, State::Runnable(_)).then_some(id)
        };
        self.threads
            .range(after + 1..)
            .find_map(runnable)
            .or_else(|| self.threads.range(..=after).find_map(runnable))
    }

    /// Whether any thread but the current one could run: runnable, or blocked in a syscall.
    pub(crate) fn others_alive(&self) -> bool {
        self.threads.iter().any(|(&id, thread)| {
            Some(id) != self.current && !matches!(thread.state, State::Parked)
        })
    }

    /// Whether any thread could still run: runnable, running or blocked in a syscall.
    pub(crate) fn any_alive(&self) -> bool {
        self.threads
            .values()
            .any(|thread| !matches!(thread.state, State::Parked))
    }

    /// The runnable threads, in turn after the last one scheduled (by id, wrapping around).
    fn runnable_in_turn(&self) -> Vec<ThreadId> {
        let after = self.current.unwrap_or(0);
        let runnable = |(&id, thread): (&ThreadId, &Thread)| {
            matches!(thread.state, State::Runnable(_)).then_some(id)
        };
        self.threads
            .range(after + 1..)
            .filter_map(runnable)
            .chain(self.threads.range(..=after).filter_map(runnable))
            .collect()
    }

    /// Puts a runnable thread (the one `pick` picks) on the vCPU, if there is one. No thread may
    /// be on it.
    pub(crate) fn switch_to_next(
        &mut self,
        vcpu: &av::Vcpu,
        from: Option<ThreadId>,
        pick: &mut PickThread,
    ) -> Result<Option<ThreadSwitch>> {
        debug_assert!(self.current.is_none());
        self.current = from;
        let runnable = self.runnable_in_turn();
        if runnable.is_empty() {
            self.current = None;
            return Ok(None);
        }
        let to = pick(from, &runnable);
        let thread = self.threads.get_mut(&to).expect("picked a thread that exists");
        let State::Runnable(regs) = std::mem::replace(&mut thread.state, State::Running) else {
            anyhow::bail!("picked thread {to}, which isn't runnable");
        };
        regs.restore(vcpu)?;
        vcpu.set_sys_reg(av::SysReg::TPIDRRO_EL0, thread.tsd)?;
        self.current = Some(to);
        Ok(Some(ThreadSwitch { from, to }))
    }

    /// Takes the current thread (at a syscall that has returned `ret`) off the vCPU as runnable,
    /// if another thread could run instead (or might, once kevents are delivered). Returns
    /// whether it did.
    pub(crate) fn yield_current(&mut self, vcpu: &av::Vcpu, ret: SyscallReturn) -> Result<bool> {
        // In parallel, everything that could run already is.
        if self.model == ThreadingModel::Parallel
            || (self.next_runnable().is_none() && self.kevents_pending.is_empty())
        {
            return Ok(false);
        }
        let mut regs = Registers::save_at_syscall(vcpu)?;
        apply_return(&mut regs, ret);
        self.current_thread().state = State::Runnable(regs);
        self.current = None;
        Ok(true)
    }

    /// Takes the current thread (at any instruction, not a syscall) off the vCPU as runnable, if
    /// another thread could run instead (or might, once kevents are delivered). Returns whether
    /// it did.
    pub(crate) fn preempt_current(&mut self, vcpu: &av::Vcpu) -> Result<bool> {
        if self.next_runnable().is_none() && self.kevents_pending.is_empty() {
            return Ok(false);
        }
        let regs = Registers::save(vcpu)?;
        self.current_thread().state = State::Runnable(regs);
        self.current = None;
        Ok(true)
    }

    /// Takes the current thread off the vCPU as parked.
    pub(crate) fn park_current(&mut self) {
        self.current_thread().state = State::Parked;
        self.current = None;
    }

    /// Removes the current thread.
    pub(crate) fn exit_current(&mut self) {
        let id = self.current();
        self.threads.remove(&id);
        self.current = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::VM_TEST_LOCK;
    use crate::vm::VmManager;

    #[test]
    fn registers_roundtrip_through_the_vcpu() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let vm = VmManager::new()?;
        let vcpu = &vm.vcpu;

        let mut regs = Registers {
            sp: 0x1000,
            pc: 0x2000,
            cpsr: 0x2000_0000,
            fpcr: 0x0300_0000,
            fpsr: 0x8,
            tpidr: 0x3000,
            tpidrro: 0x4000,
            ..Default::default()
        };
        for (i, x) in regs.x.iter_mut().enumerate() {
            *x = 0x1111 * (i as u64 + 1);
        }
        for (i, q) in regs.q.iter_mut().enumerate() {
            *q = ((i as u128 + 1) << 64) | (0xabcd_0000 + i as u128);
        }
        regs.restore(vcpu)?;
        assert_eq!(Registers::save(vcpu)?, regs);

        // What save_at_syscall reads for the resume point, as it'd be after an svc.
        vcpu.set_sys_reg(av::SysReg::ELR_EL1, regs.pc)?;
        vcpu.set_sys_reg(av::SysReg::SPSR_EL1, regs.cpsr)?;
        assert_eq!(Registers::save_at_syscall(vcpu)?, regs);
        Ok(())
    }

    #[test]
    fn forwards_syscalls_on_a_proxy_thread() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let vm = VmManager::new()?;
        let mut threads = Threads::new(ThreadingModel::TimeShared)?;
        let args = [0u64; 16];
        let mut forward = |num| match threads.forward(&vm.vcpu, num, &args, true)? {
            Forwarded::Returned(ret) => Ok::<_, anyhow::Error>(ret),
            Forwarded::Blocked => panic!("blocked with no other threads"),
        };

        let (pid, _, flags) = forward(crate::syscalls::SYS_getpid)?;
        assert_eq!(flags & (1 << 29), 0);
        assert_eq!(pid, std::process::id() as u64);

        // thread_selfid identifies the calling kernel thread, which must be the proxy.
        let (proxy_tid, _, _) = forward(crate::syscalls::SYS_thread_selfid)?;
        let (again, _, _) = forward(crate::syscalls::SYS_thread_selfid)?;
        let mut own_tid = 0u64;
        unsafe { nix::libc::pthread_threadid_np(0, &mut own_tid) };
        assert_eq!(proxy_tid, again);
        assert_ne!(proxy_tid, own_tid);
        Ok(())
    }
}
