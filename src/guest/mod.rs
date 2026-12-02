//! Running a guest program, with callbacks for what an embedder wants to observe or change.
//!
//! [`Guest`] does everything a guest needs: the VM and its memory, loading the program and the
//! shared cache, handling its syscalls, running its threads (time-shared or in parallel), exec,
//! fork, and the processes it spawns. An embedder observes and steers it through [`Hooks`] (syscalls,
//! stops, faults and so on) and, when threads are time-shared, a [`Scheduler`] (which thread runs,
//! and for how long, down to exact instructions).
//!
//! ```ignore
//! // First thing in main: this may re-run the program, or run a guest the parent spawned.
//! let program = appbox::guest::prepare()?.unwrap_or(Program::new(path, argv, envp));
//! let end = Guest::builder(program).hooks(MyHooks::default()).run()?;
//! end.end_process();
//! ```

mod cx;
mod drive;
mod memory;
mod restartable;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use nix::sys::signal::Signal;

pub use crate::checkpoint::Checkpoint;
pub use crate::exec::ExecRequest;
pub use crate::signals::{SignalCause, SignalDelivery, SIGINFO_SIZE};
/// The size of the frame delivering a signal puts at the stack pointer the handler starts with.
pub const SIGNAL_FRAME_SIZE: u64 = crate::signals::FRAME_SIZE;
use crate::hyperpom::crash::ExitKind;
pub use crate::symbols::Symbolication;
pub use crate::threading::ThreadingModel;
pub use crate::threads::{Registers, ThreadId, ThreadSwitch};
pub use crate::layout::LowReservation;
pub use crate::trap::{forward_syscall, GuestMemoryChanges};
use crate::trap::DefaultTrapHandler;
pub use crate::vm::{WatchKind, Watchpoint};
use crate::vm::VmManager;
pub use cx::ThreadCx;
pub use memory::Memory;

/// How long a thread runs before others get a turn, with the default [`RoundRobin`] scheduler.
pub const DEFAULT_QUANTUM: Duration = Duration::from_millis(1);

/// A program to run as a guest.
#[derive(Clone, Debug)]
pub struct Program {
    pub path: PathBuf,
    pub argv: Vec<String>,
    pub envp: Vec<String>,
}

impl Program {
    pub fn new(path: impl Into<PathBuf>, argv: Vec<String>, envp: Vec<String>) -> Self {
        Self {
            path: path.into(),
            argv,
            envp,
        }
    }
}

/// Sets up this (host) process to run a guest, which has to happen before it does anything else
/// of note: it re-runs the program in a child whose memory layout leaves the guest room (only
/// the child returns from this). Returns the program to run instead of the embedder's own, if
/// this process was started for one a guest spawned.
///
/// The binary must be signed with the `com.apple.security.cs.debugger` and
/// `com.apple.security.get-task-allow` entitlements.
pub fn prepare() -> Result<Option<Program>> {
    crate::respawn::respawn()?;
    crate::mach::reserve_kernel_memory_region();
    crate::trap::DefaultTrapHandler::reserve_fixed_map_pool_at_start();
    crate::dyld::hold_cache_address();
    crate::layout::reserve_low_at_start();
    crate::layout::place_guest_malloc_at_start();
    Ok(crate::respawn::spawned_guest()?.map(|request| Program {
        path: request.path,
        argv: request.argv,
        envp: request.envp,
    }))
}

/// How a guest ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuestEnd {
    /// It exited with this status.
    Exited(i32),
    /// It crashed (or was killed), as if by `signal`.
    Crashed { signal: Signal, reason: String },
}

impl GuestEnd {
    /// Ends this (host) process like the guest ended, e.g. so that a guest's parent waiting for
    /// the process sees the guest's status.
    pub fn end_process(self) -> ! {
        match self {
            GuestEnd::Exited(status) => std::process::exit(status),
            GuestEnd::Crashed { signal, .. } => crate::respawn::die_by_signal(signal),
        }
    }
}

/// A syscall (or Mach trap) a guest thread made.
#[derive(Clone, Debug)]
pub struct Syscall {
    /// Negative for Mach traps.
    pub number: u64,
    pub args: [u64; 16],
    /// Where the thread resumes once it returns, just after the `svc`.
    pub return_address: u64,
}

impl Syscall {
    pub fn name(&self) -> Option<&'static str> {
        crate::syscalls::syscall_name(self.number)
    }
}

/// What a syscall returns: `x0`, `x1`, and the condition flags, whose carry is set on error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Returned {
    pub x0: u64,
    pub x1: u64,
    pub flags: u64,
}

const CARRY: u64 = 1 << 29;

impl Returned {
    pub fn ok(x0: u64) -> Self {
        Self { x0, x1: 0, flags: 0 }
    }

    pub fn errno(errno: i32) -> Self {
        Self {
            x0: errno as u64,
            x1: 0,
            flags: CARRY,
        }
    }

    pub fn failed(&self) -> bool {
        self.flags & CARRY != 0
    }
}

/// What to do with a syscall, from [`Hooks::syscall`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Handle it as appbox does.
    Default,
    /// Don't: return this instead.
    Return(Returned),
    /// Don't: the hook has already put the thread's registers how they should be.
    Resumed,
    /// End the guest.
    End(GuestEnd),
}

/// How a syscall turned out, for [`Hooks::syscall_done`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Returned(Returned),
    /// A hook put the thread's registers in place (see [`Decision::Resumed`]).
    Resumed,
    /// The thread blocked, so another one is on the vCPU now (time-shared).
    Switched(ThreadSwitch),
    /// The thread exited.
    ThreadExited,
    Exec(ExecRequest),
    Ended(GuestEnd),
}

/// Why a thread stopped, for [`Hooks::stopped`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// About to execute `addr`, where one of its hardware breakpoints is.
    Breakpoint { addr: u64 },
    /// Just accessed `addr`, which one of its hardware watchpoints covers.
    Watchpoint { addr: u64, kind: WatchKind },
    /// Executed the one instruction [`Resume::Step`] asked for (which may have been a syscall).
    Step,
    /// The scheduler stopped it ([`Slice::Stop`]).
    Scheduled,
}

/// How to carry on after a stop, fault or the like.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resume {
    Continue,
    /// Execute one instruction, then stop ([`Stop::Step`]).
    Step,
    End(GuestEnd),
}

/// What went wrong, for [`GuestFault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultKind {
    /// A `brk` (e.g. `__builtin_trap()`).
    Trap,
    /// A load or store to memory it can't access.
    DataAbort,
    /// Executing memory it can't.
    InstructionAbort,
    Alignment,
    UndefinedInstruction,
    FloatingPoint,
    Other,
}

/// An exception the guest took that appbox doesn't handle, which natively would kill it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestFault {
    pub kind: FaultKind,
    /// The instruction that faulted.
    pub pc: u64,
    /// The address accessed, for aborts.
    pub address: Option<u64>,
    /// `ESR_EL1`, the exception's syndrome.
    pub syndrome: u64,
}

impl GuestFault {
    /// The signal the kernel would kill the process with.
    pub fn signal(&self) -> Signal {
        match self.kind {
            FaultKind::Trap => Signal::SIGTRAP,
            FaultKind::DataAbort | FaultKind::InstructionAbort | FaultKind::Other => {
                Signal::SIGSEGV
            }
            FaultKind::Alignment => Signal::SIGBUS,
            FaultKind::UndefinedInstruction => Signal::SIGILL,
            FaultKind::FloatingPoint => Signal::SIGFPE,
        }
    }

    pub fn crash(&self) -> GuestEnd {
        GuestEnd::Crashed {
            signal: self.signal(),
            reason: format!("{:?} at {:#x}", self.kind, self.pc),
        }
    }
}

/// A thread taken off the vCPU at the end of its slice, for [`Hooks::preempted`].
#[derive(Clone, Debug)]
pub struct Preemption {
    pub switch: ThreadSwitch,
    /// The preempted thread's registers where it was preempted.
    pub registers: Registers,
    /// [`ThreadCx::guest_instructions`] then.
    pub instructions: u64,
}

/// Callbacks for what a guest does. Each is called on the host thread running the guest thread
/// concerned, one at a time (with parallel threads too), and gets that thread's [`ThreadCx`].
/// Every method has a default that leaves the guest to appbox.
///
/// With several hooks, all are called in order, and the first result other than the default
/// wins.
pub trait Hooks: Send {
    /// Before the guest's first instruction.
    fn start(&mut self, _t: &mut ThreadCx) -> Result<Resume> {
        Ok(Resume::Continue)
    }

    /// Before appbox handles a syscall.
    fn syscall(&mut self, _t: &mut ThreadCx, _call: &Syscall) -> Result<Decision> {
        Ok(Decision::Default)
    }

    /// After a syscall. If another thread was switched to, `t` is that thread's.
    fn syscall_done(&mut self, _t: &mut ThreadCx, _call: &Syscall, _outcome: &Outcome) -> Result<()> {
        Ok(())
    }

    /// After a (time-shared) thread was preempted for another; `t` is the new thread's.
    fn preempted(&mut self, _t: &mut ThreadCx, _preemption: &Preemption) -> Result<()> {
        Ok(())
    }

    /// At a hardware breakpoint or watchpoint (see [`ThreadCx`]), or a step.
    fn stopped(&mut self, _t: &mut ThreadCx, _stop: &Stop) -> Result<Resume> {
        Ok(Resume::Continue)
    }

    /// At an exception that natively would raise a signal (see [`GuestFault::signal`]). The
    /// default, [`Resume::End`] with [`GuestFault::crash`], leaves it to appbox, which does what
    /// the kernel would: delivers the signal to the guest's handler for it, if it has one it
    /// doesn't block, and ends the guest otherwise.
    fn fault(&mut self, _t: &mut ThreadCx, fault: &GuestFault) -> Result<Resume> {
        Ok(Resume::End(fault.crash()))
    }

    /// A signal was delivered to the thread (see [`SignalDelivery::cause`]): it's at the start of
    /// libsystem's trampoline, which calls the handler.
    fn signal(&mut self, _t: &mut ThreadCx, _delivery: &SignalDelivery) -> Result<()> {
        Ok(())
    }

    /// Once the guest has exec'd, from the new image's first instruction.
    fn exec(&mut self, _t: &mut ThreadCx, _request: &ExecRequest) -> Result<()> {
        Ok(())
    }

    /// In the child of a guest `fork()` (or `vfork()`), before the forking thread (its only one)
    /// carries on, and before [`Self::syscall_done`] for the fork, there and in the parent.
    ///
    /// The child starts with copies of the parent's hooks, along with the rest of its memory and
    /// its file descriptors, so hooks whose state only makes sense in the process they started in
    /// (e.g. recording it) should [`ForkChild::Drop`] themselves.
    fn fork_child(&mut self, _t: &mut ThreadCx) -> Result<ForkChild> {
        Ok(ForkChild::Keep)
    }

    /// When the guest is about to end, which a hook may prevent by restoring a checkpoint (see
    /// [`ThreadCx::restore`]) and continuing.
    fn ending(&mut self, _t: &mut ThreadCx, end: &GuestEnd) -> Result<Resume> {
        Ok(Resume::End(end.clone()))
    }
}

/// Whether hooks (or a scheduler) carry on in the child of a fork; see [`Hooks::fork_child`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkChild {
    Keep,
    /// Drop them: hooks aren't called again, and a scheduler is replaced with the default
    /// [`RoundRobin`].
    Drop,
}

/// How far the thread on the vCPU may run, from [`Scheduler::slice`].
#[derive(Clone, Debug)]
pub enum Slice {
    /// Until it blocks (or stops or the like).
    Unlimited,
    Until(Instant),
    /// Exactly to `target`: its first instruction there with its registers.
    At(Target),
    /// To somewhere shortly before `target` (within a margin covering how inexact instruction
    /// counts are), e.g. to step the rest of the way.
    Near(Target),
    /// Not at all: it stops where it is ([`Hooks::stopped`] with [`Stop::Scheduled`]).
    Stop,
}

/// A point in a thread's execution, to stop at.
#[derive(Clone, Debug)]
pub struct Target {
    /// [`ThreadCx::guest_instructions`] there, or more (the count only ever overestimates).
    pub instructions: u64,
    /// The thread's registers there. A loop whose registers are the same from one iteration to
    /// the next makes each iteration the same point, unless `stack_digest` tells them apart.
    pub registers: Registers,
    /// The thread's stack's digest there (see [`Memory::stack_digest`]), if known: e.g. a loop
    /// calling a function with the same arguments each time is at its entry with the same
    /// registers every time, but a frame further up the stack has moved on.
    pub stack_digest: Option<u64>,
    /// Find it with breakpoints alone, without timing the guest to get close first: slower, but
    /// it can't overshoot (see [`Scheduler::missed`]).
    pub careful: bool,
    /// How fast the guest is assumed to retire instructions at most, when timing it.
    pub max_instructions_per_ns: f64,
}

/// Faster than any Apple core retires instructions (8 per cycle at ~3.2GHz), so a timed run sized
/// assuming it can't overshoot. Measuring the rate instead isn't safe: a run in which the host
/// descheduled the vCPU's thread measures slow.
pub const MAX_INSTRUCTIONS_PER_NS: f64 = 26.0;

impl Target {
    pub fn new(instructions: u64, registers: Registers) -> Self {
        Self {
            instructions,
            registers,
            stack_digest: None,
            careful: false,
            max_instructions_per_ns: MAX_INSTRUCTIONS_PER_NS,
        }
    }

    /// Whether `registers` are at this point, where the instruction is `instruction`. What it
    /// loads doesn't count if it loads several registers: an interrupt partway through it (e.g.
    /// where a thread was preempted when recording) can leave some of them loaded already, though
    /// running it overwrites them anyway (see `restartable.rs`).
    pub fn is_at(&self, registers: &Registers, instruction: u32) -> bool {
        let (a, b) = (&self.registers, registers);
        if a.pc != b.pc || a.sp != b.sp || a.cpsr >> 28 != b.cpsr >> 28 {
            return false;
        }
        let loaded = restartable::interrupted_loads(instruction);
        let x_same = (0..31).all(|i| loaded.x & (1 << i) != 0 || a.x[i] == b.x[i]);
        let q_same = (0..32).all(|i| loaded.q & (1 << i) != 0 || a.q[i] == b.q[i]);
        x_same && q_same
    }
}

/// What to do at the end of a slice, from [`Scheduler::preempt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preempt {
    /// Switch to another thread (which [`Scheduler::next_thread`] picks), if one can run.
    Switch,
    /// Keep running this one (for another slice).
    Continue,
    /// Execute one instruction, then [`Hooks::stopped`] with [`Stop::Step`].
    Step,
}

/// Decides which (time-shared) thread runs, and for how long. Called on the vCPU's host thread.
pub trait Scheduler: Send {
    /// How far the thread on the vCPU may run before [`Self::preempt`]. Asked again whenever it
    /// resumes after something happened (a syscall, a stop, a switch or a restore).
    fn slice(&mut self, t: &mut ThreadCx) -> Result<Slice>;

    /// The thread reached the end of its slice.
    fn preempt(&mut self, _t: &mut ThreadCx) -> Result<Preempt> {
        Ok(Preempt::Switch)
    }

    /// The thread ran past its [`Slice::At`] or [`Slice::Near`] target without stopping there
    /// (the guest was timed too generously). Going back to an earlier checkpoint
    /// ([`ThreadCx::restore`]) and finding it carefully (see [`Target::careful`]) recovers.
    fn missed(&mut self, _t: &mut ThreadCx, target: &Target) -> Result<()> {
        anyhow::bail!("ran past {target:x?}")
    }

    /// Which of the `runnable` threads (in round-robin order after `from`) to switch to.
    fn next_thread(&mut self, _from: Option<ThreadId>, runnable: &[ThreadId]) -> ThreadId {
        runnable[0]
    }

    /// In the child of a fork, like [`Hooks::fork_child`].
    fn fork_child(&mut self, _t: &mut ThreadCx) -> Result<ForkChild> {
        Ok(ForkChild::Keep)
    }
}

/// The default scheduler: threads take turns, each for a quantum at most, while others could
/// run.
pub struct RoundRobin {
    quantum: Option<Duration>,
    slice: Option<(ThreadId, Instant)>,
}

impl RoundRobin {
    /// `None` only switches threads when one blocks.
    pub fn new(quantum: Option<Duration>) -> Self {
        Self {
            quantum,
            slice: None,
        }
    }
}

impl Scheduler for RoundRobin {
    fn slice(&mut self, t: &mut ThreadCx) -> Result<Slice> {
        let Some(quantum) = self.quantum.filter(|_| t.contended()) else {
            return Ok(Slice::Unlimited);
        };
        let thread = t.thread();
        let now = Instant::now();
        let end = match self.slice {
            Some((current, end)) if current == thread && end > now => end,
            _ => now + quantum,
        };
        self.slice = Some((thread, end));
        Ok(Slice::Until(end))
    }
}

/// Builds a [`Guest`]; see [`Guest::builder`].
pub struct GuestBuilder {
    program: Program,
    threading: ThreadingModel,
    hooks: Vec<Box<dyn Hooks>>,
    scheduler: Option<Box<dyn Scheduler>>,
    count_instructions: bool,
    catch_host_signals: bool,
    signal_seed: Option<u64>,
    malloc_entropy: Option<[u64; 2]>,
    report_host_mappings: bool,
    map_host_memory_on_fault: bool,
}

impl GuestBuilder {
    pub fn threading(mut self, threading: ThreadingModel) -> Self {
        self.threading = threading;
        self
    }

    /// Adds hooks, called after those added before.
    pub fn hooks(mut self, hooks: impl Hooks + 'static) -> Self {
        self.hooks.push(Box::new(hooks));
        self
    }

    /// Replaces the default [`RoundRobin`] scheduler (with [`DEFAULT_QUANTUM`]). Only for
    /// [`ThreadingModel::TimeShared`].
    pub fn scheduler(mut self, scheduler: impl Scheduler + 'static) -> Self {
        self.scheduler = Some(Box::new(scheduler));
        self
    }

    /// Counts the instructions the guest retires (see [`ThreadCx::guest_instructions`]), which
    /// [`Slice::At`] and [`Slice::Near`] need. It costs a calibration at startup (and exec).
    pub fn count_instructions(mut self) -> Self {
        self.count_instructions = true;
        self
    }

    /// Whether signals sent to the guest are caught (by the host, for the guest's handlers) and
    /// delivered, as they are by default. Without, only faults' and the embedder's (see
    /// [`ThreadCx::deliver_signal`]) are, e.g. to replay a recording without new ones.
    pub fn catch_host_signals(mut self, catch: bool) -> Self {
        self.catch_host_signals = catch;
        self
    }

    /// Reports host memory the kernel maps for the guest without it allocating it through appbox
    /// in [`GuestMemoryChanges::host_mappings`] (off by default, as it's only kept until taken),
    /// e.g. to record it.
    pub fn report_host_mappings(mut self, report: bool) -> Self {
        self.report_host_mappings = report;
        self
    }

    /// Whether host memory the guest faults on that appbox didn't map for it (e.g. what the kernel
    /// mapped for it as it handled a message) is mapped into the VM, if the host has it, for the
    /// guest to carry on (on by default). Off, e.g. replaying a recording, where nothing the host
    /// has there is the guest's, the guest takes the fault.
    pub fn map_host_memory_on_fault(mut self, map: bool) -> Self {
        self.map_host_memory_on_fault = map;
        self
    }

    /// Seeds the secrets sigreturn tokens are made with (random by default), which delivering a
    /// signal puts in a register: the same seed and deliveries give the same tokens, e.g. to
    /// replay a recording.
    pub fn signal_seed(mut self, seed: u64) -> Self {
        self.signal_seed = Some(seed);
        self
    }

    /// The `malloc_entropy` the guest's malloc gets (random by default), which places its heap
    /// and seeds its randomization: the same as before (see [`Guest::malloc_entropy`]), e.g. to
    /// replay a recording, its heap is where it was, and it allocates as it did.
    pub fn malloc_entropy(mut self, entropy: [u64; 2]) -> Self {
        self.malloc_entropy = Some(entropy);
        self
    }

    pub fn build(self) -> Result<Guest> {
        if let Some(entropy) = self.malloc_entropy {
            crate::layout::use_guest_malloc_entropy(entropy)?;
        }
        crate::layout::release_low_at_start(self.report_host_mappings);
        let mut handler = DefaultTrapHandler::new(self.threading)?;
        handler.catch_host_signals = self.catch_host_signals;
        crate::vm::report_host_mappings(self.report_host_mappings);
        crate::vm::map_host_memory_on_fault(self.map_host_memory_on_fault);
        if let Some(seed) = self.signal_seed {
            handler.token_secrets = crate::signals::TokenSecrets::new(seed);
        }
        // A guest that parallel threads spawned has them too, whatever was asked for.
        anyhow::ensure!(
            handler.threading() == ThreadingModel::TimeShared || self.scheduler.is_none(),
            "only time-shared threads have a scheduler"
        );
        let scheduler = (handler.threading() == ThreadingModel::TimeShared).then(|| {
            Arc::new(Mutex::new(
                self.scheduler
                    .unwrap_or_else(|| Box::new(RoundRobin::new(Some(DEFAULT_QUANTUM)))),
            ))
        });
        if let Some(scheduler) = &scheduler {
            let scheduler = scheduler.clone();
            handler.pick_thread = Some(Box::new(move |from, runnable| {
                lock(&scheduler).next_thread(from, runnable)
            }));
        }
        let (vm, loader) = load(&self.program, self.count_instructions)?;
        Ok(Guest {
            vm,
            loader: Arc::new(loader),
            handler,
            shared: Arc::new(drive::Shared {
                hooks: Mutex::new(self.hooks),
                scheduler,
                ending: Mutex::new(None),
                pending: Mutex::new(Some(drive::Pending::Start)),
                forking: Mutex::new(Default::default()),
            }),
            count_instructions: self.count_instructions,
        })
    }

    /// Builds the guest and runs it; see [`Guest::run`].
    pub fn run(self) -> Result<GuestEnd> {
        self.build()?.run()
    }
}

fn lock<T: ?Sized>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Creates a VM with `program` loaded, ready to start.
fn load(program: &Program, count_instructions: bool) -> Result<(VmManager, crate::loader::Loader)> {
    let mut vm = VmManager::new()?;
    let loader = crate::loader::load_macho(
        &mut vm,
        &program.path,
        program.argv.clone(),
        program.envp.clone(),
    )
    .with_context(|| format!("loading {}", program.path.display()))?;
    vm.vcpu.set_reg(crate::applevisor::Reg::PC, loader.entry_point)?;
    vm.vcpu
        .set_sys_reg(crate::applevisor::SysReg::SP_EL0, loader.stack_pointer)?;
    if count_instructions {
        vm.count_instructions()?;
    }
    Ok((vm, loader))
}

/// A guest program, ready to run.
pub struct Guest {
    vm: VmManager,
    loader: Arc<crate::loader::Loader>,
    handler: DefaultTrapHandler,
    shared: Arc<drive::Shared>,
    count_instructions: bool,
}

impl Guest {
    /// The `malloc_entropy` the guest's malloc got (see [`GuestBuilder::malloc_entropy`]), if
    /// appbox placed its heap.
    pub fn malloc_entropy(&self) -> Option<[u64; 2]> {
        self.loader.malloc_entropy()
    }

    pub fn builder(program: Program) -> GuestBuilder {
        GuestBuilder {
            program,
            threading: ThreadingModel::TimeShared,
            hooks: Vec::new(),
            scheduler: None,
            count_instructions: false,
            catch_host_signals: true,
            signal_seed: None,
            malloc_entropy: None,
            report_host_mappings: false,
            map_host_memory_on_fault: true,
        }
    }

    /// Runs the guest (through its execs) until it ends.
    pub fn run(self) -> Result<GuestEnd> {
        let Guest {
            vm,
            loader,
            handler,
            shared,
            count_instructions,
        } = self;
        Running {
            loader,
            handler,
            shared,
            count_instructions,
        }
        .run(vm)
    }
}

/// A guest being run by [`Guest::run`], but for its VM.
struct Running {
    loader: Arc<crate::loader::Loader>,
    handler: DefaultTrapHandler,
    shared: Arc<drive::Shared>,
    count_instructions: bool,
}

/// What a fork's child carries on with, moved to a new host thread (see
/// [`crate::fork::resume_child`]).
struct RunningForkChild(Running, crate::vm::SuspendedVm);

// SAFETY: the suspended VM's memory bookkeeping isn't thread-safe (it's Rc-counted), but it's
// moved whole to the one thread that carries on with it, and nothing else in the child refers to
// it.
unsafe impl Send for RunningForkChild {}

impl Running {
    /// Runs the guest from `vm` until it ends.
    fn run(mut self, mut vm: VmManager) -> Result<GuestEnd> {
        let runner: Arc<crate::runner::ThreadRunner> = {
            let shared = self.shared.clone();
            Arc::new(move |vm: &mut VmManager, thread: &mut crate::runner::GuestThread, loader: &crate::loader::Loader| {
                drive::Driver::new(vm, thread, loader, &shared).run()
            })
        };
        loop {
            let exit;
            (exit, self.handler) = self.handler.run(&mut vm, &self.loader, &runner)?;
            match exit {
                ExitKind::Exec(request) => {
                    let old =
                        Arc::into_inner(self.loader).context("guest threads outlived an exec")?;
                    let new;
                    (vm, new) = crate::exec::exec(vm, old, &mut self.handler, &request)?;
                    if self.count_instructions {
                        vm.count_instructions()?;
                    }
                    self.loader = Arc::new(new);
                    *lock(&self.shared.pending) = Some(drive::Pending::Exec(request));
                }
                ExitKind::Fork => {
                    let thread = self.handler.current_thread();
                    let call = lock(&self.shared.forking)
                        .remove(&thread)
                        .with_context(|| format!("thread {thread} isn't forking"))?;
                    match crate::fork::fork(vm, &mut self.handler)? {
                        crate::fork::Forked::Parent(parent_vm, returned) => {
                            vm = parent_vm;
                            *lock(&self.shared.pending) = Some(drive::Pending::Forked {
                                thread,
                                call,
                                returned,
                                child: false,
                            });
                        }
                        crate::fork::Forked::Child(suspended) => {
                            return RunningForkChild(self, suspended).run(thread, call);
                        }
                    }
                }
                exit => return Ok(self.shared.take_ending(exit, &self.handler)),
            }
        }
    }
}

impl RunningForkChild {
    /// Carries on in the child of thread `thread`'s fork `call`, on a new host thread, which this
    /// one only joins (with `pthread_join`, which doesn't park).
    ///
    /// This thread can't carry on itself: Rust's std parks threads with a dispatch semaphore on
    /// Apple platforms, and this one's has a Mach semaphore from the parent, which the child
    /// doesn't inherit. Parking again (e.g. waiting on a channel for a syscall proxy) crashes the
    /// child with "BUG IN CLIENT OF LIBDISPATCH: Use-after-free of dispatch_semaphore_t".
    fn run(self, thread: ThreadId, call: Syscall) -> Result<GuestEnd> {
        let pid = std::process::id();
        std::thread::Builder::new()
            .name("appbox-forked".into())
            // As much as the main thread had.
            .stack_size(8 << 20)
            .spawn(move || {
                let end = self.carry_on(thread, call);
                // Forked again (from this thread), and carried on in the new child: this thread
                // is all that's left of it, and nothing's waiting to hand the end to the
                // embedder, so it's up to this thread to end the process.
                if std::process::id() != pid {
                    match end {
                        Ok(end) => end.end_process(),
                        Err(err) => {
                            eprintln!("Error: {err:?}");
                            std::process::exit(1);
                        }
                    }
                }
                end
            })
            .context("starting the forked child's host thread")?
            .join()
            .map_err(|panic| anyhow::anyhow!("the forked child's host thread panicked: {panic:?}"))?
    }

    fn carry_on(self, thread: ThreadId, call: Syscall) -> Result<GuestEnd> {
        let RunningForkChild(mut running, suspended) = self;
        let (vm, returned) = crate::fork::resume_child(suspended, &mut running.handler)?;
        // The parent's other threads' forks, left undone (and to be made again), aren't the
        // child's.
        lock(&running.shared.forking).clear();
        *lock(&running.shared.pending) = Some(drive::Pending::Forked {
            thread,
            call,
            returned,
            child: true,
        });
        running.run(vm)
    }
}
