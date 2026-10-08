//! Delivering signals to the guest's handlers, as the kernel would.
//!
//! Which thread: the kernel decides when a signal is delivered, and to which thread, from their
//! masks. Each guest thread's syscalls run on its proxy (see crate::threads), whose mask is the
//! guest thread's (the guest's sigprocmask and sigsuspend run there), while appbox's own threads
//! block every signal a guest can catch ([`APPBOX_BLOCKED`]). So the kernel picks a guest
//! thread's proxy, much as it would pick the thread natively.
//!
//! Catching: for a signal the guest has a handler for, the host's handler is [`on_signal`], which
//! notes it as pending for the guest thread whose proxy caught it and wakes [`pump`], which kicks
//! the vCPUs out of the guest so it's delivered promptly.
//!
//! When every guest thread blocks a signal sent to the process, xnu doesn't keep it for the
//! process: it posts it to the task's first thread (get_signalthread in bsd/kern/kern_sig.c),
//! which natively is the guest's, but here is appbox's main host thread, where it'd stay forever.
//! So [`pump`] doesn't block them: it's always there to catch such a signal, which appbox then
//! holds for the process ([`PROCESS`]) until a guest thread takes it, as the kernel would: one
//! that unblocks it, or one waiting for it in sigsuspend (see [`pump`]). A syscall the proxy was in returns
//! EINTR, as it would natively, and is made again after the handler if the guest asked for that
//! (`SA_RESTART`) and the kernel would (see [`restarts`]). Faults' signals (`SIGSEGV` and the like,
//! [`SYNCHRONOUS`]) stay the host's: appbox's own faults must still crash it.
//!
//! Delivering: before a guest thread next runs, a pending signal is delivered as xnu's sendsig
//! does (bsd/dev/arm/unix_signal.c): a frame with its siginfo, ucontext and mcontext goes on the
//! thread's stack (or its alternate stack), and it runs libsystem's trampoline (the `tramp` its
//! sigaction gave), which calls the handler and then `sigreturn`, which appbox emulates.

use std::cell::{Cell, UnsafeCell};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};
use std::sync::Mutex;

use anyhow::Result;
use log::debug;
use nix::libc;

use crate::applevisor as av;
use crate::hyperpom::memory::VirtMemAllocator;
use crate::syscalls;
use crate::guest::{FaultKind, GuestFault};
use crate::threads::{Registers, ThreadId};
use crate::trap::{read_guest, DefaultTrapHandler, PSTATE_MODE_MASK, SIG_DFL, SIG_IGN};

pub(crate) const NSIG: usize = 32;

/// `sigmask(sig)`.
pub(crate) const fn bit(sig: i32) -> u32 {
    1 << (sig - 1)
}

/// Signals that can't be blocked or caught.
pub(crate) const CANT_MASK: u32 = bit(libc::SIGKILL) | bit(libc::SIGSTOP);

/// What the kernel raises for a thread's own faults (xnu's `threadmask`).
pub(crate) const SYNCHRONOUS: u32 = bit(libc::SIGILL)
    | bit(libc::SIGTRAP)
    | bit(libc::SIGABRT)
    | bit(libc::SIGEMT)
    | bit(libc::SIGFPE)
    | bit(libc::SIGBUS)
    | bit(libc::SIGSEGV)
    | bit(libc::SIGSYS);

/// What appbox's own host threads block: every signal a guest thread can catch, so that the
/// kernel delivers them to guest threads' proxies.
pub(crate) const APPBOX_BLOCKED: u32 = !(SYNCHRONOUS | CANT_MASK);

/// A new workqueue thread's mask: xnu's `~workq_threadmask`.
pub(crate) const WORKQ_MASK: u32 =
    !((SYNCHRONOUS | CANT_MASK | bit(libc::SIGPROF)) & !bit(libc::SIGABRT));

/// The signals whose default action is to do nothing.
const IGNORED_BY_DEFAULT: u32 = bit(libc::SIGCHLD)
    | bit(libc::SIGURG)
    | bit(libc::SIGCONT)
    | bit(libc::SIGIO)
    | bit(libc::SIGWINCH)
    | bit(libc::SIGINFO);

/// Whether the guest catching `sig` with a handler of its own means the host catches it for it.
pub(crate) fn caught_by_host(sig: i32) -> bool {
    bit(sig) & APPBOX_BLOCKED != 0
}

/// Whether `sig`'s default action is to do nothing.
pub(crate) fn ignored_by_default(sig: i32) -> bool {
    bit(sig) & IGNORED_BY_DEFAULT != 0
}

/// `sizeof(siginfo_t)`.
pub const SIGINFO_SIZE: usize = 104;

/// Signals caught for a guest thread (or, see [`PROCESS`], the process), not yet delivered.
pub(crate) struct Pending {
    bits: AtomicU32,
    /// Each signal's `siginfo_t`, written before its bit is set.
    info: [UnsafeCell<[u8; SIGINFO_SIZE]>; NSIG],
}

// SAFETY: a signal's info is only written by the signal handler before setting its bit, and read
// after taking the bit. Two of the same signal arriving before it's delivered can race, but then
// the guest only gets one (as natively), with one of their infos.
unsafe impl Sync for Pending {}

impl Pending {
    pub(crate) const fn new() -> Self {
        Self {
            bits: AtomicU32::new(0),
            info: [const { UnsafeCell::new([0; SIGINFO_SIZE]) }; NSIG],
        }
    }

    /// Async-signal-safe. A signal already pending keeps its info, as natively it'd only be
    /// delivered once.
    fn add(&self, sig: i32, info: *const libc::siginfo_t) {
        if !(1..NSIG as i32).contains(&sig) || self.bits() & bit(sig) != 0 {
            return;
        }
        unsafe {
            let slot = &mut *self.info[sig as usize].get();
            if info.is_null() {
                *slot = [0; SIGINFO_SIZE];
                slot[0..4].copy_from_slice(&sig.to_le_bytes());
            } else {
                std::ptr::copy_nonoverlapping(info as *const u8, slot.as_mut_ptr(), SIGINFO_SIZE);
            }
        }
        if self.bits.fetch_or(bit(sig), Ordering::SeqCst) & bit(sig) == 0 {
            PENDING.fetch_add(1, Ordering::SeqCst);
        }
    }

    pub(crate) fn bits(&self) -> u32 {
        self.bits.load(Ordering::SeqCst)
    }

    /// Takes the lowest pending signal among `among`, with its info.
    pub(crate) fn take(&self, among: u32) -> Option<(i32, [u8; SIGINFO_SIZE])> {
        loop {
            let bits = self.bits() & among;
            if bits == 0 {
                return None;
            }
            let sig = bits.trailing_zeros() as i32 + 1;
            if self.bits.fetch_and(!bit(sig), Ordering::SeqCst) & bit(sig) != 0 {
                PENDING.fetch_sub(1, Ordering::SeqCst);
                let info = unsafe { *self.info[sig as usize].get() };
                return Some((sig, info));
            }
        }
    }

    /// Forgets them all, e.g. in a fork's child, which starts with none.
    pub(crate) fn clear(&self) {
        let bits = self.bits.swap(0, Ordering::SeqCst);
        PENDING.fetch_sub(bits.count_ones() as usize, Ordering::SeqCst);
    }
}

/// Signals caught for the process rather than a guest thread (by [`pump`], see the module docs),
/// for whichever guest thread doesn't block them.
pub(crate) static PROCESS: Pending = Pending::new();

/// How many signals are pending, over every thread's [`Pending`], so that checking there's
/// nothing to deliver is cheap.
static PENDING: AtomicUsize = AtomicUsize::new(0);

/// Whether any signal might be waiting to be delivered.
pub(crate) fn any_pending() -> bool {
    PENDING.load(Ordering::Relaxed) != 0
}

thread_local! {
    /// On a guest thread's proxy: that thread's pending signals.
    static CAUGHT_FOR: Cell<*const Pending> = const { Cell::new(std::ptr::null()) };
}

/// Makes the calling host thread (a guest thread's proxy) catch signals for `pending`, which
/// must live as long as the thread.
pub(crate) fn catch_for(pending: &Pending) {
    CAUGHT_FOR.with(|caught| caught.set(pending));
}

/// The write end of [`pump`]'s pipe, or -1 before there is one.
static WAKE: AtomicI32 = AtomicI32::new(-1);

/// Has [`pump`] look again at what's held for the process.
pub(crate) fn poke_pump() {
    let wake = WAKE.load(Ordering::SeqCst);
    if wake >= 0 {
        let byte = 0u8;
        unsafe { libc::write(wake, &byte as *const u8 as *const libc::c_void, 1) };
    }
}

/// The host's handler for every signal the guest catches. Async-signal-safe.
extern "C" fn on_signal(sig: libc::c_int, info: *mut libc::siginfo_t, _uctx: *mut libc::c_void) {
    let errno = unsafe { *libc::__error() };
    let pending = CAUGHT_FOR.with(|caught| caught.get());
    let pending = if pending.is_null() {
        &PROCESS
    } else {
        unsafe { &*pending }
    };
    pending.add(sig, info);
    let wake = WAKE.load(Ordering::SeqCst);
    if wake >= 0 {
        let byte = sig as u8;
        unsafe { libc::write(wake, &byte as *const u8 as *const libc::c_void, 1) };
    }
    unsafe { *libc::__error() = errno };
}

/// Has the host catch `sig` for the guest (see [`on_signal`]), applying `flags` of the guest's
/// that the kernel acts on itself.
pub(crate) fn catch(sig: i32, flags: i32) -> std::io::Result<()> {
    start_pump()?;
    let action = libc::sigaction {
        sa_sigaction: on_signal as usize,
        // Others caught meanwhile wait for this one's.
        sa_mask: APPBOX_BLOCKED,
        // Not SA_RESTART, so that a syscall the proxy is in returns EINTR: appbox restarts it if
        // the guest asked (see `restarts`). Not SA_ONSTACK: the guest's alternate stack is the
        // guest's, which delivering uses.
        sa_flags: libc::SA_SIGINFO | (flags & (libc::SA_NOCLDSTOP | libc::SA_NOCLDWAIT)),
    };
    if unsafe { libc::sigaction(sig, &action, std::ptr::null_mut()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The calling thread's host signal mask, changed by `how` (`SIG_BLOCK` and so on) with `set`.
pub(crate) fn set_host_mask(how: i32, set: u32) -> u32 {
    let mut old: libc::sigset_t = 0;
    unsafe { libc::pthread_sigmask(how, &set, &mut old) };
    old
}

/// Blocks [`APPBOX_BLOCKED`] on the calling thread (and so on threads it starts), returning what
/// its mask was.
pub(crate) fn block_for_appbox() -> u32 {
    set_host_mask(libc::SIG_BLOCK, APPBOX_BLOCKED)
}

/// What [`pump`] knows of a guest thread.
struct GuestThread {
    /// Its proxy.
    proxy: libc::pthread_t,
    pending: Arc<Pending>,
    /// While it's in sigsuspend: the mask it's waiting with.
    suspended: Option<u32>,
}

// SAFETY: a pthread_t is only used to signal the thread.
unsafe impl Send for GuestThread {}

/// Every guest thread's, by id, for [`pump`].
static GUEST_THREADS: Mutex<BTreeMap<ThreadId, GuestThread>> = Mutex::new(BTreeMap::new());

fn guest_threads() -> std::sync::MutexGuard<'static, BTreeMap<ThreadId, GuestThread>> {
    GUEST_THREADS.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Guest thread `id` (whose proxy is `proxy`, catching for `pending`) exists.
pub(crate) fn register(id: ThreadId, proxy: libc::pthread_t, pending: Arc<Pending>) {
    guest_threads().insert(
        id,
        GuestThread {
            proxy,
            pending,
            suspended: None,
        },
    );
}

/// Guest thread `id` is gone.
pub(crate) fn unregister(id: ThreadId) {
    guest_threads().remove(&id);
}

/// Guest thread `id` is waiting in sigsuspend with `mask`, or (`None`) isn't any more.
pub(crate) fn suspending(id: ThreadId, mask: Option<u32>) {
    if let Some(thread) = guest_threads().get_mut(&id) {
        thread.suspended = mask;
    }
}

/// Hands the signals held for the process to guest threads waiting for them in sigsuspend,
/// interrupting it by signalling their proxies (which then catch them, keeping the info, see
/// [`Pending::add`]).
fn hand_to_suspended() {
    let threads = guest_threads();
    for thread in threads.values() {
        let Some(mask) = thread.suspended else {
            continue;
        };
        while let Some((sig, info)) = PROCESS.take(!mask) {
            thread.pending.add(sig, info.as_ptr() as *const libc::siginfo_t);
            unsafe { libc::pthread_kill(thread.proxy, sig) };
        }
    }
}

/// [`pump`]'s pipe's read end, once started.
static PUMP: Mutex<Option<RawFd>> = Mutex::new(None);

/// Starts [`pump`], unless it's running.
fn start_pump() -> std::io::Result<()> {
    let mut started = PUMP.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if started.is_some() {
        return Ok(());
    }
    let mut fds = [0; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Out of the guest's descriptors' way (close-on-exec too).
    for fd in &mut fds {
        *fd = crate::fds::move_fd_high(*fd).map_err(std::io::Error::other)?;
    }
    // Writing must never block a signal handler.
    unsafe { libc::fcntl(fds[1], libc::F_SETFL, libc::O_NONBLOCK) };
    let read = fds[0];
    std::thread::Builder::new()
        .name("appbox-signals".into())
        .spawn(move || pump(read))?;
    WAKE.store(fds[1], Ordering::SeqCst);
    *started = Some(read);
    Ok(())
}

/// Kicks the guest's vCPUs out of the guest whenever a signal is caught, so whichever guest thread
/// it's for gets it before running on, and hands what's held for the process to threads waiting
/// in sigsuspend. On a host thread of its own since neither is async-signal-safe. It catches what
/// every guest thread blocks, see the module docs.
fn pump(read: RawFd) {
    // Always there to catch what every guest thread blocks (see the module docs).
    set_host_mask(libc::SIG_UNBLOCK, APPBOX_BLOCKED);
    let mut buf = [0u8; 64];
    loop {
        let n = unsafe { libc::read(read, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n == 0 {
            return;
        }
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return;
        }
        hand_to_suspended();
        crate::vm::kick_all();
    }
}

/// In the child of a fork: the pump (a host thread) is the parent's, and so is its pipe, so the
/// child needs its own. Nothing is pending in a new process.
pub(crate) fn after_fork_child() -> std::io::Result<()> {
    PROCESS.clear();
    // The parent's guest threads; the forking thread gets a new proxy (see Threads::fork_child).
    std::mem::forget(std::mem::take(&mut *guest_threads()));
    let started = {
        let mut pump = PUMP.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let started = pump.take().is_some();
        if started {
            WAKE.store(-1, Ordering::SeqCst);
        }
        started
    };
    if started {
        start_pump()?;
    }
    Ok(())
}

/// Whether the kernel would make syscall `num` again after a handler with `SA_RESTART`, rather
/// than return EINTR (xnu's ERESTART): slow I/O and waiting for children, not waits for a
/// signal or a time (sigsuspend, select, poll, nanosleep and so on).
pub(crate) fn restarts(num: u64) -> bool {
    use crate::syscalls::*;
    matches!(
        num,
        SYS_read
            | SYS_read_nocancel
            | SYS_readv
            | SYS_readv_nocancel
            | SYS_pread
            | SYS_pread_nocancel
            | SYS_write
            | SYS_write_nocancel
            | SYS_writev
            | SYS_writev_nocancel
            | SYS_pwrite
            | SYS_pwrite_nocancel
            | SYS_open
            | SYS_open_nocancel
            | SYS_openat
            | SYS_openat_nocancel
            | SYS_ioctl
            | SYS_fcntl
            | SYS_fcntl_nocancel
            | SYS_flock
            | SYS_wait4
            | SYS_wait4_nocancel
            | SYS_waitid
            | SYS_waitid_nocancel
            | SYS_recvfrom
            | SYS_recvfrom_nocancel
            | SYS_recvmsg
            | SYS_recvmsg_nocancel
            | SYS_sendto
            | SYS_sendto_nocancel
            | SYS_sendmsg
            | SYS_sendmsg_nocancel
            | SYS_accept
            | SYS_accept_nocancel
    )
}

/// Whether a syscall returned EINTR.
pub(crate) fn interrupted((ret0, _, flags): crate::threads::SyscallReturn) -> bool {
    flags & (1 << 29) != 0 && ret0 == libc::EINTR as u64
}

// The frame xnu's sendsig puts on the stack: `struct user_sigframe64`, with
// `user64_siginfo_t`, `struct user_ucontext64` and `mcontext64_t` (`struct
// __darwin_mcontext64`).
pub(crate) const UCONTEXT_SIZE: u64 = 56;
pub(crate) const MCONTEXT_SIZE: u64 = 816;
pub(crate) const FRAME_SIZE: u64 = SIGINFO_SIZE as u64 + UCONTEXT_SIZE + MCONTEXT_SIZE;
pub(crate) const FRAME_UCONTEXT: u64 = SIGINFO_SIZE as u64;
pub(crate) const FRAME_MCONTEXT: u64 = FRAME_UCONTEXT + UCONTEXT_SIZE;
/// The ABI's red zone below the stack pointer, which the frame goes below.
pub(crate) const REDZONE: u64 = 128;
/// `infostyle` (the trampoline's second argument): a handler taking just the signal, or (with
/// `SA_SIGINFO`) the info and context too.
pub(crate) const UC_TRAD: u64 = 1;
pub(crate) const UC_FLAVOR: u64 = 30;
/// `sigreturn`'s `infostyle`s that only change whether the thread is on its alternate stack
/// (used by siglongjmp).
pub(crate) const UC_SET_ALT_STACK: u64 = 0x4000_0000;
pub(crate) const UC_RESET_ALT_STACK: u64 = 0x8000_0000;
/// The mcontext's thread state's flags: its pointers aren't signed.
const THREAD_STATE_NO_PTRAUTH: u32 = 0x1;

// Offsets in the ucontext.
const UC_ONSTACK: usize = 0;
const UC_SIGMASK: usize = 4;
const UC_STACK_SP: usize = 8;
const UC_STACK_SIZE: usize = 16;
const UC_STACK_FLAGS: usize = 24;
const UC_MCSIZE: usize = 40;
const UC_MCONTEXT: usize = 48;
// Offsets in the mcontext: exception state (16 bytes), thread state (x0-x28, fp, lr, sp, pc,
// cpsr, flags), then NEON state (v0-v31, fpsr, fpcr).
const MC_FAR: usize = 0;
const MC_ESR: usize = 8;
const MC_EXCEPTION: usize = 12;
const MC_X: usize = 16;
const MC_FP: usize = MC_X + 232;
const MC_LR: usize = MC_FP + 8;
const MC_SP: usize = MC_LR + 8;
const MC_PC: usize = MC_SP + 8;
const MC_CPSR: usize = MC_PC + 8;
const MC_FLAGS: usize = MC_CPSR + 4;
const MC_V: usize = 288;
const MC_FPSR: usize = MC_V + 512;
const MC_FPCR: usize = MC_FPSR + 4;

/// `SS_ONSTACK` in `ss_flags`.
pub(crate) const SS_ONSTACK: i32 = 1;

/// A ucontext: whether the thread was on its alternate stack, the mask to go back to, and the
/// stack it's on.
pub(crate) fn ucontext(
    onstack: bool,
    mask: u32,
    stack: (u64, u64),
    mcontext: u64,
) -> [u8; UCONTEXT_SIZE as usize] {
    let mut uc = [0u8; UCONTEXT_SIZE as usize];
    uc[UC_ONSTACK..UC_ONSTACK + 4].copy_from_slice(&(onstack as i32).to_le_bytes());
    uc[UC_SIGMASK..UC_SIGMASK + 4].copy_from_slice(&mask.to_le_bytes());
    uc[UC_STACK_SP..UC_STACK_SP + 8].copy_from_slice(&stack.0.to_le_bytes());
    uc[UC_STACK_SIZE..UC_STACK_SIZE + 8].copy_from_slice(&stack.1.to_le_bytes());
    let flags = if onstack { SS_ONSTACK } else { 0 };
    uc[UC_STACK_FLAGS..UC_STACK_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
    uc[UC_MCSIZE..UC_MCSIZE + 8].copy_from_slice(&MCONTEXT_SIZE.to_le_bytes());
    uc[UC_MCONTEXT..UC_MCONTEXT + 8].copy_from_slice(&mcontext.to_le_bytes());
    uc
}

/// What `sigreturn` needs from a ucontext: whether to be on the alternate stack, the mask, and
/// where the mcontext is (if it's the right size).
pub(crate) fn parse_ucontext(uc: &[u8; UCONTEXT_SIZE as usize]) -> (bool, u32, Option<u64>) {
    let word = |at: usize| u32::from_le_bytes(uc[at..at + 4].try_into().unwrap());
    let dword = |at: usize| u64::from_le_bytes(uc[at..at + 8].try_into().unwrap());
    let mcontext = (dword(UC_MCSIZE) == MCONTEXT_SIZE).then(|| dword(UC_MCONTEXT));
    (word(UC_ONSTACK) & 1 != 0, word(UC_SIGMASK), mcontext)
}

/// An mcontext holding `regs`, and the exception state (fault address, syndrome and Mach
/// exception) if a fault's.
pub(crate) fn mcontext(
    regs: &crate::threads::Registers,
    exception: Option<(u64, u32, u32)>,
) -> [u8; MCONTEXT_SIZE as usize] {
    let mut mc = [0u8; MCONTEXT_SIZE as usize];
    let mut put = |at: usize, bytes: &[u8]| mc[at..at + bytes.len()].copy_from_slice(bytes);
    if let Some((far, esr, exception)) = exception {
        put(MC_FAR, &far.to_le_bytes());
        put(MC_ESR, &esr.to_le_bytes());
        put(MC_EXCEPTION, &exception.to_le_bytes());
    }
    for (i, x) in regs.x[..29].iter().enumerate() {
        put(MC_X + i * 8, &x.to_le_bytes());
    }
    put(MC_FP, &regs.x[29].to_le_bytes());
    put(MC_LR, &regs.x[30].to_le_bytes());
    put(MC_SP, &regs.sp.to_le_bytes());
    put(MC_PC, &regs.pc.to_le_bytes());
    put(MC_CPSR, &(regs.cpsr as u32).to_le_bytes());
    put(MC_FLAGS, &THREAD_STATE_NO_PTRAUTH.to_le_bytes());
    for (i, v) in regs.q.iter().enumerate() {
        put(MC_V + i * 16, &v.to_le_bytes());
    }
    put(MC_FPSR, &(regs.fpsr as u32).to_le_bytes());
    put(MC_FPCR, &(regs.fpcr as u32).to_le_bytes());
    mc
}

/// Puts an mcontext's registers in `regs`, keeping its PSTATE but for the condition flags, as
/// xnu's sigreturn only lets the guest change those.
pub(crate) fn restore_mcontext(mc: &[u8; MCONTEXT_SIZE as usize], regs: &mut crate::threads::Registers) {
    let dword = |at: usize| u64::from_le_bytes(mc[at..at + 8].try_into().unwrap());
    let word = |at: usize| u32::from_le_bytes(mc[at..at + 4].try_into().unwrap()) as u64;
    for i in 0..29 {
        regs.x[i] = dword(MC_X + i * 8);
    }
    regs.x[29] = dword(MC_FP);
    regs.x[30] = dword(MC_LR);
    regs.sp = dword(MC_SP);
    regs.pc = dword(MC_PC);
    const NZCV: u64 = 0xf000_0000;
    regs.cpsr = (regs.cpsr & !NZCV) | (word(MC_CPSR) & NZCV);
    for i in 0..32 {
        regs.q[i] = u128::from_le_bytes(mc[MC_V + i * 16..MC_V + i * 16 + 16].try_into().unwrap());
    }
    regs.fpsr = word(MC_FPSR);
    regs.fpcr = word(MC_FPCR);
}


/// A guest thread's alternate signal stack (`stack_t`), as xnu keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AltStack {
    pub sp: u64,
    pub size: u64,
    /// `SS_DISABLE`, and `SS_ONSTACK` while a handler runs on it.
    pub flags: i32,
}

impl Default for AltStack {
    fn default() -> Self {
        Self {
            sp: 0,
            size: 0,
            flags: SS_DISABLE,
        }
    }
}

/// A guest thread's signal state, as xnu keeps it in the thread's uthread.
#[derive(Clone, Debug, Default)]
pub(crate) struct ThreadSignals {
    /// Its mask (its proxy's too, but in sigsuspend, where the kernel uses the one it waits with).
    pub mask: u32,
    /// From sigsuspend until a signal's delivered (or its next syscall): the mask it waited with,
    /// `mask` being what it goes back to (xnu's `UT_SAS_OLDMASK`).
    pub suspended: Option<u32>,
    pub altstack: AltStack,
    /// What its sigreturn tokens are made with, drawn anew whenever none are outstanding.
    pub token_secret: u64,
    pub pending_sigreturns: u32,
}

impl ThreadSignals {
    pub(crate) fn new(mask: u32) -> Self {
        Self {
            mask: mask & !CANT_MASK,
            ..Default::default()
        }
    }

    /// What it blocks now.
    pub(crate) fn effective_mask(&self) -> u32 {
        self.suspended.unwrap_or(self.mask)
    }
}

/// Whether sigreturn checks its token (xnu's `ps_sigreturn_validation`): the process's first
/// sigaction decides, by whether it has `SA_VALIDATE_SIGRETURN_FROM_SIGTRAMP` (as libsystem's
/// does), and exec starts over. Until then it's checked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SigreturnValidation {
    #[default]
    Default,
    Enabled,
    Disabled,
}

/// Draws the secrets sigreturn tokens are made with (splitmix64), from a seed, so that a
/// recording's replay can draw the same ones (see [`crate::guest::GuestBuilder::signal_seed`]).
#[derive(Clone, Debug)]
pub(crate) struct TokenSecrets(u64);

impl TokenSecrets {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(crate) fn random() -> Self {
        let mut seed = [0u8; 8];
        unsafe { libc::getentropy(seed.as_mut_ptr() as *mut libc::c_void, seed.len()) };
        Self(u64::from_le_bytes(seed))
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// Why a signal was delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalCause {
    /// Sent to the process or the thread, and caught by the host for the guest.
    Sent,
    /// The guest's own fault (see [`crate::guest::GuestFault`]).
    Fault,
    /// An embedder's (see [`crate::guest::ThreadCx::deliver_signal`]).
    Injected,
}

/// A signal delivered to a guest thread, which is now at the start of libsystem's trampoline,
/// which calls the handler (see [`crate::guest::Hooks::signal`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalDelivery {
    pub signal: i32,
    /// The guest's handler.
    pub handler: u64,
    /// The `siginfo_t` it gets.
    pub info: [u8; SIGINFO_SIZE],
    /// The thread's registers where the signal interrupted it, which sigreturn goes back to.
    pub interrupted: Registers,
    pub cause: SignalCause,
}

const SIG_SETMASK: u64 = libc::SIG_SETMASK as u64;
/// `stack_t`: `ss_sp`, `ss_size`, `ss_flags`.
const STACK_T_SIZE: usize = 24;
const SS_DISABLE: i32 = 4;
/// The smallest alternate stack xnu takes (`OLDMINSIGSTKSZ`).
const MIN_ALTSTACK_SIZE: u64 = 8 * 1024;
/// xnu's `SA_USERSPACE_MASK` flags that sigaction reports back, besides `SA_NOCLDSTOP` and
/// `SA_NOCLDWAIT` (only for `SIGCHLD`).
const REPORTED_FLAGS: i32 =
    libc::SA_ONSTACK | libc::SA_RESTART | libc::SA_SIGINFO | libc::SA_NODEFER;

// Mach exception types, for the mcontext's exception state.
const EXC_BAD_ACCESS: u32 = 1;
const EXC_BAD_INSTRUCTION: u32 = 2;
const EXC_ARITHMETIC: u32 = 3;
const EXC_BREAKPOINT: u32 = 6;

/// A `siginfo_t`.
fn siginfo(sig: i32, code: i32, addr: u64, sp: u64) -> [u8; SIGINFO_SIZE] {
    let mut info = [0u8; SIGINFO_SIZE];
    info[0..4].copy_from_slice(&sig.to_le_bytes());
    info[8..12].copy_from_slice(&code.to_le_bytes());
    info[24..32].copy_from_slice(&addr.to_le_bytes());
    // xnu's sendsig puts the stack pointer in the first pad word.
    info[48..56].copy_from_slice(&sp.to_le_bytes());
    info
}

/// What the kernel delivers for a guest's fault: the signal, its info (as xnu's arm sendsig fills
/// it in: SIGSEGV is always SEGV_ACCERR and SIGBUS BUS_ADRALN, both at the fault address, others
/// at the pc) and the mcontext's exception state (fault address, syndrome, Mach exception).
fn fault_signal(fault: &GuestFault, sp: u64) -> (i32, [u8; SIGINFO_SIZE], (u64, u32, u32)) {
    let far = fault.address.unwrap_or(fault.pc);
    let (sig, code, addr, exception) = match fault.kind {
        FaultKind::DataAbort | FaultKind::InstructionAbort | FaultKind::Other => {
            // SEGV_ACCERR.
            (libc::SIGSEGV, 2, far, EXC_BAD_ACCESS)
        }
        // BUS_ADRALN.
        FaultKind::Alignment => (libc::SIGBUS, 1, far, EXC_BAD_ACCESS),
        // ILL_ILLTRP.
        FaultKind::UndefinedInstruction => (libc::SIGILL, 2, fault.pc, EXC_BAD_INSTRUCTION),
        FaultKind::FloatingPoint => (libc::SIGFPE, 0, fault.pc, EXC_ARITHMETIC),
        FaultKind::Trap => (libc::SIGTRAP, 0, fault.pc, EXC_BREAKPOINT),
    };
    debug_assert_eq!(sig, fault.signal() as i32);
    (sig, siginfo(sig, code, addr, sp), (far, fault.syndrome as u32, exception))
}

impl DefaultTrapHandler {
    /// Sets thread `id`'s signal mask, and its proxy's.
    fn set_sigmask(&mut self, id: ThreadId, mask: u32) -> Result<()> {
        self.threads.set_sigmask(id, mask);
        self.set_proxy_mask(id)
    }

    /// Makes thread `id`'s proxy's mask its own.
    fn set_proxy_mask(&mut self, id: ThreadId) -> Result<()> {
        let mask = self.threads.sigmask(id);
        let mut args = [0u64; 16];
        args[0] = SIG_SETMASK;
        args[1] = &mask as *const u32 as u64;
        self.threads
            .run_on_proxy(id, syscalls::SYS___pthread_sigmask, &args)?;
        Ok(())
    }

    /// `sigprocmask` or `__pthread_sigmask(how, set, oset)` (the same on Darwin: the calling
    /// thread's mask), as xnu's: `oset` gets the old mask, unless `how` isn't valid.
    pub(crate) fn emulate_sigmask(
        &mut self,
        vma: &mut VirtMemAllocator,
        how: u64,
        set: u64,
        oset: u64,
    ) -> Result<std::result::Result<(), i32>> {
        let id = self.threads.current();
        let old = self.threads.sigmask(id);
        let new = if set != 0 {
            let mut raw = [0u8; 4];
            if read_guest(vma, set, &mut raw).is_none() {
                return Ok(Err(libc::EFAULT));
            }
            let set = u32::from_le_bytes(raw);
            match how as i32 {
                libc::SIG_BLOCK => Some(old | set),
                libc::SIG_UNBLOCK => Some(old & !set),
                libc::SIG_SETMASK => Some(set),
                _ => return Ok(Err(libc::EINVAL)),
            }
        } else {
            None
        };
        if let Some(new) = new {
            // Signals it unblocks that are pending on the host are caught (by its proxy) as this
            // returns, and those appbox holds are delivered before the thread runs on.
            self.set_sigmask(id, new)?;
        }
        if oset != 0 && vma.write(oset, &old.to_le_bytes()).is_err() {
            return Ok(Err(libc::EFAULT));
        }
        Ok(Ok(()))
    }

    /// `sigaltstack(nss, oss)`, on the thread's alternate stack as appbox keeps it (the host
    /// never runs a handler on it), with xnu's checks.
    pub(crate) fn emulate_sigaltstack(
        &mut self,
        vma: &mut VirtMemAllocator,
        nss: u64,
        oss: u64,
    ) -> std::result::Result<(), i32> {
        let id = self.threads.current();
        let current = self.threads.thread_signals(id).map(|s| s.altstack).unwrap_or_default();
        if oss != 0 {
            let mut raw = [0u8; STACK_T_SIZE];
            raw[0..8].copy_from_slice(&current.sp.to_le_bytes());
            raw[8..16].copy_from_slice(&current.size.to_le_bytes());
            raw[16..20].copy_from_slice(&current.flags.to_le_bytes());
            vma.write(oss, &raw).map_err(|_| libc::EFAULT)?;
        }
        if nss == 0 {
            return Ok(());
        }
        let mut raw = [0u8; STACK_T_SIZE];
        read_guest(vma, nss, &mut raw).ok_or(libc::EFAULT)?;
        let new = AltStack {
            sp: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            size: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
            flags: i32::from_le_bytes(raw[16..20].try_into().unwrap()),
        };
        if new.flags & !SS_DISABLE != 0 {
            return Err(libc::EINVAL);
        }
        let on = current.flags & SS_ONSTACK != 0;
        let altstack = if new.flags & SS_DISABLE != 0 {
            if on {
                return Err(libc::EINVAL);
            }
            AltStack {
                flags: new.flags,
                ..current
            }
        } else {
            if on {
                return Err(libc::EPERM);
            }
            if new.size < MIN_ALTSTACK_SIZE {
                return Err(libc::ENOMEM);
            }
            new
        };
        if let Some(signals) = self.threads.thread_signals_mut(id) {
            signals.altstack = altstack;
        }
        Ok(())
    }

    /// Writes the guest's action for `sig` as xnu's sigaction reports it: its handler, mask and
    /// the flags the kernel keeps (not `SA_RESETHAND`).
    pub(crate) fn report_sigaction(
        &self,
        vma: &mut VirtMemAllocator,
        sig: usize,
        osa: u64,
    ) -> std::result::Result<(), i32> {
        let action = self.signals[sig];
        let mut flags = action.flags & REPORTED_FLAGS;
        if sig == libc::SIGCHLD as usize {
            flags |= action.flags & (libc::SA_NOCLDSTOP | libc::SA_NOCLDWAIT);
        }
        // struct sigaction: handler, mask, flags.
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&action.handler.to_le_bytes());
        raw[8..12].copy_from_slice(&(action.mask & !CANT_MASK).to_le_bytes());
        raw[12..16].copy_from_slice(&flags.to_le_bytes());
        vma.write(osa, &raw).map(|_| ()).map_err(|_| libc::EFAULT)
    }

    /// After the guest's action for `sig` changed: like xnu, the process's first sigaction
    /// decides whether sigreturn tokens are checked, and a signal now ignored is no longer
    /// pending.
    pub(crate) fn sigaction_changed(&mut self, sig: i32, validate_sigreturn: bool) {
        if self.sigreturn_validation == SigreturnValidation::Default {
            self.sigreturn_validation = if validate_sigreturn {
                SigreturnValidation::Enabled
            } else {
                SigreturnValidation::Disabled
            };
        }
        let action = &self.signals[sig as usize];
        let ignored = action.handler == SIG_IGN
            || (action.handler == SIG_DFL && ignored_by_default(sig));
        if ignored {
            PROCESS.take(bit(sig));
            for id in self.threads.ids() {
                if let Some(signals) = self.threads.signals(id) {
                    signals.take(bit(sig));
                }
            }
        }
        self.update_restarting_signals();
    }

    /// `sigreturn(uctx, infostyle, token)`, which libsystem's trampoline makes once a handler
    /// returns: puts the thread's registers, mask and alternate stack state back from the frame
    /// [`Self::deliver`] made, checking the token as xnu does. On success, the thread (on `vcpu`)
    /// is ready to carry on where it was.
    pub(crate) fn emulate_sigreturn(
        &mut self,
        vcpu: &av::Vcpu,
        vma: &mut VirtMemAllocator,
        uctx: u64,
        infostyle: u64,
        token: u64,
    ) -> Result<std::result::Result<(), i32>> {
        let id = self.threads.current();
        // Only whether it's on its alternate stack (e.g. for siglongjmp out of a handler).
        if infostyle == UC_SET_ALT_STACK || infostyle == UC_RESET_ALT_STACK {
            if let Some(signals) = self.threads.thread_signals_mut(id) {
                if infostyle == UC_SET_ALT_STACK {
                    signals.altstack.flags |= SS_ONSTACK;
                } else {
                    signals.altstack.flags &= !SS_ONSTACK;
                }
            }
            return Ok(Ok(()));
        }
        let mut uc = [0u8; UCONTEXT_SIZE as usize];
        if read_guest(vma, uctx, &mut uc).is_none() {
            return Ok(Err(libc::EFAULT));
        }
        let (onstack, mask, Some(mcontext_addr)) = parse_ucontext(&uc) else {
            return Ok(Err(libc::EINVAL));
        };
        let mut mc = [0u8; MCONTEXT_SIZE as usize];
        if read_guest(vma, mcontext_addr, &mut mc).is_none() {
            return Ok(Err(libc::EFAULT));
        }
        let Some(signals) = self.threads.thread_signals_mut(id) else {
            return Ok(Err(libc::EINVAL));
        };
        if onstack {
            signals.altstack.flags |= SS_ONSTACK;
        } else {
            signals.altstack.flags &= !SS_ONSTACK;
        }
        if token != uctx ^ signals.token_secret
            && self.sigreturn_validation != SigreturnValidation::Disabled
        {
            debug!("thread {id}'s sigreturn token {token:#x} doesn't match");
            return Ok(Err(libc::EINVAL));
        }
        signals.pending_sigreturns = signals.pending_sigreturns.saturating_sub(1);
        // As the syscall would leave it, then as the frame says.
        let mut regs = Registers::save_at_syscall(vcpu)?;
        restore_mcontext(&mc, &mut regs);
        regs.restore(vcpu)?;
        self.set_sigmask(id, mask)?;
        Ok(Ok(()))
    }

    /// `sigpending(set)`: what the kernel holds for the thread's proxy, and what appbox holds for
    /// the thread or the process.
    pub(crate) fn emulate_sigpending(
        &mut self,
        vma: &mut VirtMemAllocator,
        set: u64,
    ) -> Result<std::result::Result<(), i32>> {
        let id = self.threads.current();
        let mut host: u32 = 0;
        let mut args = [0u64; 16];
        args[0] = &mut host as *mut u32 as u64;
        self.threads
            .run_on_proxy(id, syscalls::SYS_sigpending, &args)?;
        let thread = self.threads.signals(id).map_or(0, |signals| signals.bits());
        let pending = host | thread | PROCESS.bits();
        if vma.write(set, &pending.to_le_bytes()).is_err() {
            return Ok(Err(libc::EFAULT));
        }
        Ok(Ok(()))
    }

    /// Delivers a signal caught for the thread on `vcpu` (or for the process) that it doesn't
    /// block, if there's one. Only at EL0: in appbox's exception vectors (on the way to a
    /// syscall), part of the thread's state is in EL1 registers, and it gets there soon enough.
    /// Several pending are delivered one per call, each to the handler of the one before (as
    /// xnu's postsig does), as far as their masks let them.
    pub(crate) fn deliver_signal(
        &mut self,
        vcpu: &av::Vcpu,
        vma: &mut VirtMemAllocator,
    ) -> Result<Option<SignalDelivery>> {
        if vcpu.get_reg(av::Reg::CPSR)? & PSTATE_MODE_MASK != 0 {
            return Ok(None);
        }
        let id = self.threads.current();
        let Some(state) = self.threads.thread_signals(id) else {
            return Ok(None);
        };
        let unblocked = !state.effective_mask();
        let caught = self.threads.signals(id).and_then(|signals| signals.take(unblocked));
        let Some((sig, info)) = caught.or_else(|| PROCESS.take(unblocked)) else {
            return Ok(None);
        };
        self.deliver(vcpu, vma, sig, info, None, SignalCause::Sent)
    }

    /// Delivers `fault`'s signal to the guest's handler for it, if it has one it doesn't block (as
    /// the kernel does; otherwise the fault kills the process).
    pub(crate) fn deliver_fault(
        &mut self,
        vcpu: &av::Vcpu,
        vma: &mut VirtMemAllocator,
        fault: &GuestFault,
    ) -> Result<Option<SignalDelivery>> {
        let sig = fault.signal() as i32;
        let action = self.signals[sig as usize];
        let id = self.threads.current();
        let blocked = self
            .threads
            .thread_signals(id)
            .is_none_or(|state| state.effective_mask() & bit(sig) != 0);
        if action.handler == SIG_DFL || action.handler == SIG_IGN || blocked {
            return Ok(None);
        }
        // Back at EL0, at the faulting instruction, if it was taken to the vectors.
        if vcpu.get_reg(av::Reg::CPSR)? & PSTATE_MODE_MASK != 0 {
            vcpu.set_reg(av::Reg::PC, vcpu.get_sys_reg(av::SysReg::ELR_EL1)?)?;
            vcpu.set_reg(av::Reg::CPSR, vcpu.get_sys_reg(av::SysReg::SPSR_EL1)?)?;
        }
        let sp = vcpu.get_sys_reg(av::SysReg::SP_EL0)?;
        let (sig, info, exception) = fault_signal(fault, sp);
        self.deliver(vcpu, vma, sig, info, Some(exception), SignalCause::Fault)
    }

    /// Delivers `sig` with `info` to the thread on `vcpu` (at EL0), whatever its mask, for an
    /// embedder (e.g. replaying one delivered when recording).
    pub(crate) fn inject_signal(
        &mut self,
        vcpu: &av::Vcpu,
        vma: &mut VirtMemAllocator,
        sig: i32,
        info: [u8; SIGINFO_SIZE],
    ) -> Result<Option<SignalDelivery>> {
        anyhow::ensure!((1..NSIG as i32).contains(&sig), "no signal {sig}");
        anyhow::ensure!(
            vcpu.get_reg(av::Reg::CPSR)? & PSTATE_MODE_MASK == 0,
            "signals can only be delivered at EL0"
        );
        self.deliver(vcpu, vma, sig, info, None, SignalCause::Injected)
    }

    /// Delivers `sig` to the thread on `vcpu` (at EL0) as xnu's postsig and sendsig do, or does
    /// its default action if it's not caught.
    fn deliver(
        &mut self,
        vcpu: &av::Vcpu,
        vma: &mut VirtMemAllocator,
        sig: i32,
        mut info: [u8; SIGINFO_SIZE],
        exception: Option<(u64, u32, u32)>,
        cause: SignalCause,
    ) -> Result<Option<SignalDelivery>> {
        let id = self.threads.current();
        let action = self.signals[sig as usize];
        match action.handler {
            SIG_IGN => return Ok(None),
            SIG_DFL => {
                // Its action changed since it was caught.
                if !ignored_by_default(sig) && cause != SignalCause::Fault {
                    unsafe {
                        libc::signal(sig, libc::SIG_DFL);
                        libc::kill(libc::getpid(), sig);
                    }
                }
                return Ok(None);
            }
            _ => {}
        }
        let Some(state) = self.threads.thread_signals(id).cloned() else {
            return Ok(None);
        };

        let regs = Registers::save(vcpu)?;
        let oonstack = state.altstack.flags & SS_ONSTACK != 0;
        let switch_stack = action.flags & libc::SA_ONSTACK != 0
            && state.altstack.flags & SS_DISABLE == 0
            && !oonstack;
        let (sp, stack_size) = if switch_stack {
            (state.altstack.sp + state.altstack.size, state.altstack.size)
        } else {
            (regs.sp, 0)
        };
        let frame = (sp - FRAME_SIZE - REDZONE) & !15;
        let uctx = frame + FRAME_UCONTEXT;
        info[0..4].copy_from_slice(&sig.to_le_bytes());
        // Back to the mask from before sigsuspend, if it's what this interrupted.
        let return_mask = state.mask;
        let uc = ucontext(oonstack, return_mask, (frame, stack_size), frame + FRAME_MCONTEXT);
        let mc = mcontext(&regs, exception);
        let written = vma
            .write(frame, &info)
            .and_then(|_| vma.write(uctx, &uc))
            .and_then(|_| vma.write(frame + FRAME_MCONTEXT, &mc));
        if written.is_err() {
            // xnu kills a process whose signal frame can't be written.
            debug!("can't write signal {sig}'s frame at {frame:#x}");
            unsafe {
                libc::signal(libc::SIGILL, libc::SIG_DFL);
                libc::kill(libc::getpid(), libc::SIGILL);
            }
            return Ok(None);
        }

        // The handler runs with what the thread blocked (sigsuspend's mask, if it was in it),
        // the action's mask, and (unless SA_NODEFER) the signal.
        let mut handler_mask = state.effective_mask() | action.mask;
        if action.flags & libc::SA_NODEFER == 0 {
            handler_mask |= bit(sig);
        }
        let token = {
            let secrets = &mut self.token_secrets;
            let signals = self.threads.thread_signals_mut(id).expect("the thread exists");
            if signals.suspended.take().is_some() {
                suspending(id, None);
            }
            if switch_stack {
                signals.altstack.flags |= SS_ONSTACK;
            }
            if signals.pending_sigreturns == 0 {
                signals.token_secret = secrets.next();
            }
            signals.pending_sigreturns += 1;
            uctx ^ signals.token_secret
        };
        self.set_sigmask(id, handler_mask)?;
        if action.flags & libc::SA_RESETHAND != 0 && sig != libc::SIGILL && sig != libc::SIGTRAP {
            self.signals[sig as usize] = Default::default();
            unsafe { libc::signal(sig, libc::SIG_DFL) };
            self.sigaction_changed(sig, false);
        }

        const NZCV: u64 = 0xf000_0000;
        let mut handler_regs = regs.clone();
        handler_regs.x[0] = action.handler;
        handler_regs.x[1] = if action.flags & libc::SA_SIGINFO != 0 {
            UC_FLAVOR
        } else {
            UC_TRAD
        };
        handler_regs.x[2] = sig as u64;
        handler_regs.x[3] = frame;
        handler_regs.x[4] = uctx;
        handler_regs.x[5] = token;
        handler_regs.pc = action.tramp;
        handler_regs.sp = frame;
        handler_regs.cpsr &= !NZCV;
        handler_regs.restore(vcpu)?;
        debug!("delivering signal {sig} ({cause:?}) to thread {id}, handler {:#x}", action.handler);
        Ok(Some(SignalDelivery {
            signal: sig,
            handler: action.handler,
            info,
            interrupted: regs,
            cause,
        }))
    }

    /// Tells the threads which signals the guest wants syscalls restarted after.
    pub(crate) fn update_restarting_signals(&mut self) {
        let restarting = (1..NSIG)
            .filter(|&sig| {
                let action = &self.signals[sig];
                action.handler != SIG_DFL
                    && action.handler != SIG_IGN
                    && action.flags & libc::SA_RESTART != 0
            })
            .fold(0, |bits, sig| bits | bit(sig as i32));
        self.threads.set_restarting_signals(restarting);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_matches_the_kernels() {
        // From xnu's struct user_sigframe64: siginfo, then ucontext, then a 16-byte aligned
        // mcontext.
        assert_eq!(FRAME_MCONTEXT % 16, 0);
        assert_eq!(FRAME_SIZE, 976);
    }

    #[test]
    fn mcontexts_roundtrip() {
        let mut regs = crate::threads::Registers::default();
        for (i, x) in regs.x.iter_mut().enumerate() {
            *x = 0x1000 + i as u64;
        }
        regs.sp = 0x7000;
        regs.pc = 0x8000;
        regs.cpsr = 0x6000_0000;
        regs.q[3] = 0x1234_5678_9abc_def0_1122_3344_5566_7788;
        regs.fpsr = 0x10;
        regs.fpcr = 0x20;
        let mc = mcontext(&regs, None);
        let mut back = crate::threads::Registers {
            cpsr: 0x3c0,
            ..Default::default()
        };
        restore_mcontext(&mc, &mut back);
        assert_eq!(back.x, regs.x);
        assert_eq!((back.sp, back.pc, back.q, back.fpsr, back.fpcr), (regs.sp, regs.pc, regs.q, 0x10, 0x20));
        // Only the condition flags come from the mcontext.
        assert_eq!(back.cpsr, 0x6000_03c0);
    }

    #[test]
    fn ucontexts_roundtrip() {
        let uc = ucontext(true, 0x80, (0x1000, 0x2000), 0xabc0);
        assert_eq!(parse_ucontext(&uc), (true, 0x80, Some(0xabc0)));
    }

    #[test]
    fn faults_stay_the_hosts() {
        assert!(!caught_by_host(libc::SIGSEGV));
        assert!(!caught_by_host(libc::SIGKILL));
        assert!(caught_by_host(libc::SIGCHLD));
        assert!(caught_by_host(libc::SIGINT));
        // Workqueue threads get only faults, SIGKILL/SIGSTOP and SIGPROF.
        assert_eq!(WORKQ_MASK & bit(libc::SIGSEGV), 0);
        assert_ne!(WORKQ_MASK & bit(libc::SIGABRT), 0);
        assert_eq!(WORKQ_MASK & bit(libc::SIGPROF), 0);
    }
}
