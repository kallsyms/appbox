//! A guest's `fork()`, which forks the host process.
//!
//! Forking (or execing) a process with a VM or a vCPU panics the kernel, so the trap handler
//! returns [`ExitKind::Fork`](crate::hyperpom::crash::ExitKind::Fork) instead, with the forking
//! thread blocked in its syscall. Once every guest thread is off its vCPU (in parallel, each saving
//! its registers as the VM stops them), the caller runs [`fork`]: it destroys the vCPU and VM,
//! keeping guest memory, which is ordinary host memory (page tables included), forks, and gives
//! each side a new VM with that memory in it. The child's is the kernel's copy-on-write copy of the
//! parent's, as for any fork.
//!
//! Then the forking thread's `fork()` returns, as the kernel's does: the child's pid and 0 in x1 in
//! the parent, and the child's own pid and 1 in x1 in the child. In the child it's the only
//! thread, with new host threads to serve it (and run it, see [`resume_child`]), since the
//! parent's aren't there.
//!
//! The child needs two things from the host process that a plain fork doesn't give it:
//! - The names of the parent's os_log objects, which creating a vCPU looks up (see
//!   [`FirehoseBuffer`]).
//! - A host thread that has never parked to carry on with (see [`resume_child`]).
//!
//! This is deliberately pessimistic: stopping the world and tearing down the whole VM (in the
//! parent too) is the surest way of never forking with Hypervisor.framework state around, which
//! risks panicking the host kernel. It can probably be improved, e.g. to not stop the other
//! threads, or not rebuild the parent's VM, once it's known exactly what the kernel does with a
//! VM and vCPUs on fork.

use std::io::Write;

use anyhow::Result;
use log::debug;

use crate::guest::Returned;
use crate::trap::DefaultTrapHandler;
use crate::vm::{SuspendedVm, VmManager};

/// The host process's side of a fork.
pub(crate) enum Side {
    Parent(nix::unistd::Pid),
    Child,
}

/// How a fork turned out for the host process.
pub(crate) enum Forked {
    /// The parent, carrying on with this VM, its forking thread's `fork()` having returned this.
    Parent(VmManager, Returned),
    /// The child, which [`resume_child`] carries on, on a new host thread.
    Child(SuspendedVm),
}

/// Forks the guest in `vm`, whose current thread (in `handler`) is blocked in `fork()`, and
/// which is the only vCPU left.
pub(crate) fn fork(vm: VmManager, handler: &mut DefaultTrapHandler) -> Result<Forked> {
    let forker = handler.current_thread();
    let suspended = vm.suspend()?;
    let returned = match fork_host() {
        Ok(Side::Parent(child)) => {
            debug!("thread {forker} forked child {child}");
            Returned::ok(child.as_raw() as u64)
        }
        Ok(Side::Child) => return Ok(Forked::Child(suspended)),
        Err(errno) => Returned::errno(errno as i32),
    };
    Ok(Forked::Parent(resume(suspended, handler, returned)?, returned))
}

/// Carries on in the child of a fork, on a host thread that has never parked: the forking one
/// has, which (in Rust's std, on Apple platforms) waits on a dispatch semaphore whose Mach
/// semaphore the child doesn't have, so libdispatch crashes the child if it parks again. Returns
/// the VM to carry on with and what the forking thread's `fork()` returned.
pub(crate) fn resume_child(
    mut suspended: SuspendedVm,
    handler: &mut DefaultTrapHandler,
) -> Result<(VmManager, Returned)> {
    debug!("forked from thread {}", handler.current_thread());
    handler.prepare_for_fork_child()?;
    // The kernel left out what the guest mapped VM_INHERIT_NONE (e.g. its own libtrace buffer),
    // so mapping it into the child's VM would fail (hv_vm_map: HV_ERROR): drop it from the
    // guest's memory too, as the kernel did.
    handler.forget_uninherited_memory(suspended.vma())?;
    // And what the kernel mapped for it that appbox only found when it faulted on it.
    suspended.vma().forget_uninherited_1to1()?;
    let returned = Returned {
        x0: std::process::id() as u64,
        x1: 1,
        flags: 0,
    };
    Ok((resume(suspended, handler, returned)?, returned))
}

/// Puts `suspended` in a new VM, with the forking thread (the current one) back on its vCPU,
/// its `fork()` having returned `returned`.
fn resume(
    suspended: SuspendedVm,
    handler: &mut DefaultTrapHandler,
    returned: Returned,
) -> Result<VmManager> {
    let forker = handler.current_thread();
    handler
        .threads
        .wake(forker, (returned.x0, returned.x1, returned.flags));
    let vm = VmManager::resume(suspended)?;
    let regs = handler
        .threads
        .take_runnable(forker)
        .ok_or_else(|| anyhow::anyhow!("forking thread {forker} isn't runnable"))?;
    regs.restore(&vm.vcpu)?;
    Ok(vm)
}

/// Activity Tracing's VM tag, which the firehose buffer has.
const VM_MEMORY_GENEALOGY: u32 = 78;

unsafe extern "C" {
    // libdispatch SPI (os/voucher_activity_private.h): the part of this process's firehose buffer
    // that libtrace keeps its os_log objects' names in.
    fn voucher_activity_get_metadata_buffer(length: *mut usize) -> *mut std::ffi::c_void;
}

/// This process's firehose buffer (os_log's shared memory with logd), made inherited by a fork's
/// child.
///
/// libtrace caches the os_log objects `os_log_create` makes, in a hash table looked up by
/// subsystem and category, but keeps their names in the firehose buffer. libdispatch maps that
/// `VM_INHERIT_NONE` and makes a new one in a fork's child when it's next used, but the cache is
/// ordinary memory, inherited as is. So in the child, the first `os_log_create` whose lookup
/// passes one of the parent's objects reads a name from where the parent's buffer was: a
/// SIGSEGV if nothing's there, a SIGBUS if something unreadable is (e.g. a guard page), and
/// nothing at all if the child's new buffer happened to land there first. Hypervisor.framework
/// makes an os_log object for each vCPU it creates, with the same name each time, so the child's
/// first vCPU crashes in `_os_log_find` depending on what the child mapped since the fork.
///
/// This isn't Hypervisor.framework's or appbox's doing: any program that uses os_log, forks, and
/// calls `os_log_create` in the child crashes the same way. Only async-signal-safe functions are
/// supported between fork and exec, which os_log isn't, so it's ours to deal with.
///
/// Inheriting a copy of the buffer keeps the parent's names readable in the child. Its own
/// buffer is a new one, so logd never sees the copy.
struct FirehoseBuffer {
    start: u64,
    size: u64,
}

impl FirehoseBuffer {
    /// Makes this process's firehose buffer inherited by a fork's child, if there is one (there
    /// isn't with os_log off, e.g. `OS_ACTIVITY_MODE=disable`).
    fn inherit() -> Option<Self> {
        let mut length = 0;
        let metadata = unsafe { voucher_activity_get_metadata_buffer(&mut length) } as u64;
        if metadata == 0 {
            return None;
        }
        let (start, size, info) = crate::mach::region_info(metadata)?;
        if start > metadata || info.user_tag != VM_MEMORY_GENEALOGY {
            debug!("os_log metadata at {metadata:#x} isn't in a firehose buffer");
            return None;
        }
        Self::set_inheritance(start, size, crate::mach::VM_INHERIT_COPY);
        Some(Self { start, size })
    }

    /// Back to not being inherited, as libdispatch maps it, once the parent has forked. The child
    /// leaves its copy inherited, since its os_log objects' names stay there, for its own forks.
    fn restore(self) {
        Self::set_inheritance(self.start, self.size, crate::mach::VM_INHERIT_NONE);
    }

    fn set_inheritance(start: u64, size: u64, inheritance: u32) {
        let kr = unsafe {
            crate::mach::mach_vm_inherit(nix::libc::mach_task_self(), start, size, inheritance)
        };
        if kr != crate::mach::KERN_SUCCESS {
            debug!("mach_vm_inherit({start:#x}+{size:#x}, {inheritance}): {kr:#x}");
        }
    }
}

/// Forks the host process, which must have no VM or vCPUs.
pub(crate) fn fork_host() -> Result<Side, nix::errno::Errno> {
    assert!(
        crate::vm::no_vm(),
        "forking with a VM or vCPU would panic the kernel"
    );
    // Not to be written twice.
    let _ = std::io::stdout().flush();
    // Locks other host threads (e.g. syscall proxies) may take, which the child would find held
    // by threads it doesn't have.
    let _stdout = std::io::stdout().lock();
    let _stderr = std::io::stderr().lock();
    let _unmapped = crate::vm::lock_unmapped_host_memory();
    let firehose = FirehoseBuffer::inherit();
    let forked = unsafe { nix::unistd::fork() };
    if let Some(firehose) = firehose {
        if !matches!(forked, Ok(nix::unistd::ForkResult::Child)) {
            firehose.restore();
        }
    }
    match forked? {
        nix::unistd::ForkResult::Parent { child } => Ok(Side::Parent(child)),
        nix::unistd::ForkResult::Child => Ok(Side::Child),
    }
}
