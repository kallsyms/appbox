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
//! - os_log turned off from the process's start (see `respawn`): otherwise Hypervisor.framework
//!   crashes it creating a vCPU, in libtrace, whose memory the child doesn't inherit.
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
enum Side {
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
        Ok(Side::Child) => {
            crate::respawn::turn_os_log_off_again();
            return Ok(Forked::Child(suspended));
        }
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

/// Forks the host process, which must have no VM or vCPUs.
fn fork_host() -> Result<Side, nix::errno::Errno> {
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
    match unsafe { nix::unistd::fork() }? {
        nix::unistd::ForkResult::Parent { child } => Ok(Side::Parent(child)),
        nix::unistd::ForkResult::Child => Ok(Side::Child),
    }
}
