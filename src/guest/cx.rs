use std::sync::MutexGuard;

use anyhow::Result;

use super::{
    Checkpoint, GuestMemoryChanges, Memory, Registers, Symbolication, ThreadId, ThreadingModel,
    Watchpoint,
};
use crate::applevisor as av;
use crate::signals::{SignalDelivery, SIGINFO_SIZE};
use crate::loader::Loader;
use crate::runner::GuestThread;
use crate::trap::DefaultTrapHandler;
use crate::vm::VmManager;

/// Hardware breakpoint slot finding [`super::Slice::At`] targets uses; hooks get the others.
pub(super) const LANDING_SLOT: usize = 0;

/// A guest thread, as [`super::Hooks`] and [`super::Scheduler`] see it: its registers and
/// memory, debugging aids, and checkpoints.
pub struct ThreadCx<'a> {
    pub(super) vm: &'a mut VmManager,
    pub(super) thread: &'a GuestThread,
    pub(super) loader: &'a Loader,
    /// Whether [`Self::restore`] was called, so whatever was under way no longer is.
    pub(super) restored: bool,
}

impl ThreadCx<'_> {
    /// The guest thread (time-shared: the one on the vCPU).
    pub fn thread(&self) -> ThreadId {
        self.thread.current_thread()
    }

    /// Its registers, as it'll resume with them (in a syscall: as it made it).
    pub fn registers(&self) -> Result<Registers> {
        const PSTATE_MODE: u64 = 0xf;
        if self.vm.vcpu.get_reg(av::Reg::CPSR)? & PSTATE_MODE != 0 {
            // In appbox's exception vectors, on the way to a syscall.
            Registers::save_at_syscall(&self.vm.vcpu)
        } else {
            Registers::save(&self.vm.vcpu)
        }
    }

    /// Replaces the registers it resumes with.
    pub fn set_registers(&mut self, registers: &Registers) -> Result<()> {
        registers.restore(&self.vm.vcpu)
    }

    /// Guest memory (the whole guest's).
    pub fn memory(&self) -> Memory<'_> {
        Memory(self.vm.vma())
    }

    /// The vCPU it's on, for what this doesn't cover.
    pub fn vcpu(&self) -> &av::Vcpu {
        &self.vm.vcpu
    }

    pub fn symbolicate(&self, addr: u64) -> Option<Symbolication> {
        self.loader.symbolicate(addr)
    }

    /// Its call stack's return addresses, innermost first (at most `depth`).
    pub fn stack(&self, depth: usize) -> Vec<u64> {
        crate::unwind_user_stack(self.vm, depth)
    }

    /// The instructions the guest has retired on this vCPU, as an upper bound, if counting (see
    /// [`super::GuestBuilder::count_instructions`]).
    pub fn guest_instructions(&self) -> u64 {
        self.vm.guest_instructions()
    }

    /// Whether another thread could run (or might, once events arrive).
    pub fn contended(&self) -> bool {
        self.handler().contended()
    }

    /// How the guest's threads run (which a guest spawned inherits, whatever its embedder asked
    /// for).
    pub fn threading(&self) -> ThreadingModel {
        self.handler().threading()
    }

    fn handler(&self) -> MutexGuard<'_, DefaultTrapHandler> {
        self.thread.handler()
    }

    /// Delivers signal `signal` with `info` (a `siginfo_t`) to the thread, as the kernel would
    /// have one sent to it, whatever its mask: it's then at the start of its handler (see
    /// [`super::SignalDelivery`]), or (`None`) the signal was ignored. For embedders that deliver
    /// signals themselves, e.g. replaying ones delivered while recording (see
    /// [`super::GuestBuilder::catch_host_signals`]). Only between instructions, not in a syscall.
    pub fn deliver_signal(
        &mut self,
        signal: i32,
        info: &[u8; SIGINFO_SIZE],
    ) -> Result<Option<SignalDelivery>> {
        self.thread.inject_signal(self.vm, signal, *info)
    }

    /// Allocates `size` bytes of guest memory on the guest's behalf, as appbox does for e.g.
    /// thread stacks (see [`Self::take_guest_memory_changes`]).
    pub fn allocate_guest_memory(&mut self, size: u64) -> Result<u64> {
        self.handler().allocate_guest_memory(&mut self.vm.vma(), size)
    }

    /// Memory appbox allocated or wrote on the guest's behalf since last asked, beyond what
    /// syscalls' arguments point to (e.g. workqueue threads' stacks), and host memory the kernel
    /// mapped for it.
    pub fn take_guest_memory_changes(&mut self) -> GuestMemoryChanges {
        self.handler().take_guest_memory_changes()
    }

    /// Reads host memory at `addr`, e.g. what [`GuestMemoryChanges::host_mappings`] reports
    /// (which may not be in the VM yet). Fails if it isn't all readable.
    pub fn read_host_memory(&self, addr: u64, len: usize) -> Result<Vec<u8>> {
        let mut contents = vec![0; len];
        anyhow::ensure!(
            crate::mach::read_host(addr, &mut contents),
            "host memory {addr:#x}+{len:#x} isn't readable"
        );
        Ok(contents)
    }

    /// Deallocates guest memory at `addr..addr + size` (host page aligned), e.g. what
    /// [`GuestMemoryChanges::deallocations`] reported when recording.
    pub fn deallocate_guest_memory(&mut self, addr: u64, size: u64) -> Result<()> {
        let loader = self.loader;
        self.handler()
            .deallocate_guest_memory(&mut self.vm.vma(), loader, addr, size)
    }

    /// Makes syscall `num` with `args` on the host for the guest, there and then (even one that
    /// blocks), e.g. replaying one that blocked when recorded. Descriptors it opens or closes
    /// count as the guest's, as if the guest had made it, so that e.g. restoring a checkpoint
    /// undoes them. Not for syscalls that map or unmap memory.
    pub fn forward_syscall(&mut self, num: u64, args: &[u64; 16]) -> super::Returned {
        let (x0, x1, flags) = self
            .handler()
            .forward_for_guest(&self.vm.vma(), num, args);
        super::Returned { x0, x1, flags }
    }

    /// Counts descriptors `fds`, which the embedder opened, as the guest's: e.g. ones standing
    /// in for descriptors another process gave the guest when recording. Restoring a checkpoint
    /// from before closes them, and one from after they're closed opens them again.
    pub fn adopt_descriptors(&mut self, fds: &[i32]) {
        self.handler().adopt_descriptors(fds);
    }

    /// Closes the guest's descriptor `fd`, as the guest closing it would (so restoring a
    /// checkpoint from before opens it again).
    pub fn close_descriptor(&mut self, fd: i32) -> Result<()> {
        self.handler().close_descriptor(fd)?;
        Ok(())
    }

    /// Maps `contents` at `addr` (host page aligned) as guest memory, replacing what was there,
    /// e.g. to put back what [`GuestMemoryChanges::host_mappings`] reported when recording.
    pub fn map_guest_memory(&mut self, addr: u64, contents: &[u8]) -> Result<()> {
        self.handler()
            .map_guest_memory(&mut self.vm.vma(), addr, contents)
    }

    /// Stops threads with [`super::Stop::Breakpoint`] whenever they're about to execute `addr`:
    /// with a hardware breakpoint while there are any left, then with a `brk` planted there
    /// (which reads of guest memory don't see). Hardware breakpoints are the thread's own vCPU's,
    /// so in parallel only planted ones stop other threads.
    pub fn add_breakpoint(&mut self, addr: u64) -> Result<()> {
        if self.breakpoints().contains(&addr) {
            return Ok(());
        }
        let hardware = self.vm.hardware_breakpoints();
        let free = (LANDING_SLOT + 1..self.vm.breakpoint_slots()?)
            .find(|&slot| hardware.get(slot).is_none_or(Option::is_none));
        match free {
            Some(slot) => self.vm.set_hardware_breakpoint_slot(slot, Some(addr)),
            None => Ok(self.vm.vma().plant_breakpoint(addr)?),
        }
    }

    pub fn remove_breakpoint(&mut self, addr: u64) -> Result<()> {
        let slot = self.vm.hardware_breakpoints().iter().position(|&b| b == Some(addr));
        if let Some(slot) = slot.filter(|&slot| slot != LANDING_SLOT) {
            return self.vm.set_hardware_breakpoint_slot(slot, None);
        }
        anyhow::ensure!(
            self.vm.vma().remove_breakpoint(addr)?,
            "no breakpoint at {addr:#x}"
        );
        Ok(())
    }

    /// The addresses of the breakpoints added with [`Self::add_breakpoint`].
    pub fn breakpoints(&self) -> Vec<u64> {
        let hardware = self.vm.hardware_breakpoints();
        let hardware = hardware.iter().skip(LANDING_SLOT + 1).flatten().copied();
        hardware.chain(self.vm.vma().planted_breakpoints()).collect()
    }

    /// Stops the thread with [`super::Stop::Watchpoint`] right after it accesses what
    /// `watchpoint` covers, with one of its vCPU's few hardware watchpoints.
    pub fn add_watchpoint(&mut self, watchpoint: Watchpoint) -> Result<()> {
        let watchpoints = self.vm.hardware_watchpoints().to_vec();
        if watchpoints.contains(&Some(watchpoint)) {
            return Ok(());
        }
        let free = (0..self.vm.watchpoint_slots()?)
            .find(|&slot| watchpoints.get(slot).is_none_or(Option::is_none))
            .ok_or_else(|| anyhow::anyhow!("no hardware watchpoints left"))?;
        self.vm.set_hardware_watchpoint(free, Some(watchpoint))
    }

    pub fn remove_watchpoint(&mut self, watchpoint: Watchpoint) -> Result<()> {
        let slot = self.vm.hardware_watchpoints().iter().position(|&w| w == Some(watchpoint));
        let slot = slot.ok_or_else(|| anyhow::anyhow!("no such watchpoint"))?;
        self.vm.set_hardware_watchpoint(slot, None)
    }

    pub fn watchpoints(&self) -> Vec<Watchpoint> {
        self.vm.hardware_watchpoints().iter().flatten().copied().collect()
    }

    /// Records the guest's state, to [`Self::restore`] later. Only for a time-shared guest with a
    /// single thread.
    pub fn checkpoint(&mut self) -> Result<Checkpoint> {
        let thread = self.thread;
        thread.handler().checkpoint(self.vm)
    }

    /// Puts the guest back how it was at `checkpoint`, discarding later checkpoints. Whatever
    /// was under way (e.g. a syscall being handled, or a slice) is abandoned: once the hook
    /// returns, the thread resumes from the checkpoint.
    pub fn restore(&mut self, checkpoint: &Checkpoint) -> Result<()> {
        let thread = self.thread;
        thread.handler().restore(self.vm, checkpoint)?;
        self.restored = true;
        Ok(())
    }

    /// Forgets `checkpoint`, which can't be restored any more (but those around it still can).
    pub fn discard_checkpoint(&mut self, checkpoint: &Checkpoint) -> Result<()> {
        let thread = self.thread;
        thread.handler().discard_checkpoint(self.vm, checkpoint)
    }
}
