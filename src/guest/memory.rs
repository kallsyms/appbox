use std::collections::HashSet;
use std::sync::MutexGuard;

use anyhow::Result;

use crate::hyperpom::memory::VirtMemAllocator;

/// The guest's memory (all its threads'), from [`super::ThreadCx::memory`]. Other threads can't
/// touch it while this is held.
pub struct Memory<'a>(pub(super) MutexGuard<'a, VirtMemAllocator>);

/// How much of a thread's stack [`Memory::stack_digest`] digests.
const STACK_DIGESTED: usize = 0x200;

/// The digest (FNV-1a) of the [`STACK_DIGESTED`] bytes of guest memory from `sp`, if they're
/// mapped.
pub(crate) fn stack_digest(vma: &VirtMemAllocator, sp: u64) -> Option<u64> {
    let mut stack = [0u8; STACK_DIGESTED];
    vma.read(sp, &mut stack).ok()?;
    Some(stack.iter().fold(0xcbf2_9ce4_8422_2325u64, |hash, &byte| {
        (hash ^ byte as u64).wrapping_mul(0x0100_0000_01b3)
    }))
}

impl Memory<'_> {
    /// A digest of the stack from `sp` (the top of a thread's stack, which only it changes), for
    /// telling apart points in a thread's execution whose registers are the same (see
    /// [`super::Target::stack_digest`]), if it's mapped.
    pub fn stack_digest(&self, sp: u64) -> Option<u64> {
        stack_digest(&self.0, sp)
    }

    /// Fills `buf` from guest address `addr`.
    pub fn read(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        self.0.read(addr, buf)?;
        Ok(())
    }

    pub fn read_byte(&self, addr: u64) -> Result<u8> {
        Ok(self.0.read_byte(addr)?)
    }

    /// Writes `data` at guest address `addr` (so that checkpoints see it).
    pub fn write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        self.0.log_host_write(addr, data.len());
        self.0.write(addr, data)?;
        Ok(())
    }

    /// Like [`Self::write`], for code the guest may already have run (e.g. to plant a breakpoint
    /// instruction), which the vCPUs' instruction caches must then forget.
    pub fn write_code(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        self.0.log_host_write(addr, data.len());
        self.0.write_code(addr, data)?;
        Ok(())
    }

    /// Whether guest address `addr` is mapped.
    pub fn is_mapped(&self, addr: u64) -> bool {
        self.0.host_addr(addr).is_ok()
    }

    /// The pages `pointers` point into, and those that pointers found there point into in turn:
    /// what a syscall given `pointers` as arguments might access.
    pub fn pages_reachable(&self, pointers: &[u64]) -> HashSet<u64> {
        crate::trap::explore_pointers(&self.0, pointers)
    }

    /// The pages syscall `num` given `args` might write (see [`Self::pages_reachable`]), which for
    /// common syscalls known to only write through their arguments is only what those point to.
    pub fn pages_syscall_may_write(&self, num: u64, args: &[u64; 16]) -> HashSet<u64> {
        crate::trap::pages_syscall_may_write(&self.0, num, args)
    }
}
