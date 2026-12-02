use std::collections::HashSet;
use std::sync::MutexGuard;

use anyhow::Result;

use crate::hyperpom::memory::VirtMemAllocator;

/// The guest's memory (all its threads'), from [`super::ThreadCx::memory`]. Other threads can't
/// touch it while this is held.
pub struct Memory<'a>(pub(super) MutexGuard<'a, VirtMemAllocator>);

/// The least of a thread's stack [`stack_digest`] digests: the bytes from `sp`, frames or not.
const STACK_DIGESTED: u64 = 0x200;

/// The most of a thread's stack [`stack_digest`] digests.
const MAX_STACK_DIGESTED: u64 = 1 << 20;

/// The digest (word-wise FNV-1a) of a thread's stack (see [`stack`]), if its top is mapped.
pub(crate) fn stack_digest(vma: &VirtMemAllocator, sp: u64, fp: u64) -> Option<u64> {
    let stack = stack(vma, sp, fp)?;
    // Whole words: `sp` and frame records are 16-byte aligned.
    let (words, _) = stack.as_chunks::<8>();
    let digest = words.iter().fold(0xcbf2_9ce4_8422_2325u64, |hash, &word| {
        (hash ^ u64::from_le_bytes(word)).wrapping_mul(0x0100_0000_01b3)
    });
    Some(digest)
}

/// A thread's stack from `sp` up to its outermost frame record, found by following the chain of
/// frame records from `fp`: all of its frames, or at least the [`STACK_DIGESTED`] bytes from
/// `sp`, which must be mapped.
fn stack(vma: &VirtMemAllocator, sp: u64, fp: u64) -> Option<Vec<u8>> {
    let mut top = sp + STACK_DIGESTED;
    let mut frame = fp;
    let mut record = [0u8; 16];
    while frame.is_multiple_of(8)
        && frame >= sp
        && frame + 16 - sp <= MAX_STACK_DIGESTED
        && vma.read(frame, &mut record).is_ok()
    {
        top = top.max(frame + 16);
        let caller = u64::from_le_bytes(record[..8].try_into().unwrap());
        if caller <= frame {
            break;
        }
        frame = caller;
    }
    let mut stack = vec![0u8; (top - sp) as usize];
    vma.read(sp, &mut stack).ok()?;
    Some(stack)
}

impl Memory<'_> {
    /// A digest of a thread's stack, for telling apart points in its execution whose registers
    /// are the same (see [`super::Target::stack_digest`]), if its top is mapped. `sp` and `fp`
    /// are the thread's (x29): all its frames count, not just the top, as a loop's state can be
    /// in a frame further up (e.g. the caller of the function called each time around keeps its
    /// index in its frame), and other threads' changes to them (e.g. a thread waiting for another)
    /// happen in the same order on replay.
    pub fn stack_digest(&self, sp: u64, fp: u64) -> Option<u64> {
        stack_digest(&self.0, sp, fp)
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

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::loader::load_macho;
    use crate::test_support::VM_TEST_LOCK;
    use crate::vm::VmManager;

    /// A loop's state can be in a frame far above the stack pointer (e.g. the caller of the
    /// function called each time around), so all the frames count, but not what's above them.
    #[test]
    fn stack_digest_covers_every_frame_and_no_more() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut vm = VmManager::new()?;
        let loader = load_macho(&mut vm, Path::new("/usr/bin/true"), vec![], vec![])?;
        let mut vma = vm.vma();
        let sp = (loader.stack_pointer - 0x10000) & !0xf;
        vma.write(sp, &vec![0xaa; 0x8000])?;
        // Frame records (the caller's record, then the return address), outermost last.
        let (inner, middle, outer) = (sp + 0x100, sp + 0x2000, sp + 0x4000);
        for (record, caller) in [(inner, middle), (middle, outer), (outer, 0)] {
            vma.write(record, &caller.to_le_bytes())?;
            vma.write(record + 8, &0x1234u64.to_le_bytes())?;
        }
        let digest = stack_digest(&vma, sp, inner).unwrap();

        // In the outermost frame, which the top of the stack alone doesn't reach.
        vma.write(outer - 8, &[0xbb])?;
        assert_ne!(stack_digest(&vma, sp, inner).unwrap(), digest);
        vma.write(outer - 8, &[0xaa])?;
        assert_eq!(stack_digest(&vma, sp, inner).unwrap(), digest);

        // Above the outermost frame record.
        vma.write(outer + 0x10, &[0xbb])?;
        assert_eq!(stack_digest(&vma, sp, inner).unwrap(), digest);

        // Without frame records (e.g. fp isn't one), still the top of the stack.
        let unchained = stack_digest(&vma, sp, 0).unwrap();
        vma.write(sp + STACK_DIGESTED - 8, &[0xbb])?;
        assert_ne!(stack_digest(&vma, sp, 0).unwrap(), unchained);
        Ok(())
    }
}
