use crate::hyperpom::applevisor as av;
use crate::hyperpom::caches::Caches;
use crate::hyperpom::exceptions::ExceptionClass;
pub use crate::hyperpom::memory::MemoryCheckpoint;
use crate::hyperpom::memory::{PhysMemAllocator, VirtMemAllocator};
use anyhow::Result;
use mmap_fixed_fixed::MemoryMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

mod exclusive;

pub enum VmRunResult {
    Svc,
    /// A `brk` in the guest's own code.
    Brk,
    /// The timer set with [`VmManager::arm_timer`] (or [`arm_vtimer`]) went off.
    Timer,
    /// The guest reached the address of a hardware breakpoint (see
    /// [`VmManager::set_hardware_breakpoint_slot`]) or of one planted in its code (see
    /// [`VirtMemAllocator::plant_breakpoint`]).
    Breakpoint,
    /// The guest executed the instruction [`VmManager::single_step`] was asked for.
    Step,
    /// The guest is about to access `addr`, watched with [`VmManager::set_hardware_watchpoint`].
    /// The access hasn't happened: stepping over it with [`VmManager::single_step`] completes it.
    Watchpoint {
        addr: u64,
    },
    /// The VM is being shut down (see [`SharedVm::stop`]): stop running this vCPU.
    Stopped,
    Other(av::VcpuExit),
}

unsafe extern "C" {
    fn thread_selfcounts(kind: i32, buf: *mut u64, size: usize) -> i32;
}

/// Instructions the calling thread has retired, including guest instructions its vCPU ran.
fn thread_instructions() -> u64 {
    // THSC_CPI: { instructions, cycles }. See bsd/sys/resource_private.h in xnu.
    let mut counts = [0u64; 2];
    let ret = unsafe { thread_selfcounts(1, counts.as_mut_ptr(), std::mem::size_of_val(&counts)) };
    assert_eq!(
        ret,
        0,
        "thread_selfcounts: {}",
        std::io::Error::last_os_error()
    );
    counts[0]
}

fn mach_ticks(duration: Duration) -> u64 {
    let mut timebase = nix::libc::mach_timebase_info { numer: 0, denom: 0 };
    unsafe { nix::libc::mach_timebase_info(&mut timebase) };
    (duration.as_nanos() * timebase.denom as u128 / timebase.numer as u128) as u64
}

/// Has `vcpu`'s run return [`VmRunResult::Timer`] once `after` has passed. This uses the guest's
/// virtual timer, which macOS guests don't use themselves, so it fires on the vCPU's own core:
/// much more promptly than another thread could interrupt it.
pub fn arm_vtimer(vcpu: &av::Vcpu, after: Duration) -> Result<()> {
    let now = unsafe { nix::libc::mach_absolute_time() } - vcpu.get_vtimer_offset()?;
    vcpu.set_sys_reg(av::SysReg::CNTV_CVAL_EL0, now + mach_ticks(after))?;
    vcpu.set_sys_reg(av::SysReg::CNTV_CTL_EL0, CNTV_CTL_ENABLE)?;
    // Hypervisor.framework masks the timer each time it fires.
    vcpu.set_vtimer_mask(false)?;
    Ok(())
}

pub fn disarm_vtimer(vcpu: &av::Vcpu) -> Result<()> {
    vcpu.set_sys_reg(av::SysReg::CNTV_CTL_EL0, 0)?;
    Ok(())
}

const CNTV_CTL_ENABLE: u64 = 1;

/// Host memory the guest got from a syscall without appbox choosing where, e.g. a mach message's
/// out-of-line memory, which the kernel puts anywhere. Syscalls can finish on any host thread
/// (see `threads`), none of which may have the VM to hand, so whichever vCPU runs next maps it.
static UNMAPPED_HOST_MEMORY: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());
static HAS_UNMAPPED_HOST_MEMORY: AtomicBool = AtomicBool::new(false);

/// Host ranges appbox reserves for the guest to map into later (e.g. the fixed mapping pool),
/// which [`VmManager::map_host_memory_on_fault`] leaves alone: what the guest has mapped there is
/// in the VM already, and the rest is a fault, as it'd natively be.
static RESERVED_FOR_GUEST: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// Whether [`VmManager::map_host_memory_on_fault`] does (see
/// [`crate::guest::GuestBuilder::map_host_memory_on_fault`]).
static MAPPING_HOST_MEMORY_ON_FAULT: AtomicBool = AtomicBool::new(true);

/// Turns [`VmManager::map_host_memory_on_fault`] on or off.
pub(crate) fn map_host_memory_on_fault(map: bool) {
    MAPPING_HOST_MEMORY_ON_FAULT.store(map, Ordering::Relaxed);
}

/// Whether to collect [`HOST_MAPPINGS`] (see [`crate::guest::GuestBuilder::report_host_mappings`]),
/// which otherwise nobody would take.
static REPORTING_HOST_MAPPINGS: AtomicBool = AtomicBool::new(false);
/// Host memory brought into the VM that the guest didn't allocate through appbox, since last
/// taken (see [`take_host_mappings`]), with its contents as it was brought in.
static HOST_MAPPINGS: Mutex<Vec<(u64, Vec<u8>)>> = Mutex::new(Vec::new());

/// Starts (or stops) collecting what [`take_host_mappings`] returns.
pub(crate) fn report_host_mappings(report: bool) {
    REPORTING_HOST_MAPPINGS.store(report, Ordering::Relaxed);
}

/// Notes host memory `addr..addr + size` the kernel mapped for the guest without it allocating it
/// through appbox (e.g. out-of-line message memory, a memory object it mapped, or what it found
/// by faulting on it), for [`take_host_mappings`].
pub(crate) fn note_host_mapping(addr: u64, size: u64) {
    if !reporting_host_mappings() {
        return;
    }
    // As it is now, which is what the guest first sees (later, it may have changed).
    let mut contents = vec![0; size as usize];
    for (i, page) in contents.chunks_mut(HOST_PAGE_SIZE as usize).enumerate() {
        // Pages it can't read (e.g. guard pages) are left zero.
        crate::mach::read_host(addr + i as u64 * HOST_PAGE_SIZE, page);
    }
    lock(&HOST_MAPPINGS).push((addr, contents));
}

/// [`note_host_mapping`] for host memory `vma` maps already, with what the guest sees there:
/// for a copy (see [`map_host_region`]), the copy, which another task may have written to the
/// host memory since it was made (e.g. a daemon still filling in what it just mapped).
pub(crate) fn note_host_mapping_seen(vma: &VirtMemAllocator, addr: u64, size: u64) {
    if !reporting_host_mappings() {
        return;
    }
    let mut contents = vec![0; size as usize];
    for (i, page) in contents.chunks_mut(HOST_PAGE_SIZE as usize).enumerate() {
        let page_addr = addr + i as u64 * HOST_PAGE_SIZE;
        if vma.read(page_addr, page).is_err() {
            crate::mach::read_host(page_addr, page);
        }
    }
    lock(&HOST_MAPPINGS).push((addr, contents));
}

/// Whether [`note_host_mapping`] is collecting what it's told.
pub(crate) fn reporting_host_mappings() -> bool {
    REPORTING_HOST_MAPPINGS.load(Ordering::Relaxed)
}

/// The host memory [`note_host_mapping`] noted since last asked, oldest first, with its contents.
pub(crate) fn take_host_mappings() -> Vec<(u64, Vec<u8>)> {
    std::mem::take(&mut *lock(&HOST_MAPPINGS))
}

/// Notes that appbox has reserved host memory `addr..addr + size` for the guest to map into.
pub(crate) fn reserved_for_guest(addr: u64, size: u64) {
    lock(&RESERVED_FOR_GUEST).push((addr, size));
}

/// The most of a host region [`VmManager::map_host_memory_on_fault`] maps at once, around the
/// fault.
const HOST_MEMORY_FAULT_WINDOW: u64 = 0x200_0000;

/// VM tags of host memory that's appbox's own, never the guest's: the guest's malloc and stack
/// memory came from syscalls appbox handled, so it's mapped already.
const APPBOX_OWN_VM_TAGS: std::ops::RangeInclusive<u32> = 1..=13; // VM_MEMORY_MALLOC*
const VM_MEMORY_STACK: u32 = 30;

const VM_PROT_EXECUTE: i32 = 0x4;
// vm_region_submap_info_64's share_mode.
const SM_SHARED: u8 = 4;
const SM_TRUESHARED: u8 = 5;
const SM_SHARED_ALIASED: u8 = 7;

const ESR_EC_INSTRUCTION_ABORT_LOWER_EL: u64 = 0b100000;
const ESR_EC_DATA_ABORT_LOWER_EL: u64 = 0b100100;
const ESR_FSC_MASK: u64 = 0x3f;
/// A translation fault, at any level.
const ESR_FSC_TRANSLATION: u64 = 0b000100;

/// The most shared memory [`map_host_region`] syncs (see
/// [`PageTableManager::map_1to1_synced`](crate::hyperpom::memory::PageTableManager::map_1to1_synced))
/// rather than mapping directly, reporting host mappings: each sync compares it all, and larger
/// regions (e.g. IOSurfaces, the window's pixels) are what the guest only hands over.
const MAX_SYNCED_SIZE: u64 = 0x10_0000;

/// Maps host memory `addr..addr + size`, within one host region described by `info`, into the
/// VM 1:1, however `hv_vm_map` will take it:
/// - Never pages SPTM may have typed executable: `hv_vm_map` panics the kernel on those (see
///   `PageTableManager::map_1to1`). Those of a shared mapping of a file may be (mapped executable
///   elsewhere), so the VM gets a copy of them instead (`map_1to1_shadowed`), refreshed before the
///   guest runs. So does executable memory (e.g. code remapped from a library), refreshed only if
///   it's shared.
/// - Other shared memory is mapped as is, or, if its maximum protection doesn't allow writing
///   (which `hv_vm_map` refuses, even read-only), as a refreshed copy too. Reporting host
///   mappings, writable shared memory (up to [`MAX_SYNCED_SIZE`], and not also mapped elsewhere
///   in this task) is a copy synced both ways at syscalls (`map_1to1_synced`), so the guest sees
///   other tasks' writes only where they're reported.
/// - Private memory gets private copies as the guest touches it (`map_1to1_lazy`), which needs it
///   writable. Read-only, it's copied once: a private mapping doesn't change underneath.
pub(crate) fn map_host_region(
    vma: &mut VirtMemAllocator,
    addr: u64,
    size: usize,
    info: &crate::mach::RegionInfo,
) -> Result<()> {
    let protection = info.protection;
    let writable = protection & crate::mach::VM_PROT_WRITE != 0;
    let shared = matches!(info.share_mode, SM_SHARED | SM_TRUESHARED | SM_SHARED_ALIASED);
    let mapped = if protection == 0 {
        anyhow::bail!("it's inaccessible")
    } else if protection & VM_PROT_EXECUTE != 0 {
        // E.g. code remapped from a library (objc's trampolines), typed executable.
        vma.map_1to1_shadowed(addr, size, shared)
    } else if shared {
        if info.external_pager != 0 || info.max_protection & crate::mach::VM_PROT_WRITE == 0 {
            vma.map_1to1_shadowed(addr, size, true)
        } else if reporting_host_mappings()
            && size as u64 <= MAX_SYNCED_SIZE
            // Mapped twice in this task (e.g. a ring buffer made contiguous with mach_vm_remap),
            // a copy of each wouldn't be the same memory.
            && !crate::mach::aliased_elsewhere(addr, size as u64)
        {
            // Other tasks write to it too, which the guest must only see where it's reported.
            log::debug!("syncing shared host memory {addr:#x}+{size:#x}");
            vma.map_1to1_synced(addr, size, writable)
        } else {
            if reporting_host_mappings() {
                log::debug!("mapping shared host memory {addr:#x}+{size:#x} as is, unsynced");
            }
            vma.map_1to1_host(addr, size, writable)
        }
    } else if writable {
        vma.map_1to1_lazy(addr, size, av::MemPerms::RWX)
    } else {
        vma.map_1to1_shadowed(addr, size, false)
    };
    if let Err(e) = mapped {
        let _ = vma.unmap_1to1(addr, size);
        return Err(e.into());
    }
    Ok(())
}

/// Maps the host memory in `start..end` (page aligned) into the VM 1:1, each host region in it as
/// [`map_host_region`] can, replacing what the VM had there. What it can't map is left out, for
/// the guest to fault on.
pub(crate) fn map_host_range(vma: &mut VirtMemAllocator, start: u64, end: u64) {
    let mut at = start;
    while at < end {
        let Some((region_start, region_size, info)) = crate::mach::region_info(at) else {
            break;
        };
        let from = region_start.max(at);
        let to = (region_start + region_size).min(end);
        if from < to {
            if let Err(e) = map_host_region(vma, from, (to - from) as usize, &info) {
                log::debug!("not mapping host memory {from:#x}+{:#x}: {e}", to - from);
            }
        }
        at = region_start + region_size;
    }
}

/// Holds [`map_before_next_run`]'s lock, e.g. so no other host thread holds it as the process
/// forks.
pub(crate) fn lock_unmapped_host_memory() -> MutexGuard<'static, Vec<(u64, u64)>> {
    lock(&UNMAPPED_HOST_MEMORY)
}

/// Has host memory at `addr` mapped 1:1 into the VM before any guest thread runs again.
pub(crate) fn map_before_next_run(addr: u64, size: u64) {
    note_host_mapping(addr, size);
    lock(&UNMAPPED_HOST_MEMORY).push((addr, size));
    HAS_UNMAPPED_HOST_MEMORY.store(true, Ordering::Release);
}

const HOST_PAGE_SIZE: u64 = 0x4000;

// A trapped MSR/MRS's ISS (see the Arm ARM's ESR_ELx, EC 0b011000): Op0, Op2, Op1, CRn, Rt, CRm
// and the direction, 1 for a read.
const ISS_MASK: u64 = 0x1ff_ffff;
const ISS_SYSREG_RT: u64 = 0x1f << 5;

const fn mrs_iss(op0: u64, op1: u64, crn: u64, crm: u64, op2: u64) -> u64 {
    op0 << 20 | op2 << 17 | op1 << 14 | crn << 10 | crm << 1 | 1
}

const MRS_CNTFRQ_EL0: u64 = mrs_iss(3, 3, 14, 0, 0);
const MRS_CNTPCT_EL0: u64 = mrs_iss(3, 3, 14, 0, 1);
const MRS_CNTVCT_EL0: u64 = mrs_iss(3, 3, 14, 0, 2);
const MRS_CNTPCTSS_EL0: u64 = mrs_iss(3, 3, 14, 0, 5);
const MRS_CNTVCTSS_EL0: u64 = mrs_iss(3, 3, 14, 0, 6);

fn host_counter_frequency() -> u64 {
    let frequency: u64;
    unsafe { std::arch::asm!("mrs {}, cntfrq_el0", out(reg) frequency) };
    frequency
}

// See the Arm ARM's MDSCR_EL1, DBGBCR<n>_EL1, DBGWCR<n>_EL1 and SPSR descriptions.
pub(crate) const MDSCR_SS: u64 = 1 << 0;
const MDSCR_MDE: u64 = 1 << 15;
const DBGBCR_EL0_ALL_BYTES: u64 = 1 | (0b10 << 1) | (0xf << 5);
const DBGWCR_EL0: u64 = 1 | (0b10 << 1);
const PSTATE_SS: u64 = 1 << 21;

/// PSTATE.M's exception level and stack pointer selection; 0 at EL0.
const PSTATE_MODE: u64 = 0xf;
const DBGBVR: [av::SysReg; 16] = {
    use av::SysReg::*;
    [
        DBGBVR0_EL1, DBGBVR1_EL1, DBGBVR2_EL1, DBGBVR3_EL1, DBGBVR4_EL1, DBGBVR5_EL1,
        DBGBVR6_EL1, DBGBVR7_EL1, DBGBVR8_EL1, DBGBVR9_EL1, DBGBVR10_EL1, DBGBVR11_EL1,
        DBGBVR12_EL1, DBGBVR13_EL1, DBGBVR14_EL1, DBGBVR15_EL1,
    ]
};
const DBGBCR: [av::SysReg; 16] = {
    use av::SysReg::*;
    [
        DBGBCR0_EL1, DBGBCR1_EL1, DBGBCR2_EL1, DBGBCR3_EL1, DBGBCR4_EL1, DBGBCR5_EL1,
        DBGBCR6_EL1, DBGBCR7_EL1, DBGBCR8_EL1, DBGBCR9_EL1, DBGBCR10_EL1, DBGBCR11_EL1,
        DBGBCR12_EL1, DBGBCR13_EL1, DBGBCR14_EL1, DBGBCR15_EL1,
    ]
};
const DBGWVR: [av::SysReg; 16] = {
    use av::SysReg::*;
    [
        DBGWVR0_EL1,
        DBGWVR1_EL1,
        DBGWVR2_EL1,
        DBGWVR3_EL1,
        DBGWVR4_EL1,
        DBGWVR5_EL1,
        DBGWVR6_EL1,
        DBGWVR7_EL1,
        DBGWVR8_EL1,
        DBGWVR9_EL1,
        DBGWVR10_EL1,
        DBGWVR11_EL1,
        DBGWVR12_EL1,
        DBGWVR13_EL1,
        DBGWVR14_EL1,
        DBGWVR15_EL1,
    ]
};
const DBGWCR: [av::SysReg; 16] = {
    use av::SysReg::*;
    [
        DBGWCR0_EL1,
        DBGWCR1_EL1,
        DBGWCR2_EL1,
        DBGWCR3_EL1,
        DBGWCR4_EL1,
        DBGWCR5_EL1,
        DBGWCR6_EL1,
        DBGWCR7_EL1,
        DBGWCR8_EL1,
        DBGWCR9_EL1,
        DBGWCR10_EL1,
        DBGWCR11_EL1,
        DBGWCR12_EL1,
        DBGWCR13_EL1,
        DBGWCR14_EL1,
        DBGWCR15_EL1,
    ]
};

/// Which accesses a [`Watchpoint`] catches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WatchKind {
    Read,
    Write,
    Access,
}

/// A range of guest (EL0) memory to catch accesses to: either at most 8 bytes within an aligned
/// doubleword, or an aligned power of two bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Watchpoint {
    pub addr: u64,
    pub len: u64,
    pub kind: WatchKind,
}

impl Watchpoint {
    /// DBGWVR<n>_EL1 and DBGWCR<n>_EL1 values for it, if the hardware can watch it.
    fn registers(&self) -> Option<(u64, u64)> {
        let lsc = match self.kind {
            WatchKind::Read => 0b01,
            WatchKind::Write => 0b10,
            WatchKind::Access => 0b11,
        } << 3;
        let offset = self.addr & 7;
        if self.len > 0 && offset + self.len <= 8 {
            let bas = ((1u64 << self.len) - 1) << offset;
            return Some((self.addr & !7, DBGWCR_EL0 | lsc | bas << 5));
        }
        if self.len.is_power_of_two() && self.len >= 8 && self.addr % self.len == 0 {
            let mask = self.len.trailing_zeros() as u64;
            if mask <= 31 {
                return Some((self.addr, DBGWCR_EL0 | lsc | 0xff << 5 | mask << 24));
            }
        }
        None
    }
}

/// How many VMs (at most one) and vCPUs the process has, for [`no_vm`].
static LIVE_VMS: AtomicUsize = AtomicUsize::new(0);
static LIVE_VCPUS: AtomicUsize = AtomicUsize::new(0);

/// Whether the process has no VM, and no vCPUs. Forking or execing the host process with either
/// panics the kernel, so neither may happen otherwise.
pub(crate) fn no_vm() -> bool {
    LIVE_VMS.load(Ordering::SeqCst) == 0 && LIVE_VCPUS.load(Ordering::SeqCst) == 0
}

/// The process's VM, counted in [`LIVE_VMS`].
struct Vm(av::VirtualMachine);

impl Vm {
    fn new() -> Result<Self> {
        let vm = av::VirtualMachine::new()?;
        LIVE_VMS.fetch_add(1, Ordering::SeqCst);
        Ok(Self(vm))
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        // The VirtualMachine (destroying the VM) is dropped right after this.
        LIVE_VMS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Every vCPU the process has, whatever its VM, for [`kick_all`].
static ALL_VCPUS: Mutex<Vec<av::VcpuInstance>> = Mutex::new(Vec::new());

/// Has every vCPU leave the guest (its run returns), e.g. so that a signal is delivered.
pub(crate) fn kick_all() {
    let vcpus = lock(&ALL_VCPUS);
    if !vcpus.is_empty() {
        let _ = av::Vcpu::stop(&vcpus);
    }
}

/// A vCPU, counted in [`LIVE_VCPUS`].
fn new_vcpu() -> Result<av::Vcpu> {
    let vcpu = av::Vcpu::new()?;
    LIVE_VCPUS.fetch_add(1, Ordering::SeqCst);
    Ok(vcpu)
}

/// What a VM's vCPUs share: guest memory and its page tables, and the VM itself.
pub struct SharedVm {
    vma: Mutex<VirtMemAllocator>,
    /// Host memory mapped into the VM that the VM keeps alive.
    mappings: Mutex<Vec<Rc<MemoryMap>>>,
    /// The vCPUs that exist, to kick them out of the guest when stopping.
    vcpus: Mutex<Vec<av::VcpuInstance>>,
    stopping: AtomicBool,
    _vm: Vm,
}

// SAFETY: what isn't thread-safe in here is only ever reached through its mutex: the Rcs in the
// VirtMemAllocator's slab allocator and the kept MemoryMaps aren't handed out, and the VM handle
// is only destroyed, once, by whichever thread drops the last reference.
unsafe impl Send for SharedVm {}
unsafe impl Sync for SharedVm {}

/// Locks `mutex`, carrying on if another thread panicked holding it.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl SharedVm {
    pub fn vma(&self) -> MutexGuard<'_, VirtMemAllocator> {
        lock(&self.vma)
    }

    /// Has every vCPU's [`VmManager::run`] return [`VmRunResult::Stopped`], now or once it's next
    /// called. They stop with their guest thread at EL0, between two of its instructions, so its
    /// registers ([`crate::threads::Registers::save`]) are all there is to it, and it can carry on
    /// from them, e.g. on another vCPU (see [`VmManager::suspend`]).
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        let vcpus = lock(&self.vcpus);
        if !vcpus.is_empty() {
            let _ = av::Vcpu::stop(&vcpus);
        }
    }

    fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }
}

/// A vCPU of a VM, which only the thread that created it can use, and access to what it shares
/// with the VM's other vCPUs (see [`SharedVm`]).
pub struct VmManager {
    // Dropped (destroyed) before `shared`, whose VM can't be torn down with a vCPU alive.
    pub vcpu: av::Vcpu,
    shared: Arc<SharedVm>,
    stopped: bool,
    /// See [`Self::count_instructions`]: the host instructions each run costs on top of the
    /// guest's, once calibrated.
    run_overhead: Option<u64>,
    guest_instructions: u64,
    /// Whether a single step (see [`Self::single_step`]) is pending.
    stepping: bool,
    /// By slot.
    breakpoints: Vec<Option<u64>>,
    watchpoints: Vec<Option<Watchpoint>>,
}

/// A VM's guest memory, without the VM, which [`VmManager::suspend`] destroyed (leaving the
/// process with none), for [`VmManager::resume`] to put into a new one: e.g. on both sides of
/// forking the host process, which mustn't have a VM (see [`no_vm`]).
pub struct SuspendedVm {
    vma: VirtMemAllocator,
    mappings: Vec<Rc<MemoryMap>>,
    /// The suspended vCPU's own state, which isn't its thread's registers.
    run_overhead: Option<u64>,
    guest_instructions: u64,
    breakpoints: Vec<Option<u64>>,
    watchpoints: Vec<Option<Watchpoint>>,
}

impl SuspendedVm {
    /// Guest memory, with no VM to change: see [`VirtMemAllocator::forget_1to1`].
    pub(crate) fn vma(&mut self) -> &mut VirtMemAllocator {
        &mut self.vma
    }
}

impl VmManager {
    /// Creates the process's VM (there can only be one at a time), with a first vCPU on the
    /// calling thread.
    pub fn new() -> Result<Self> {
        let vm = Vm::new()?;
        let mut vcpu = new_vcpu()?;
        let pma = PhysMemAllocator::new(0x1000_0000)?;
        let mut vma = VirtMemAllocator::new(pma)?;

        vma.init(&mut vcpu, true)?;
        Caches::init(&mut vma)?;
        vcpu.set_reg(av::Reg::LR, 0xdeadf000)?;

        let shared = Arc::new(SharedVm {
            vma: Mutex::new(vma),
            mappings: Mutex::new(Vec::new()),
            vcpus: Mutex::new(Vec::new()),
            stopping: AtomicBool::new(false),
            _vm: vm,
        });
        Ok(Self::with_vcpu(vcpu, shared))
    }

    /// Destroys the VM, which only this vCPU may still be using, keeping guest memory (see
    /// [`SuspendedVm`]). The thread on the vCPU is left behind: save its registers first.
    pub fn suspend(self) -> Result<SuspendedVm> {
        let shared = self.shared.clone();
        let suspended = (
            self.run_overhead,
            self.guest_instructions,
            self.breakpoints.clone(),
            self.watchpoints.clone(),
        );
        // Destroys the vCPU, which must be gone before the VM.
        drop(self);
        let shared = Arc::try_unwrap(shared)
            .map_err(|_| anyhow::anyhow!("other vCPUs are still using the VM"))?;
        let SharedVm {
            vma,
            mappings,
            vcpus,
            stopping: _,
            _vm,
        } = shared;
        anyhow::ensure!(
            lock(&vcpus).is_empty(),
            "other vCPUs are still using the VM"
        );
        drop(_vm);
        let (run_overhead, guest_instructions, breakpoints, watchpoints) = suspended;
        Ok(SuspendedVm {
            vma: vma.into_inner().unwrap_or_else(|poisoned| poisoned.into_inner()),
            mappings: mappings
                .into_inner()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            run_overhead,
            guest_instructions,
            breakpoints,
            watchpoints,
        })
    }

    /// Creates the process's VM with `suspended`'s memory, as it was, and a vCPU on the calling
    /// thread like the one suspended (apart from its thread's registers: restore those).
    pub fn resume(suspended: SuspendedVm) -> Result<Self> {
        let vm = Vm::new()?;
        let mut vcpu = new_vcpu()?;
        let mut vma = suspended.vma;
        vma.map_into_vm()?;
        vma.init(&mut vcpu, false)?;
        let shared = Arc::new(SharedVm {
            vma: Mutex::new(vma),
            mappings: Mutex::new(suspended.mappings),
            vcpus: Mutex::new(Vec::new()),
            stopping: AtomicBool::new(false),
            _vm: vm,
        });
        let mut manager = Self::with_vcpu(vcpu, shared);
        manager.run_overhead = suspended.run_overhead;
        manager.guest_instructions = suspended.guest_instructions;
        manager.breakpoints = suspended.breakpoints;
        manager.watchpoints = suspended.watchpoints;
        manager.arm_debug_registers()?;
        Ok(manager)
    }

    /// Adds a vCPU to `shared`'s VM, on (and only usable by) the calling thread.
    pub fn attach(shared: &Arc<SharedVm>) -> Result<Self> {
        let mut vcpu = new_vcpu()?;
        shared.vma().init(&mut vcpu, false)?;
        Ok(Self::with_vcpu(vcpu, shared.clone()))
    }

    fn with_vcpu(vcpu: av::Vcpu, shared: Arc<SharedVm>) -> Self {
        lock(&shared.vcpus).push(vcpu.get_instance());
        lock(&ALL_VCPUS).push(vcpu.get_instance());
        Self {
            vcpu,
            shared,
            stopped: false,
            run_overhead: None,
            guest_instructions: 0,
            stepping: false,
            breakpoints: Vec::new(),
            watchpoints: Vec::new(),
        }
    }

    /// What this vCPU shares with the VM's others, for [`Self::attach`]ing more.
    pub fn shared(&self) -> &Arc<SharedVm> {
        &self.shared
    }

    /// Guest memory, shared by all the VM's vCPUs.
    pub fn vma(&self) -> MutexGuard<'_, VirtMemAllocator> {
        self.shared.vma()
    }

    /// Keeps `mapping` (mapped into the VM) alive as long as the VM.
    pub(crate) fn keep_mapping(&self, mapping: Rc<MemoryMap>) {
        lock(&self.shared.mappings).push(mapping);
    }

    fn run_once(&mut self) -> Result<()> {
        let Some(overhead) = self.run_overhead else {
            self.vcpu.run()?;
            return Ok(());
        };
        let before = thread_instructions();
        self.vcpu.run()?;
        self.guest_instructions += (thread_instructions() - before).saturating_sub(overhead);
        Ok(())
    }

    /// Starts counting the instructions the guest retires (see [`Self::guest_instructions`]).
    ///
    /// There's no guest PMU, so this uses the host's count of the instructions this (the vCPU's)
    /// thread retires, which includes the guest's. Each run's fixed overhead is calibrated and
    /// subtracted, which leaves the count exact, give or take a few hundred instructions per run
    /// depending on how the run ends, except for host interrupts handled meanwhile, which only
    /// ever inflate it (by thousands of instructions each).
    pub fn count_instructions(&mut self) -> Result<()> {
        const RUNS: usize = 1000;
        let pc = self.vcpu.get_reg(av::Reg::PC)?;
        let cpsr = self.vcpu.get_reg(av::Reg::CPSR)?;
        // Runs a single `hvc` from the exception vectors, at EL1 with everything masked.
        let mut samples = Vec::with_capacity(RUNS);
        for _ in 0..RUNS {
            self.vcpu
                .set_reg(av::Reg::PC, crate::hyperpom::exceptions::EVTABLE_ADDR)?;
            self.vcpu.set_reg(av::Reg::CPSR, 0x3c5)?;
            let before = thread_instructions();
            self.vcpu.run()?;
            samples.push(thread_instructions() - before);
        }
        self.vcpu.set_reg(av::Reg::PC, pc)?;
        self.vcpu.set_reg(av::Reg::CPSR, cpsr)?;
        samples.sort_unstable();
        self.run_overhead = Some(samples[RUNS / 2] - 1);
        Ok(())
    }

    /// Whether [`Self::count_instructions`] was called.
    pub fn counting_instructions(&self) -> bool {
        self.run_overhead.is_some()
    }

    /// The guest instructions retired since [`Self::count_instructions`], as an upper bound (see
    /// there), or 0 if not counting.
    pub fn guest_instructions(&self) -> u64 {
        self.guest_instructions
    }

    /// Has [`Self::run`] return [`VmRunResult::Timer`] once `after` has passed.
    pub fn arm_timer(&mut self, after: Duration) -> Result<()> {
        arm_vtimer(&self.vcpu, after)
    }

    pub fn disarm_timer(&mut self) -> Result<()> {
        disarm_vtimer(&self.vcpu)
    }

    /// Has [`Self::run`] return [`VmRunResult::Breakpoint`] whenever the guest is about
    /// to execute `addr` at EL0, or stops doing so. Uses breakpoint slot 0; see
    /// [`Self::set_hardware_breakpoint_slot`] for the others.
    #[cfg(test)]
    pub fn set_hardware_breakpoint(&mut self, addr: Option<u64>) -> Result<()> {
        self.set_hardware_breakpoint_slot(0, addr)
    }

    /// How many hardware breakpoints there are.
    pub fn breakpoint_slots(&self) -> Result<usize> {
        let dfr0 = self.vcpu.get_sys_reg(av::SysReg::ID_AA64DFR0_EL1)?;
        Ok(((dfr0 >> 12 & 0xf) as usize + 1).min(DBGBVR.len()))
    }

    /// Like [`Self::set_hardware_breakpoint`], with breakpoint `slot`.
    pub fn set_hardware_breakpoint_slot(&mut self, slot: usize, addr: Option<u64>) -> Result<()> {
        anyhow::ensure!(slot < self.breakpoint_slots()?, "no breakpoint {slot}");
        if self.breakpoints.len() <= slot {
            self.breakpoints.resize(slot + 1, None);
        }
        self.breakpoints[slot] = addr;
        self.arm_debug_registers()
    }

    /// The breakpoints set with [`Self::set_hardware_breakpoint_slot`], by slot.
    pub fn hardware_breakpoints(&self) -> &[Option<u64>] {
        &self.breakpoints
    }

    /// How many hardware watchpoints there are.
    pub fn watchpoint_slots(&self) -> Result<usize> {
        let dfr0 = self.vcpu.get_sys_reg(av::SysReg::ID_AA64DFR0_EL1)?;
        Ok(((dfr0 >> 20 & 0xf) as usize + 1).min(DBGWVR.len()))
    }

    /// Has [`Self::run`] return [`VmRunResult::Watchpoint`] when the guest is about to access
    /// memory `watchpoint` covers, or stops (with `None`) watchpoint `slot`.
    pub fn set_hardware_watchpoint(
        &mut self,
        slot: usize,
        watchpoint: Option<Watchpoint>,
    ) -> Result<()> {
        anyhow::ensure!(slot < self.watchpoint_slots()?, "no watchpoint {slot}");
        if let Some(watchpoint) = watchpoint {
            anyhow::ensure!(
                watchpoint.registers().is_some(),
                "can't watch {watchpoint:x?} with a hardware watchpoint"
            );
        }
        if self.watchpoints.len() <= slot {
            self.watchpoints.resize(slot + 1, None);
        }
        self.watchpoints[slot] = watchpoint;
        self.arm_debug_registers()
    }

    /// The watchpoints set with [`Self::set_hardware_watchpoint`], by slot.
    pub fn hardware_watchpoints(&self) -> &[Option<Watchpoint>] {
        &self.watchpoints
    }

    fn arm_debug_registers(&mut self) -> Result<()> {
        for (slot, addr) in self.breakpoints.iter().enumerate() {
            match addr {
                Some(addr) => {
                    self.vcpu.set_sys_reg(DBGBVR[slot], *addr)?;
                    self.vcpu.set_sys_reg(DBGBCR[slot], DBGBCR_EL0_ALL_BYTES)?;
                }
                None => self.vcpu.set_sys_reg(DBGBCR[slot], 0)?,
            }
        }
        for (slot, watchpoint) in self.watchpoints.iter().enumerate() {
            let (wvr, wcr) = watchpoint
                .and_then(|watchpoint| watchpoint.registers())
                .unwrap_or((0, 0));
            self.vcpu.set_sys_reg(DBGWVR[slot], wvr)?;
            self.vcpu.set_sys_reg(DBGWCR[slot], wcr)?;
        }
        let enabled = self.breakpoints.iter().any(Option::is_some)
            || self.watchpoints.iter().any(Option::is_some);
        self.vcpu
            .set_sys_reg(av::SysReg::MDSCR_EL1, if enabled { MDSCR_MDE } else { 0 })?;
        Ok(())
    }

    /// Has the next [`Self::run`] execute one guest (EL0) instruction and return
    /// [`VmRunResult::Step`], ignoring hardware breakpoints and watchpoints on it.
    pub fn single_step(&mut self) -> Result<()> {
        for slot in 0..self.breakpoints.len() {
            self.vcpu.set_sys_reg(DBGBCR[slot], 0)?;
        }
        for slot in 0..self.watchpoints.len() {
            self.vcpu.set_sys_reg(DBGWCR[slot], 0)?;
        }
        self.vcpu
            .set_sys_reg(av::SysReg::MDSCR_EL1, MDSCR_MDE | MDSCR_SS)?;
        self.stepping = true;
        let cpsr = self.vcpu.get_reg(av::Reg::CPSR)?;
        self.vcpu.set_reg(av::Reg::CPSR, cpsr | PSTATE_SS)?;
        Ok(())
    }

    /// Records the current state of guest memory, to [`Self::restore_memory`] later; see
    /// [`VirtMemAllocator::checkpoint_memory`].
    pub fn checkpoint_memory(&mut self) -> Result<MemoryCheckpoint> {
        Ok(self.vma().checkpoint_memory()?)
    }

    /// Puts guest memory back how it was at `checkpoint`, discarding later checkpoints.
    pub fn restore_memory(&mut self, checkpoint: MemoryCheckpoint) -> Result<()> {
        anyhow::ensure!(
            self.vma().restore_memory(checkpoint)?,
            "no memory checkpoint {checkpoint:?}"
        );
        Ok(())
    }

    /// Forgets `checkpoint`, which can't be restored any more (but those around it still can).
    pub fn discard_memory_checkpoint(&mut self, checkpoint: MemoryCheckpoint) -> Result<()> {
        anyhow::ensure!(
            self.vma().discard_memory_checkpoint(checkpoint)?,
            "no memory checkpoint {checkpoint:?}"
        );
        Ok(())
    }

    /// The memory checkpoints' saved pages' total size.
    #[cfg(test)]
    pub fn checkpointed_bytes(&self) -> usize {
        self.vma().checkpointed_bytes()
    }

    pub fn run(&mut self) -> Result<VmRunResult> {
        // Stepping from a planted breakpoint executes the instruction it replaced. In parallel,
        // other vCPUs could run past the breakpoint meanwhile.
        let pc = self.vcpu.get_reg(av::Reg::PC)?;
        let lifted = self.stepping && self.vma().lift_breakpoint(pc)?;
        let result = self.run_to_exit();
        if lifted {
            self.vma().replant_breakpoint(pc)?;
        }
        // A single step ends with whatever stops the guest next (e.g. the instruction was a
        // syscall), not just a step exception.
        if std::mem::take(&mut self.stepping) {
            self.arm_debug_registers()?;
        }
        result
    }

    fn run_to_exit(&mut self) -> Result<VmRunResult> {
        loop {
            // In appbox's exception vectors, part of the thread's state is in EL1 registers that
            // aren't saved, so it runs on until it's back at EL0 (or at its syscall).
            if self.shared.stopping() && self.vcpu.get_reg(av::Reg::CPSR)? & PSTATE_MODE == 0 {
                return Ok(VmRunResult::Stopped);
            }
            if HAS_UNMAPPED_HOST_MEMORY.load(Ordering::Acquire) {
                self.map_unmapped_host_memory()?;
            }
            if self.vma().take_caches_stale() {
                Caches::invalidate(&mut self.vcpu)?;
            }
            // Reporting what the guest sees for record/replay, refreshed with each syscall
            // instead, to report the changes with it (see `DefaultTrapHandler::syscall`).
            if !reporting_host_mappings() {
                self.vma().refresh_shadows();
            }
            // A step can't run a whole exclusive sequence, so steps through one may fail.
            if !self.stepping {
                self.rewind_exclusive_sequence()?;
            }
            self.run_once()?;
            let exit_info = self.vcpu.get_exit_info();
            if exit_info.reason == av::ExitReason::VTIMER_ACTIVATED {
                disarm_vtimer(&self.vcpu)?;
                return Ok(VmRunResult::Timer);
            }
            if exit_info.reason == av::ExitReason::EXCEPTION {
                match ExceptionClass::from(exit_info.exception.syndrome >> 26) {
                    ExceptionClass::DataAbortLowerEl
                        if self.vma().handle_checkpoint_write_fault(
                            exit_info.exception.physical_address,
                        )? =>
                    {
                        // Hypervisor.framework installs the page's now writable stage-2 entry
                        // lazily, on the next write, handling the fault itself: an exit that
                        // clears the exclusive monitor without us seeing it, which would fail the
                        // store-exclusive again once rewound. So take it now.
                        let pc = self.vcpu.get_reg(av::Reg::PC)?;
                        if self.resume_address(pc) != pc {
                            Caches::rewrite(&mut self.vcpu, exit_info.exception.virtual_address)?;
                        }
                        continue;
                    }
                    ExceptionClass::DataAbortLowerEl | ExceptionClass::InsAbortLowerEl
                        if self.vma().fault_in_lazy_1to1(exit_info.exception.physical_address)? =>
                    {
                        continue;
                    }
                    ExceptionClass::HvcA64 if self.emulate_counter_read()? => continue,
                    ExceptionClass::HvcA64 if self.map_host_memory_on_fault()? => continue,
                    ExceptionClass::HvcA64
                        if self.vcpu.get_sys_reg(av::SysReg::ESR_EL1)? == crate::trap::SVC_ESR =>
                    {
                        return Ok(VmRunResult::Svc);
                    }
                    ExceptionClass::BrkA64 => {
                        let pc = self.vcpu.get_reg(av::Reg::PC)?;
                        return Ok(match self.vma().breakpoint_at(pc) {
                            true => VmRunResult::Breakpoint,
                            false => VmRunResult::Brk,
                        });
                    }
                    ExceptionClass::BreakpointLowerEl => {
                        return Ok(VmRunResult::Breakpoint)
                    }
                    ExceptionClass::SoftwareStepLowerEL => {
                        // Stepped into appbox's exception vectors (e.g. from an svc): step on, to
                        // their exit.
                        let cpsr = self.vcpu.get_reg(av::Reg::CPSR)?;
                        if cpsr & PSTATE_MODE != 0 {
                            self.vcpu.set_reg(av::Reg::CPSR, cpsr | PSTATE_SS)?;
                            continue;
                        }
                        return Ok(VmRunResult::Step);
                    }
                    ExceptionClass::WatchpointLowerEL => {
                        return Ok(VmRunResult::Watchpoint {
                            addr: exit_info.exception.virtual_address,
                        })
                    }
                    _ => {}
                }
            }
            return Ok(VmRunResult::Other(exit_info));
        }
    }

    /// See [`exclusive`].
    fn rewind_exclusive_sequence(&mut self) -> Result<()> {
        if self.vcpu.get_reg(av::Reg::CPSR)? & PSTATE_MODE != 0 {
            return Ok(());
        }
        let pc = self.vcpu.get_reg(av::Reg::PC)?;
        self.vcpu.set_reg(av::Reg::PC, self.resume_address(pc))?;
        Ok(())
    }

    /// See [`map_before_next_run`].
    fn map_unmapped_host_memory(&mut self) -> Result<()> {
        let unmapped = {
            let mut unmapped = lock(&UNMAPPED_HOST_MEMORY);
            HAS_UNMAPPED_HOST_MEMORY.store(false, Ordering::Release);
            std::mem::take(&mut *unmapped)
        };
        let mut vma = self.vma();
        for (addr, size) in unmapped {
            let start = addr & !(HOST_PAGE_SIZE - 1);
            let end = (addr + size).next_multiple_of(HOST_PAGE_SIZE);
            map_host_range(&mut vma, start, end);
        }
        Ok(())
    }

    /// Emulates the guest reading the system counter (or its frequency), which traps to appbox's
    /// vectors: CNTKCTL_EL1 leaves the counters inaccessible at EL0. libSystem doesn't read them
    /// (the commpage says there's no user timebase, so it asks the kernel instead), but some
    /// programs do themselves, e.g. JavaScriptCore. They get what the kernel would give:
    /// the host's mach_absolute_time and counter frequency. Returns whether it was such a read.
    fn emulate_counter_read(&mut self) -> Result<bool> {
        let esr = self.vcpu.get_sys_reg(av::SysReg::ESR_EL1)?;
        if ExceptionClass::from(esr >> 26) != ExceptionClass::MsrMrsSysTrap {
            return Ok(false);
        }
        let iss = esr & ISS_MASK;
        let value = match iss & !ISS_SYSREG_RT {
            MRS_CNTFRQ_EL0 => host_counter_frequency(),
            MRS_CNTPCT_EL0 | MRS_CNTVCT_EL0 | MRS_CNTPCTSS_EL0 | MRS_CNTVCTSS_EL0 => unsafe {
                nix::libc::mach_absolute_time()
            },
            _ => return Ok(false),
        };
        let rt = ((iss & ISS_SYSREG_RT) >> 5) as usize;
        // Register 31 is xzr here.
        if let Some(&reg) = crate::threads::X_REGS.get(rt) {
            self.vcpu.set_reg(reg, value)?;
        }
        // Back to EL0, past the mrs.
        let elr = self.vcpu.get_sys_reg(av::SysReg::ELR_EL1)?;
        self.vcpu.set_reg(av::Reg::PC, elr + 4)?;
        self.vcpu
            .set_reg(av::Reg::CPSR, self.vcpu.get_sys_reg(av::SysReg::SPSR_EL1)?)?;
        Ok(true)
    }

    /// Maps host memory the guest faulted on into the VM, if the host has it, and has the guest
    /// retry. Memory the kernel maps for the guest without appbox seeing (e.g. shared memory
    /// another process hands it in a Mach message, IOKit and graphics buffers) is only found
    /// this way, rather than by decoding every call that might map some.
    fn map_host_memory_on_fault(&mut self) -> Result<bool> {
        if !MAPPING_HOST_MEMORY_ON_FAULT.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let esr = self.vcpu.get_sys_reg(av::SysReg::ESR_EL1)?;
        if !matches!(
            esr >> 26,
            ESR_EC_DATA_ABORT_LOWER_EL | ESR_EC_INSTRUCTION_ABORT_LOWER_EL
        ) || esr & ESR_FSC_MASK & !0b11 != ESR_FSC_TRANSLATION
        {
            return Ok(false);
        }
        let far = self.vcpu.get_sys_reg(av::SysReg::FAR_EL1)?;
        let Some((start, size, info)) = crate::mach::region_info(far) else {
            return Ok(false);
        };
        if start > far
            || info.protection == 0
            || APPBOX_OWN_VM_TAGS.contains(&info.user_tag)
            || info.user_tag == VM_MEMORY_STACK
            || info.user_tag == crate::layout::PLACEHOLDER_TAG
            || lock(&RESERVED_FOR_GUEST)
                .iter()
                .any(|&(addr, size)| (addr..addr + size).contains(&far))
            || self.vma().backs_vm(far)
        {
            return Ok(false);
        }
        // Around the fault, within the region, leaving out any of it that's mapped already.
        let window_start = (far & !(HOST_MEMORY_FAULT_WINDOW - 1)).max(start);
        let window_end = ((far | (HOST_MEMORY_FAULT_WINDOW - 1)) + 1).min(start + size);
        let (map_start, map_end) = if self
            .vma()
            .one_to_one_host_pages(window_start, (window_end - window_start) as usize)
            .is_empty()
        {
            (window_start, window_end)
        } else {
            let page = far & !(HOST_PAGE_SIZE - 1);
            (page, page + HOST_PAGE_SIZE)
        };
        let len = (map_end - map_start) as usize;
        if let Err(e) = map_host_region(&mut self.vma(), map_start, len, &info) {
            log::debug!(
                "not mapping host memory {map_start:#x}+{len:#x} the guest faulted on at \
                 {far:#x}: {e}"
            );
            return Ok(false);
        }
        note_host_mapping_seen(&self.vma(), map_start, len as u64);
        log::debug!(
            "mapped host memory {map_start:#x}+{len:#x} (tag {}, protection {}, share mode {}) \
             the guest faulted on at {far:#x}",
            { info.user_tag },
            { info.protection },
            { info.share_mode }
        );
        // Back to EL0, to retry.
        self.vcpu
            .set_reg(av::Reg::PC, self.vcpu.get_sys_reg(av::SysReg::ELR_EL1)?)?;
        self.vcpu
            .set_reg(av::Reg::CPSR, self.vcpu.get_sys_reg(av::SysReg::SPSR_EL1)?)?;
        Ok(true)
    }

    /// Where to resume the guest at EL0 to have it continue from `pc`; see [`exclusive`].
    fn resume_address(&self, pc: u64) -> u64 {
        let read = |addr| {
            let mut insn = [0; 4];
            self.vma().read(addr, &mut insn).ok()?;
            Some(u32::from_le_bytes(insn))
        };
        exclusive::rewind_target(read, pc).unwrap_or(pc)
    }

    fn shutdown(&mut self) -> Result<()> {
        if self.stopped {
            return Ok(());
        }
        av::Vcpu::stop(&[self.vcpu.get_instance()])?;
        self.stopped = true;
        Ok(())
    }
}

impl Drop for VmManager {
    fn drop(&mut self) {
        let _ = self.shutdown();
        let instance = self.vcpu.get_instance();
        lock(&self.shared.vcpus).retain(|&vcpu| vcpu != instance);
        lock(&ALL_VCPUS).retain(|&vcpu| vcpu != instance);
        // The vCPU itself is destroyed right after this.
        LIVE_VCPUS.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::VM_TEST_LOCK;
    use mmap_fixed_fixed::MapOption;

    const LDR_X1_X2: u32 = 0xf9400041;
    const BRK_0: u32 = 0xd4200000;
    const SUBS_X0_1: u32 = 0xf1000400;
    const BNE_BACK_1: u32 = 0x54ffffe1;
    const B_SELF: u32 = 0x14000000;
    /// Stores x0 at x1, x1 + 16K, ... (x2 host pages), then traps.
    const STORE_PER_PAGE: [u32; 5] = [
        0xf9000020, // str x0, [x1]
        0x91401021, // add x1, x1, #0x4000
        0xf1000442, // subs x2, x2, #1
        0x54ffffa1, // b.ne .-12
        BRK_0,
    ];

    const HOST_PAGE: usize = 0x4000;

    fn host_map(addr: Option<*mut u8>, size: usize) -> Result<MemoryMap> {
        let mut options = vec![MapOption::MapReadable, MapOption::MapWritable];
        if let Some(addr) = addr {
            options.push(MapOption::MapAddr(addr));
        }
        Ok(MemoryMap::new(size, &options)?)
    }

    #[test]
    fn unmapping_the_middle_of_a_1to1_range_keeps_its_ends() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let data = host_map(None, 4 * HOST_PAGE)?;
        let page = |i: usize| data.data() as u64 + (i * HOST_PAGE) as u64;
        for i in 0..4 {
            unsafe { (page(i) as *mut u64).write(i as u64) };
        }
        let mut vm = VmManager::new()?;
        vm.vma().map_1to1(page(0), data.len(), av::MemPerms::RWX)?;

        vm.vma().unmap_1to1(page(1), 2 * HOST_PAGE)?;
        assert_eq!(vm.vma().read_qword(page(0))?, 0);
        assert_eq!(vm.vma().read_qword(page(3))?, 3);
        assert!(vm.vma().read_qword(page(1)).is_err());
        assert!(vm.vma().read_qword(page(2) + HOST_PAGE as u64 - 8).is_err());
        assert_eq!(
            vm.vma().one_to_one_host_pages(page(0), data.len()),
            [page(0), page(3)]
        );

        // And the hole can be mapped again.
        vm.vma().map_1to1(page(1), 2 * HOST_PAGE, av::MemPerms::RWX)?;
        assert_eq!(vm.vma().read_qword(page(2))?, 2);
        assert_eq!(vm.vma().one_to_one_host_pages(page(0), data.len()).len(), 4);
        Ok(())
    }

    #[test]
    fn suspended_vms_resume_on_both_sides_of_a_fork() -> Result<()> {
        // Forking needs no other tests running meanwhile (with VMs of their own), so this runs in
        // a process of its own.
        const ALONE: &str = "APPBOX_TEST_ALONE";
        if std::env::var_os(ALONE).is_none() {
            let status = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", "vm::tests::suspended_vms_resume_on_both_sides_of_a_fork"])
                .env(ALONE, "1")
                .status()?;
            anyhow::ensure!(status.success(), "{status}");
            return Ok(());
        }

        const STR_X3_X2: u32 = 0xf9000043;
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let code_region = host_map(None, HOST_PAGE)?;
        let code = code_region.data() as *mut u32;
        unsafe {
            code.write(LDR_X1_X2);
            code.add(1).write(STR_X3_X2);
            code.add(2).write(BRK_0);
        }
        let data_region = host_map(None, HOST_PAGE)?;
        let data = data_region.data() as *mut u64;
        unsafe { data.write(1) };

        let mut vm = VmManager::new()?;
        vm.vma()
            .map_1to1(code as u64, code_region.len(), av::MemPerms::RWX)?;
        vm.vma()
            .map_1to1(data as u64, HOST_PAGE, av::MemPerms::RWX)?;
        let cpsr = vm.vcpu.get_reg(av::Reg::CPSR)?;
        // Loads the data into x1 and stores `value` over it.
        let swap = |vm: &mut VmManager, value: u64| -> Result<u64> {
            vm.vcpu.set_reg(av::Reg::CPSR, cpsr)?;
            vm.vcpu.set_reg(av::Reg::PC, code as u64)?;
            vm.vcpu.set_reg(av::Reg::X2, data as u64)?;
            vm.vcpu.set_reg(av::Reg::X3, value)?;
            anyhow::ensure!(matches!(vm.run()?, VmRunResult::Brk));
            Ok(vm.vcpu.get_reg(av::Reg::X1)?)
        };
        assert_eq!(swap(&mut vm, 10)?, 1);

        let suspended = vm.suspend()?;
        assert!(no_vm());
        match crate::fork::fork_host()? {
            crate::fork::Side::Child => {
                let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<bool> {
                    let mut vm = VmManager::resume(suspended)?;
                    Ok(swap(&mut vm, 20)? == 10 && swap(&mut vm, 0)? == 20)
                }));
                unsafe { nix::libc::_exit(if matches!(ok, Ok(Ok(true))) { 0 } else { 1 }) };
            }
            crate::fork::Side::Parent(child) => {
                let mut vm = VmManager::resume(suspended)?;
                assert_eq!(swap(&mut vm, 30)?, 10);
                let status = nix::sys::wait::waitpid(child, None)?;
                assert_eq!(status, nix::sys::wait::WaitStatus::Exited(child, 0));
                // The child's writes were its own.
                assert_eq!(swap(&mut vm, 0)?, 30);
            }
        }
        Ok(())
    }

    #[test]
    fn unmap_1to1_then_remap_sees_new_memory() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let code_region = host_map(None, HOST_PAGE)?;
        let code = code_region.data() as *mut u32;
        unsafe {
            code.write(LDR_X1_X2);
            code.add(1).write(BRK_0);
        }
        let data_region = host_map(None, HOST_PAGE)?;
        let data_addr = data_region.data();
        unsafe { (data_addr as *mut u64).write(1) };

        let mut vm = VmManager::new()?;
        vm.vma()
            .map_1to1(code as u64, code_region.len(), av::MemPerms::RWX)?;
        vm.vma()
            .map_1to1(data_addr as u64, HOST_PAGE, av::MemPerms::RWX)?;
        let cpsr = vm.vcpu.get_reg(av::Reg::CPSR)?;
        let mut run_load = |vm: &mut VmManager| -> Result<VmRunResult> {
            vm.vcpu.set_reg(av::Reg::CPSR, cpsr)?;
            vm.vcpu.set_reg(av::Reg::PC, code as u64)?;
            vm.vcpu.set_reg(av::Reg::X2, data_addr as u64)?;
            vm.run()
        };

        assert!(matches!(run_load(&mut vm)?, VmRunResult::Brk));
        assert_eq!(vm.vcpu.get_reg(av::Reg::X1)?, 1);

        vm.vma().unmap_1to1(data_addr as u64, HOST_PAGE)?;
        drop(data_region);
        assert!(matches!(run_load(&mut vm)?, VmRunResult::Other(_)));

        let new_data_region = host_map(Some(data_addr), HOST_PAGE)?;
        unsafe { (new_data_region.data() as *mut u64).write(2) };
        vm.vma()
            .map_1to1(data_addr as u64, HOST_PAGE, av::MemPerms::RWX)?;
        assert!(matches!(run_load(&mut vm)?, VmRunResult::Brk));
        assert_eq!(vm.vcpu.get_reg(av::Reg::X1)?, 2);
        Ok(())
    }

    #[test]
    fn lazy_1to1_fault_in_skips_unmapped_pages() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // One lazy chunk: code in page 0, data in page 2, everything else unmapped (on the host
        // too, so faulting the chunk in would crash if it touched those pages).
        let region = host_map(None, 0x10_0000)?;
        let code = region.data() as *mut u32;
        let data = unsafe { region.data().add(2 * HOST_PAGE) } as *mut u64;
        unsafe {
            code.write(LDR_X1_X2);
            code.add(1).write(BRK_0);
            data.write(0x1234);
        }

        let mut vm = VmManager::new()?;
        vm.vma()
            .map_1to1_lazy(region.data() as _, region.len(), av::MemPerms::RWX)?;
        for (start, end) in [(HOST_PAGE, 2 * HOST_PAGE), (3 * HOST_PAGE, region.len())] {
            let addr = unsafe { region.data().add(start) };
            vm.vma().unmap_1to1(addr as u64, end - start)?;
            assert_eq!(unsafe { nix::libc::munmap(addr as _, end - start) }, 0);
        }
        vm.vcpu.set_reg(av::Reg::PC, code as u64)?;
        vm.vcpu.set_reg(av::Reg::X2, data as u64)?;

        assert!(matches!(vm.run()?, VmRunResult::Brk));
        assert_eq!(vm.vcpu.get_reg(av::Reg::X1)?, 0x1234);
        Ok(())
    }

    #[test]
    fn lazy_1to1_mapping_faults_in_on_execute_and_load() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // Spans two lazy chunks: code in the first, data in the second.
        let region = MemoryMap::new(0x20_0000, &[MapOption::MapReadable, MapOption::MapWritable])?;
        let code = region.data() as *mut u32;
        let data = unsafe { region.data().add(0x10_0000) } as *mut u64;
        unsafe {
            code.write(LDR_X1_X2);
            code.add(1).write(BRK_0);
            data.write(0x1234_5678_9abc_def0);
        }

        let mut vm = VmManager::new()?;
        vm.vma()
            .map_1to1_lazy(region.data() as _, region.len(), av::MemPerms::RWX)?;
        vm.vcpu.set_reg(av::Reg::PC, code as u64)?;
        vm.vcpu.set_reg(av::Reg::X2, data as u64)?;

        assert!(matches!(vm.run()?, VmRunResult::Brk));
        assert_eq!(vm.vcpu.get_reg(av::Reg::X1)?, 0x1234_5678_9abc_def0);
        assert_eq!(vm.vcpu.get_reg(av::Reg::PC)?, code as u64 + 4);
        Ok(())
    }

    /// A VM running `code` at EL0.
    fn vm_running(code: &[u32]) -> Result<(VmManager, MemoryMap)> {
        let region = host_map(None, HOST_PAGE)?;
        for (i, insn) in code.iter().enumerate() {
            unsafe { (region.data() as *mut u32).add(i).write(*insn) };
        }
        let mut vm = VmManager::new()?;
        vm.vma()
            .map_1to1(region.data() as u64, HOST_PAGE, av::MemPerms::RWX)?;
        vm.vcpu.set_reg(av::Reg::PC, region.data() as u64)?;
        Ok((vm, region))
    }

    #[test]
    fn timer_interrupts_the_guest() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (mut vm, region) = vm_running(&[B_SELF])?;
        vm.arm_timer(Duration::from_millis(1))?;
        assert!(matches!(vm.run()?, VmRunResult::Timer));
        assert_eq!(vm.vcpu.get_reg(av::Reg::PC)?, region.data() as u64);
        Ok(())
    }

    #[test]
    fn counts_guest_instructions() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (mut vm, _region) = vm_running(&[SUBS_X0_1, BNE_BACK_1, BRK_0])?;
        vm.count_instructions()?;
        vm.vcpu.set_reg(av::Reg::X0, 1_000_000)?;
        assert!(matches!(vm.run()?, VmRunResult::Brk));
        // Exact but for host interrupts, which only add, and a little per-run bias.
        let counted = vm.guest_instructions() as i64;
        assert!(
            (2_000_000 - 500..2_000_000 + 200_000).contains(&counted),
            "{counted}"
        );
        Ok(())
    }

    #[test]
    fn hardware_breakpoints_and_single_steps() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (mut vm, region) = vm_running(&[SUBS_X0_1, BNE_BACK_1, BRK_0])?;
        let loop_branch = region.data() as u64 + 4;
        vm.vcpu.set_reg(av::Reg::X0, 10)?;
        vm.set_hardware_breakpoint(Some(loop_branch))?;
        let mut hits = 0;
        loop {
            match vm.run()? {
                VmRunResult::Breakpoint => {
                    hits += 1;
                    assert_eq!(vm.vcpu.get_reg(av::Reg::PC)?, loop_branch);
                    assert_eq!(vm.vcpu.get_reg(av::Reg::X0)?, 10 - hits);
                    vm.single_step()?;
                    assert!(matches!(vm.run()?, VmRunResult::Step));
                }
                VmRunResult::Brk => break,
                _ => panic!("unexpected exit"),
            }
        }
        assert_eq!(hits, 10);
        Ok(())
    }

    /// A 1:1 data page write-protected for a memory checkpoint, so the guest's first write to it
    /// faults.
    fn write_protected_page(vm: &mut VmManager) -> Result<MemoryMap> {
        let data = host_map(None, HOST_PAGE)?;
        vm.vma()
            .map_1to1(data.data() as u64, data.len(), av::MemPerms::RWX)?;
        vm.checkpoint_memory()?;
        Ok(data)
    }

    #[test]
    fn planted_breakpoints_stop_and_step_like_hardware_ones() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (mut vm, region) = vm_running(&[SUBS_X0_1, BNE_BACK_1, BRK_0])?;
        let loop_branch = region.data() as u64 + 4;
        vm.vcpu.set_reg(av::Reg::X0, 10)?;
        vm.vma().plant_breakpoint(loop_branch)?;
        let mut word = [0; 4];
        vm.vma().read(loop_branch, &mut word)?;
        assert_eq!(u32::from_le_bytes(word), BNE_BACK_1);
        let mut hits = 0;
        loop {
            match vm.run()? {
                VmRunResult::Breakpoint => {
                    hits += 1;
                    assert_eq!(vm.vcpu.get_reg(av::Reg::PC)?, loop_branch);
                    assert_eq!(vm.vcpu.get_reg(av::Reg::X0)?, 10 - hits);
                    vm.single_step()?;
                    assert!(matches!(vm.run()?, VmRunResult::Step));
                }
                VmRunResult::Brk => break,
                _ => panic!("unexpected exit"),
            }
        }
        assert_eq!(hits, 10);
        Ok(())
    }

    #[test]
    fn restoring_memory_keeps_planted_breakpoints_as_they_are_now() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (mut vm, region) = vm_running(&[SUBS_X0_1, BNE_BACK_1, BRK_0])?;
        let start = region.data() as u64;
        let loop_branch = start + 4;
        let checkpoint = vm.checkpoint_memory()?;
        // Saved as it is now (with the breakpoint), then removed.
        vm.vma().plant_breakpoint(loop_branch)?;
        vm.vma().log_host_write(loop_branch, 4);
        assert!(vm.vma().remove_breakpoint(loop_branch)?);
        vm.restore_memory(checkpoint)?;
        vm.vcpu.set_reg(av::Reg::X0, 3)?;
        assert!(matches!(vm.run()?, VmRunResult::Brk));

        // And the other way round.
        let checkpoint = vm.checkpoint_memory()?;
        vm.vma().log_host_write(loop_branch, 4);
        vm.vma().plant_breakpoint(loop_branch)?;
        vm.restore_memory(checkpoint)?;
        vm.vcpu.set_reg(av::Reg::PC, start)?;
        vm.vcpu.set_reg(av::Reg::X0, 3)?;
        assert!(matches!(vm.run()?, VmRunResult::Breakpoint));
        Ok(())
    }

    #[test]
    fn steps_over_stores_that_fault() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        const STR_X0_X1: u32 = 0xf9000020;
        let (mut vm, code) = vm_running(&[STR_X0_X1, BRK_0])?;
        let data = write_protected_page(&mut vm)?;
        vm.vcpu.set_reg(av::Reg::X0, 7)?;
        vm.vcpu.set_reg(av::Reg::X1, data.data() as u64)?;
        vm.single_step()?;
        assert!(matches!(vm.run()?, VmRunResult::Step));
        assert_eq!(vm.vcpu.get_reg(av::Reg::PC)?, code.data() as u64 + 4);
        assert_eq!(unsafe { (data.data() as *const u64).read() }, 7);
        Ok(())
    }

    #[test]
    fn a_timer_due_while_invalidating_caches_still_goes_off() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (mut vm, code) = vm_running(&[B_SELF])?;
        vm.vma().write_code(code.data() as u64, &B_SELF.to_le_bytes())?;
        vm.arm_timer(Duration::ZERO)?;
        assert!(matches!(vm.run()?, VmRunResult::Timer));
        Ok(())
    }

    #[test]
    fn stepping_a_syscall_stops_for_it() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        const SVC_0X80: u32 = 0xd4001001;
        let (mut vm, _code) = vm_running(&[SVC_0X80, BRK_0])?;
        vm.single_step()?;
        assert!(matches!(vm.run()?, VmRunResult::Svc));
        Ok(())
    }

    #[test]
    fn exclusive_sequences_survive_faults() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // ldxr x8, [x1]; add x8, x8, #1; stxr w9, x8, [x1]; brk #0
        let (mut vm, _code) = vm_running(&[0xc85f7c28, 0x91000508, 0xc8097c28, BRK_0])?;
        let data = write_protected_page(&mut vm)?;
        vm.vcpu.set_reg(av::Reg::X1, data.data() as u64)?;
        vm.vcpu.set_reg(av::Reg::X9, 0xff)?;
        assert!(matches!(vm.run()?, VmRunResult::Brk));
        assert_eq!(vm.vcpu.get_reg(av::Reg::X9)?, 0, "the store-exclusive failed");
        assert_eq!(unsafe { (data.data() as *const u64).read() }, 1);
        Ok(())
    }

    /// Runs [`STORE_PER_PAGE`] from its start.
    fn store_per_page(
        vm: &mut VmManager,
        code: u64,
        value: u64,
        data: u64,
        pages: u64,
    ) -> Result<()> {
        vm.vcpu.set_reg(av::Reg::PC, code)?;
        vm.vcpu.set_reg(av::Reg::X0, value)?;
        vm.vcpu.set_reg(av::Reg::X1, data)?;
        vm.vcpu.set_reg(av::Reg::X2, pages)?;
        assert!(matches!(vm.run()?, VmRunResult::Brk));
        Ok(())
    }

    fn first_words(data: &MemoryMap, pages: usize) -> Vec<u64> {
        (0..pages)
            .map(|p| unsafe { (data.data().add(p * HOST_PAGE) as *const u64).read() })
            .collect()
    }

    #[test]
    fn synced_memory_keeps_both_sides_writes_and_reports_the_hosts() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (mut vm, code) = vm_running(&STORE_PER_PAGE)?;
        let code = code.data() as u64;
        let data = host_map(None, 2 * HOST_PAGE)?;
        let data_addr = data.data() as u64;
        let page = |i: u64| data_addr + i * HOST_PAGE as u64;
        vm.vma().map_1to1_synced(data_addr, data.len(), true)?;

        // The guest's write stays in its copy until synced, and another task's out of it.
        store_per_page(&mut vm, code, 1, data_addr, 1)?;
        unsafe { (page(0) as *mut u64).add(1).write(9) };
        unsafe { (page(1) as *mut u64).write(7) };
        assert_eq!(first_words(&data, 2), [0, 7]);
        assert_eq!(vm.vma().read_qword(page(0))?, 1);
        assert_eq!(vm.vma().read_qword(page(0) + 8)?, 0);
        assert_eq!(vm.vma().read_qword(page(1))?, 0);

        // Each gets the other's, and what the guest got is reported.
        let pulled = vm.vma().refresh_shadows();
        assert_eq!(pulled, [(page(0), HOST_PAGE as u64), (page(1), HOST_PAGE as u64)]);
        assert_eq!(first_words(&data, 2), [1, 7]);
        assert_eq!(vm.vma().read_qword(page(0) + 8)?, 9);
        assert_eq!(vm.vma().read_qword(page(1))?, 7);

        // Both writing the same word, the guest's wins, and there's nothing to report.
        vm.vcpu.set_reg(av::Reg::PC, code)?;
        vm.vcpu.set_reg(av::Reg::X0, 5)?;
        vm.vcpu.set_reg(av::Reg::X1, data_addr)?;
        vm.vcpu.set_reg(av::Reg::X2, 1)?;
        // (Running syncs first, outside record/replay: nothing's changed yet.)
        assert!(matches!(vm.run()?, VmRunResult::Brk));
        unsafe { (page(0) as *mut u64).write(6) };
        assert!(vm.vma().refresh_shadows().is_empty());
        assert_eq!(first_words(&data, 2), [5, 7]);
        assert_eq!(vm.vma().read_qword(page(0))?, 5);
        Ok(())
    }

    #[test]
    fn memory_checkpoints_restore_guest_and_host_writes() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (mut vm, code) = vm_running(&STORE_PER_PAGE)?;
        let code = code.data() as u64;
        let data = host_map(None, 4 * HOST_PAGE)?;
        unsafe { std::ptr::write_bytes(data.data(), 0xaa, data.len()) };
        vm.vma()
            .map_1to1(data.data() as u64, data.len(), av::MemPerms::RWX)?;
        let data_addr = data.data() as u64;
        let original = u64::from_ne_bytes([0xaa; 8]);

        let first = vm.checkpoint_memory()?;
        store_per_page(&mut vm, code, 1, data_addr, 4)?;
        let second = vm.checkpoint_memory()?;
        store_per_page(&mut vm, code, 2, data_addr, 2)?;
        let last_page = data_addr + 3 * HOST_PAGE as u64;
        vm.vma().log_host_write(last_page, 8);
        unsafe { (last_page as *mut u64).write(3) };
        assert_eq!(first_words(&data, 4), [2, 2, 1, 3]);

        vm.restore_memory(second)?;
        assert_eq!(first_words(&data, 4), [1, 1, 1, 1]);
        // Still tracking writes after restoring.
        store_per_page(&mut vm, code, 4, data_addr, 1)?;
        vm.restore_memory(second)?;
        assert_eq!(first_words(&data, 4), [1, 1, 1, 1]);
        vm.restore_memory(first)?;
        assert_eq!(first_words(&data, 4), [original; 4]);
        Ok(())
    }

    #[test]
    fn discarding_memory_checkpoints_keeps_the_others_restorable() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (mut vm, code) = vm_running(&STORE_PER_PAGE)?;
        let code = code.data() as u64;
        let data = host_map(None, 2 * HOST_PAGE)?;
        vm.vma()
            .map_1to1(data.data() as u64, data.len(), av::MemPerms::RWX)?;
        let data_addr = data.data() as u64;

        let first = vm.checkpoint_memory()?;
        store_per_page(&mut vm, code, 1, data_addr, 1)?;
        let second = vm.checkpoint_memory()?;
        store_per_page(&mut vm, code, 2, data_addr, 2)?;
        let third = vm.checkpoint_memory()?;
        store_per_page(&mut vm, code, 3, data_addr, 2)?;

        vm.discard_memory_checkpoint(second)?;
        vm.restore_memory(third)?;
        assert_eq!(first_words(&data, 2), [2, 2]);
        vm.restore_memory(first)?;
        assert_eq!(first_words(&data, 2), [0, 0]);
        vm.discard_memory_checkpoint(first)?;
        assert_eq!(vm.checkpointed_bytes(), 0);
        // With no checkpoints left, writes aren't tracked.
        store_per_page(&mut vm, code, 4, data_addr, 2)?;
        assert_eq!(vm.checkpointed_bytes(), 0);
        Ok(())
    }

    #[test]
    fn memory_checkpoints_cover_lazily_mapped_pages() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (mut vm, code) = vm_running(&STORE_PER_PAGE)?;
        let code = code.data() as u64;
        let data = host_map(None, 2 * HOST_PAGE)?;
        vm.vma()
            .map_1to1_lazy(data.data() as u64, data.len(), av::MemPerms::RWX)?;
        let data_addr = data.data() as u64;

        // Not yet faulted in when checkpointed.
        let checkpoint = vm.checkpoint_memory()?;
        store_per_page(&mut vm, code, 5, data_addr, 2)?;
        assert_eq!(first_words(&data, 2), [5, 5]);
        vm.restore_memory(checkpoint)?;
        assert_eq!(first_words(&data, 2), [0, 0]);
        Ok(())
    }

    #[test]
    fn memory_checkpoints_cover_lazy_ranges_faulted_in_piecemeal() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (mut vm, code) = vm_running(&STORE_PER_PAGE)?;
        let code = code.data() as u64;
        // Three 1MB lazy chunks, each faulted in (so mapped into the VM) separately.
        let data = host_map(None, 0x30_0000)?;
        vm.vma()
            .map_1to1_lazy(data.data() as u64, data.len(), av::MemPerms::RWX)?;
        let pages = data.len() / HOST_PAGE;
        let data_addr = data.data() as u64;
        store_per_page(&mut vm, code, 1, data_addr, pages as u64)?;

        let checkpoint = vm.checkpoint_memory()?;
        store_per_page(&mut vm, code, 2, data_addr, pages as u64)?;
        assert_eq!(first_words(&data, pages), vec![2; pages]);
        vm.restore_memory(checkpoint)?;
        assert_eq!(first_words(&data, pages), vec![1; pages]);
        Ok(())
    }

    #[test]
    fn hardware_watchpoints_stop_before_the_access() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (mut vm, code) = vm_running(&STORE_PER_PAGE)?;
        let code = code.data() as u64;
        let data = host_map(None, 4 * HOST_PAGE)?;
        vm.vma()
            .map_1to1(data.data() as u64, data.len(), av::MemPerms::RWX)?;
        let data_addr = data.data() as u64;
        assert!(vm.watchpoint_slots()? >= 2);

        let watched = data_addr + 2 * HOST_PAGE as u64;
        vm.set_hardware_watchpoint(
            1,
            Some(Watchpoint {
                addr: watched,
                len: 8,
                kind: WatchKind::Write,
            }),
        )?;
        vm.vcpu.set_reg(av::Reg::PC, code)?;
        vm.vcpu.set_reg(av::Reg::X0, 7)?;
        vm.vcpu.set_reg(av::Reg::X1, data_addr)?;
        vm.vcpu.set_reg(av::Reg::X2, 4)?;
        assert!(matches!(vm.run()?, VmRunResult::Watchpoint { addr } if addr == watched));
        assert_eq!(vm.vcpu.get_reg(av::Reg::PC)?, code);
        assert_eq!(first_words(&data, 4), [7, 7, 0, 0]);

        vm.single_step()?;
        assert!(matches!(vm.run()?, VmRunResult::Step));
        assert_eq!(first_words(&data, 4), [7, 7, 7, 0]);
        assert!(matches!(vm.run()?, VmRunResult::Brk));
        assert_eq!(first_words(&data, 4), [7; 4]);

        vm.set_hardware_watchpoint(1, None)?;
        assert!(vm.hardware_watchpoints().iter().all(Option::is_none));
        Ok(())
    }
}
