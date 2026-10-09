//! Keeping host allocations out of the way of the guest's.
//!
//! Guest memory is mapped 1:1 into the host process, so any address the guest expects to be free
//! must also be free on the host. Most guest allocations go through us and can be placed wherever
//! we like, but some are made at fixed addresses the guest chooses itself.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use log::debug;

use crate::mach::{
    mach_vm_allocate, mach_vm_deallocate, KERN_SUCCESS, VM_FLAGS_FIXED, VM_FLAGS_OVERWRITE,
};

const GIB: u64 = 1 << 30;

unsafe extern "C" {
    fn getentropy(buf: *mut std::ffi::c_void, len: usize) -> i32;
}

/// The host's address space has no room for something that has to live at a particular address.
///
/// This usually means the host's own malloc heap is in the way, i.e. the process wasn't started
/// through [`crate::respawn::respawn`].
#[derive(Debug)]
pub struct AddressSpaceConflict {
    pub(crate) what: &'static str,
}

impl fmt::Display for AddressSpaceConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "no room in the host address space for {}; was the process started via \
             appbox::respawn?",
            self.what
        )
    }
}

impl std::error::Error for AddressSpaceConflict {}

// xzone malloc (libmalloc) reserves its "pointer range" with a fixed mach_vm_map at one of
// `candidates` XZONE_GRANULE-spaced addresses starting at `first`, picked by
// `(uint32_t)malloc_entropy[1] % candidates`, and aborts if that fails. See
// xzm_main_malloc_zone_init_range_groups (CONFIG_MACOS_RANGES) in libmalloc's xzone_segment.c.
const XZONE_GRANULE: u64 = 32 << 20;
// 4GiB guard + 16GiB range + 4GiB guard.
const XZONE_RESERVATION_SIZE: u64 = 24 * GIB;

struct XzoneWindow {
    first: u64,
    candidates: u64,
}

fn xzone_window(macos_major: u32) -> Option<XzoneWindow> {
    match macos_major {
        // libmalloc-812.100.31: candidates from 16GiB up to 63GiB minus the reservation.
        26 => Some(XzoneWindow {
            first: 16 * GIB,
            candidates: (63 * GIB - XZONE_RESERVATION_SIZE - 16 * GIB) / XZONE_GRANULE,
        }),
        // Source not yet published; measured on 27.0 (26A428) by varying malloc_entropy.
        27 => Some(XzoneWindow {
            first: 0x71_8000_0000,
            candidates: 0x440,
        }),
        _ => None,
    }
}

fn macos_major_version() -> Option<u32> {
    let mut buf = [0u8; 32];
    let mut len = buf.len();
    let ret = unsafe {
        nix::libc::sysctlbyname(
            c"kern.osproductversion".as_ptr(),
            buf.as_mut_ptr() as _,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if ret != 0 {
        return None;
    }
    let version = std::str::from_utf8(&buf[..len])
        .ok()?
        .trim_end_matches('\0');
    version.split('.').next()?.parse().ok()
}

/// The `malloc_entropy` to give the host process (see [`crate::respawn`]) so that its own xzone
/// malloc heap lands at the top of the window, leaving the bottom for the guest's, and so that the
/// host's malloc layout is deterministic. `None` if the window isn't known for this macOS version.
///
/// The values are kept short since they have to fit over the kernel-provided string.
pub(crate) fn pinned_host_malloc_entropy() -> Option<[u64; 2]> {
    let window = xzone_window(macos_major_version()?)?;
    Some([0x5eed, window.candidates - 1])
}

/// Encodes `candidate` into `random` such that libmalloc picks it, keeping as much of the rest of
/// the entropy random as possible.
fn xzone_entropy(candidate: u64, candidates: u64, random: u64) -> u64 {
    let multiples = ((1u64 << 32) - candidate) / candidates;
    let low = candidate + candidates * ((random & 0xffff_ffff) % multiples);
    (random & !0xffff_ffff) | low
}

fn current_xzone_window() -> Result<XzoneWindow> {
    let macos_major = macos_major_version().context("could not determine macOS version")?;
    xzone_window(macos_major)
        .with_context(|| format!("guest malloc placement unknown for macOS {}", macos_major))
}

/// The guest's malloc heap placement made as the process started (see
/// [`place_guest_malloc_at_start`]), until a guest is loaded with it.
static MALLOC_AT_START: std::sync::Mutex<Option<GuestMallocPlacement>> =
    std::sync::Mutex::new(None);

/// Places the guest's malloc heap as early as the process can, as [`reserve_low_at_start`] does:
/// what the process has mapped then is the same whatever it then does, so a replay of a recording
/// finds the spot the recording's guest had free too (where it would otherwise have, e.g., the
/// recording loaded first).
pub(crate) fn place_guest_malloc_at_start() {
    match GuestMallocPlacement::new() {
        Ok(placement) => {
            *MALLOC_AT_START.lock().unwrap_or_else(|e| e.into_inner()) = Some(placement)
        }
        Err(e) => debug!("not placing the guest's malloc heap yet: {e:#}"),
    }
}

/// The placement for the guest about to be loaded: the one made as the process started, or a new
/// one (e.g. for an exec).
pub(crate) fn take_guest_malloc_placement() -> Result<GuestMallocPlacement> {
    match MALLOC_AT_START.lock().unwrap_or_else(|e| e.into_inner()).take() {
        Some(placement) => Ok(placement),
        None => GuestMallocPlacement::new(),
    }
}

/// Has the next guest loaded get `entropy` as its `malloc_entropy` (e.g. the one a recording's
/// guest had), placing its heap where that says.
pub(crate) fn use_guest_malloc_entropy(entropy: [u64; 2]) -> Result<()> {
    let mut at_start = MALLOC_AT_START.lock().unwrap_or_else(|e| e.into_inner());
    let window = current_xzone_window()?;
    let candidate_addr = window.first + (entropy[1] as u32 as u64) % window.candidates * XZONE_GRANULE;
    match at_start.as_mut() {
        Some(placement) if placement.reservation.addr == candidate_addr => {
            placement.entropy = entropy;
        }
        _ => {
            // Gives back the spot it had first.
            *at_start = None;
            *at_start = Some(GuestMallocPlacement::with_entropy(entropy)?);
        }
    }
    Ok(())
}

/// Where the guest's malloc will reserve its heap, and the `malloc_entropy` that makes it do so.
///
/// The range is reserved on the host until the guest asks for it (see [`Self::take_reservation`])
/// or this is dropped, so that host allocations made in the meantime can't take it.
#[derive(Debug)]
pub(crate) struct GuestMallocPlacement {
    pub(crate) entropy: [u64; 2],
    reservation: Reservation,
}

/// The guest malloc heap's range, reserved on the host until the guest takes it.
#[derive(Clone, Debug)]
pub(crate) struct Reservation {
    addr: u64,
    size: u64,
    taken: Arc<AtomicBool>,
}

impl Reservation {
    /// Reserves the range again, for the guest to take again, once the guest's mapping of it is
    /// gone (e.g. undone by restoring a checkpoint).
    pub(crate) fn give_back(&self) -> Result<()> {
        let mut addr = self.addr;
        let kr = unsafe {
            mach_vm_allocate(
                nix::libc::mach_task_self(),
                &mut addr,
                self.size,
                VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
            )
        };
        anyhow::ensure!(
            kr == KERN_SUCCESS,
            "reserving {:#x} for the guest's malloc heap again: kern_return_t={kr}",
            self.addr
        );
        self.taken.store(false, Ordering::Relaxed);
        Ok(())
    }
}

impl GuestMallocPlacement {
    /// Picks a free spot for the guest's xzone malloc heap reservation and reserves it.
    pub(crate) fn new() -> Result<Self> {
        let window = current_xzone_window()?;
        for candidate in 0..window.candidates {
            if let Some(reservation) = Self::reserve(&window, candidate) {
                let mut random = [0u64; 2];
                if unsafe { getentropy(random.as_mut_ptr() as _, 16) } != 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                return Ok(Self {
                    entropy: [
                        random[0],
                        xzone_entropy(candidate, window.candidates, random[1]),
                    ],
                    reservation,
                });
            }
        }
        Err(AddressSpaceConflict {
            what: "the guest's malloc heap",
        }
        .into())
    }

    /// The placement `entropy` gives the guest's malloc (e.g. a recorded guest's), reserved.
    fn with_entropy(entropy: [u64; 2]) -> Result<Self> {
        let window = current_xzone_window()?;
        let candidate = (entropy[1] as u32 as u64) % window.candidates;
        let reservation = Self::reserve(&window, candidate).ok_or(AddressSpaceConflict {
            what: "the guest's malloc heap, where it was",
        })?;
        Ok(Self {
            entropy,
            reservation,
        })
    }

    /// Reserves `window`'s `candidate`, if it's free.
    fn reserve(window: &XzoneWindow, candidate: u64) -> Option<Reservation> {
        let mut addr = window.first + candidate * XZONE_GRANULE;
        let kr = unsafe {
            mach_vm_allocate(
                nix::libc::mach_task_self(),
                &mut addr,
                XZONE_RESERVATION_SIZE,
                VM_FLAGS_FIXED,
            )
        };
        if kr != KERN_SUCCESS {
            return None;
        }
        debug!("reserved {:#x} for the guest's malloc heap", addr);
        crate::vm::reserved_for_guest(addr, XZONE_RESERVATION_SIZE);
        Some(Reservation {
            addr,
            size: XZONE_RESERVATION_SIZE,
            taken: Arc::new(AtomicBool::new(false)),
        })
    }

    /// If `(addr, size)` is our reservation, hands it over to the guest: returns it (while not
    /// already taken), meaning the caller may overwrite the range.
    pub(crate) fn take_reservation(&self, addr: u64, size: u64) -> Option<Reservation> {
        let reservation = &self.reservation;
        ((reservation.addr, reservation.size) == (addr, size)
            && !reservation.taken.swap(true, Ordering::Relaxed))
        .then(|| reservation.clone())
    }
}

impl Drop for GuestMallocPlacement {
    fn drop(&mut self) {
        let reservation = &self.reservation;
        if !reservation.taken.load(Ordering::Relaxed) {
            unsafe {
                mach_vm_deallocate(
                    nix::libc::mach_task_self(),
                    reservation.addr,
                    reservation.size,
                )
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xzone_entropy_selects_candidate() {
        for (candidate, candidates, random) in [
            (0, 0x440, 0),
            (0x43f, 0x440, u64::MAX),
            (5, 0x2e0, 0x1234_5678_9abc_def0),
        ] {
            let entropy = xzone_entropy(candidate, candidates, random);
            assert_eq!((entropy as u32 as u64) % candidates, candidate);
            assert_eq!(entropy >> 32, random >> 32);
        }
    }

    #[test]
    fn macos_major_version_is_known() {
        assert!(macos_major_version().is_some_and(|major| major >= 13));
    }
}

/// The VM tag of [`LowReservation`]'s placeholders (`VM_MEMORY_APPLICATION_SPECIFIC_16`), by
/// which [`crate::guest::ThreadCx::map_guest_memory`] knows it may map over them.
pub(crate) const PLACEHOLDER_TAG: u32 = 255;
const VM_FLAGS_ANYWHERE: i32 = 0x1;
const fn vm_make_tag(tag: u32) -> i32 {
    (tag << 24) as i32
}

/// Where the kernel puts memory wherever it likes (e.g. out-of-line message memory) in a process
/// like appbox's: below the range macOS reserves in every process, which goes up to about here.
const LOW_START: u64 = 4 * GIB;
const LOW_END: u64 = 0x70_0000_0000;

/// Free address space below the range the guest's own allocations go in, held so that the host
/// process's allocations go elsewhere, e.g. for replaying a recording, whose memory the kernel
/// mapped at addresses it chose (see [`crate::guest::GuestMemoryChanges::host_mappings`]), which
/// the replaying process may otherwise have used for itself (say, for the recording).
///
/// Taken before anything else is allocated, then cut down with [`Self::keep_only`] to what's
/// needed.
pub struct LowReservation {
    placeholders: Vec<(u64, u64)>,
}

/// The [`LowReservation`] taken as the process started (see [`crate::guest::prepare`]), until
/// taken (or the guest is built).
static AT_START: std::sync::Mutex<Option<LowReservation>> = std::sync::Mutex::new(None);

/// Takes a [`LowReservation`] for [`LowReservation::take`], as early as the process can: while
/// what it has mapped is the same whatever it then does (e.g. recording or replaying).
pub(crate) fn reserve_low_at_start() {
    *AT_START.lock().unwrap_or_else(|e| e.into_inner()) = Some(LowReservation::new());
}

/// Where the kernel puts memory it maps for the guest wherever it likes (see
/// [`release_low_at_start`]), recording it: the top of what [`LowReservation`] holds. The free
/// space below [`LOW_END`] is only from [`LOW_START`] to the shared region (at 0x1_8000_0000),
/// the rest being the shared region, the GPU carveout and a guard, and the host process's own
/// memory is at its start as it starts (its image, dyld's, malloc's first), well below this.
const KERNEL_WINDOW_START: u64 = 0x1_2000_0000;

/// Gives back the reservation [`reserve_low_at_start`] took, unless taken: a guest is about to run.
///
/// Recording what the kernel maps for it (`for_kernel_only`), only the top of it is given back,
/// for the kernel to put that memory in, as it puts it in the lowest free space: below, where
/// the host process's own memory is, its layout differs from one run to the next (e.g. the
/// memory malloc has by then), so that a replay could have its own memory where the recording's
/// kernel put the guest's. Up there, nothing is mapped this early, and a replay keeps it free
/// (see [`LowReservation::take`]).
pub(crate) fn release_low_at_start(for_kernel_only: bool) {
    if let Some(reservation) = AT_START.lock().unwrap_or_else(|e| e.into_inner()).take() {
        if for_kernel_only {
            // Held for good.
            reservation.keep_only(&[(LOW_START, KERNEL_WINDOW_START - LOW_START)]);
        } else {
            reservation.keep_only(&[]);
        }
    }
}

impl LowReservation {
    /// The reservation [`crate::guest::prepare`] took, as the process started, if it's still
    /// held: what the process mapped then is the same whatever it then does, so the free space it
    /// holds is the same as when recording. Building a guest gives it back unless taken.
    pub fn take() -> Option<Self> {
        AT_START.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Holds all the free address space from 4 GiB up to the range macOS reserves, with
    /// placeholders mapping nothing.
    pub fn new() -> Self {
        let task = unsafe { nix::libc::mach_task_self() };
        let mut placeholders = Vec::new();
        let mut at = LOW_START;
        while at < LOW_END {
            let (start, size) = match crate::mach::region_info(at) {
                Some((start, size, _)) => (start, size),
                None => (LOW_END, 0),
            };
            // A hole from `at` to the next region.
            let hole_end = start.min(LOW_END);
            if hole_end > at {
                let mut addr = at;
                let kr = unsafe {
                    mach_vm_allocate(
                        task,
                        &mut addr,
                        hole_end - at,
                        VM_FLAGS_FIXED | vm_make_tag(PLACEHOLDER_TAG),
                    )
                };
                if kr == KERN_SUCCESS {
                    placeholders.push((at, hole_end - at));
                }
            }
            if size == 0 {
                break;
            }
            at = at.max(start + size);
        }
        debug!(
            "reserved {:#x} bytes below the guest's allocations",
            placeholders.iter().map(|&(_, size)| size).sum::<u64>()
        );
        Self { placeholders }
    }

    /// Gives back all of the reservation but the host pages in `ranges` (as address, size),
    /// which stay held (for [`crate::guest::ThreadCx::map_guest_memory`] to map over).
    pub fn keep_only(self, ranges: &[(u64, u64)]) {
        const PAGE: u64 = 0x4000;
        let mut keep: Vec<(u64, u64)> = ranges
            .iter()
            .map(|&(addr, size)| {
                let start = addr & !(PAGE - 1);
                (start, (addr + size).next_multiple_of(PAGE))
            })
            .collect();
        keep.sort();
        let task = unsafe { nix::libc::mach_task_self() };
        for (start, size) in self.placeholders {
            let end = start + size;
            let mut at = start;
            for &(keep_start, keep_end) in &keep {
                if keep_end <= at || keep_start >= end {
                    continue;
                }
                if keep_start > at {
                    unsafe { mach_vm_deallocate(task, at, keep_start - at) };
                }
                at = at.max(keep_end.min(end));
            }
            if at < end {
                unsafe { mach_vm_deallocate(task, at, end - at) };
            }
        }
    }
}

/// Maps a placeholder (as [`LowReservation`]'s) over `addr..addr + size`, replacing what's there,
/// to hold it for the guest.
pub(crate) fn hold_for_guest(addr: u64, size: u64) {
    let mut at = addr;
    let kr = unsafe {
        mach_vm_allocate(
            nix::libc::mach_task_self(),
            &mut at,
            size,
            VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE | vm_make_tag(PLACEHOLDER_TAG),
        )
    };
    if kr != KERN_SUCCESS {
        debug!("holding {addr:#x}+{size:#x} for the guest: kern_return_t={kr}");
    }
}

impl Default for LowReservation {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether host memory in `addr..addr + size` is free, or only [`LowReservation`]'s
/// placeholders, so mapping the guest's memory there takes nothing of the host's.
pub(crate) fn free_for_guest(addr: u64, size: u64) -> bool {
    let end = addr + size;
    let mut at = addr;
    while at < end {
        match crate::mach::region_info(at) {
            Some((start, region_size, info)) if start < end => {
                if info.user_tag != PLACEHOLDER_TAG {
                    return false;
                }
                at = start + region_size;
            }
            _ => return true,
        }
    }
    true
}

