pub(crate) const KERN_SUCCESS: i32 = 0;
pub(crate) const VM_FLAGS_FIXED: i32 = 0;
pub(crate) const VM_FLAGS_OVERWRITE: i32 = 0x4000;
pub(crate) const VM_PROT_READ: i32 = 0x1;
pub(crate) const VM_PROT_WRITE: i32 = 0x2;
pub(crate) const VM_REGION_BASIC_INFO_64: i32 = 9;
// sizeof(vm_region_basic_info_data_64_t) / sizeof(natural_t)
pub(crate) const VM_REGION_BASIC_INFO_COUNT_64: u32 = 9;
pub(crate) const VM_INHERIT_COPY: u32 = 1;
pub(crate) const VM_INHERIT_NONE: u32 = 2;

unsafe extern "C" {
    pub(crate) fn mach_vm_allocate(
        target: nix::libc::mach_port_t,
        address: *mut u64,
        size: u64,
        flags: i32,
    ) -> i32;

    pub(crate) fn mach_vm_deallocate(
        target: nix::libc::mach_port_t,
        address: u64,
        size: u64,
    ) -> i32;

    pub(crate) fn mach_vm_remap(
        target: nix::libc::mach_port_t,
        target_address: *mut u64,
        size: u64,
        mask: u64,
        flags: i32,
        src_task: nix::libc::mach_port_t,
        src_address: u64,
        copy: i32,
        cur_protection: *mut i32,
        max_protection: *mut i32,
        inheritance: u32,
    ) -> i32;

    pub(crate) fn mach_vm_inherit(
        target: nix::libc::mach_port_t,
        address: u64,
        size: u64,
        inheritance: u32,
    ) -> i32;

    pub(crate) fn mach_vm_map(
        target: nix::libc::mach_port_t,
        address: *mut u64,
        size: u64,
        mask: u64,
        flags: i32,
        object: nix::libc::mach_port_t,
        offset: u64,
        copy: i32,
        cur_protection: i32,
        max_protection: i32,
        inheritance: u32,
    ) -> i32;

    pub(crate) fn task_for_pid(
        target_tport: nix::libc::mach_port_t,
        pid: nix::libc::pid_t,
        task: *mut nix::libc::mach_port_t,
    ) -> i32;

    pub(crate) fn mach_vm_region(
        target: nix::libc::mach_port_t,
        address: *mut u64,
        size: *mut u64,
        flavor: i32,
        info: *mut i32,
        info_count: *mut u32,
        object_name: *mut nix::libc::mach_port_t,
    ) -> i32;

    pub(crate) fn mach_vm_read_overwrite(
        target: nix::libc::mach_port_t,
        address: u64,
        size: u64,
        data: u64,
        out_size: *mut u64,
    ) -> i32;

    pub(crate) fn mach_vm_write(
        target: nix::libc::mach_port_t,
        address: u64,
        data: usize,
        data_count: u32,
    ) -> i32;

    pub(crate) fn mach_port_deallocate(
        task: nix::libc::mach_port_t,
        name: nix::libc::mach_port_t,
    ) -> i32;
}

// See osfmk/mach/message.h in xnu.
const MACH64_SEND_MSG: u64 = 0x1;
const MACH64_RCV_MSG: u64 = 0x2;
const MACH64_MSG_VECTOR: u64 = 0x1_0000_0000;
const MACH_MSGH_BITS_COMPLEX: u32 = 0x8000_0000;
const MACH_MSG_OOL_DESCRIPTOR: u8 = 1;
const MACH_MSG_OOL_PORTS_DESCRIPTOR: u8 = 2;
const MACH_MSG_OOL_VOLATILE_DESCRIPTOR: u8 = 3;
/// mach_msg_header_t, then mach_msg_body_t's descriptor count.
const MACH_MSG_DESCRIPTORS_OFFSET: u64 = 28;
const MACH_MSG_PORT_DESCRIPTOR_SIZE: u64 = 12;
/// Every other descriptor's size, in a 64-bit task.
const MACH_MSG_DESCRIPTOR_SIZE: u64 = 16;

/// The out-of-line memory (and port arrays) in the message a successful `mach_msg2_trap` with
/// `args` received, as (address, size), moved into [`KERNEL_MEMORY_BASE`]'s region (see
/// [`relocate_kernel_memory`]) with the message's descriptors pointing there: where the kernel
/// put it depends on what else the process has, which a replay's doesn't share. appbox has to
/// map it into the VM itself.
///
/// # Safety
///
/// `args` must be those of a `mach_msg2_trap` that returned `ret`, so its message is readable
/// (and writable).
pub(crate) unsafe fn received_ool_memory(args: &[u64; 16], ret: u64) -> Vec<(u64, u64)> {
    let options = args[1];
    if ret != KERN_SUCCESS as u64 || options & MACH64_RCV_MSG == 0 {
        return Vec::new();
    }
    // A vector's first element is the message: received into msgv_rcv_addr, or if that's 0, over
    // msgv_data.
    let msg = if options & MACH64_MSG_VECTOR != 0 {
        let vector = args[0] as *const u64;
        match std::ptr::read_unaligned(vector.add(1)) {
            0 => std::ptr::read_unaligned(vector),
            rcv_addr => rcv_addr,
        }
    } else {
        args[0]
    };

    ool_descriptors(msg)
        .into_iter()
        .map(|ool| match relocate_kernel_memory(ool.address, ool.len) {
            Some(moved) => {
                std::ptr::write_unaligned(ool.descriptor as *mut u64, moved);
                (moved, ool.len)
            }
            None => (ool.address, ool.len),
        })
        .collect()
}

/// Where appbox moves memory the kernel put wherever it liked for the guest (see
/// [`relocate_kernel_memory`]), reserved in every appbox process (see
/// [`reserve_kernel_memory_region`]), above the shared cache's.
pub(crate) const KERNEL_MEMORY_BASE: u64 = 0xa0_0000_0000;
const KERNEL_MEMORY_SIZE: u64 = 0x40_0000_0000;
/// The next free address in [`KERNEL_MEMORY_BASE`]'s region: it's only ever bumped, so that
/// where something was (recorded, say) is never needed again once it's gone.
static KERNEL_MEMORY_NEXT: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(KERNEL_MEMORY_BASE);

/// Reserves [`KERNEL_MEMORY_BASE`]'s region, with placeholders that guest memory may be mapped
/// over (see `layout::PLACEHOLDER_TAG`), so that nothing else in the process lands there.
pub(crate) fn reserve_kernel_memory_region() {
    let mut addr = KERNEL_MEMORY_BASE;
    let kr = unsafe {
        mach_vm_allocate(
            nix::libc::mach_task_self(),
            &mut addr,
            KERNEL_MEMORY_SIZE,
            VM_FLAGS_FIXED | ((crate::layout::PLACEHOLDER_TAG as i32) << 24),
        )
    };
    if kr != KERN_SUCCESS {
        log::warn!("reserving {KERNEL_MEMORY_BASE:#x} for memory the kernel maps: {kr:#x}");
    }
}

/// Moves memory the kernel mapped for the guest at `addr` (`len` bytes, the rest of its pages
/// being its too) into [`KERNEL_MEMORY_BASE`]'s region, without copying it. Returns where `addr`
/// is now, or `None` if it stays.
pub(crate) fn relocate_kernel_memory(addr: u64, len: u64) -> Option<u64> {
    const PAGE: u64 = 0x4000;
    let start = addr & !(PAGE - 1);
    let size = (addr + len).next_multiple_of(PAGE) - start;
    let mut moved = KERNEL_MEMORY_NEXT.fetch_add(size, std::sync::atomic::Ordering::Relaxed);
    if moved + size > KERNEL_MEMORY_BASE + KERNEL_MEMORY_SIZE {
        return None;
    }
    let task = unsafe { nix::libc::mach_task_self() };
    let (mut cur, mut max) = (0, 0);
    let kr = unsafe {
        mach_vm_remap(
            task,
            &mut moved,
            size,
            0,
            VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
            task,
            start,
            0,
            &mut cur,
            &mut max,
            1, // VM_INHERIT_COPY
        )
    };
    if kr != KERN_SUCCESS {
        log::debug!("moving kernel memory {start:#x}+{size:#x}: {kr:#x}");
        return None;
    }
    unsafe { mach_vm_deallocate(task, start, size) };
    Some(moved + (addr - start))
}

/// An out-of-line memory (or port array) descriptor in a message.
struct OolDescriptor {
    /// Where the descriptor is (its address first).
    descriptor: u64,
    address: u64,
    len: u64,
    /// Whether the sender has the kernel deallocate it as it's sent.
    deallocate: bool,
}

/// The out-of-line memory (and port array) descriptors in the message at `msg`.
///
/// # Safety
///
/// `msg` must be a readable message.
unsafe fn ool_descriptors(msg: u64) -> Vec<OolDescriptor> {
    let read_u32 = |offset: u64| std::ptr::read_unaligned((msg + offset) as *const u32);
    let bits = read_u32(0);
    let size = read_u32(4) as u64;
    if bits & MACH_MSGH_BITS_COMPLEX == 0 || size < MACH_MSG_DESCRIPTORS_OFFSET {
        return Vec::new();
    }
    let count = read_u32(MACH_MSG_DESCRIPTORS_OFFSET - 4);

    let mut ool = Vec::new();
    let mut offset = MACH_MSG_DESCRIPTORS_OFFSET;
    for _ in 0..count {
        if offset + MACH_MSG_PORT_DESCRIPTOR_SIZE > size {
            break;
        }
        // Every descriptor's type is in its 12th byte.
        let descriptor = msg + offset;
        let kind = std::ptr::read((descriptor + 11) as *const u8);
        match kind {
            0 => {
                offset += MACH_MSG_PORT_DESCRIPTOR_SIZE;
                continue;
            }
            MACH_MSG_OOL_DESCRIPTOR | MACH_MSG_OOL_VOLATILE_DESCRIPTOR
            | MACH_MSG_OOL_PORTS_DESCRIPTOR => {
                let address = std::ptr::read_unaligned(descriptor as *const u64);
                // A size in bytes, or for ports a count of port names.
                let mut len = read_u32(offset + 12) as u64;
                if kind == MACH_MSG_OOL_PORTS_DESCRIPTOR {
                    len *= std::mem::size_of::<nix::libc::mach_port_t>() as u64;
                }
                let deallocate = std::ptr::read((descriptor + 8) as *const u8) != 0;
                if address != 0 && len != 0 {
                    ool.push(OolDescriptor {
                        descriptor,
                        address,
                        len,
                        deallocate,
                    });
                }
            }
            _ => {}
        }
        offset += MACH_MSG_DESCRIPTOR_SIZE;
    }
    ool
}

/// The memory a `mach_msg2_trap` with `args` about to send a message has the kernel deallocate
/// as it's sent (out-of-line memory with `deallocate` set), as page aligned (address, size).
///
/// # Safety
///
/// `args` must be those of a `mach_msg2_trap` about to be made, so its message is readable.
pub(crate) unsafe fn sent_ool_deallocations(args: &[u64; 16]) -> Vec<(u64, u64)> {
    const PAGE: u64 = 0x4000;
    let options = args[1];
    if options & MACH64_SEND_MSG == 0 {
        return Vec::new();
    }
    // A vector's first element is the message, sent from msgv_data.
    let msg = if options & MACH64_MSG_VECTOR != 0 {
        std::ptr::read_unaligned(args[0] as *const u64)
    } else {
        args[0]
    };
    ool_descriptors(msg)
        .into_iter()
        .filter(|ool| ool.deallocate)
        .map(|ool| {
            let start = ool.address & !(PAGE - 1);
            (start, (ool.address + ool.len).next_multiple_of(PAGE) - start)
        })
        .collect()
}

/// Whether a `mach_msg2_trap` that sent a message, returning `ret`, sent it: its errors sending
/// are `MACH_SEND_*` (`0x1000_00xx`), receiving after `MACH_RCV_*` (`0x1000_40xx`).
pub(crate) fn sent(ret: u64) -> bool {
    !(0x1000_0000..0x1000_4000).contains(&ret)
}

/// `vm_region_submap_info_64`, which is packed to 4 bytes.
#[repr(C, packed(4))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RegionInfo {
    pub protection: i32,
    pub max_protection: i32,
    pub inheritance: u32,
    pub offset: u64,
    pub user_tag: u32,
    pub pages_resident: u32,
    pub pages_shared_now_private: u32,
    pub pages_swapped_out: u32,
    pub pages_dirtied: u32,
    pub ref_count: u32,
    pub shadow_depth: u16,
    pub external_pager: u8,
    pub share_mode: u8,
    pub is_submap: i32,
    pub behavior: i32,
    pub object_id: u32,
    pub user_wired_count: u16,
    pub pages_reusable: u32,
    pub object_id_full: u64,
}

unsafe extern "C" {
    fn mach_vm_region_recurse(
        target: nix::libc::mach_port_t,
        address: *mut u64,
        size: *mut u64,
        depth: *mut u32,
        info: *mut RegionInfo,
        count: *mut u32,
    ) -> i32;
}

/// Reads host memory at `addr` into `buf`, if it's all readable.
pub(crate) fn read_host(addr: u64, buf: &mut [u8]) -> bool {
    let mut read = 0;
    let kr = unsafe {
        mach_vm_read_overwrite(
            nix::libc::mach_task_self(),
            addr,
            buf.len() as u64,
            buf.as_mut_ptr() as u64,
            &mut read,
        )
    };
    kr == KERN_SUCCESS && read == buf.len() as u64
}

/// The host region at or after `addr`: its start, size and what it is, for diagnostics.
pub(crate) fn region_info(addr: u64) -> Option<(u64, u64, RegionInfo)> {
    let mut start = addr;
    let mut size = 0;
    let mut depth = 0;
    let mut info = RegionInfo::default();
    let mut count = (std::mem::size_of::<RegionInfo>() / 4) as u32;
    let kr = unsafe {
        mach_vm_region_recurse(
            nix::libc::mach_task_self(),
            &mut start,
            &mut size,
            &mut depth,
            &mut info,
            &mut count,
        )
    };
    (kr == KERN_SUCCESS).then_some((start, size, info))
}

/// Whether host memory other than `addr..addr + size` (within one region) maps the same part of
/// the same VM object, e.g. the other side of a `mach_vm_remap` that didn't copy: memory this
/// task can write to through two addresses. (Different parts of one object, e.g. two windows on a
/// daemon's shared memory, aren't the same memory.) Walks every region, so it's slow.
pub(crate) fn aliased_elsewhere(addr: u64, size: u64) -> bool {
    let Some((region_start, _, info)) = region_info(addr) else {
        return false;
    };
    let object_id = info.object_id_full;
    let offset = info.offset + addr.saturating_sub(region_start);
    let (offset_end, end) = (offset + size, addr + size);
    let mut at = 0;
    while let Some((start, len, other)) = region_info(at) {
        let elsewhere = start + len <= addr || start >= end;
        let overlaps = other.offset < offset_end && offset < other.offset + len;
        if elsewhere && other.is_submap == 0 && { other.object_id_full } == object_id && overlaps {
            return true;
        }
        at = start + len;
    }
    false
}

/// The parts of the host range `addr..addr + size` with no memory mapped.
pub(crate) fn unmapped_ranges(addr: u64, size: u64) -> Vec<(u64, u64)> {
    let end = addr + size;
    let mut unmapped = Vec::new();
    let mut at = addr;
    while at < end {
        let next = match region_info(at) {
            Some((start, len, _)) if start < end => {
                if start > at {
                    unmapped.push((at, start - at));
                }
                start + len
            }
            _ => {
                unmapped.push((at, end - at));
                end
            }
        };
        at = next;
    }
    unmapped
}
