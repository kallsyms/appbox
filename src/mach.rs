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
/// `args` received, as (address, size). The kernel maps it wherever it likes, so appbox has to
/// map it into the VM itself.
///
/// # Safety
///
/// `args` must be those of a `mach_msg2_trap` that returned `ret`, so its message is readable.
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
                if address != 0 && len != 0 {
                    ool.push((address, len));
                }
            }
            _ => {}
        }
        offset += MACH_MSG_DESCRIPTOR_SIZE;
    }
    ool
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
