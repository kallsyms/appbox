//! What guest memory a syscall can write, for those whose specification says so exactly: the
//! kernel writes guest memory directly, which nothing (no fault, no dirty bit) reports, so
//! whatever needs to know (checkpoints, record/replay) snapshots what it might write first. For
//! other syscalls, that's found by following pointers from their arguments (see
//! `trap::explore_pointers`), which reaches far more (over a hundred pages, much of the stack).
//!
//! Sizes are upper bounds known before the syscall, from its arguments (and what they point to:
//! e.g. sysctl's `*oldlenp`).

use crate::hyperpom::memory::VirtMemAllocator;
use crate::syscalls::*;

// Sizes of what syscalls write, on arm64 (see <sys/stat.h>, <sys/mount.h>, <sys/event.h>...).
const STAT64: u64 = 144;
const STATFS64: u64 = 2168;
const TIMEVAL: u64 = 16;
const TIMEZONE: u64 = 8;
const RLIMIT: u64 = 16;
const RUSAGE: u64 = 144;
const KEVENT: u64 = 32;
const KEVENT64: u64 = 48;
/// `struct kevent_qos_s` (sys/event_private.h).
const KEVENT_QOS: u64 = 72;
const POLLFD: u64 = 8;
const FD_SET: u64 = 128;
const SIZE_T: u64 = 8;
const MACH_PORT_NAME: u64 = 4;
const NATURAL: u64 = 4;
const OFF_T: u64 = 8;
const MACH_ABSOLUTE_TIME: u64 = 8;
const ADDRESS: u64 = 8;
/// The most of a pthread mutex, condition variable or rwlock (`_PTHREAD_*_SIG` plus opaque
/// data) a psynch call could touch.
const PTHREAD_OBJECT: u64 = 0x40;

/// `mach_absolute_time` and `mach_continuous_time`'s traps.
const MACH_ARM_TRAP_ABSTIME: u64 = -3i64 as u64;
const MACH_ARM_TRAP_CONTTIME: u64 = -4i64 as u64;

const MACH64_SEND_MSG: u64 = 0x1;
const MACH64_RCV_MSG: u64 = 0x2;
const MACH64_MSG_VECTOR: u64 = 0x1_0000_0000;

/// The guest memory syscall `num`, given `args`, can write, as (address, length) ranges: `None`
/// if its specification isn't known here, and an empty list if it writes none. Ranges at null
/// pointers are left out.
pub(crate) fn syscall_writes(
    vma: &VirtMemAllocator,
    num: u64,
    args: &[u64; 16],
) -> Option<Vec<(u64, u64)>> {
    let a = |i: usize| args[i];
    // A size the guest passes by reference, e.g. sysctl's `*oldlenp`.
    let size_at = |addr: u64| -> u64 {
        if addr == 0 {
            0
        } else {
            vma.read_qword(addr).unwrap_or(0)
        }
    };
    let ranges = match num {
        // Write nothing to guest memory.
        SYS_write
        | SYS_write_nocancel
        | SYS_pwrite
        | SYS_pwrite_nocancel
        | SYS_open
        | SYS_open_nocancel
        | SYS_openat
        | SYS_openat_nocancel
        | SYS_close
        | SYS_close_nocancel
        | SYS_access
        | SYS_faccessat
        | SYS_lseek
        | SYS_madvise
        | SYS_mprotect
        | SYS_issetugid
        | SYS_getpid
        | SYS_getppid
        | SYS_getuid
        | SYS_geteuid
        | SYS_getgid
        | SYS_getegid
        | TRAP_task_self
        | TRAP_mach_reply_port
        | TRAP_mach_vm_protect
        | TRAP_mach_port_deallocate
        | TRAP_mach_port_mod_refs
        | TRAP_mach_port_move_member
        | TRAP_mach_port_insert_right
        | TRAP_mach_port_insert_member
        | TRAP_mach_port_extract_member
        | TRAP_mach_port_destruct
        | TRAP_mk_timer_create
        | TRAP_mk_timer_destroy
        | TRAP_mk_timer_arm
        | TRAP_mk_timer_arm_leeway
        | TRAP_semaphore_signal
        | TRAP_semaphore_signal_all
        | TRAP_semaphore_wait
        | TRAP_semaphore_timedwait
        | SYS_mmap
        | SYS_munmap
        | SYS_shm_open
        | SYS_sendto
        | SYS_sendto_nocancel
        | TRAP_host_self
        | TRAP_mach_vm_deallocate
        | MACH_ARM_TRAP_ABSTIME
        | MACH_ARM_TRAP_CONTTIME
        // Emulated: appbox writes kevents and thread stacks itself, and reports those writes
        // (`GuestMemoryChanges::writes`). Checkpoints don't cover guests with a workqueue.
        | SYS_workq_kernreturn
        // ulock_wait(operation, addr, value, timeout) and friends: xnu's sys_ulock.c copies
        // nothing out.
        | SYS_ulock_wait
        | SYS_ulock_wait2
        | SYS_ulock_wake
        // __semwait_signal(cond_sem, mutex_sem, timeout, relative, tv_sec, tv_nsec)
        | SYS___semwait_signal
        | SYS___semwait_signal_nocancel => vec![],

        // psynch_mutexwait(mutex, ...), psynch_cvwait(cv, ...) and the rest: libpthread's kernel
        // side, which uses the object's address as a key, and could at most write the object.
        SYS_psynch_mutexwait
        | SYS_psynch_mutexdrop
        | SYS_psynch_cvwait
        | SYS_psynch_cvsignal
        | SYS_psynch_cvbroad
        | SYS_psynch_cvclrprepost
        | SYS_psynch_rw_rdlock
        | SYS_psynch_rw_wrlock
        | SYS_psynch_rw_unlock => vec![(a(0), PTHREAD_OBJECT)],

        // read(fd, buf, nbyte), pread(fd, buf, nbyte, offset)
        SYS_read | SYS_read_nocancel | SYS_pread | SYS_pread_nocancel => vec![(a(1), a(2))],
        // stat64(path, sb), lstat64(path, sb), fstat64(fd, sb)
        SYS_stat64 | SYS_lstat64 | SYS_fstat64 => vec![(a(1), STAT64)],
        // fstatat64(fd, path, sb, flag)
        SYS_fstatat64 => vec![(a(2), STAT64)],
        // statfs64(path, buf), fstatfs64(fd, buf)
        SYS_statfs64 | SYS_fstatfs64 => vec![(a(1), STATFS64)],
        // readlink(path, buf, bufsize)
        SYS_readlink => vec![(a(1), a(2))],
        // readlinkat(fd, path, buf, bufsize)
        SYS_readlinkat => vec![(a(2), a(3))],
        // getattrlist(path, alist, attrbuf, bufsize, options),
        // fgetattrlist(fd, alist, attrbuf, bufsize, options),
        // getattrlistbulk(dirfd, alist, attrbuf, bufsize, options)
        SYS_getattrlist | SYS_fgetattrlist | SYS_getattrlistbulk => vec![(a(2), a(3))],
        // getattrlistat(fd, path, alist, attrbuf, bufsize, options)
        SYS_getattrlistat => vec![(a(3), a(4))],
        // getdirentries64(fd, buf, bufsize, position)
        SYS_getdirentries64 => vec![(a(1), a(2)), (a(3), OFF_T)],
        // sysctl(name, namelen, oldp, oldlenp, newp, newlen),
        // sysctlbyname(name, namelen, oldp, oldlenp, newp, newlen)
        SYS_sysctl | SYS_sysctlbyname => vec![(a(2), size_at(a(3))), (a(3), SIZE_T)],
        // getentropy(buf, size)
        SYS_getentropy => vec![(a(0), a(1))],
        // gettimeofday(tp, tzp, mach_absolute_time)
        SYS_gettimeofday => vec![(a(0), TIMEVAL), (a(1), TIMEZONE), (a(2), MACH_ABSOLUTE_TIME)],
        // getrlimit(resource, rlp)
        SYS_getrlimit => vec![(a(1), RLIMIT)],
        // getrusage(who, rusage)
        SYS_getrusage => vec![(a(1), RUSAGE)],
        // csops(pid, ops, useraddr, usersize), csops_audittoken(..., token)
        SYS_csops | SYS_csops_audittoken => vec![(a(2), a(3))],
        // proc_info(callnum, pid, flavor, arg, buffer, buffersize)
        SYS_proc_info => vec![(a(4), a(5))],
        // kevent(kq, changelist, nchanges, eventlist, nevents, timeout)
        SYS_kevent => vec![(a(3), a(4) as u32 as u64 * KEVENT)],
        // kevent64(kq, changelist, nchanges, eventlist, nevents, flags, timeout)
        SYS_kevent64 => vec![(a(3), a(4) as u32 as u64 * KEVENT64)],
        // kevent_qos(kq, ...) and kevent_id(id, changelist, nchanges, eventlist, nevents,
        // data_out, data_available, flags)
        SYS_kevent_qos | SYS_kevent_id => vec![
            (a(3), a(4) as u32 as u64 * KEVENT_QOS),
            (a(5), size_at(a(6))),
            (a(6), SIZE_T),
        ],
        // select(nfds, readfds, writefds, errorfds, timeout)
        SYS_select | SYS_select_nocancel => {
            vec![(a(1), FD_SET), (a(2), FD_SET), (a(3), FD_SET), (a(4), TIMEVAL)]
        }
        // poll(fds, nfds, timeout)
        SYS_poll | SYS_poll_nocancel => vec![(a(0), a(1) as u32 as u64 * POLLFD)],
        // _kernelrpc_mach_vm_allocate_trap(target, addr, size, flags),
        // _kernelrpc_mach_vm_map_trap(target, address, size, mask, flags, cur_protection)
        TRAP_mach_vm_allocate | TRAP_mach_vm_map => vec![(a(1), ADDRESS)],
        // _kernelrpc_mach_port_request_notification_trap(task, name, msgid, sync, notify,
        // notifyPoly, previous)
        TRAP_mach_port_request_notification => vec![(a(6), MACH_PORT_NAME)],
        // _kernelrpc_mach_port_allocate_trap(target, right, name)
        TRAP_mach_port_allocate => vec![(a(2), MACH_PORT_NAME)],
        // _kernelrpc_mach_port_construct_trap(target, options, context, name)
        TRAP_mach_port_construct => vec![(a(3), MACH_PORT_NAME)],
        // _kernelrpc_mach_port_type_trap(target, name, ptype)
        TRAP_mach_port_type => vec![(a(2), NATURAL)],
        // _kernelrpc_mach_port_get_attributes_trap(target, name, flavor, info, count)
        TRAP_mach_port_get_attributes => {
            vec![(a(3), size_at(a(4)) as u32 as u64 * NATURAL), (a(4), NATURAL)]
        }
        // mk_timer_cancel(name, result_time)
        TRAP_mk_timer_cancel => vec![(a(1), MACH_ABSOLUTE_TIME)],
        // mach_msg2_trap(data, options, bits and send size, ports, voucher and id, descriptor
        // count and receive name, receive size and priority, timeout): the message received
        // (out-of-line memory is mapped anew, see `mach::received_ool_memory`). Vectors are
        // left to explore.
        TRAP_mach_msg2 if a(1) & MACH64_MSG_VECTOR == 0 => {
            if a(1) & MACH64_RCV_MSG != 0 {
                vec![(a(0), a(6) & 0xffff_ffff)]
            } else if a(1) & MACH64_SEND_MSG != 0 {
                vec![]
            } else {
                return None;
            }
        }
        _ => return None,
    };
    Some(
        ranges
            .into_iter()
            .filter(|&(addr, len)| addr != 0 && len != 0)
            .collect(),
    )
}
