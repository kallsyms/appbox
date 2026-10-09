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
const SOCKLEN_T: u64 = 4;
const GID_T: u64 = 4;
const SIGSET_T: u64 = 4;
/// `stack_t`.
const STACK_T: u64 = 24;
const UUID_T: u64 = 16;
/// Two file descriptors.
const FD_PAIR: u64 = 8;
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

/// ioctl requests' copy-out flag and size (sys/ioccom.h).
const IOC_OUT: u64 = 0x4000_0000;
const IOCPARM_MASK: u64 = 0x1fff;
/// iopolicysys' get command, and what it fills in (`struct _iopol_param_t`).
const IOPOL_CMD_GET: u64 = 1;
const IOPOL_PARAM: u64 = 12;
/// The most of a `struct kpersona_info` (and of the IDs) persona() writes, generously.
const PERSONA_INFO: u64 = 0x400;
const PERSONA_IDS: u64 = 128;
const UID_T: u64 = 4;
const MAXPATHLEN: u64 = 1024;
/// `struct flock`, and `fstore_t`, `struct log2phys` and `fsignatures_t`, generously.
const FLOCK: u64 = 24;
const FSTORE: u64 = 32;
const LOG2PHYS: u64 = 24;
const FSIGNATURES: u64 = 40;

/// What `fcntl` command `cmd` with argument `arg` writes (sys/fcntl.h), if known.
fn fcntl_writes(cmd: u32, arg: u64) -> Option<Vec<(u64, u64)>> {
    let len = match cmd {
        // F_GETLK, F_GETLKPID, F_OFD_GETLK, F_OFD_GETLKPID
        7 | 66 | 92 | 94 => FLOCK,
        // F_PREALLOCATE: how much it allocated.
        42 => FSTORE,
        // F_LOG2PHYS, F_LOG2PHYS_EXT
        49 | 65 => LOG2PHYS,
        // F_GETPATH, F_GETPATH_NOFIRMLINK
        50 | 102 => MAXPATHLEN,
        // F_ADDFILESIGS_RETURN: where the signature ends.
        97 => FSIGNATURES,
        // Commands taking and returning integers, or only reading what arg points to:
        // F_DUPFD, F_GETFD, F_SETFD, F_GETFL, F_SETFL, F_GETOWN, F_SETOWN, F_SETLK, F_SETLKW,
        // F_FLUSH_DATA, F_CHKCLEAN, F_SETSIZE, F_RDADVISE, F_RDAHEAD, F_NOCACHE, F_FULLFSYNC,
        // F_FREEZE_FS, F_THAW_FS, F_GLOBAL_NOCACHE, F_ADDSIGS, F_ADDFILESIGS, F_NODIRECT,
        // F_GETPROTECTIONCLASS, F_SETPROTECTIONCLASS, F_DUPFD_CLOEXEC, F_SETBACKINGSTORE,
        // F_SETNOSIGPIPE, F_GETNOSIGPIPE, F_SINGLE_WRITER, F_GETPROTECTIONLEVEL, F_BARRIERFSYNC,
        // F_PUNCHHOLE, F_TRIM_ACTIVE_FILE, F_SPECULATIVE_READ
        0..=6 | 8 | 9 | 40 | 41 | 43..=45 | 48 | 51 | 53..=55 | 59 | 61..=64 | 67 | 70 | 73 | 74
        | 76 | 77 | 85 | 99..=101 => return Some(vec![]),
        _ => return None,
    };
    Some(if arg == 0 { vec![] } else { vec![(arg, len)] })
}

/// `madvise` advice that zeroes the range (sys/mman.h).
const MADV_ZERO: u64 = 11;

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
    // A `socklen_t` the guest passes by reference.
    let socklen_at = |addr: u64| size_at(addr) & 0xffff_ffff;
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
        // pipe() returns its descriptors in registers.
        | SYS_pipe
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

        // madvise(addr, len, advice): MADV_ZERO zeroes the range (as malloc relies on), the rest
        // write nothing (MADV_FREE_REUSABLE and the like let the kernel discard pages, but what
        // they read as after isn't defined, so nothing relies on it).
        SYS_madvise if a(2) == MADV_ZERO => vec![(a(0), a(1))],
        SYS_madvise => vec![],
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
        // fcntl(fd, cmd, arg): what it writes depends on the command.
        SYS_fcntl | SYS_fcntl_nocancel => return fcntl_writes(a(1) as u32, a(2)),
        // ioctl(fd, request, arg): requests say how much they copy out.
        SYS_ioctl if a(1) & IOC_OUT != 0 => vec![(a(2), (a(1) >> 16) & IOCPARM_MASK)],
        SYS_ioctl => vec![],
        // csrctl(op, useraddr, usersize)
        SYS_csrctl => vec![(a(1), a(2))],
        // iopolicysys(cmd, arg): IOPOL_CMD_GET fills in the struct _iopol_param_t at arg.
        SYS_iopolicysys if a(0) == IOPOL_CMD_GET => vec![(a(1), IOPOL_PARAM)],
        SYS_iopolicysys => vec![],
        // persona(operation, flags, info, id, idlen, path)
        SYS_persona => vec![
            (a(2), PERSONA_INFO),
            (a(3), (size_at(a(4)) & 0xffff_ffff).min(PERSONA_IDS) * UID_T),
            (a(4), SIZE_T),
            (a(5), MAXPATHLEN),
        ],
        // shared_region_check_np(start_address)
        SYS_shared_region_check_np => vec![(a(0), ADDRESS)],
        // getaudit_addr(auditinfo_addr, length)
        SYS_getaudit_addr => vec![(a(0), a(1))],
        // gettid(uidp, gidp)
        SYS_gettid => vec![(a(0), UID_T), (a(1), UID_T)],
        // Their results are only what they return.
        SYS_dup | SYS_thread_selfid | SYS_socket | SYS_connect | SYS___disable_threadsignal => {
            vec![]
        }
        // getfsstat64(buf, bufsize, flags), getfsstat(buf, bufsize, flags),
        // fsgetpath(buf, bufsize, fsid, objid), fsgetpath_ext(buf, bufsize, fsid, objid, options)
        SYS_getfsstat64 | SYS_getfsstat | SYS_fsgetpath | SYS_fsgetpath_ext => {
            vec![(a(0), a(1))]
        }
        // getxattr(path, name, value, size, position, options),
        // fgetxattr(fd, name, value, size, position, options)
        SYS_getxattr | SYS_fgetxattr => vec![(a(2), a(3))],
        // listxattr(path, namebuf, size, options), flistxattr(fd, namebuf, size, options)
        SYS_listxattr | SYS_flistxattr => vec![(a(1), a(2))],
        // recvfrom(s, buf, len, flags, from, fromlenaddr)
        SYS_recvfrom | SYS_recvfrom_nocancel => {
            vec![(a(1), a(2)), (a(4), socklen_at(a(5))), (a(5), SOCKLEN_T)]
        }
        // getsockopt(s, level, name, val, avalsize)
        SYS_getsockopt => vec![(a(3), socklen_at(a(4))), (a(4), SOCKLEN_T)],
        // getsockname(fd, asa, alen), getpeername(fd, asa, alen)
        SYS_getsockname | SYS_getpeername => vec![(a(1), socklen_at(a(2))), (a(2), SOCKLEN_T)],
        // socketpair(domain, type, protocol, rsv)
        SYS_socketpair => vec![(a(3), FD_PAIR)],
        // getgroups(gidsetsize, gidset)
        SYS_getgroups => vec![(a(1), a(0) as u32 as u64 * GID_T)],
        // gethostuuid(uuid, timeout)
        SYS_gethostuuid => vec![(a(0), UUID_T)],
        // sigprocmask(how, set, oset)
        SYS_sigprocmask => vec![(a(2), SIGSET_T)],
        // sigpending(set)
        SYS_sigpending => vec![(a(0), SIGSET_T)],
        // sigaltstack(ss, oss)
        SYS_sigaltstack => vec![(a(1), STACK_T)],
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
        // (out-of-line memory is mapped anew, see `mach::received_ool_memory`), or the one sent,
        // given back. Vectors are left to explore.
        TRAP_mach_msg2 if a(1) & MACH64_MSG_VECTOR == 0 => {
            let mut ranges = if a(1) & MACH64_RCV_MSG != 0 {
                vec![(a(0), (a(6) & 0xffff_ffff).max(a(2) >> 32))]
            } else if a(1) & MACH64_SEND_MSG != 0 {
                // A send that fails once the kernel has the message (e.g. timing out) gives it
                // back, written over what was sent.
                vec![(a(0), a(2) >> 32)]
            } else {
                return None;
            };
            if a(1) & MACH64_SEND_MSG != 0 {
                ranges.extend(request_writes(vma, a(0), a(3) as u32, (a(4) >> 32) as u32));
            }
            ranges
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

/// MIG `mach_vm` requests that write the memory of the task they're sent to: `mach_vm_copy` and
/// `mach_vm_read_overwrite`.
const MACH_VM_COPY: u32 = 4807;
const MACH_VM_READ_OVERWRITE: u32 = 4808;
/// Where their requests have what they write, past the header and NDR record: (address, size).
const MACH_VM_COPY_DEST: u64 = 48;
const MACH_VM_COPY_SIZE: u64 = 40;

/// IOKit requests (device.defs) whose output the kernel copies to the address the request ends
/// with, as much as the size after it: `io_connect_method` and `io_connect_async_method`
/// (`ool_output`), and `io_registry_entry_get_properties_bin_buf` and
/// `io_registry_entry_get_property_bin_buf` (`buf`).
const IO_CONNECT_METHOD: u32 = 2865;
const IO_CONNECT_ASYNC_METHOD: u32 = 2866;
const IO_REGISTRY_ENTRY_GET_PROPERTIES_BIN_BUF: u32 = 2888;
const IO_REGISTRY_ENTRY_GET_PROPERTY_BIN_BUF: u32 = 2889;
/// `mach_msg_header_t`'s `msgh_size`.
const MSGH_SIZE: u64 = 4;
/// The header, NDR record, and an address and size at least.
const MIN_IOKIT_REQUEST: u64 = 48;

/// The guest memory a request (at `request`, with message id `id`) sent to `remote_port` makes
/// the kernel write: one of the `mach_vm` calls that write the memory of the task it's sent to,
/// if the port is this task's (the guest's, which shares the host's), or an IOKit call with a
/// buffer for its output.
fn request_writes(
    vma: &VirtMemAllocator,
    request: u64,
    remote_port: u32,
    id: u32,
) -> Vec<(u64, u64)> {
    let range = |address_at: u64, size_at: u64| match (
        vma.read_qword(address_at),
        vma.read_qword(size_at),
    ) {
        (Ok(address), Ok(size)) => vec![(address, size)],
        _ => vec![],
    };
    match id {
        // mach_vm_copy(target, source_address, size, dest_address),
        // mach_vm_read_overwrite(target, address, size, data, outsize): the same layout.
        MACH_VM_COPY | MACH_VM_READ_OVERWRITE
            if remote_port == unsafe { nix::libc::mach_task_self() } =>
        {
            range(request + MACH_VM_COPY_DEST, request + MACH_VM_COPY_SIZE)
        }
        IO_CONNECT_METHOD
        | IO_CONNECT_ASYNC_METHOD
        | IO_REGISTRY_ENTRY_GET_PROPERTIES_BIN_BUF
        | IO_REGISTRY_ENTRY_GET_PROPERTY_BIN_BUF => {
            let size = vma.read_dword(request + MSGH_SIZE).unwrap_or(0) as u64;
            if size < MIN_IOKIT_REQUEST {
                return vec![];
            }
            let end = request + size;
            range(end - 16, end - 8)
        }
        _ => vec![],
    }
}
