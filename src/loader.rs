use crate::dyld;
use crate::layout::{GuestMallocPlacement, Reservation};
use crate::symbols::{self, MachOSymbolMap, Symbolication};
use crate::vm::VmManager;
use anyhow::{bail, Context, Result};
use log::{debug, trace, warn};
use mach_object::{LoadCommand, MachCommand, MachHeader, OFile};
use mmap_fixed_fixed::{MapOption, MemoryMap};
use std::fs::File;
use std::io::{Cursor, Read};
use std::os::unix::prelude::FileExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::hyperpom::applevisor as av;

pub fn load_macho(
    vm: &mut VmManager,
    executable: &Path,
    arguments: Vec<String>,
    environment: Vec<String>,
) -> Result<Loader> {
    let mut loader = Loader::new(executable, arguments, environment)?;

    loader.load_macho_recursive(vm, executable)?;
    loader.shared_cache.map_into_vm(vm)?;
    loader.setup_stack(vm)?;
    loader.setup_commpage(vm)?;

    Ok(loader)
}

pub struct Loader {
    executable: PathBuf,
    arguments: Vec<String>,
    environment: Vec<String>,

    pub shared_cache: dyld::SharedCache,
    pub mh: u64,
    pub symbol_maps: Vec<MachOSymbolMap>,

    map_fixed_next: usize,
    mappings: Vec<Rc<MemoryMap>>,
    guest_malloc: Option<GuestMallocPlacement>,

    pub entry_point: u64,
    pub stack_pointer: u64,
}

// SAFETY: a loaded Loader is only read, from however many threads, apart from its MemoryMaps'
// reference counts, which change only under the trap handler's lock (when the guest unmaps them;
// see `leak_mappings_overlapping`) or with no other thread left (e.g. on exec).
unsafe impl Send for Loader {}
unsafe impl Sync for Loader {}

/// The main thread's stack size the kernel would give: the soft RLIMIT_STACK.
fn main_stack_size() -> usize {
    // macOS's default.
    const DEFAULT: usize = 8 << 20;
    let mut limit = nix::libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { nix::libc::getrlimit(nix::libc::RLIMIT_STACK, &mut limit) } != 0
        || limit.rlim_cur == nix::libc::RLIM_INFINITY
    {
        return DEFAULT;
    }
    limit.rlim_cur as usize
}

/// The arm64 slice of a thin or fat Mach-O: its file offset, header and load commands.
pub(crate) fn arm64_slice(data: &[u8]) -> Result<(u64, MachHeader, Vec<MachCommand>)> {
    let ofile = OFile::parse(&mut Cursor::new(data))
        .map_err(|e| anyhow::anyhow!("not a mach file: {e:?}"))?;
    match ofile {
        OFile::MachFile { header, commands } => match header {
            MachHeader {
                cputype: mach_object::CPU_TYPE_ARM64,
                filetype: mach_object::MH_EXECUTE,
                ..
            } => Ok((0, header, commands)),
            _ => bail!("not an arm64 executable"),
        },
        OFile::FatFile { files, .. } => files
            .iter()
            .find_map(|(arch, file)| match (arch.cputype, file) {
                (mach_object::CPU_TYPE_ARM64, OFile::MachFile { header, commands }) => {
                    Some((arch.offset as u64, header.clone(), commands.clone()))
                }
                _ => None,
            })
            .context("no arm64 slice"),
        _ => bail!("not a mach file"),
    }
}

impl Loader {
    fn new(executable: &Path, arguments: Vec<String>, environment: Vec<String>) -> Result<Self> {
        // Done before anything else allocates host memory that could take the spot. Tests only
        // load binaries, never run them, and aren't respawned with a pinned malloc layout, so
        // skip it there.
        let guest_malloc = if cfg!(test) {
            None
        } else {
            Some(crate::layout::take_guest_malloc_placement()?)
        };
        let mut loader = Self::new_with_shared_cache(
            executable,
            arguments,
            environment,
            dyld::SharedCache::new_system_cache()?,
        );
        loader.guest_malloc = guest_malloc;
        Ok(loader)
    }

    fn new_with_shared_cache(
        executable: &Path,
        arguments: Vec<String>,
        environment: Vec<String>,
        shared_cache: dyld::SharedCache,
    ) -> Self {
        Self {
            executable: executable.to_path_buf(),
            arguments,
            environment,
            shared_cache,
            mh: 0,
            symbol_maps: Vec::new(),
            map_fixed_next: 0x5_0000_0000,
            mappings: Vec::new(),
            guest_malloc: None,
            entry_point: 0,
            stack_pointer: 0,
        }
    }

    /// The `malloc_entropy` the guest was given (see [`crate::layout::GuestMallocPlacement`]).
    pub(crate) fn malloc_entropy(&self) -> Option<[u64; 2]> {
        self.guest_malloc.as_ref().map(|placement| placement.entropy)
    }

    /// Gives up the image's memory (on exec), leaving placeholders in its place (see
    /// [`crate::layout::hold_for_guest`]) for the next image's, which goes in the same place:
    /// unmapped, a host allocation made meanwhile (e.g. another thread's stack) could take it,
    /// and be mapped over. Recording, it's the lowest free space there is (see
    /// [`crate::layout::release_low_at_start`]), which is where those go.
    pub(crate) fn release_to_placeholders(self) {
        for mapping in &self.mappings {
            crate::layout::hold_for_guest(mapping.data() as u64, mapping.len() as u64);
            // Not to be unmapped, by the VM's reference to it either.
            std::mem::forget(mapping.clone());
        }
    }

    /// Leaks the `MemoryMap`s we own that overlap a range the guest has unmapped. Dropping them
    /// would unmap the range again, clobbering whatever the host has since mapped there.
    pub(crate) fn leak_mappings_overlapping(&self, addr: u64, size: u64) {
        let owned = self
            .mappings
            .iter()
            .chain(&self.shared_cache.mappings)
            .chain(std::iter::once(&self.shared_cache.reservation));
        for mapping in owned {
            let start = mapping.data() as u64;
            if start < addr + size && addr < start + mapping.len() as u64 {
                std::mem::forget(mapping.clone());
            }
        }
    }

    /// Whether a fixed guest mapping of `(addr, size)` is the guest's malloc heap reservation we
    /// set aside for it, and may overwrite our placeholder. Returns it at most once (until it's
    /// given back).
    pub(crate) fn take_guest_malloc_reservation(&self, addr: u64, size: u64) -> Option<Reservation> {
        self.guest_malloc
            .as_ref()
            .and_then(|placement| placement.take_reservation(addr, size))
    }

    pub fn symbolicate(&self, addr: u64) -> Option<Symbolication> {
        for map in &self.symbol_maps {
            if map.contains_addr(addr) {
                return map.symbolicate(addr);
            }
        }
        if self.shared_cache.contains_addr(addr) {
            return self
                .shared_cache
                .symbolicate(addr)
                .map(|sym| Symbolication {
                    image: sym.image,
                    symbol: sym.symbol,
                    symbol_addr: sym.symbol_addr,
                });
        }
        None
    }

    fn new_mapping(
        &mut self,
        vm: &mut VmManager,
        size: usize,
        options: &[MapOption],
    ) -> Result<Rc<MemoryMap>> {
        let mut options = options.to_vec();
        let has_fixed = options.iter().any(|o| matches!(o, MapOption::MapAddr(_)));
        if !has_fixed {
            options.push(MapOption::MapAddr(self.map_fixed_next as _));
        }
        let mapping = Rc::new(MemoryMap::new(size, &options)?);
        self.map_fixed_next += mapping.len();
        self.mappings.push(mapping.clone());
        vm.keep_mapping(mapping.clone());
        vm.vma()
            .map_1to1(mapping.data() as _, mapping.len(), av::MemPerms::RWX)?;
        Ok(mapping)
    }

    // Based on darling's mldr
    // https://github.com/darlinghq/darling/blob/fbcd182dfbadab5076b6a41c21688d9c53a29cc4/src/startup/mldr/loader.c#L50
    fn load_macho_recursive(&mut self, vm: &mut VmManager, path: &Path) -> Result<()> {
        debug!("loading mach-o {}", path.display());

        let mut executable_file = File::open(path)?;
        let mut executable_data = Vec::new();
        executable_file.read_to_end(&mut executable_data)?;
        let (arch_file_offset, mach_header, mach_commands) = arm64_slice(&executable_data)?;

        let segment_ranges: Vec<(u64, u64)> = mach_commands
            .iter()
            .filter_map(|cmd| match cmd {
                MachCommand(
                    LoadCommand::Segment64 {
                        segname,
                        vmaddr,
                        vmsize,
                        ..
                    },
                    _,
                ) if segname != "__PAGEZERO" => {
                    Some((*vmaddr as u64, *vmaddr as u64 + *vmsize as u64))
                }
                _ => None,
            })
            .collect();

        let minaddr = segment_ranges
            .iter()
            .map(|&(start, _)| start)
            .min()
            .unwrap();
        let maxaddr = segment_ranges.iter().map(|&(_, end)| end).max().unwrap();
        let va_size = maxaddr - minaddr;

        let reservation = if (mach_header.filetype == mach_object::MH_EXECUTE
            && mach_header.flags & mach_object::MH_PIE != 0)
            || mach_header.filetype == mach_object::MH_DYLINKER
        {
            trace!("mach-o va range 0x{:x}-0x{:x}, PIE", minaddr, maxaddr);
            self.new_mapping(
                vm,
                va_size as usize,
                &[MapOption::MapReadable, MapOption::MapWritable],
            )?
        } else {
            trace!("mach-o va range 0x{:x}-0x{:x}, static", minaddr, maxaddr);
            warn!("Non-PIE binary. There may be overlapping vaddrs which cause issues!");
            self.new_mapping(
                vm,
                va_size as usize,
                &[
                    MapOption::MapReadable,
                    MapOption::MapWritable,
                    MapOption::MapAddr(minaddr as _),
                ],
            )?
        };
        trace!("mapped to {:p}", reservation.data());
        let slide = reservation.data() as u64 - minaddr;

        let mut entrypoint: Option<u64> = None;
        for MachCommand(cmd, _cmdsize) in &mach_commands {
            match cmd {
                LoadCommand::Segment64 {
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                    ..
                } => {
                    if *filesize > 0 {
                        let slid_addr = unsafe {
                            reservation
                                .data()
                                .offset(*vmaddr as isize - minaddr as isize)
                                as _
                        };
                        trace!(
                            "mapping 0x{:x} bytes at {:p} from offset 0x{:x}",
                            filesize,
                            slid_addr,
                            arch_file_offset + *fileoff as u64
                        );
                        let mapping = self.new_mapping(
                            vm,
                            *vmsize,
                            &[
                                MapOption::MapReadable,
                                MapOption::MapWritable,
                                MapOption::MapAddr(slid_addr),
                            ],
                        )?;
                        executable_file.read_exact_at(
                            unsafe { std::slice::from_raw_parts_mut(mapping.data(), *filesize) },
                            arch_file_offset + *fileoff as u64,
                        )?;

                        if *fileoff == 0 && mach_header.filetype == mach_object::MH_EXECUTE {
                            trace!("setting mh to {:p}", mapping.data());
                            self.mh = mapping.data() as _;
                        }
                    }
                }
                LoadCommand::UnixThread { state, .. } => {
                    if let mach_object::ThreadState::Arm64 { __pc, .. } = state {
                        entrypoint = Some(__pc + slide);
                    } else {
                        bail!("LC_UNIX_THREAD not arm64");
                    }
                }
                LoadCommand::EntryPoint { .. } => {
                    // XXX: entryoff ignored here?
                    // TODO
                }
                LoadCommand::LoadDyLinker(path) => {
                    self.load_macho_recursive(vm, &PathBuf::from(path.as_str()))?;
                }
                _ => {}
            }
        }

        if let Ok(Some(map)) = symbols::load_macho_symbols(
            path,
            &executable_data,
            arch_file_offset,
            &mach_commands,
            slide,
        ) {
            self.symbol_maps.push(map);
        }

        if self.entry_point == 0 {
            trace!(
                "setting entrypoint to 0x{:x} (in {})",
                entrypoint.unwrap(),
                path.display()
            );
            self.entry_point = entrypoint.unwrap();
        }

        Ok(())
    }

    fn setup_stack(&mut self, vm: &mut VmManager) -> Result<()> {
        debug!("setting up stack");

        // MOXiI: Vol 1, Listing 7-1
        /*
         * C runtime startup for interface to the dynamic linker.
         * This is the same as the entry point in crt0.o with the addition of the
         * address of the mach header passed as the an extra first argument.
         *
         * Kernel sets up stack frame to look like:
         *
         *      | STRING AREA |
         *      +-------------+
         *      |      0      |
         *      +-------------+
         *      |  apple[n]   |
         *      +-------------+
         *             :
         *      +-------------+
         *      |  apple[0]   |
         *      +-------------+
         *      |      0      |
         *      +-------------+
         *      |    env[n]   |
         *      +-------------+
         *             :
         *      +-------------+
         *      |    env[0]   |
         *      +-------------+
         *      |      0      |
         *      +-------------+
         *      | arg[argc-1] |
         *      +-------------+
         *             :
         *      +-------------+
         *      |    arg[0]   |
         *      +-------------+
         *      |     argc    |
         *      +-------------+
         * sp-> |      mh     | address of where the a.out's file offset 0 is in memory
         *      +-------------+
         *
         *      Where arg[i] and env[i] point into the STRING AREA
         */

        // As big as the kernel would make it: the guest's getrlimit is the host's.
        let stack = self.new_mapping(
            vm,
            main_stack_size(),
            &[MapOption::MapReadable, MapOption::MapWritable],
        )?;
        trace!("stack = {:?}", stack.data());
        let stack_top = stack.data() as u64 + stack.len() as u64;

        let mut applep = vec![
            // TODO: this should be absolute path
            format!("executable_path={}", self.executable.to_str().unwrap()),
            // Numbers are whatever a test program happened to be launched with.
            //format!("pfz=0x{:x}", 0xfff7bc000u32),
            //format!("stack_guard=0x{:x}", 0xfaf7ad82aef8002bu64),
            format!("ptr_munge=0x{:x}", 0x44a5acc71e7f7fa2u64),
            // The stack's top and size, then the allocation it's in. Without this, libpthread
            // asks sysctl, which gives the host's.
            format!(
                "main_stack=0x{stack_top:x},0x{:x},0x{:x},0x{:x}",
                stack.len(),
                stack.data() as u64,
                stack.len()
            ),
            //format!("executable_file=0x1a01000010,0x6e441eb"),
            //format!("dyld_file=0x1a01000010,0xfffffff000993c7"),
            //format!("executable_cdhash=ebae22199a9f34b644cf95cfb9c1112a78d5f921"),
            //format!("executable_boothash=099dd72229ca32cc646fbb086bd81fd465476d63"),
            //format!("arm64e_abi=os"),
            //format!("th_port=0x103"),
        ];
        if let Some(placement) = &self.guest_malloc {
            applep.push(format!(
                "malloc_entropy=0x{:x},0x{:x}",
                placement.entropy[0], placement.entropy[1]
            ));
        }
        trace!("applep = {:?}", applep);

        let total_len = self.arguments.iter().map(|s| s.len() + 1).sum::<usize>()
            + self.environment.iter().map(|s| s.len() + 1).sum::<usize>()
            + applep.iter().map(|s| s.len() + 1).sum::<usize>();
        let strings = self.new_mapping(
            vm,
            total_len,
            &[MapOption::MapReadable, MapOption::MapWritable],
        )?;
        trace!("strings = {:?}", strings.data());
        let mut strings_ptr: &mut [u8] =
            unsafe { std::slice::from_raw_parts_mut(strings.data() as _, total_len) };

        let stack_size_in_ptrs = stack.len() / std::mem::size_of::<*const u8>();

        let stack_top_offset = 1 /*mh*/ + 1 /*argc*/ + self.arguments.len() + 1 + self.environment.len() + 1 + applep.len() + 1;

        // Pointer to where the first pointer will be stored.
        // TODO: it would be nice to use a vec-like thing here so we don't have to keep adjusting the slice.
        let mut stack_ptrs: &mut [*const u8] =
            unsafe { std::slice::from_raw_parts_mut(stack.data() as _, stack_size_in_ptrs) };
        stack_ptrs = &mut stack_ptrs[stack_size_in_ptrs - stack_top_offset..];
        self.stack_pointer = stack_ptrs.as_ptr() as u64;

        stack_ptrs[0] = self.mh as _;
        stack_ptrs[1] = self.arguments.len() as _;
        stack_ptrs = &mut stack_ptrs[2..];

        for (i, arg) in self.arguments.iter().enumerate() {
            stack_ptrs[i] = strings_ptr.as_ptr();
            strings_ptr[0..arg.len()].copy_from_slice(arg.as_bytes());
            strings_ptr = &mut strings_ptr[arg.len() + 1..];
        }
        stack_ptrs = &mut stack_ptrs[self.arguments.len() + 1..];

        for (i, env) in self.environment.iter().enumerate() {
            stack_ptrs[i] = strings_ptr.as_ptr();
            strings_ptr[0..env.len()].copy_from_slice(env.as_bytes());
            strings_ptr = &mut strings_ptr[env.len() + 1..];
        }
        stack_ptrs = &mut stack_ptrs[self.environment.len() + 1..];

        for (i, apple) in applep.iter().enumerate() {
            stack_ptrs[i] = strings_ptr.as_ptr();
            strings_ptr[0..apple.len()].copy_from_slice(apple.as_bytes());
            strings_ptr = &mut strings_ptr[apple.len() + 1..];
        }

        Ok(())
    }

    fn setup_commpage(&mut self, vm: &mut VmManager) -> Result<()> {
        debug!("setting up commpage");

        vm.vma().map(
            crate::commpage::_COMM_PAGE64_BASE_ADDRESS as _,
            0x1000,
            av::MemPerms::RW,
        )?;
        vm.vma().map(
            crate::commpage::_COMM_PAGE64_RO_ADDRESS as _,
            0x1000,
            av::MemPerms::R,
        )?;

        vm.vma().write(
            crate::commpage::_COMM_PAGE64_BASE_ADDRESS,
            b"commpage 64-bit",
        )?;
        vm.vma().write_word(
            crate::commpage::_COMM_PAGE_VERSION,
            crate::commpage::_COMM_PAGE_THIS_VERSION as _,
        )?;

        // N.B. These are in the RO page
        vm.vma().write_byte(
            crate::commpage::_COMM_PAGE_USER_PAGE_SHIFT_64,
            14, // PAGE_SIZE = 0x4000
        )?;
        vm.vma()
            .write_byte(crate::commpage::_COMM_PAGE_KERNEL_PAGE_SHIFT, 14)?;

        let configured_cpus = 1u32;
        let cpu_capabilities =
            crate::commpage::kUP | (configured_cpus << crate::commpage::kNumCPUsShift);
        vm.vma().write_dword(
            crate::commpage::_COMM_PAGE_CPU_CAPABILITIES,
            cpu_capabilities,
        )?;
        vm.vma().write_qword(
            crate::commpage::_COMM_PAGE_CPU_CAPABILITIES64,
            cpu_capabilities as _,
        )?;

        vm.vma().write_qword(
            crate::commpage::_COMM_PAGE_MEMORY_SIZE,
            1 * 1024 * 1024 * 1024, // TODO: no idea if correct
        )?;

        vm.vma().write_byte(crate::commpage::_COMM_PAGE_NCPUS, configured_cpus as u8)?;
        vm.vma()
            .write_byte(crate::commpage::_COMM_PAGE_ACTIVE_CPUS, configured_cpus as u8)?;
        vm.vma()
            .write_byte(crate::commpage::_COMM_PAGE_PHYSICAL_CPUS, configured_cpus as u8)?;
        vm.vma()
            .write_byte(crate::commpage::_COMM_PAGE_LOGICAL_CPUS, configured_cpus as u8)?;
        // libmalloc sizes its per-cluster structures from this; zero overflows them.
        // _COMM_PAGE_CPU_TO_CLUSTER is left zeroed, mapping every CPU to cluster 0.
        vm.vma().write_byte(crate::commpage::_COMM_PAGE_CPU_CLUSTERS, 1)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commpage;
    use crate::test_support::VM_TEST_LOCK;

    fn test_executable() -> PathBuf {
        PathBuf::from("/usr/bin/true")
    }

    fn load_test_binary(
        arguments: Vec<String>,
        environment: Vec<String>,
    ) -> Result<(VmManager, Loader)> {
        let executable = test_executable();
        let mut vm = VmManager::new()?;
        let loader = load_macho(&mut vm, &executable, arguments, environment)?;
        Ok((vm, loader))
    }

    #[test]
    fn load_macho_bootstraps_vm_state() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let executable = test_executable();

        let (vm, loader) = load_test_binary(vec![executable.display().to_string()], Vec::new())?;

        assert_ne!(loader.entry_point, 0);
        assert_ne!(loader.stack_pointer, 0);
        assert_ne!(loader.mh, 0);
        assert!(loader
            .shared_cache
            .contains_addr(loader.shared_cache.base_address() as u64));
        assert_ne!(vm.vcpu.get_sys_reg(av::SysReg::TCR_EL1)? & (1 << 37), 0);

        Ok(())
    }

    #[test]
    fn load_macho_sets_up_expected_stack_layout() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let executable = test_executable();
        let arguments = vec![
            executable.display().to_string(),
            "alpha".to_string(),
            "beta gamma".to_string(),
        ];
        let environment = vec!["FOO=bar".to_string(), "EMPTY=".to_string()];

        let (vm, loader) = load_test_binary(arguments.clone(), environment.clone())?;
        let sp = loader.stack_pointer;

        assert_eq!(vm.vma().read_qword(sp)?, loader.mh);
        assert_eq!(vm.vma().read_qword(sp + 8)?, arguments.len() as u64);

        let mut cursor = sp + 16;
        for argument in &arguments {
            let ptr = vm.vma().read_qword(cursor)?;
            assert_eq!(vm.vma().read_cstring(ptr)?, *argument);
            cursor += 8;
        }
        assert_eq!(vm.vma().read_qword(cursor)?, 0);
        cursor += 8;

        for env in &environment {
            let ptr = vm.vma().read_qword(cursor)?;
            assert_eq!(vm.vma().read_cstring(ptr)?, *env);
            cursor += 8;
        }
        assert_eq!(vm.vma().read_qword(cursor)?, 0);
        cursor += 8;

        let mut apple = Vec::new();
        loop {
            let ptr = vm.vma().read_qword(cursor)?;
            if ptr == 0 {
                break;
            }
            apple.push(vm.vma().read_cstring(ptr)?);
            cursor += 8;
        }

        assert!(apple
            .iter()
            .any(|value| value == &format!("executable_path={}", executable.display())));
        assert!(apple.iter().any(|value| value.starts_with("ptr_munge=0x")));

        Ok(())
    }

    #[test]
    fn load_macho_sets_up_commpage_contents() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let executable = test_executable();
        let (vm, _) = load_test_binary(vec![executable.display().to_string()], Vec::new())?;
        let expected_cpu_capabilities = commpage::kUP | (1 << commpage::kNumCPUsShift);

        let mut label = [0u8; b"commpage 64-bit".len()];
        vm.vma()
            .read(commpage::_COMM_PAGE64_BASE_ADDRESS, &mut label)?;
        assert_eq!(&label, b"commpage 64-bit");
        assert_eq!(
            vm.vma().read_word(commpage::_COMM_PAGE_VERSION)?,
            commpage::_COMM_PAGE_THIS_VERSION as u16
        );
        assert_eq!(vm.vma().read_byte(commpage::_COMM_PAGE_NCPUS)?, 1);
        assert_eq!(vm.vma().read_byte(commpage::_COMM_PAGE_ACTIVE_CPUS)?, 1);
        assert_eq!(vm.vma().read_byte(commpage::_COMM_PAGE_PHYSICAL_CPUS)?, 1);
        assert_eq!(vm.vma().read_byte(commpage::_COMM_PAGE_LOGICAL_CPUS)?, 1);
        assert_eq!(
            vm.vma().read_byte(commpage::_COMM_PAGE_USER_PAGE_SHIFT_64)?,
            14
        );
        assert_eq!(
            vm.vma().read_byte(commpage::_COMM_PAGE_KERNEL_PAGE_SHIFT)?,
            14
        );
        assert_eq!(
            vm.vma().read_dword(commpage::_COMM_PAGE_CPU_CAPABILITIES)?,
            expected_cpu_capabilities
        );
        assert_eq!(
            vm.vma().read_qword(commpage::_COMM_PAGE_CPU_CAPABILITIES64)?,
            expected_cpu_capabilities as u64
        );
        assert_eq!(
            vm.vma().read_qword(commpage::_COMM_PAGE_MEMORY_SIZE)?,
            1024 * 1024 * 1024
        );

        Ok(())
    }
}
