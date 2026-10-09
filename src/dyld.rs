use std::sync::{Mutex, OnceLock};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::macos::fs::MetadataExt;
use std::os::unix::prelude::FileExt;
use std::path::Path;
use std::path::PathBuf;
use std::rc::Rc;

use anyhow::{bail, Context, Result};
use log::{debug, info, trace, warn};
use mmap_fixed_fixed::{MapOption, MemoryMap};

use crate::hyperpom::applevisor as av;

use crate::dyld_cache_format::*;

// Clone + Send are required as transitive requirements from Loader.
// It should be safe to move this cache object between threads,
// and the struct itself should not be modified after initialization.
// However, modifications to the mapped cache memory (e.g. writing to globals in an image) would be reflected in all "copies".
#[derive(Clone)]
pub struct SharedCache {
    // MemoryMaps are wrapped in an Rc as MemoryMap doesn't implement Clone.
    pub reservation: Rc<MemoryMap>,
    pub slide: usize,
    pub mappings: Vec<Rc<MemoryMap>>,
    // Subset of `mappings` mapped into the VM lazily, as the guest touches their pages:
    // - Those with pointers to rebase, rebased as they're mapped (see `rebase_pending`).
    // - When mapped from the system's cache files, executable ones. Until written, their
    //   file-backed pages are the same physical pages the host's own shared region executes,
    //   which SPTM types XNU_USER_EXEC; handing those to hv_vm_map panics the kernel
    //   (VIOLATION_ILLEGAL_MAPPING_TYPE). Lazily, only pages the guest touches get copied. A
    //   private copy of the files (see `private_copy`) has no such pages.
    lazy_mappings: Vec<Rc<MemoryMap>>,
    executable_pages_shared: bool,
    /// Loaded on first use: it's large (every symbol the cache exports, millions), and only
    /// needed to symbolicate.
    symbol_map: OnceLock<Option<SymbolMap>>,
    cache_path: PathBuf,
}

unsafe impl Send for SharedCache {}

const SYSTEM_CACHE_PATH: &str =
    "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e";

fn read_at<T: Copy>(file: &File, offset: u64) -> Result<T> {
    let mut buf: Vec<u8> = vec![0; std::mem::size_of::<T>()];
    file.read_exact_at(&mut buf, offset)?;
    Ok(unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const T) })
}

// Backed by u64s so structs with u64 fields (and trailing flexible arrays, which prevent
// copying them out with `read_at`) can be referenced in place without misalignment.
fn read_u64_aligned_bytes(file: &File, offset: u64, len: usize) -> Result<Vec<u64>> {
    let mut buf = vec![0u64; len.div_ceil(std::mem::size_of::<u64>())];
    let bytes = unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, len) };
    file.read_exact_at(bytes, offset)?;
    Ok(buf)
}

fn read_vec_at<T: Clone>(file: &File, offset: u64, count: usize) -> Result<Vec<T>> {
    let mut vec: Vec<T> = unsafe { vec![std::mem::zeroed(); count] };
    let buf: &mut [u8] = unsafe {
        std::slice::from_raw_parts_mut(vec.as_mut_ptr() as _, count * std::mem::size_of::<T>())
    };
    file.read_exact_at(buf, offset)?;
    Ok(vec)
}


/// How a cache mapping's pointers are rebased (its slide info's version, and what it adds).
#[derive(Clone, Copy, Debug)]
enum SlideFormat {
    V3 { auth_value_add: u64 },
    V5 { value_add: u64 },
}

/// A page of the shared cache whose pointers haven't been rebased yet.
#[derive(Clone, Copy, Debug)]
struct PendingPage {
    /// Its slide info's page start: where its chain of pointers starts, in bytes.
    first: u16,
    page_size: u32,
    format: SlideFormat,
    slide: u64,
}

/// The shared cache's pages not rebased yet, by host (and guest) address, which
/// [`rebase_pending`] rebases as anything first touches them: the guest (as its lazy mappings
/// fault in), appbox reading or writing guest memory, or the kernel, as a syscall's arguments
/// point to them.
///
/// That last one only covers what the arguments point to directly. The kernel would read
/// pointers not rebased yet in a page the guest hasn't touched, which only a pointer in another
/// such page (a static structure pointing to another, both untouched) leads to.
#[derive(Default)]
pub(crate) struct PendingRebases {
    pages: std::collections::BTreeMap<u64, PendingPage>,
    /// The range they're all in, for a quick check.
    bounds: (u64, u64),
}

static PENDING_REBASES: Mutex<PendingRebases> = Mutex::new(PendingRebases {
    pages: std::collections::BTreeMap::new(),
    bounds: (0, 0),
});
/// Whether there are any [`PENDING_REBASES`], and the range they're in, so that checking memory
/// nothing's left to rebase in takes no lock.
static ANY_PENDING_REBASES: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static PENDING_REBASES_START: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static PENDING_REBASES_END: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn lock_pending() -> std::sync::MutexGuard<'static, PendingRebases> {
    PENDING_REBASES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl PendingRebases {
    fn add(&mut self, addr: u64, page: PendingPage) {
        let end = addr + page.page_size as u64;
        self.bounds = if self.pages.is_empty() {
            (addr, end)
        } else {
            (self.bounds.0.min(addr), self.bounds.1.max(end))
        };
        self.pages.insert(addr, page);
        PENDING_REBASES_START.store(self.bounds.0, std::sync::atomic::Ordering::Relaxed);
        PENDING_REBASES_END.store(self.bounds.1, std::sync::atomic::Ordering::Relaxed);
        ANY_PENDING_REBASES.store(true, std::sync::atomic::Ordering::Release);
    }

    fn clear(&mut self) {
        self.pages.clear();
        ANY_PENDING_REBASES.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// The most bytes a cache page (in its slide info) can have.
const MAX_SLIDE_PAGE_SIZE: u64 = 0x4000;

/// Rebases the shared cache's pages in `addr..addr + len` that aren't yet (see
/// [`PendingRebases`]), before anything reads (or writes) them.
pub(crate) fn rebase_pending(addr: u64, len: u64) {
    if !ANY_PENDING_REBASES.load(std::sync::atomic::Ordering::Acquire) {
        return;
    }
    let end = addr.saturating_add(len.max(1));
    if end <= PENDING_REBASES_START.load(std::sync::atomic::Ordering::Relaxed)
        || addr >= PENDING_REBASES_END.load(std::sync::atomic::Ordering::Relaxed)
    {
        return;
    }
    let mut pending = lock_pending();
    if end <= pending.bounds.0 || addr >= pending.bounds.1 {
        return;
    }
    let from = addr.saturating_sub(MAX_SLIDE_PAGE_SIZE - 1);
    let pages: Vec<(u64, PendingPage)> = pending
        .pages
        .range(from..end)
        .filter(|(&page, info)| page + info.page_size as u64 > addr)
        .map(|(&page, &info)| (page, info))
        .collect();
    for (page, info) in pages {
        // SAFETY: the page is in the cache's private, writable mapping, and nothing has read its
        // pointers yet.
        unsafe { rebase_page(page, info) };
        pending.pages.remove(&page);
    }
    if pending.pages.is_empty() {
        ANY_PENDING_REBASES.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Rebases what the arguments of a syscall about to be made point to in the shared cache, as
/// the kernel may read it.
pub(crate) fn rebase_pending_args(args: &[u64; 16]) {
    if !ANY_PENDING_REBASES.load(std::sync::atomic::Ordering::Acquire) {
        return;
    }
    // Pointers are in the first 8; a structure may run onto the next page.
    for &arg in &args[..8] {
        rebase_pending(arg, MAX_SLIDE_PAGE_SIZE);
    }
}

/// Rebases the pointers in the page at `page`, following its chain from `info.first`.
///
/// # Safety
///
/// `page` must be a writable cache page whose pointers haven't been rebased.
unsafe fn rebase_page(page: u64, info: PendingPage) {
    let mut delta = info.first / std::mem::size_of::<u64>() as u16;
    match info.format {
        SlideFormat::V3 { auth_value_add } => {
            let mut loc = page as *mut dyld_cache_slide_pointer3;
            loop {
                loc = loc.add(delta as _);
                let locref: &mut dyld_cache_slide_pointer3 = &mut *loc;
                delta = locref.plain.offsetToNextPointer() as _;
                if locref.auth.authenticated() != 0 {
                    locref.raw =
                        locref.auth.offsetFromSharedCacheBase() + info.slide + auth_value_add;
                } else {
                    let value51: u64 = locref.plain.pointerValue();
                    let top8 = value51 & 0x0007F80000000000;
                    let bottom43 = value51 & 0x000007FFFFFFFFFF;
                    let target_value = (top8 << 13) | bottom43;
                    locref.raw = target_value + info.slide;
                }
                if delta == 0 {
                    break;
                }
            }
        }
        SlideFormat::V5 { value_add } => {
            let mut loc = page as *mut dyld_cache_slide_pointer5;
            loop {
                loc = loc.add(delta as _);
                let locref: &mut dyld_cache_slide_pointer5 = &mut *loc;
                delta = locref.regular.next() as _;
                let mut new_value = locref.regular.runtimeOffset() + value_add + info.slide;
                if locref.auth.auth() == 0 {
                    new_value |= locref.regular.high8() << 56;
                }
                locref.raw = new_value;
                if delta == 0 {
                    break;
                }
            }
        }
    }
}

/// Where the guest's shared cache goes, if it's free: a fixed place, so that it's the same
/// whatever else the host process has mapped (e.g. a replay, which has loaded its recording),
/// above appbox's pool for the guest's mappings (`trap::FIXED_MAP_BASE`).
const CACHE_ADDRESS: u64 = 0x90_0000_0000;

/// How much is held at [`CACHE_ADDRESS`] for the guest's shared cache (see [`hold_cache_address`]):
/// up to where the kernel's memory for the guest goes (`mach::KERNEL_MEMORY_BASE`).
const CACHE_HOLD_SIZE: u64 = 0x10_0000_0000;

/// Holds [`CACHE_ADDRESS`] for the guest's shared cache as the process starts (see
/// [`crate::guest::prepare`]), before anything else (e.g. a replay's recording, loaded first) can
/// take it.
pub(crate) fn hold_cache_address() {
    let mut addr = CACHE_ADDRESS;
    let kr = unsafe {
        crate::mach::mach_vm_allocate(
            nix::libc::mach_task_self(),
            &mut addr,
            CACHE_HOLD_SIZE,
            crate::mach::VM_FLAGS_FIXED | ((crate::layout::PLACEHOLDER_TAG as i32) << 24),
        )
    };
    if kr != crate::mach::KERN_SUCCESS {
        warn!("holding {CACHE_ADDRESS:#x} for the shared cache: kern_return_t={kr}");
    }
}

/// Reserves `size` bytes for the guest's shared cache, at [`CACHE_ADDRESS`] if it's free (or only
/// held for it), or wherever there's room.
fn reserve_cache(size: u64) -> Result<MemoryMap> {
    let options = [MapOption::MapReadable, MapOption::MapWritable];
    // MAP_FIXED would replace whatever's there, so check it's free first (and before anything
    // else could take it: appbox maps the guest's cache before it runs).
    if crate::layout::free_for_guest(CACHE_ADDRESS, size) {
        let fixed = [&options[..], &[MapOption::MapAddr(CACHE_ADDRESS as *const u8)]].concat();
        return Ok(MemoryMap::new(size as usize, &fixed)?);
    }
    warn!("{CACHE_ADDRESS:#x} isn't free for the shared cache");
    Ok(MemoryMap::new(size as usize, &options)?)
}

impl SharedCache {
    /// The system's shared cache, mapped from a private copy of its files if one can be made.
    pub fn new_system_cache() -> Result<Self> {
        let system_path = Path::new(SYSTEM_CACHE_PATH);
        match private_copy(system_path) {
            Ok(copy) => Self::open(&copy, system_path, false),
            Err(err) => {
                warn!("mapping the system's shared cache files, lazily: no private copy: {err:#}");
                Self::open(system_path, system_path, true)
            }
        }
    }

    /// The shared cache at `cache_path`, which other processes may be executing.
    #[cfg(test)]
    pub fn new(cache_path: &Path) -> Result<Self> {
        Self::open(cache_path, cache_path, true)
    }

    /// Maps the cache in the files at `cache_path`, which the guest is told are `system_path`.
    fn open(cache_path: &Path, system_path: &Path, executable_pages_shared: bool) -> Result<Self> {
        debug!("loading shared cache {}", cache_path.display());

        let cache_file = File::open(cache_path)?;
        let cache_header: dyld_cache_header = read_at(&cache_file, 0)?;
        let magic = String::from_utf8_lossy(unsafe {
            std::slice::from_raw_parts(
                cache_header.magic.as_ptr() as *const u8,
                cache_header.magic.len(),
            )
        });
        trace!("dyld cache magic: {}", magic.trim_end_matches('\0'));
        // What a cache mapped here before (e.g. before an exec) had left to rebase is gone.
        lock_pending().clear();
        let reservation = reserve_cache(cache_header.sharedRegionSize)?;
        let slide = (reservation.data() as u64 - cache_header.sharedRegionStart) as usize;
        trace!(
            "main cache at {:p}, slide 0x{:x}",
            reservation.data(),
            slide
        );

        let mut cache = Self {
            reservation: Rc::new(reservation),
            slide,
            mappings: vec![],
            lazy_mappings: vec![],
            executable_pages_shared,
            symbol_map: OnceLock::new(),
            cache_path: cache_path.to_path_buf(),
        };
        cache.map_single_cache(cache_path)?;

        let dyndata_mapping = MemoryMap::new(
            std::mem::size_of::<dyld_cache_dynamic_data_header>() + 4096, // sizeof struct plus path strings
            &[
                MapOption::MapReadable,
                MapOption::MapWritable,
                MapOption::MapAddr(unsafe {
                    cache
                        .base_address()
                        .add(cache_header.dynamicDataOffset as _)
                }),
            ],
        )?;

        let dyndata: *mut dyld_cache_dynamic_data_header = dyndata_mapping.data() as _;
        let stat = std::fs::metadata(system_path)?;
        unsafe {
            (*dyndata).magic = std::mem::transmute(*DYLD_SHARED_CACHE_DYNAMIC_DATA_MAGIC);
            (*dyndata).fsId = stat.st_dev();
            (*dyndata).fsObjId = stat.st_ino();
        }

        // TODO: cryptex path?
        let path_bytes = system_path.as_os_str().as_encoded_bytes();
        unsafe {
            (*dyndata).cachePathOffset =
                std::mem::size_of::<dyld_cache_dynamic_data_header>() as u32;
            std::ptr::copy_nonoverlapping(
                path_bytes.as_ptr(),
                dyndata_mapping
                    .data()
                    .add((*dyndata).cachePathOffset as usize),
                path_bytes.len(),
            );
        }

        cache.mappings.push(Rc::new(dyndata_mapping));

        debug!("shared cache loaded");

        Ok(cache)
    }

    pub fn base_address(&self) -> *mut u8 {
        self.reservation.data()
    }

    pub fn contains_addr(&self, addr: u64) -> bool {
        let start = self.reservation.data() as u64;
        let end = start + self.reservation.len() as u64;
        addr >= start && addr < end
    }

    pub fn symbolicate(&self, addr: u64) -> Option<Symbolication> {
        self.symbol_map()?.symbolicate(addr)
    }

    fn symbol_map(&self) -> Option<&SymbolMap> {
        self.symbol_map
            .get_or_init(|| {
                let load = || {
                    let cache_file = File::open(&self.cache_path)?;
                    let cache_header: dyld_cache_header = read_at(&cache_file, 0)?;
                    load_symbol_map(&cache_file, &cache_header, self.slide)
                };
                load().unwrap_or_else(|err| {
                    warn!("failed to load dyld symbols: {}", err);
                    None
                })
            })
            .as_ref()
    }

    fn map_single_cache(&mut self, path: &Path) -> Result<()> {
        trace!("mapping single cache {}", path.display());
        let cache = File::open(path)?;
        let cache_header: dyld_cache_header = read_at(&cache, 0)?;
        let mappings: Vec<dyld_cache_mapping_and_slide_info> = read_vec_at(
            &cache,
            cache_header.mappingWithSlideOffset as _,
            cache_header.mappingWithSlideCount as _,
        )?;
        for mapping_info in mappings {
            let map_addr = mapping_info.address + self.slide as u64;
            trace!(
                "mapping in cache 0x{:x} -> 0x{:x}",
                mapping_info.address,
                map_addr
            );

            let mapping = MemoryMap::new(
                mapping_info.size as usize,
                &[
                    MapOption::MapFd(cache.as_raw_fd()),
                    MapOption::MapReadable,
                    MapOption::MapWritable,
                    MapOption::MapAddr(map_addr as _),
                    MapOption::MapOffset(mapping_info.fileOffset as _),
                ],
            )?;

            // Rebased lazily, as each page is first touched (see `rebase_pending`): rebasing all
            // of it took most of a guest's startup (~240 ms, ~400 MiB of pointers).
            let mut rebased_lazily = false;
            if mapping_info.slideInfoFileSize > 0 {
                let slide_version: u32 = read_at(&cache, mapping_info.slideInfoFileOffset)?;
                let sib = read_u64_aligned_bytes(
                    &cache,
                    mapping_info.slideInfoFileOffset,
                    mapping_info.slideInfoFileSize as usize,
                )?;
                // https://github.com/apple-oss-distributions/dyld/blob/18d3cb0f6b46707fee6d315cccccf7af8a8dbe57/cache-builder/dyld_cache_format.h#L339
                // https://github.com/apple-oss-distributions/dyld/blob/d552c40cd1de105f0ec95008e0e0c0972de43456/cache-builder/dyld_cache_format.h#L504
                let (format, page_size, page_starts, no_rebase) = match slide_version {
                    3 => {
                        let slide_info: &dyld_cache_slide_info3 =
                            unsafe { &*(sib.as_ptr() as *const dyld_cache_slide_info3) };
                        let page_starts = unsafe {
                            slide_info
                                .page_starts
                                .as_slice(slide_info.page_starts_count as _)
                        };
                        (
                            SlideFormat::V3 {
                                auth_value_add: slide_info.auth_value_add,
                            },
                            slide_info.page_size,
                            page_starts,
                            DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE as u16,
                        )
                    }
                    5 => {
                        let slide_info: &dyld_cache_slide_info5 =
                            unsafe { &*(sib.as_ptr() as *const dyld_cache_slide_info5) };
                        let page_starts = unsafe {
                            slide_info
                                .page_starts
                                .as_slice(slide_info.page_starts_count as _)
                        };
                        (
                            SlideFormat::V5 {
                                value_add: slide_info.value_add,
                            },
                            slide_info.page_size,
                            page_starts,
                            DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE as u16,
                        )
                    }
                    _ => {
                        bail!(format!("unsupported slide version {}", slide_version))
                    }
                };
                let mut pending = lock_pending();
                for (i, &first) in page_starts.iter().enumerate() {
                    if first == no_rebase {
                        continue;
                    }
                    let page = map_addr + i as u64 * page_size as u64;
                    pending.add(
                        page,
                        PendingPage {
                            first,
                            page_size,
                            format,
                            slide: self.slide as u64,
                        },
                    );
                }
                rebased_lazily = true;
            } else {
                trace!("no slide info for mapping 0x{:x}", mapping_info.address);
            }

            let mapping = Rc::new(mapping);
            if self.executable_pages_shared && mapping_info.maxProt & VM_PROT_EXECUTE != 0
                || rebased_lazily
            {
                self.lazy_mappings.push(mapping.clone());
            }
            self.mappings.push(mapping);
        }

        for subcache_path in subcache_paths(path, &cache, &cache_header)? {
            self.map_single_cache(&subcache_path)?;
        }

        Ok(())
    }

    pub(crate) fn map_into_vm(&self, vm: &mut crate::vm::VmManager) -> Result<()> {
        for mapping in &self.mappings {
            trace!(
                "mapping shared cache region {:p}-{:p} into VM",
                mapping.data(),
                unsafe { mapping.data().add(mapping.len()) }
            );
            if self
                .lazy_mappings
                .iter()
                .any(|lazy| Rc::ptr_eq(lazy, mapping))
            {
                vm.vma()
                    .map_1to1_lazy(mapping.data() as _, mapping.len(), av::MemPerms::RWX)?;
            } else {
                vm.vma()
                    .map_1to1(mapping.data() as _, mapping.len(), av::MemPerms::RWX)?;
            }
        }
        Ok(())
    }
}

/// Where private copies of the system shared cache are kept, one directory per cache UUID.
fn private_copies_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("APPBOX_SHARED_CACHE_DIR") {
        return Ok(dir.into());
    }
    let home = std::env::var_os("HOME").context("HOME isn't set")?;
    Ok(PathBuf::from(home).join("Library/Caches/appbox/dyld"))
}

/// A copy of the shared cache files at `system_path` (the main one; its subcaches are beside it),
/// made unless there already is one of this cache (by UUID). Nothing ever maps the copy
/// executable, so unlike the system's files, its pages can be mapped into the VM as they are, and
/// the kernel can page them in and out and share them between processes like any file's.
///
/// The system cache is on another volume (in the OS cryptex), so it can't be cloned.
fn private_copy(system_path: &Path) -> Result<PathBuf> {
    let system = File::open(system_path)?;
    let header: dyld_cache_header = read_at(&system, 0)?;
    let uuid: String = header.uuid.iter().map(|b| format!("{b:02x}")).collect();
    let file_name = system_path.file_name().context("no cache file name")?;
    let copies = private_copies_dir()?;
    let dir = copies.join(&uuid);
    let copy = dir.join(file_name);
    if copy.exists() {
        return Ok(copy);
    }
    // One copy at a time within a process: they'd share the partial directory below (and it's
    // a lot to copy twice).
    static COPYING: Mutex<()> = Mutex::new(());
    let _copying = COPYING.lock().unwrap_or_else(|e| e.into_inner());
    if copy.exists() {
        return Ok(copy);
    }

    let mut files = vec![system_path.to_path_buf()];
    files.extend(subcache_paths(system_path, &system, &header)?);
    info!(
        "copying the shared cache {} to {}",
        system_path.display(),
        dir.display()
    );
    std::fs::create_dir_all(&copies)?;
    // Copied aside and then moved into place, so no process sees a partial copy.
    let partial = copies.join(format!("{uuid}.{}.partial", std::process::id()));
    std::fs::create_dir_all(&partial)?;
    let copied = files.iter().try_for_each(|file| {
        let name = file.file_name().context("no cache file name")?;
        std::fs::copy(file, partial.join(name))
            .with_context(|| format!("copying {}", file.display()))?;
        Ok::<_, anyhow::Error>(())
    });
    if let Err(err) = copied.and_then(|()| Ok(std::fs::rename(&partial, &dir)?)) {
        let _ = std::fs::remove_dir_all(&partial);
        // Another process may have just made the same copy.
        if !copy.exists() {
            return Err(err);
        }
    }

    // Copies of caches the system no longer has. Processes using one keep their mappings.
    for entry in std::fs::read_dir(&copies)?.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with(&uuid) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
    Ok(copy)
}

const DYLD_SHARED_CACHE_DEVELOPMENT_EXT: &str = ".development";

// Mirrors the subcache discovery in Apple's dsc_extractor.cpp: the header grew over time, and
// `mappingOffset` (the end of the header) tells us which fields/subcache entry format are present.
// Newer caches store each subcache's file suffix (e.g. ".02.dylddata") in the entry itself;
// older ones only have `dyld_subcache_entry_v1` and the suffix is the unpadded index.
fn subcache_paths(
    path: &Path,
    cache: &File,
    cache_header: &dyld_cache_header,
) -> Result<Vec<PathBuf>> {
    let header_len = cache_header.mappingOffset as usize;
    if header_len < std::mem::offset_of!(dyld_cache_header, subCacheArrayCount)
        || cache_header.subCacheArrayCount == 0
    {
        return Ok(vec![]);
    }

    let offset = cache_header.subCacheArrayOffset as u64;
    let count = cache_header.subCacheArrayCount as usize;
    let path_str = path.as_os_str().to_string_lossy();

    if header_len <= std::mem::offset_of!(dyld_cache_header, cacheSubType) {
        return Ok((1..=count)
            .map(|i| PathBuf::from(format!("{path_str}.{i}")))
            .collect());
    }

    let base_path = path_str
        .strip_suffix(DYLD_SHARED_CACHE_DEVELOPMENT_EXT)
        .unwrap_or(&path_str);
    let entries: Vec<dyld_subcache_entry> = read_vec_at(cache, offset, count)?;
    Ok(entries
        .iter()
        .map(|entry| {
            let suffix: &[u8] = unsafe {
                std::slice::from_raw_parts(entry.fileSuffix.as_ptr() as _, entry.fileSuffix.len())
            };
            let suffix = std::ffi::CStr::from_bytes_until_nul(suffix)
                .map(|s| s.to_string_lossy())
                .unwrap_or_else(|_| String::from_utf8_lossy(suffix));
            PathBuf::from(format!("{base_path}{suffix}"))
        })
        .collect())
}

#[repr(C)]
#[derive(Clone, Copy)]
struct mach_header_64 {
    magic: u32,
    cputype: u32,
    cpusubtype: u32,
    filetype: u32,
    ncmds: u32,
    sizeofcmds: u32,
    flags: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct load_command {
    cmd: u32,
    cmdsize: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct dyld_info_command {
    cmd: u32,
    cmdsize: u32,
    rebase_off: u32,
    rebase_size: u32,
    bind_off: u32,
    bind_size: u32,
    weak_bind_off: u32,
    weak_bind_size: u32,
    lazy_bind_off: u32,
    lazy_bind_size: u32,
    export_off: u32,
    export_size: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct linkedit_data_command {
    cmd: u32,
    cmdsize: u32,
    dataoff: u32,
    datasize: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct segment_command_64 {
    cmd: u32,
    cmdsize: u32,
    segname: [u8; 16],
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: u32,
    initprot: u32,
    nsects: u32,
    flags: u32,
}

const MH_MAGIC_64: u32 = 0xfeedfacf;
const LC_SEGMENT_64: u32 = 0x19;
const VM_PROT_EXECUTE: u32 = 0x4;
const SEG_LINKEDIT: &[u8; 16] = b"__LINKEDIT\0\0\0\0\0\0";
const LC_REQ_DYLD: u32 = 0x8000_0000;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = LC_DYLD_INFO | LC_REQ_DYLD;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x33 | LC_REQ_DYLD;

const EXPORT_SYMBOL_FLAGS_REEXPORT: u64 = 0x08;
const EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER: u64 = 0x10;

#[derive(Clone)]
struct ImageTextInfo {
    load_address: u64,
    text_size: u32,
    path: String,
}

#[derive(Clone)]
struct SymbolEntry {
    addr: u64,
    name: String,
    image_index: Option<usize>,
}

#[derive(Clone)]
struct SymbolMap {
    symbols: Vec<SymbolEntry>,
    images: Vec<ImageTextInfo>,
}

pub struct Symbolication {
    pub image: String,
    pub symbol: String,
    pub symbol_addr: u64,
}

impl SymbolMap {
    fn symbolicate(&self, addr: u64) -> Option<Symbolication> {
        let idx = match self.symbols.binary_search_by_key(&addr, |entry| entry.addr) {
            Ok(idx) => idx,
            Err(0) => return None,
            Err(idx) => idx - 1,
        };
        let entry = self.symbols.get(idx)?;
        let image = if let Some(image_index) = entry.image_index {
            self.images.get(image_index).map(|image| image.path.clone())
        } else {
            self.image_for_address(addr).map(|image| image.path.clone())
        }
        .unwrap_or_else(|| "<unknown>".to_string());

        Some(Symbolication {
            image,
            symbol: entry.name.clone(),
            symbol_addr: entry.addr,
        })
    }

    fn image_for_address(&self, addr: u64) -> Option<&ImageTextInfo> {
        let idx = match self
            .images
            .binary_search_by_key(&addr, |image| image.load_address)
        {
            Ok(idx) => idx,
            Err(0) => return None,
            Err(idx) => idx - 1,
        };
        let image = self.images.get(idx)?;
        if addr < image.load_address + image.text_size as u64 {
            Some(image)
        } else {
            None
        }
    }
}

struct ExportSymbol {
    addr: u64,
    name: String,
}

fn read_cstring_at(file: &File, offset: u64, max_len: usize) -> Result<String> {
    let mut buf = Vec::new();
    let mut cur = offset;
    while buf.len() < max_len {
        let mut chunk = [0u8; 256];
        file.read_exact_at(&mut chunk, cur)?;
        if let Some(pos) = chunk.iter().position(|&b| b == 0) {
            buf.extend_from_slice(&chunk[..pos]);
            break;
        }
        buf.extend_from_slice(&chunk);
        cur += chunk.len() as u64;
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}

fn load_symbol_map(
    cache_file: &File,
    cache_header: &dyld_cache_header,
    slide: usize,
) -> Result<Option<SymbolMap>> {
    trace!("loading dyld symbol map");
    let images = load_images(cache_file, cache_header, slide)?;
    trace!("loaded {} images", images.len());
    let mut symbols = load_exports_symbols(cache_file, cache_header, slide, &images)?;
    trace!("loaded {} export symbols", symbols.len());

    if symbols.is_empty() {
        return Ok(None);
    }
    symbols.sort_by_key(|entry| entry.addr);
    Ok(Some(SymbolMap { symbols, images }))
}

fn load_images(
    cache_file: &File,
    cache_header: &dyld_cache_header,
    slide: usize,
) -> Result<Vec<ImageTextInfo>> {
    if cache_header.imagesTextOffset == 0 || cache_header.imagesTextCount == 0 {
        return Ok(Vec::new());
    }
    let infos: Vec<dyld_cache_image_text_info> = read_vec_at(
        cache_file,
        cache_header.imagesTextOffset,
        cache_header.imagesTextCount as usize,
    )?;
    let mut images = Vec::with_capacity(infos.len());
    for info in infos {
        let path = read_cstring_at(cache_file, info.pathOffset as u64, 4096)?;
        images.push(ImageTextInfo {
            load_address: info.loadAddress + slide as u64,
            text_size: info.textSegmentSize,
            path,
        });
    }
    images.sort_by_key(|image| image.load_address);
    Ok(images)
}

fn load_exports_symbols(
    cache_file: &File,
    cache_header: &dyld_cache_header,
    slide: usize,
    images: &[ImageTextInfo],
) -> Result<Vec<SymbolEntry>> {
    if cache_header.imagesOffset == 0 || cache_header.imagesCount == 0 {
        trace!("cache has no images array");
        return Ok(Vec::new());
    }

    let image_infos: Vec<dyld_cache_image_info> = read_vec_at(
        cache_file,
        cache_header.imagesOffset as u64,
        cache_header.imagesCount as usize,
    )?;

    let mut symbols = Vec::new();
    for image in image_infos {
        let load_addr = image.address + slide as u64;
        let header = unsafe { &*(load_addr as *const mach_header_64) };
        if header.magic != MH_MAGIC_64 {
            continue;
        }

        let mut cmd_ptr =
            unsafe { (header as *const mach_header_64).add(1) as *const load_command };
        let mut export_info: Option<(u32, u32)> = None;
        let mut linkedit: Option<segment_command_64> = None;
        for _ in 0..header.ncmds {
            let cmd = unsafe { &*cmd_ptr };
            if cmd.cmd == LC_SEGMENT_64 {
                let segment = unsafe { &*(cmd_ptr as *const segment_command_64) };
                if &segment.segname == SEG_LINKEDIT {
                    linkedit = Some(*segment);
                }
            } else if cmd.cmd == LC_DYLD_EXPORTS_TRIE {
                let export_cmd = unsafe { &*(cmd_ptr as *const linkedit_data_command) };
                export_info = Some((export_cmd.dataoff, export_cmd.datasize));
            } else if cmd.cmd == LC_DYLD_INFO || cmd.cmd == LC_DYLD_INFO_ONLY {
                let dyld_info = unsafe { &*(cmd_ptr as *const dyld_info_command) };
                if dyld_info.export_size != 0 {
                    export_info = Some((dyld_info.export_off, dyld_info.export_size));
                }
            }
            cmd_ptr =
                unsafe { (cmd_ptr as *const u8).add(cmd.cmdsize as usize) as *const load_command };
        }

        let Some((dataoff, datasize)) = export_info else {
            continue;
        };
        if datasize == 0 {
            continue;
        }

        let Some(linkedit) = linkedit else {
            continue;
        };
        // The trie offset is a file offset, but linkedit may live in a different subcache file
        // (e.g. .dyldlinkedit) than the main cache, so read it from the already-mapped segment.
        let (dataoff, datasize) = (dataoff as u64, datasize as u64);
        let linkedit_file_end = linkedit.fileoff + linkedit.filesize;
        if dataoff < linkedit.fileoff || dataoff + datasize > linkedit_file_end {
            warn!(
                "export trie outside __LINKEDIT for image at 0x{:x}",
                load_addr
            );
            continue;
        }
        let trie_addr = linkedit.vmaddr + slide as u64 + (dataoff - linkedit.fileoff);
        let data = unsafe { std::slice::from_raw_parts(trie_addr as *const u8, datasize as usize) };
        let exports = parse_exports_trie(data)?;
        if exports.is_empty() {
            continue;
        }

        let image_index = images
            .binary_search_by_key(&load_addr, |image| image.load_address)
            .map(Some)
            .unwrap_or_else(|idx| if idx == 0 { None } else { Some(idx - 1) })
            .and_then(|idx| {
                let image = images.get(idx)?;
                if load_addr < image.load_address + image.text_size as u64 {
                    Some(idx)
                } else {
                    None
                }
            });

        for export in exports {
            let addr = load_addr + export.addr;
            symbols.push(SymbolEntry {
                addr,
                name: export.name,
                image_index,
            });
        }
    }

    symbols.sort_by_key(|entry| entry.addr);
    Ok(symbols)
}

fn parse_exports_trie(data: &[u8]) -> Result<Vec<ExportSymbol>> {
    let mut exports = Vec::new();
    let mut visited = std::collections::HashSet::new();
    parse_exports_node(data, 0, String::new(), &mut exports, &mut visited)?;
    Ok(exports)
}

fn parse_exports_node(
    data: &[u8],
    offset: usize,
    prefix: String,
    exports: &mut Vec<ExportSymbol>,
    visited: &mut std::collections::HashSet<usize>,
) -> Result<()> {
    if offset >= data.len() || visited.contains(&offset) {
        return Ok(());
    }
    visited.insert(offset);

    let mut cursor = offset;
    let terminal_size = data[cursor] as usize;
    cursor += 1;
    let terminal_end = cursor + terminal_size;
    if terminal_end > data.len() {
        return Ok(());
    }

    if terminal_size != 0 {
        let (flags, mut term_cursor) = read_uleb(data, cursor)?;
        if flags & EXPORT_SYMBOL_FLAGS_REEXPORT != 0 {
            let (_ordinal, new_cursor) = read_uleb(data, term_cursor)?;
            term_cursor = new_cursor;
            while term_cursor < terminal_end && data[term_cursor] != 0 {
                term_cursor += 1;
            }
        } else {
            let (addr, term_cursor) = read_uleb(data, term_cursor)?;
            let mut final_addr = addr;
            if flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER != 0 {
                let (other, _) = read_uleb(data, term_cursor)?;
                final_addr = other;
            }
            exports.push(ExportSymbol {
                addr: final_addr,
                name: prefix.clone(),
            });
        }
    }

    cursor = terminal_end;
    if cursor >= data.len() {
        return Ok(());
    }
    let child_count = data[cursor] as usize;
    cursor += 1;
    for _ in 0..child_count {
        let mut edge = Vec::new();
        while cursor < data.len() && data[cursor] != 0 {
            edge.push(data[cursor]);
            cursor += 1;
        }
        cursor += 1;
        let (child_offset, new_cursor) = read_uleb(data, cursor)?;
        cursor = new_cursor;
        let mut name = prefix.clone();
        name.push_str(&String::from_utf8_lossy(&edge));
        parse_exports_node(data, child_offset as usize, name, exports, visited)?;
    }

    Ok(())
}

fn read_uleb(data: &[u8], mut offset: usize) -> Result<(u64, usize)> {
    let mut result: u64 = 0;
    let mut bit = 0;
    loop {
        if offset >= data.len() {
            return Ok((result, offset));
        }
        let byte = data[offset];
        offset += 1;
        let slice = (byte & 0x7f) as u64;
        result |= slice << bit;
        if (byte & 0x80) == 0 {
            break;
        }
        bit += 7;
        if bit > 63 {
            break;
        }
    }
    Ok((result, offset))
}

// removed unused local-symbol helpers

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::VM_TEST_LOCK;
    use crate::vm::VmManager;
    use std::fs::{remove_file, File};
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_file_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("appbox-{name}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn read_uleb_decodes_single_and_multi_byte_values() {
        assert_eq!(read_uleb(&[0x7f], 0).unwrap(), (0x7f, 1));
        assert_eq!(read_uleb(&[0xe5, 0x8e, 0x26], 0).unwrap(), (624485, 3));
    }

    #[test]
    fn read_uleb_returns_partial_value_for_truncated_input() {
        assert_eq!(read_uleb(&[0x80], 0).unwrap(), (0, 1));
    }

    #[test]
    fn read_cstring_at_stops_at_nul() {
        let path = temp_file_path("cstring");
        {
            let mut file = File::create(&path).unwrap();
            file.write_all(b"hello\0").unwrap();
            file.write_all(&vec![0u8; 300]).unwrap();
        }

        let file = File::open(&path).unwrap();
        assert_eq!(read_cstring_at(&file, 0, 32).unwrap(), "hello");

        remove_file(path).unwrap();
    }

    #[test]
    fn parse_exports_trie_reads_nested_edges() {
        let trie = vec![
            0, 1, b'f', b'o', b'o', 0, 7, //
            0, 1, b'b', b'a', b'r', 0, 14, //
            2, 0, 0x34, 0,
        ];

        let exports = parse_exports_trie(&trie).unwrap();

        assert_eq!(exports.len(), 1);
        assert_eq!(exports[0].name, "foobar");
        assert_eq!(exports[0].addr, 0x34);
    }

    #[test]
    fn parse_exports_trie_skips_reexports() {
        let trie = vec![
            0,
            1,
            b'f',
            b'o',
            b'o',
            0,
            7, //
            4,
            EXPORT_SYMBOL_FLAGS_REEXPORT as u8,
            1,
            b'x',
            0,
            0,
        ];

        assert!(parse_exports_trie(&trie).unwrap().is_empty());
    }

    #[test]
    fn parse_exports_trie_uses_resolver_address_for_stub_symbols() {
        let trie = vec![
            0,
            1,
            b'f',
            b'o',
            b'o',
            0,
            7, //
            3,
            EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER as u8,
            0x20,
            0x40,
            0,
        ];

        let exports = parse_exports_trie(&trie).unwrap();

        assert_eq!(exports.len(), 1);
        assert_eq!(exports[0].name, "foo");
        assert_eq!(exports[0].addr, 0x40);
    }

    #[test]
    fn symbol_map_uses_image_ranges_and_nearest_symbol() {
        let symbol_map = SymbolMap {
            symbols: vec![
                SymbolEntry {
                    addr: 0x1000,
                    name: "_start".to_string(),
                    image_index: Some(0),
                },
                SymbolEntry {
                    addr: 0x1100,
                    name: "_mid".to_string(),
                    image_index: None,
                },
                SymbolEntry {
                    addr: 0x3000,
                    name: "_other".to_string(),
                    image_index: Some(1),
                },
            ],
            images: vec![
                ImageTextInfo {
                    load_address: 0x1000,
                    text_size: 0x400,
                    path: "/image/one".to_string(),
                },
                ImageTextInfo {
                    load_address: 0x3000,
                    text_size: 0x200,
                    path: "/image/two".to_string(),
                },
            ],
        };

        let first = symbol_map.symbolicate(0x1000).unwrap();
        assert_eq!(first.image, "/image/one");
        assert_eq!(first.symbol, "_start");
        assert_eq!(first.symbol_addr, 0x1000);

        let second = symbol_map.symbolicate(0x1120).unwrap();
        assert_eq!(second.image, "/image/one");
        assert_eq!(second.symbol, "_mid");
        assert_eq!(second.symbol_addr, 0x1100);

        let third = symbol_map.symbolicate(0x3010).unwrap();
        assert_eq!(third.image, "/image/two");
        assert_eq!(third.symbol, "_other");
        assert_eq!(third.symbol_addr, 0x3000);

        assert!(symbol_map.image_for_address(0x5000).is_none());
    }

    #[test]
    fn system_cache_loads_without_vm() -> Result<()> {
        let path = Path::new(SYSTEM_CACHE_PATH);
        let file = File::open(path)?;
        let header: dyld_cache_header = read_at(&file, 0)?;
        let subcaches = subcache_paths(path, &file, &header)?;
        assert_eq!(subcaches.len(), header.subCacheArrayCount as usize);
        for subcache in &subcaches {
            assert!(subcache.exists(), "missing subcache {}", subcache.display());
        }

        let cache = SharedCache::new(path)?;
        assert!(cache.mappings.len() > subcaches.len());
        Ok(())
    }

    #[test]
    fn system_cache_symbols_roundtrip() -> Result<()> {
        extern "C" {
            fn dlsym(handle: *mut std::ffi::c_void, symbol: *const std::ffi::c_char) -> u64;
            fn _dyld_get_shared_cache_range(length: *mut usize) -> u64;
        }
        const RTLD_DEFAULT: *mut std::ffi::c_void = -2isize as _;

        let cache = SharedCache::new_system_cache()?;
        let symbol_map = cache.symbol_map().expect("no dyld symbols loaded");

        let mut host_cache_len = 0;
        let host_cache_base = unsafe { _dyld_get_shared_cache_range(&mut host_cache_len) };
        assert_ne!(host_cache_base, 0);

        for (name, image) in [
            ("_malloc", "/usr/lib/system/libsystem_malloc.dylib"),
            ("_write", "/usr/lib/system/libsystem_kernel.dylib"),
        ] {
            let addr = symbol_map
                .symbols
                .iter()
                .find(|entry| entry.name == name)
                .unwrap_or_else(|| panic!("{name} not found"))
                .addr;

            let c_name = std::ffi::CString::new(&name[1..]).unwrap();
            let host_addr = unsafe { dlsym(RTLD_DEFAULT, c_name.as_ptr()) };
            assert_eq!(
                addr - cache.base_address() as u64,
                host_addr - host_cache_base,
                "{name} resolved to a different cache offset than the host's dlsym"
            );

            let symbolication = cache.symbolicate(addr).unwrap();
            assert_eq!(symbolication.symbol_addr, addr);
            assert_eq!(symbolication.image, image);
            let names_at_addr: Vec<_> = symbol_map
                .symbols
                .iter()
                .filter(|entry| entry.addr == addr)
                .map(|entry| entry.name.as_str())
                .collect();
            assert!(
                names_at_addr.contains(&symbolication.symbol.as_str())
                    && names_at_addr.contains(&name),
                "{name} symbolicated as {}",
                symbolication.symbol
            );
        }
        Ok(())
    }

    #[test]
    fn shared_cache_loads_and_maps_into_vm() -> Result<()> {
        let _guard = VM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let cache = SharedCache::new_system_cache()?;
        assert!(cache.reservation.len() > 0);
        assert!(!cache.mappings.is_empty());
        assert!(cache.contains_addr(cache.base_address() as u64));

        if let Some(symbol_map) = cache.symbol_map() {
            let first_symbol = symbol_map
                .symbols
                .iter()
                .find(|entry| !entry.name.is_empty())
                .expect("dyld symbol map unexpectedly empty");
            let symbolication = cache
                .symbolicate(first_symbol.addr)
                .expect("failed to symbolicate first dyld symbol");
            assert_eq!(symbolication.symbol, first_symbol.name);
            assert_eq!(symbolication.symbol_addr, first_symbol.addr);
        }

        let mut vm = VmManager::new()?;
        cache.map_into_vm(&mut vm)?;

        let mapping = cache.mappings.first().unwrap();
        let addr = mapping.data() as u64;
        let mut host = [0u8; 16];
        unsafe {
            std::ptr::copy_nonoverlapping(mapping.data(), host.as_mut_ptr(), host.len());
        }
        let mut guest = [0u8; 16];
        vm.vma().read(addr, &mut guest)?;
        assert_eq!(guest, host);

        Ok(())
    }
}
