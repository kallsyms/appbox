# Tricks

The non-obvious things AppBox (and warpspeed, on top of it) does to run macOS binaries in a VM
and replay them. Most of them work around a kernel panic, a missing hardware feature, or macOS
assuming it owns the process. The commit messages have the details.

## Memory

### 1:1 mapping

Guest virtual addresses are mapped to the same host virtual addresses, so a syscall's pointers
work unchanged when forwarded to the host kernel. That means every address the guest expects to
be free must also be free in the host process, and most of the tricks below follow from that.

### Lazy private copies instead of mapping file pages (avoiding an SPTM panic)

Passing `hv_vm_map` a page that SPTM has typed `XNU_USER_EXEC` panics the kernel
(`VIOLATION_ILLEGAL_MAPPING_TYPE`). Plenty of ordinary memory is typed that way. Unwritten pages
of a private file mapping share physical pages with every other mapping of the file. So if any
process maps a dylib or the shared cache executable, our copy of those pages is "executable"
too. So:

- Host mappings made for the guest never have `PROT_EXEC`. The host never executes guest code,
  and the VM maps everything RWX regardless of host protections.
- Guest private file mappings are mapped into the VM lazily (`map_1to1_lazy`). On a stage-2
  fault, appbox writes to each page of the faulting 1 MiB chunk, which forces a private copy, and
  only then `hv_vm_map`s the chunk.
- The shared cache is mapped from appbox's own copy of its files instead (see below). Nothing
  ever maps that copy executable, so its pages go into the VM as they are.
- Read-only *shared* file mappings are mapped privately instead, because `hv_vm_map` refuses
  some of them (e.g. ICU's data file, which broke `sw_vers`).

### Walking the dyld shared cache ourselves

The kernel's shared region can't be mapped into a VM, so `dyld.rs` maps the cache files
itself: it reserves the region, maps each subcache's mappings, and applies the slide info.
`shared_region_check_np` then returns our copy's address. See Apple's `dsc_extractor.cpp`
when a new cache or slide format shows up.

- **A fixed address.** The region goes at `0x90_0000_0000` if it's free (otherwise wherever
  there's room). The address mmap picked used to depend on what else the host process had
  mapped, so a replay that had loaded a large recording put it somewhere else.
- **Rebased lazily.** Applying the slide info rewrites every pointer in about 26,000 pages,
  which took most of a guest's startup (~240 ms of ~270). Instead, pages are rebased as
  anything first touches them (`dyld::rebase_pending`):
  - the guest, as the mappings with pointers to rebase fault into the VM a chunk at a time;
  - appbox, reading or writing guest memory, or saving a page for a checkpoint;
  - the kernel, for pages a syscall's arguments point into.
  
  The gap: the kernel reading pointers in a page the guest hasn't touched, reached only
  through another such page (a static structure pointing to another, both untouched).

It maps a private copy of the files, not the system's own in the OS cryptex, so the text pages
are clean file pages rather than the host's executable ones:
- The kernel can page them in and out.
- Concurrent appbox processes share them.
- No per-page copying is needed to dodge the SPTM panic above.

The copy lives in `~/Library/Caches/appbox/dyld/<cache UUID>/` (or `$APPBOX_SHARED_CACHE_DIR`).
It's about 2.3 GB, and a full copy, since APFS can't clone across volumes and the cryptex is on
the Preboot volume. It's made on first use, and again whenever the system cache's UUID changes.
If it can't be made, appbox falls back to mapping the system's files lazily, with the copying
described above.

### Pinning the host's malloc so the guest's xzone heap fits

macOS 27's xzone malloc reserves 24 GiB at a fixed address, chosen from `malloc_entropy[1]`
within `[0x71_8000_0000, 0x80_0000_0000)`, and aborts if it can't get it. The host's own libmalloc
does the same in the same window, so guest and host (sharing one address space) usually
collided, and only about 20% of processes had room for both.

- `respawn()` re-runs the host program suspended, with ASLR disabled. Through `task_for_pid` it
  overwrites the child's `malloc_entropy` string on its stack, so the *host's* heap lands at the
  top of the window, and then resumes it. This needs the `cs.debugger` and `get-task-allow`
  entitlements.
- Before loading the guest, appbox reserves a free candidate at the bottom of the window. It
  then hands the guest an `apple[]` `malloc_entropy` that selects that candidate. When the
  guest maps its heap there, it's allowed to overwrite the placeholder, exactly once.
- As a bonus, the host's layout is deterministic, which record/replay needs.

### "xzm: failed to initialize deferred reclamation buffer" (left alone)

Guests print this at startup when their stderr is a terminal (libmalloc reports to stderr only
then, and to the system log always):

```
ls(…) malloc: xzm: failed to initialize deferred reclamation buffer [6] (null) (step 1)
```

xzone malloc asks the kernel for a deferred reclamation ring (`mach_vm_reclaim_ring_allocate`,
the `mach_vm_deferred_reclamation_buffer_allocate` MIG routine, 4822). That's memory shared with
the kernel where malloc queues freed ranges, which the kernel deallocates (or marks reusable)
later, when it decides to. XNU allows one ring per task, and guest and host are one task: the
host's own malloc took it before `main`, so the guest's request fails with
`VM_RECLAIM_RESOURCE_SHORTAGE` (`[6]`; "tried to overwrite existing reclaim buffer" in
`vm_reclaim.c`). A second `mach_vm_reclaim_ring_allocate` in any native process fails the same
way.

Nothing breaks: the guest's xzm carries on without a ring, giving freed memory back right away
instead of deferring it. That's also the safer state for appbox. With a ring, the kernel would
unmap guest memory behind appbox's back, bypassing its bookkeeping of what's mapped 1:1 into the
VM, and would update the ring's indices asynchronously, which record/replay can't reproduce.

So it's left as is. Ways out, none worth it for a message:
- `MallocDeferredReclaim=0` only works on development builds of macOS. `MallocSpaceEfficient=1`
  turns the ring off, but changes much more of malloc's behavior. Either would also show up in
  the guest's environment.
- Freeing the ring for the guest (turning it off in the host's malloc) brings back the
  asynchronous unmapping above.
- Emulating the ring: appbox answers the allocate, flush, resize and query routines, plus
  `mach_vm_reclaim_update_kernel_accounting_trap` (Mach trap 63), with a ring in guest memory
  the kernel never sees, and reclaims entries itself when the guest flushes. That would be
  faithful and deterministic, but the ring's header is a private layout that changes between
  releases (on macOS 27, `sampling_period_abs` is at 0x40, not where the latest public XNU puts
  it), so it would have to be pinned per macOS version.

### Other address-space squatting

- **Fixed mapping pool:** guest `mmap`s without a fixed address are placed from a pool appbox
  reserves at `0x80_0000_0000`, above the range macOS 27 reserves in every process
  (`0x1_8000_0000..~0x70_0000_0000`). That keeps them away from the host's allocations and makes
  them deterministic for replay.
- **Real `mach_vm_map` semantics:** `mach_vm_map` goes through the host's `mach_vm_map`, not
  `mmap(MAP_FIXED)`. A fixed mapping without `VM_FLAGS_OVERWRITE` must fail rather than land on
  top of, say, hyperpom's page tables.
- **Real unmaps:** `munmap` and `mach_vm_deallocate` really unmap. The guest often unmaps and
  then maps fixed over the same range, e.g. dyld putting a guard range over its own original
  image. Rust `MemoryMap`s overlapping an unmapped range are leaked, so dropping them can't
  unmap whatever is there later.
- **Recycled guest-physical space:** 1:1 ranges get guest-physical (IPA) space from a free
  list, and mapping over an existing 1:1 range retires the old pages first. The VM's default
  IPA space is only 64 GiB, which a replay remapping the 24 GiB heap a few times exhausts.

### Memory the kernel maps for the guest

Not all of the guest's memory comes from syscalls appbox handles. The kernel maps some on its
own: out-of-line memory in messages it receives, IOKit and graphics buffers, and shared memory
a daemon maps into the task itself (coreservicesd does, given the task's port). appbox finds
those as the guest faults on them: a translation fault on an address the host has mapped maps
it into the VM (`VmManager::map_host_memory_on_fault`), however `hv_vm_map` will take it
(`vm::map_host_region`):
- Shared memory directly, or, if its maximum protection doesn't allow writing (which `hv_vm_map`
  refuses even read-only), as a copy refreshed before the guest runs.
- Private memory as private copies made as it's touched.
- Anything that might be typed executable by SPTM (which panics the kernel if handed to
  `hv_vm_map`) as a copy too.

For record/replay, where it lands has to be the same in the replaying process, whose own memory
is laid out differently. So appbox places what it can:
- `mach_vm_map` of a memory object and `mach_vm_remap` into the task are made by appbox, at an
  address in its pool, with the reply written by appbox (the reply port isn't real when
  replaying).
- Out-of-line memory received is moved (`mach::relocate_kernel_memory`) into a region reserved at
  `0xa0_0000_0000` in every appbox process, and the message's descriptor patched, before the
  guest reads it.
- Memory a daemon maps into the task, or IOKit as a side effect, can't be moved: the guest gets
  its address from the reply. The kernel puts it in the lowest hole that fits, so the free low
  address space is reserved from the start (`LowReservation`): replaying keeps it, so its own
  allocations go elsewhere.

When recording, `GuestMemoryChanges::host_mappings` reports each, with its contents as the guest
first saw it, and replay maps those at the same place (`ThreadCx::map_guest_memory`), or when
the guest faults on it, if it did before the event that recorded it.

### Host descriptors out of the guest's way

Guest and host share one fd table, and guest fds are forwarded by number. So appbox's own
descriptors live elsewhere:
- The GDB stub's sockets are at or above 1000, with no mio `Poll`, whose kqueue took a low fd.
- Descriptors stashed for checkpoints are at or above 4096.

Close-on-exec only closes descriptors that belong to the guest: those inherited without
`FD_CLOEXEC`, plus those its syscalls created.

## Processes and threads

### exec and spawn never touch the host process

Execing a process with a live vCPU panics the kernel (a NULL VM dereference in
`hv_vcpu_destroy`). So:
- `execve` and `posix_spawn(POSIX_SPAWN_SETEXEC)` are done inside the VM (`appbox::exec`). Only
  one VM can exist per process, so this means dropping the old VM, loading the new image into a
  fresh one, and applying close-on-exec.
- A guest `posix_spawn` of a new process starts another pinned copy of the *host* program. That
  copy runs the requested guest (`APPBOX_SPAWN_REQUEST`), and the guest gets the real pid.

### fork forks the host process, with no VM

A guest `fork` (or `vfork`) has to fork the host process: the child needs a copy of guest memory,
which is host memory. To never fork with Hypervisor.framework state around, it's done with none
at all (`appbox::fork`), which `vm::no_vm` checks:
- The forking thread blocks in its syscall, and every other thread stops. In parallel, each vCPU
  stops back at EL0 (never partway through appbox's exception vectors), its thread's registers are
  saved, and its host thread exits, handing back its mailbox so syscalls still in flight can report
  to whichever host thread runs it next.
- The VM and its last vCPU are destroyed (`VmManager::suspend`), keeping guest memory: page tables
  (from the physical memory allocator) and 1:1 ranges are ordinary host memory.
- After `fork`, each side creates a new VM and maps that memory into it as it was
  (`VmManager::resume`): lazy ranges stay lazy, write-protected pages stay so. The child's memory is
  the kernel's copy-on-write copy, as for any fork.
- The parent carries on with all its threads (new host threads and vCPUs in parallel). The child
  has only the forking thread, with a new syscall proxy, and none of the parent's workqueue host
  side (kqueues aren't inherited). What the parent's host threads might have been using as it
  forked is left alone rather than dropped.
- Guest memory the child didn't inherit (the guest's own `VM_INHERIT_NONE` mappings, like its
  libtrace buffer) is dropped from the child's VM, as the kernel dropped it from the host.

The child of a process that has used Hypervisor.framework needs two more things:
- **The parent's os_log names.** libtrace caches os_log objects by subsystem and category, but
  keeps their names in the firehose buffer (its shared memory with logd), which libdispatch maps
  `VM_INHERIT_NONE`. In a fork's child the cache is still there and the buffer isn't, so the first
  `os_log_create` whose lookup passes one of the parent's objects reads from where the buffer was:
  SIGSEGV if nothing's there now, SIGBUS if something unreadable is, nothing if the child's own new
  buffer landed there first. Any program that logs, forks and creates a log in the child can hit
  this (os_log isn't async-signal-safe, so it's not meant to work), and Hypervisor.framework creates
  one for each vCPU. `fork_host` makes appbox's buffer `VM_INHERIT_COPY` for the fork, so the child
  has a copy of the names (logd never sees it: the child gets its own buffer), and puts it back in
  the parent.
- **A fresh host thread.** Rust's std parks threads with dispatch semaphores on Apple platforms. The
  forking thread's has a Mach semaphore the child doesn't have, so its next park crashes the child
  (`BUG IN CLIENT OF LIBDISPATCH: Use-after-free of dispatch_semaphore_t`). The child carries on in
  a new thread, which the forking one only joins. When a child forks again, that thread is all its
  child has, so it ends that process itself once the guest ends.
- Hooks see `syscall_done` in both, after `Hooks::fork_child` in the child, where hooks (and a
  scheduler) whose state belongs to the parent, like a recording, can drop themselves. A record/
  replay embedder replaying a fork just returns the recorded pid, so nothing forks.

This is pessimistic on purpose, and probably more than the kernel needs.

### Signals delivered to guest handlers

Forwarding `sigaction` would install guest code addresses as host signal handlers. The guest's
actions are kept in the trap handler instead, and the kernel's part is left to the kernel
(`appbox::signals`):
- **Which thread.** Each guest thread's proxy has the guest thread's signal mask (appbox emulates
  `sigprocmask`/`pthread_sigmask` to keep track of it, and sets the proxy's to match), and all of
  appbox's own host threads block every signal a guest can catch. So the kernel picks a guest
  thread's proxy, as it would the thread natively, and a syscall the proxy is in returns EINTR.
- **Catching.** For a guest handler, the host's handler is appbox's: it notes the signal (and its
  siginfo) as pending for that guest thread, and wakes a pump thread that kicks the vCPUs out of
  the guest. Faults' signals (`SIGSEGV` and so on) stay the host's default, since appbox's own
  faults must still crash it: a guest's fault is delivered to its handler by appbox instead (as
  xnu's arm sendsig fills it in: `SIGSEGV` is always `SEGV_ACCERR`), unless a hook takes it.
- **Delivering.** Before a guest thread runs on, a pending signal it doesn't block gets a frame
  like xnu's sendsig makes (siginfo, ucontext, mcontext; on the alternate stack with
  `SA_ONSTACK`), and the thread runs libsystem's trampoline from its sigaction, which calls the
  handler and then `sigreturn`, which appbox emulates. `SA_RESTART` makes an interrupted syscall
  again (for those xnu restarts).
- **Per-thread state, as xnu's uthread keeps it.** Each guest thread's mask, the mask it's in
  `sigsuspend` with (which the handler's mask builds on, the old one coming back after), its
  alternate stack (`sigaltstack` is emulated, with xnu's checks), and its sigreturn token secret.
  The token is `uctx ^ secret`, the secret drawn anew whenever no sigreturn is outstanding, and
  checked unless the process's first sigaction lacked `SA_VALIDATE_SIGRETURN_FROM_SIGTRAMP`. The
  secrets come from a seeded generator (`GuestBuilder::signal_seed`), so a replay gets the same.
  `sigaction` reports back what xnu does (not `SA_RESETHAND`), and ignoring a signal discards it
  if pending.
- **When every guest thread blocks it.** xnu then posts a process-directed signal to the task's
  first thread, appbox's main host thread, where it would stay forever. So the pump thread doesn't
  block them: it catches such signals for the process, and appbox delivers each to the first guest
  thread that unblocks it, or hands it to a thread waiting for it in `sigsuspend` (interrupting it
  with `pthread_kill`). `sigpending` is emulated to include them.

Embedders shouldn't start host threads before building the guest (or should block signals in
them), or those threads could catch the guest's signals. An embedder can turn catching off
(`GuestBuilder::catch_host_signals`) and deliver signals itself (`ThreadCx::deliver_signal`), e.g.
to replay a recording; `Hooks::signal` reports each delivery, with what it interrupted.

Guest memory is mapped RWX in the VM, and the guest's `mprotect` doesn't change that, so guests
never take permission faults: a `SIGSEGV` handler runs for unmapped memory, not guard pages.

### Guest threads time-share one vCPU

There's one vCPU, and guest pthreads take turns on it. `bsdthread_create` and friends are
emulated. A thread's EL0 state (GPRs, SIMD/FP, SP, PC/PSTATE, TPIDR/TPIDRRO) is saved and
restored when switching. Threads switch when one blocks, yields or exits, or when its time slice
ends (see below).

### Or a vCPU each, in parallel (opt-in)

`GuestBuilder::threading(ThreadingModel::Parallel)` gives each guest thread a vCPU of its own, on
a host thread of its own, so threads really run at once. The cost is determinism: no
record/replay and no checkpoints. Processes a guest spawns get the same model whatever their
embedder asks for: it's passed down in their environment (`APPBOX_THREADING`). An exec keeps the
handler, and so the model.

The two models share nearly all their code:
- The thread states and transitions in `Threads` are the same. A thread becoming runnable
  (woken, unparked, created, or its syscall done) just also nudges that thread's mailbox, where
  its host thread waits whenever it can't run. The host thread then takes the thread's registers
  and does the same switch-in work the time-shared scheduler would (delivering kevents, finishing
  a blocked syscall's bookkeeping).
- The trap handler is shared behind a mutex. `handle_syscall` releases it while a thread waits.
- Syscall proxies stay. A syscall that can block goes to the thread's proxy, which replies to the
  thread's mailbox; one that can't runs directly on the caller.
- A small pump thread handles workqueue kevents, since no scheduler polls for them.

The same loop runs each thread's vCPU, calling the embedder's hooks either way.
`SharedVm::stop` kicks all the vCPUs out when one thread ends the process.

Two things surfaced that time-sharing had hidden:
- Every vCPU needs the same system registers. `TCR_EL1.TBI0` (without which libobjc crashes) used
  to be set on the first vCPU only, by the loader.
- Stale stage-1 TLB entries need an inner-shareable invalidation after page tables change.

### Proxy threads for syscalls

Each guest thread has a host proxy thread that runs its forwarded syscalls. The kernel then
sees one thread per guest thread, with the right thread port, ulock ownership, signal mask and
QoS. A forwarded syscall that hasn't returned after 1 ms, while another guest thread could run,
blocks its guest thread instead of the vCPU. Its result is written into the thread's saved
registers when the proxy returns.

The hand-off to the proxy and back costs two thread wakeups, ~4–5 µs, several times what most
syscalls take (a VM exit and entry is ~0.7 µs). So some syscalls run on the vCPU's own host
thread instead (`threads::runs_inline`):
- Those that map or unmap memory, since the VM has to be updated right after them.
- Those that never wait on another thread or an event, and whose effects don't depend on which
  host thread makes them: task-wide state (ports, timers, identity, time) and quick metadata
  lookups. Not ulock or psynch calls, whose ownership is the calling thread's, nor anything
  about the calling thread itself.

Time-shared, a syscall that usually waits on another guest thread (locks, condition variables,
semaphores, kevents, wait4, a Mach message received without one sent first;
`threads::waits_on_others`) gives the vCPU up as soon as it's handed to its proxy, rather than
after 1 ms: what it's waiting for is probably another guest thread's doing.

### libdispatch without kernel workqueues

The kernel's workqueue would start real host threads running the host's libdispatch, so
`workq_open`/`workq_kernreturn` are refused. Workqueue threads, the workqueue kqueue and
workloops (`kevent_id`, `EVFILT_WORKLOOP`) are emulated instead:
- Ordinary events come from host kqueues, which a watcher thread monitors.
- Thread requests and `dispatch_sync` waiters are emulated entirely.
- Like the kernel, a thread dequeues its kevents onto its own stack only when it starts running.
  Dequeuing them earlier handed libdispatch stale thread requests ("Invalid wlh state").

### Preemption without a PMU

There's no guest PMU on M1. (Hypervisor.framework can emulate one with EL2, which needs M3 or
later.) Two things stand in for it:

- **Kicking the guest:** the vCPU's own virtual timer (`CNTV_CVAL`/`CTL`) interrupts the guest
  when its scheduler's slice ends (every 1 ms, with the default scheduler, when another thread
  could run). It fires on the vCPU's core, so it's far more
  punctual than `hv_vcpus_exit` from another thread, whose latency tail reached hundreds of
  microseconds. Threads are only preempted at EL0: in appbox's exception vectors, part of their
  state is in EL1 registers.
- **Counting instructions:** the host's per-thread fixed counter (`thread_selfcounts`) on the
  vCPU thread includes the guest's instructions. appbox subtracts a calibrated per-run overhead.
  The result is exact except for host interrupts, which only ever add, up to about 100k in a few
  ms.

## Debugging

### Breakpoints beyond the hardware ones

There are only a few hardware breakpoints (one of which finding exact points in a thread's
execution takes), so `ThreadCx::add_breakpoint` plants `brk #0` in guest code once they're used
up:
- Reads of guest memory see the original instruction, and writes there replace it instead.
- Single-stepping from one puts the original back for the step.
- Restoring a checkpoint can bring back a page with a breakpoint that's since been removed, or
  without one that's since been added. So every address one was ever planted at is rewritten
  afterwards, to how it should be now.
- Planting one rewrites code, so the instruction cache is invalidated before the guest runs
  again. That runs a routine at EL1, which must disarm a pending single step: debug exceptions
  are routed to EL2, so an armed step fires in the routine whatever `PSTATE.D` says.

## Record/replay (warpspeed)

### Capturing syscall side effects

Before a syscall is forwarded, the pages its arguments point to (followed two pointers deep,
`explore_pointers`) are snapshotted. Afterwards they're diffed, and the changes are recorded.
Memory appbox writes itself isn't pointed to by any argument, e.g. workqueue thread stacks and
kevents. appbox reports those writes explicitly, and replay repeats its allocations in the same
order so later mappings land in the same places.

### Replaying preemptions: coarse, then fine

A preemption is recorded as the preempted thread's registers plus the guest instructions retired
since the previous event. Replay's scheduler asks appbox to run the thread exactly there
(`Slice::At`, which reverse execution uses for other positions too), and appbox finds it in two
phases:

1. **Coarse:** run the guest in timer-bounded slices sized as if it retired 26 instructions/ns,
   faster than any Apple core can, so a slice can't overshoot. Stop 150k instructions short of
   the target.
2. **Fine:** put a hardware breakpoint on the recorded pc, and stop at the first hit whose
   registers match. If the registers don't change between iterations of a loop, the loop isn't
   changing anything, so any iteration is the same point.

Counts are only ever relative to the last event. The per-run overhead differs by exit type and
between record and replay, so sums across syscalls drift.
- **Detecting a miss:** a miss (the timer fired late) shows up as the hit-count bound being
  exceeded, or as reaching the next syscall.
- **Recovering:** replay goes back to the latest checkpoint before it and finds that preemption
  with breakpoints alone. While catching up, stdout/stderr writes aren't repeated, and debugger
  hits aren't reported.

### Copy-on-write checkpoints and reverse-continue

There's no `fork` for a process with a vCPU. Instead, a checkpoint write-protects the guest's
1:1 memory in stage 2 (`hv_vm_protect`).
- **Guest writes:** the first write to each page afterwards faults. The fault saves the 16 KiB
  host page into that interval's undo log and makes the page writable again (about 5 µs a page).
- **Host writes:** writes the host makes on the guest's behalf (forwarded syscalls, replayed side
  effects) are logged up front.
- **Handler state:** the trap handler snapshots its own state (mappings, next fixed address, fds,
  signals, TSD).
- **Journal:** the handler also journals what the guest does to host resources, so a restore can
  undo it: mappings created or removed (with the removed contents), fds opened or closed
  (closed ones are duplicated into the stash), and the malloc reservation being taken.

Restoring applies the undo logs newest first. Discarding a checkpoint merges its log into the
previous one, where older contents win. Replay keeps at most two checkpoints per power-of-two
age, so recent history is dense and old history sparse.

Reverse-continue:
1. Restore the latest checkpoint before the current position.
2. Replay forwards to the current position, noting each debugger hit. A hit is exactly "the
   nth hit of this breakpoint/watchpoint since event e".
3. Restore again and land on the last hit.
4. If there were no hits, repeat from the checkpoint before, down to the start of the
   recording.

Debugger breakpoints and watchpoints are hardware ones, so guest memory stays untouched.

Reverse-stepi finds the previous instruction by brute force, and handles jumps into the current
pc without any special cases:
1. Replay from a checkpoint to the start of the current event.
2. Run coarsely to within the position margin of the current position.
3. Single-step the rest of the way, remembering each state (under a second, at a few µs a step).
4. Replay to the state before the current position.

At the first instruction after an event, the previous instruction belongs to the event before.
For a syscall, that's the `svc`: replay runs into it and backs out of the exception by setting pc
to `ELR_EL1 - 4` and PSTATE to `SPSR_EL1`. For a preemption, it's the preempted thread's
position.

### Exclusive monitors

Any VM exit between a `ldxr` and its `stxr` clears the exclusive monitor, and the `stxr` fails.
Which exits happen (faults for lazy mapping, dirty tracking or checkpoints; timers; debugger
traps) differs between recording and replay, so an LL/SC sequence could succeed in one and fail
in the other. dyld's pid cache did exactly that.
- **The fix:** whenever the guest resumes inside a short, side-effect-free `ldxr…stxr` window,
  appbox rewinds the pc to the `ldxr`, as if the exit had come just before it.
- **Remaining gaps:** single-stepping through such a sequence can still make it fail, and so can
  host interrupts during recording (rare). Reverse-stepi's stepping stretch is exposed to this:
  a failed `stxr` there can keep it from reaching the position it steps towards, in which case
  it stays put with a warning.
