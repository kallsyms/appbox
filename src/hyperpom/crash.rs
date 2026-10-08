/// Represents the type of exit returned after executing the guest.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub enum ExitKind {
    Continue,
    Crash(String),
    Exit,
    /// In parallel (see [`crate::threading::ThreadingModel`]): the guest thread on this vCPU is gone, so its host
    /// thread is done; the process carries on.
    ThreadExit,
    /// The guest called `execve()`; see [`crate::exec`].
    Exec(crate::exec::ExecRequest),
    /// The guest called `fork()` (or `vfork()`), which is done once all its threads are off
    /// their vCPUs; see [`crate::fork`].
    Fork,
}
