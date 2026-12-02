use std::{
    io,
    ops::{Deref, DerefMut},
    process::{Child, ExitStatus},
};

#[cfg(feature = "local")]
use crate::local::ProcessHandle;

/// A newly spawned candidate is disposable until its selection commits.
/// Dropping a selected candidate only reaps it; it never terminates the daemon.
pub struct Candidate {
    process: Process,
    selected: bool,
}
enum Process {
    Child {
        child: Reaped,
        #[cfg(feature = "local")]
        exit: Option<ProcessHandle>,
    },
    #[cfg(feature = "launch")]
    Daemon(crate::launch::DaemonChild),
}
impl Candidate {
    /// Take ownership immediately after spawning a staged candidate.
    ///
    /// With `local` this also opens the candidate's exit handle, while
    /// nothing has waited for the child, so the handle follows this process
    /// even if its PID is reused after a later reap.
    pub fn new(process: Child) -> Self {
        Self {
            process: Process::Child {
                #[cfg(feature = "local")]
                exit: ProcessHandle::for_child(&process).ok(),
                child: Reaped::new(process),
            },
            selected: false,
        }
    }
    /// OS process identity used by the live verifier.
    pub fn id(&self) -> crate::ProcessId {
        match &self.process {
            Process::Child { child, .. } => crate::ProcessId::of(child),
            #[cfg(feature = "launch")]
            Process::Daemon(daemon) => daemon.id(),
        }
    }
    /// Observe whether the candidate exited before readiness.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match &mut self.process {
            Process::Child { child, .. } => child.try_wait(),
            #[cfg(feature = "launch")]
            Process::Daemon(daemon) => daemon.try_wait(),
        }
    }
    /// The handle that follows the candidate's exit: its PID, and whether it
    /// has an exit event. The handle is opened by [`Self::new`]; this fails
    /// if that could not be done, and the waits then ask the child directly.
    ///
    /// The handle is only lent out shared, so it cannot be replaced by one
    /// for another process: stopping an unselected candidate and the waits
    /// rely on it. A verifier that waits on the exit between probes uses
    /// [`Self::exits_by`], or `exited` under the `async` feature.
    #[cfg(feature = "local")]
    pub fn exit_handle(&self) -> io::Result<&ProcessHandle> {
        match &self.process {
            Process::Child { exit, .. } => exit
                .as_ref()
                .ok_or_else(|| io::Error::other("the candidate's exit handle could not be opened")),
            #[cfg(feature = "launch")]
            Process::Daemon(daemon) => Ok(daemon.exit_handle()),
        }
    }
    /// Block until the candidate exits or `deadline` passes, without
    /// collecting its status. True if it exited.
    ///
    /// On the exit handle's event the candidate is left unreaped. Without
    /// an event this asks the child through [`Self::try_wait`], which reaps
    /// it and keeps its status.
    #[cfg(feature = "local")]
    pub fn exits_by(&mut self, deadline: std::time::Instant) -> io::Result<bool> {
        match &mut self.process {
            Process::Child { child, exit } => {
                crate::local::wait_child(|| child.try_wait(), exit.as_mut(), deadline)
            }
            #[cfg(feature = "launch")]
            Process::Daemon(daemon) => daemon.exits_by(deadline),
        }
    }
    /// Complete when the candidate exits, for a verifier that awaits it
    /// together with a probe. As [`Self::exits_by`] without a deadline;
    /// bound it with `tokio::time::timeout_at`. Cancelling the future stops
    /// only this wait. On Unix it needs a runtime with I/O enabled.
    #[cfg(all(feature = "local", feature = "async"))]
    pub async fn exited(&mut self) -> io::Result<()> {
        match &mut self.process {
            Process::Child { child, exit } => {
                crate::local::child_exited(|| child.try_wait(), exit.as_mut()).await
            }
            #[cfg(feature = "launch")]
            Process::Daemon(daemon) => daemon.exited().await,
        }
    }
    /// Block until the candidate exits or `deadline` passes: its exit status,
    /// or `None` while it still runs.
    #[cfg(feature = "local")]
    pub fn wait_until(&mut self, deadline: std::time::Instant) -> io::Result<Option<ExitStatus>> {
        match &mut self.process {
            Process::Child { child, exit } => {
                if !crate::local::wait_child(|| child.try_wait(), exit.as_mut(), deadline)? {
                    return Ok(None);
                }
                child.wait().map(Some)
            }
            #[cfg(feature = "launch")]
            Process::Daemon(daemon) => daemon.wait_until(deadline),
        }
    }
    /// Mark the selection boundary before doing repairable follow-up work.
    pub fn selected(&mut self) {
        self.selected = true;
    }
    /// Kill the candidate and wait for it to exit.
    ///
    /// With `local`, a candidate its exit handle saw exit is not signalled:
    /// in a process that ignores SIGCHLD its PID may name another process by
    /// now (see `local::kill_child`). There the wait then fails at once,
    /// because the kernel discarded the status.
    fn stop(&mut self) -> io::Result<ExitStatus> {
        match &mut self.process {
            #[cfg(feature = "local")]
            Process::Child { child, exit } => {
                crate::local::kill_child(|| child.kill(), exit.as_mut())?;
                child.wait()
            }
            #[cfg(not(feature = "local"))]
            Process::Child { child } => {
                child.kill()?;
                child.wait()
            }
            #[cfg(feature = "launch")]
            Process::Daemon(daemon) => {
                daemon.kill()?;
                daemon.wait()
            }
        }
    }
}
/// A daemon started by [`DaemonCommand`](crate::launch::DaemonCommand) as a
/// candidate: dropped before [`Candidate::selected`], it is stopped. Take its
/// readiness channel first; the candidate keeps it but does not give it out.
#[cfg(feature = "launch")]
impl From<crate::launch::DaemonChild> for Candidate {
    fn from(daemon: crate::launch::DaemonChild) -> Self {
        Self {
            process: Process::Daemon(daemon),
            selected: false,
        }
    }
}
impl Drop for Candidate {
    /// Stop an unselected candidate. Dropping its process then reaps it.
    fn drop(&mut self) {
        if !self.selected {
            let _ = self.stop();
        }
    }
}

/// A child that is reaped, never stopped, when dropped: at once if it has
/// exited, otherwise by a thread that waits for it. On Unix a child nothing
/// waits for stays a zombie after it exits. Reaping a running child is best
/// effort: if no thread can be created, nothing waits for it.
#[derive(Debug)]
pub(crate) struct Reaped(Option<Child>);
impl Reaped {
    pub(crate) fn new(child: Child) -> Self {
        Self(Some(child))
    }
}
impl Deref for Reaped {
    type Target = Child;
    fn deref(&self) -> &Child {
        self.0
            .as_ref()
            .expect("the child is taken only when dropped")
    }
}
impl DerefMut for Reaped {
    fn deref_mut(&mut self) -> &mut Child {
        self.0
            .as_mut()
            .expect("the child is taken only when dropped")
    }
}
impl Drop for Reaped {
    fn drop(&mut self) {
        let Some(mut child) = self.0.take() else {
            return;
        };
        if child.try_wait().is_ok_and(|status| status.is_some()) {
            return;
        }
        // A failed spawn drops the closure and the child with it; the
        // `try_wait` above was the last chance to reap it.
        let _ = std::thread::Builder::new()
            .name("daemon-reaper".into())
            .spawn(move || {
                let _ = child.wait();
            });
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "local")]
    #[test]
    fn a_candidate_watches_its_process_from_the_moment_it_is_taken() {
        // Opened later, after a `try_wait` had reaped the child, the handle
        // could follow whatever process reused the PID.
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = crate::ProcessId::of(&child);
        let mut candidate = super::Candidate::new(child);
        assert_eq!(candidate.exit_handle().unwrap().pid(), pid);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        assert!(candidate.wait_until(deadline).unwrap().unwrap().success());
    }
}
