//! Client-side start of a local daemon from a stdio shim.
//!
//! Enable the `launch` feature. A process that only binds and serves keeps
//! `local` and does not compile this module.
//!
//! These are primitives, not a full replacement coordinator. A cache daemon
//! keeps [`crate::replacement`] and an application health probe; a byte-pump
//! shim can use [`spawn_and_wait`] with a connect probe.
//!
//! # Roles
//!
//! The kernel bind is the election: `local::unix_socket::acquire` on Unix or
//! `local::windows_socket::acquire` on Windows returns `Won` or
//! `AlreadyRunning`. Each module exists only on its own platform, so these are
//! not links. Clients never unlink the endpoint.
//!
//! An advisory [`crate::ProcessLock`] on a sibling path is layer two. It
//! reduces a thundering herd of client forks. If the lock and the kernel
//! disagree, the kernel is right. Continue to bind or connect.
//!
//! Liveness is the caller's probe (connect or a protocol handshake), never the
//! existence of a discovery file. [`wait_until_live`] is a bool wrapper over
//! [`crate::readiness::wait_until`].
//!
//! [`spawn`] does not change stdio: the caller sets it. [`spawn_detached`]
//! nulls stdin, stdout and stderr for shims whose protocol owns those streams.
//! Both leave the child in the caller's session and, on Windows, let it
//! inherit every inheritable handle other than the caller's standard ones.
//!
//! # Starting a daemon
//!
//! A process meant to outlive its caller needs more: Ctrl-C in the caller's
//! terminal must not stop it, and it must not hold the caller's pipes open.
//! [`DaemonCommand`] starts it in a new session on Unix, and on Windows with a
//! hidden console of its own and an explicit list of the only handles it may
//! inherit. Use it for a long-lived peer; keep [`spawn`] for short-lived
//! children whose lifetime the caller controls.
//!
//! [`DaemonChild::wait_until_live`] probes it until it serves, and stops early
//! when it fails first: the OS reports the exit as an event, so a daemon that
//! exits with an error at startup does not cost the caller its whole budget.
//! An exit with code zero keeps the probes going, because a daemon that lost
//! the bind election exits that way, possibly before the winner serves.
//!
//! # Knowing when it is ready
//!
//! [`DaemonCommand::readiness_channel`] gives the daemon a channel to say when
//! it is ready and to report progress on the way (see
//! [`crate::readiness::channel`]). A daemon that dies during startup is then
//! noticed at once, and the launcher's deadline becomes the longest silence it
//! accepts instead of a total. The daemon's word is not a proof: probe it
//! before using it.

use std::convert::Infallible;
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use crate::local::ProcessHandle;
use crate::readiness;
use crate::readiness::channel::{Channel, ENV};

/// Gap between unsuccessful liveness probes. Same cadence as [`readiness`].
pub const POLL: Duration = readiness::POLL_INTERVAL;

/// Outcome of [`spawn_and_wait`].
///
/// `live` is independent of `spawn_error`: another client may have won the
/// bind after this spawn failed.
#[derive(Debug)]
#[non_exhaustive]
pub struct SpawnWait {
    /// The caller's probe succeeded before the budget elapsed.
    pub live: bool,
    /// Why this process could not exec the peer. `None` if exec started.
    pub spawn_error: Option<io::Error>,
}

/// Spawn `command` with OS spawn hygiene. Stdio, argv and env stay as set.
///
/// On Unix, in a process that ignores SIGCHLD or set `SA_NOCLDWAIT`, this
/// sets SIGCHLD's default action around `Command::spawn` so a failed exec
/// still returns an error instead of panicking, then reinstalls the exact
/// previous action. Any other SIGCHLD action is left alone.
/// On Windows this suppresses inherit on the caller's standard handles for
/// the spawn, then restores them.
pub fn spawn(command: &mut Command) -> io::Result<Child> {
    #[cfg(unix)]
    {
        crate::local::unix::spawn_with_child_waiting(command)
    }
    #[cfg(windows)]
    {
        let _spawn = crate::spawn_lock::spawning();
        let _guard = crate::local::windows::StdioInheritGuard::suppress()?;
        command.spawn()
    }
}

/// Spawn a peer with stdin, stdout and stderr detached.
///
/// Use this when the caller's stdio is a client protocol. Callers that need a
/// daemon log on stderr set that stream themselves and call [`spawn`].
pub fn spawn_detached(command: &mut Command) -> io::Result<Child> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    spawn(command)
}

/// Where a daemon's stdout or stderr goes. Its stdin is always the null device.
#[derive(Debug, Default)]
#[non_exhaustive]
pub enum DaemonOutput {
    /// Discard the stream.
    #[default]
    Null,
    /// Write the stream to this file, typically a daemon log opened for append.
    File(File),
}

#[derive(Clone, Debug, PartialEq)]
enum EnvChange {
    Set(OsString, OsString),
    Remove(OsString),
}

/// A daemon to start detached from the calling process.
///
/// The child inherits the caller's environment with the changes made here, in
/// order. Pass an absolute program path: on Windows the search for a bare name
/// differs from `Command`'s, and batch files are refused.
///
/// On Unix the child is a new session leader (`setsid`): Ctrl-C and the hangup
/// of the caller's terminal do not reach it. Every descriptor above stderr is
/// closed across the exec, so it starts with only its standard streams.
///
/// On Windows it gets its own hidden console and a new process group, and
/// inherits only its three standard handles, so no pipe the caller holds stays
/// open because of it. It is also taken out of the caller's job object when
/// that job allows it.
///
/// A [readiness channel](DaemonCommand::readiness_channel) is the one
/// exception on Unix: its descriptor also survives the exec. On Windows the
/// daemon opens that channel by name and inherits nothing for it.
///
/// # Job objects on Windows
///
/// A job can forbid its processes' children from leaving it, and cargo's does:
/// cargo puts itself and every child in a job that kills them all when cargo
/// is interrupted, without allowing breakaway. A daemon started under such a
/// job stays in it and dies with the caller on Ctrl-C, whatever this builder
/// does. [`DaemonChild::in_callers_job`] reports that case so the caller can
/// say so. The only way out is to start the daemon from outside the job, for
/// example through a scheduled task or a service.
#[derive(Debug)]
pub struct DaemonCommand {
    program: PathBuf,
    args: Vec<OsString>,
    env: Vec<EnvChange>,
    current_dir: Option<PathBuf>,
    stdout: DaemonOutput,
    stderr: DaemonOutput,
    readiness: bool,
}

impl DaemonCommand {
    /// A daemon running `program`, with no arguments and both outputs discarded.
    pub fn new(program: impl AsRef<Path>) -> Self {
        Self {
            program: program.as_ref().to_path_buf(),
            args: Vec::new(),
            env: Vec::new(),
            current_dir: None,
            stdout: DaemonOutput::Null,
            stderr: DaemonOutput::Null,
            readiness: false,
        }
    }

    /// Append one argument.
    pub fn arg(&mut self, arg: impl Into<OsString>) -> &mut Self {
        self.args.push(arg.into());
        self
    }

    /// Append several arguments.
    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Set a variable in the child's environment.
    ///
    /// On Windows, where names are case-insensitive, a later change to `path`
    /// replaces `Path`. That match folds ASCII letters only.
    pub fn env(&mut self, name: impl Into<OsString>, value: impl Into<OsString>) -> &mut Self {
        self.env.push(EnvChange::Set(name.into(), value.into()));
        self
    }

    /// Remove a variable the child would otherwise inherit.
    pub fn env_remove(&mut self, name: impl Into<OsString>) -> &mut Self {
        self.env.push(EnvChange::Remove(name.into()));
        self
    }

    /// Run the child in `dir` instead of the caller's working directory.
    pub fn current_dir(&mut self, dir: impl AsRef<Path>) -> &mut Self {
        self.current_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    /// Where stdout goes. Discarded by default.
    pub fn stdout(&mut self, target: DaemonOutput) -> &mut Self {
        self.stdout = target;
        self
    }

    /// Where stderr goes. Discarded by default.
    pub fn stderr(&mut self, target: DaemonOutput) -> &mut Self {
        self.stderr = target;
        self
    }

    /// Give the daemon a readiness channel; [`DaemonChild::take_readiness`]
    /// returns the launcher's end.
    ///
    /// The daemon takes its end with
    /// [`Notifier::from_env`](crate::readiness::channel::Notifier::from_env),
    /// which finds it through the [`ENV`] variable. Without this call the
    /// daemon gets no channel, and [`ENV`] is removed from its environment in
    /// case the caller's own has it.
    ///
    /// On Unix the channel is a pipe. On macOS the standard library creates a
    /// pipe and then marks it close-on-exec, so a child that another thread
    /// spawns in between, other than through this crate, can inherit it and
    /// hide the daemon's exit. The crate's own spawns wait while the pipe is
    /// created, as they do for a listener; see `local::unix_socket::acquire`
    /// for what other spawns need. On Windows it is a named pipe the
    /// daemon opens by name, and the launcher also watches the daemon's
    /// process, so a daemon that exits before it connects is reported at once.
    ///
    /// ```no_run
    /// use kunobi_daemon::launch::DaemonCommand;
    /// use std::time::Duration;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut daemon = DaemonCommand::new("/usr/local/bin/exampled")
    ///     .readiness_channel()
    ///     .spawn()?;
    /// let mut channel = daemon.take_readiness().expect("asked for above");
    /// // Up to ten seconds between messages, however long the start takes.
    /// if let Err(reason) = channel.wait(Duration::from_secs(10)) {
    ///     let doing = channel.last_progress().unwrap_or_default();
    ///     return Err(format!("{reason} (last progress: {doing:?})").into());
    /// }
    /// // Ready is the daemon's word: probe its endpoint before relying on it.
    /// # Ok(())
    /// # }
    /// ```
    pub fn readiness_channel(&mut self) -> &mut Self {
        self.readiness = true;
        self
    }

    /// Start the daemon.
    ///
    /// Returns once the OS has created the process. Whether it goes on to
    /// serve is the caller's liveness probe, as with [`spawn_and_wait`].
    pub fn spawn(&self) -> io::Result<DaemonChild> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let mut command = Command::new(&self.program);
            command.args(&self.args).stdin(Stdio::null());
            for change in &self.env {
                match change {
                    EnvChange::Set(name, value) => command.env(name, value),
                    EnvChange::Remove(name) => command.env_remove(name),
                };
            }
            if let Some(dir) = &self.current_dir {
                command.current_dir(dir);
            }
            command.stdout(unix_stdio(&self.stdout)?);
            command.stderr(unix_stdio(&self.stderr)?);
            let readiness = if self.readiness {
                let (reader, stop, child_end) = crate::local::unix::ready_pipe()?;
                command.env(ENV, child_end.as_raw_fd().to_string());
                Some((Channel::start(reader, move || drop(stop))?, child_end))
            } else {
                command.env_remove(ENV);
                None
            };
            let keep = readiness
                .as_ref()
                .map(|(_, child_end)| child_end.as_raw_fd());
            let (inner, exit) =
                crate::local::unix::spawn_in_new_session_watched(&mut command, keep)?;
            let inner = Arc::new(Mutex::new(crate::candidate::Reaped::new(inner)));
            // Dropping this copy of the daemon's end leaves the daemon the
            // only writer, so its exit ends the channel.
            let readiness = readiness.map(|(channel, _child_end)| watching(channel, &inner));
            Ok(DaemonChild {
                inner,
                exit,
                readiness,
            })
        }
        #[cfg(windows)]
        {
            use crate::local::command_line::EnvChange as WideChange;
            use crate::local::windows::ready;
            use crate::local::windows_spawn::{Spawn, Target, spawn};
            use std::os::windows::ffi::OsStrExt;
            let wide = |text: &OsString| text.encode_wide().collect::<Vec<u16>>();
            let mut env: Vec<WideChange> = self
                .env
                .iter()
                .map(|change| match change {
                    EnvChange::Set(name, value) => WideChange::Set(wide(name), wide(value)),
                    EnvChange::Remove(name) => WideChange::Remove(wide(name)),
                })
                .collect();
            let name: Vec<u16> = ENV.encode_utf16().collect();
            // The daemon opens the channel by name, so it inherits no handle
            // for it and neither can any other child of this process.
            let readiness = if self.readiness {
                let (pipe_name, pipe) = ready::create()?;
                env.push(WideChange::Set(name, pipe_name.encode_utf16().collect()));
                let (started, process) = std::sync::mpsc::channel();
                let reader = ready::Reader::new(pipe, process)?;
                let stop = reader.stop()?;
                let channel = Channel::start(reader, move || drop(stop))?;
                Some((channel, started))
            } else {
                env.push(WideChange::Remove(name));
                None
            };
            fn target(output: &DaemonOutput) -> Target<'_> {
                match output {
                    DaemonOutput::Null => Target::Null,
                    DaemonOutput::File(file) => Target::File(file),
                }
            }
            let mut inner = spawn(&Spawn {
                program: &self.program,
                args: &self.args,
                env: &env,
                current_dir: self.current_dir.as_deref(),
                stdout: target(&self.stdout),
                stderr: target(&self.stderr),
            })?;
            let handles = (|| {
                let exit = ProcessHandle::open(
                    crate::ProcessId::new(inner.id()).expect("spawned daemon has a nonzero PID"),
                )?;
                // Before the daemon connects, its exit is the only event
                // that can end the channel. Clone its owned process handle.
                let readiness = match readiness {
                    Some((channel, started)) => {
                        let _ = started.send(inner.watch()?);
                        Some(channel)
                    }
                    None => None,
                };
                Ok((exit, readiness))
            })();
            match handles {
                Ok((exit, readiness)) => {
                    let inner = Arc::new(Mutex::new(inner));
                    Ok(DaemonChild {
                        readiness: readiness.map(|channel| watching(channel, &inner)),
                        inner,
                        exit,
                    })
                }
                Err(error) => {
                    let _ = inner.kill();
                    Err(error)
                }
            }
        }
    }
}

/// The program, arguments, environment changes and working directory of
/// `command`, as a daemon to start detached.
///
/// Nothing else carries over: not its stdio, which [`DaemonOutput`] sets,
/// nor `env_clear`, which `Command` does not report, nor platform settings
/// such as `arg0`, `pre_exec` or creation flags.
impl From<&Command> for DaemonCommand {
    fn from(command: &Command) -> Self {
        let mut daemon = Self::new(command.get_program());
        daemon.args(command.get_args());
        for (name, value) in command.get_envs() {
            match value {
                Some(value) => daemon.env(name, value),
                None => daemon.env_remove(name),
            };
        }
        if let Some(dir) = command.get_current_dir() {
            daemon.current_dir(dir);
        }
        daemon
    }
}

/// `channel`, asking `child` whether it failed once the channel ends.
fn watching(mut channel: Channel, child: &Arc<Mutex<ChildProcess>>) -> Channel {
    let child = Arc::clone(child);
    channel.watch_exit(move || exited_with_failure(&child));
    channel
}

/// Whether `child` exited with a nonzero code or of a signal. False while it
/// runs, while another thread waits for it, and once the kernel has
/// discarded its status in a process that ignores SIGCHLD.
fn exited_with_failure(child: &Mutex<ChildProcess>) -> bool {
    let mut child = match child.try_lock() {
        Ok(child) => child,
        Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(TryLockError::WouldBlock) => return false,
    };
    child
        .try_wait()
        .ok()
        .flatten()
        .is_some_and(|status| !status.success())
}

#[cfg(unix)]
fn unix_stdio(target: &DaemonOutput) -> io::Result<Stdio> {
    Ok(match target {
        DaemonOutput::Null => Stdio::null(),
        DaemonOutput::File(file) => Stdio::from(file.try_clone()?),
    })
}

/// A daemon started by [`DaemonCommand::spawn`].
///
/// Dropping it leaves the daemon running, as dropping a `std::process::Child`
/// does. On Unix the daemon is also reaped once it exits, so a launcher that
/// gives up on it leaves no zombie: at once if it has exited, otherwise by a
/// thread that waits for it while it runs. That thread is best effort: if it
/// cannot be created, a running daemon becomes a zombie when it exits, as
/// before. Its readiness channel asks the daemon for its exit status, so
/// while the channel is kept the reap waits for the channel to be dropped
/// too. [`Candidate::from`](crate::Candidate)
/// takes it as a candidate that is stopped unless selected.
///
/// Its [`ProcessHandle`] is opened at spawn, before anything can reap the
/// daemon, so it follows the daemon even in a process that ignores SIGCHLD.
#[derive(Debug)]
pub struct DaemonChild {
    /// Shared with the readiness channel, which asks it for the exit status.
    inner: Arc<Mutex<ChildProcess>>,
    exit: ProcessHandle,
    readiness: Option<Channel>,
}

#[cfg(unix)]
type ChildProcess = crate::candidate::Reaped;
#[cfg(windows)]
type ChildProcess = crate::local::windows_spawn::WindowsChild;

/// The daemon's process. A thread that panicked holding it left nothing half
/// done: every use is a single call.
fn lock(child: &Mutex<ChildProcess>) -> MutexGuard<'_, ChildProcess> {
    child.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How [`DaemonChild::wait_until_live`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Startup {
    /// A probe succeeded.
    Live,
    /// The daemon exited and no daemon answered: after a failed exit, the
    /// one probe made after it failed; after exit code zero, which is how a
    /// daemon that lost the bind election exits, no probe succeeded before
    /// the deadline. See [`DaemonChild::wait_until_live`].
    Exited,
    /// The deadline passed with the daemon still running and no probe
    /// successful.
    TimedOut,
}

impl DaemonChild {
    /// The daemon's process ID.
    pub fn id(&self) -> crate::ProcessId {
        self.exit.pid()
    }

    /// The launcher's end of the readiness channel, the first time it is
    /// asked for. `None` without [`DaemonCommand::readiness_channel`].
    pub fn take_readiness(&mut self) -> Option<Channel> {
        self.readiness.take()
    }

    /// True when the daemon was left in the caller's job object because that
    /// job forbids breakaway, so it will die with the caller's job (see the
    /// job objects section of [`DaemonCommand`]). Always false on Unix, which
    /// has no job objects.
    ///
    /// False does not prove the daemon is in no job. With nested jobs, a job
    /// that allows breakaway lets the daemon leave it even when an enclosing
    /// job does not; the daemon then stays in that outer job without the
    /// breakaway being refused.
    pub fn in_callers_job(&self) -> bool {
        #[cfg(unix)]
        {
            false
        }
        #[cfg(windows)]
        {
            lock(&self.inner).in_callers_job()
        }
    }

    /// The exit status if the daemon has exited, without blocking.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        lock(&self.inner).try_wait()
    }

    /// Block until the daemon exits.
    ///
    /// In a process that ignores SIGCHLD this fails once the daemon has
    /// exited, because the kernel discards the status.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        lock(&self.inner).wait()
    }

    /// Block until the daemon exits or `deadline` passes: its exit status,
    /// or `None` while it still runs.
    ///
    /// The status comes from waiting for the child, so in a process that
    /// ignores SIGCHLD, where the kernel discards it, this fails after the
    /// exit. [`Self::exits_by`] still reports the exit there.
    pub fn wait_until(&mut self, deadline: Instant) -> io::Result<Option<ExitStatus>> {
        if self.exits_by(deadline)? {
            self.wait().map(Some)
        } else {
            Ok(None)
        }
    }

    /// Block until the daemon exits or `deadline` passes, without collecting
    /// its status. True if it exited; `Instant::now()` checks without
    /// blocking.
    ///
    /// This waits on the exit handle, which leaves the daemon unreaped, so
    /// it also works in a process that ignores SIGCHLD. Where the handle
    /// follows only the PID, this asks the child through [`Self::try_wait`]
    /// instead, which reaps it and keeps its status: see
    /// [`crate::local::ProcessHandle`]'s fallback.
    pub fn exits_by(&mut self, deadline: Instant) -> io::Result<bool> {
        crate::local::wait_child(
            || lock(&self.inner).try_wait(),
            Some(&mut self.exit),
            deadline,
        )
    }

    /// The handle that follows the daemon's exit, opened at spawn: its PID,
    /// and whether it has an exit event.
    ///
    /// The handle is only lent out shared, so it cannot be replaced by one
    /// for another process: [`Self::kill`] and the waits rely on it. Wait
    /// with [`Self::exits_by`], or `exited` under the `async` feature.
    /// Replacing it does not compile:
    ///
    /// ```compile_fail
    /// # fn swap(daemon: &mut kunobi_daemon::launch::DaemonChild, other: kunobi_daemon::local::ProcessHandle) {
    /// *daemon.exit_handle() = other;
    /// # }
    /// ```
    pub fn exit_handle(&self) -> &ProcessHandle {
        &self.exit
    }

    /// Complete when the daemon exits, for a caller that waits on it together
    /// with other work. Bound it with `tokio::time::timeout_at`.
    ///
    /// The exit handle's event leaves the daemon unreaped. Where the handle
    /// follows only the PID, this asks the child through [`Self::try_wait`]
    /// instead, which reaps it; its status stays available to
    /// [`Self::try_wait`] and [`Self::wait`]. Cancelling the future stops
    /// only this wait. On Unix it needs a runtime with I/O enabled.
    #[cfg(feature = "async")]
    pub async fn exited(&mut self) -> io::Result<()> {
        crate::local::child_exited(|| lock(&self.inner).try_wait(), Some(&mut self.exit)).await
    }

    /// Probe with `is_live` until it succeeds, the daemon fails, or
    /// `deadline` passes.
    ///
    /// Between probes this waits on the daemon's exit rather than sleeping,
    /// for [`POLL`] at most. What its exit means depends on its status:
    ///
    /// - A nonzero exit code or a signal is a failed start. One more probe
    ///   is made, and the wait ends at once.
    /// - Exit code zero is how a daemon that lost the bind election to
    ///   another one normally exits, and it can exit before the winner
    ///   serves: the election is decided when the winner takes the bind lock,
    ///   before it binds. So probing goes on, at a growing pause up to 50 ms,
    ///   until it succeeds or the deadline passes.
    /// - In a process that ignores SIGCHLD the kernel discards the status, so
    ///   the exit is treated as code zero. A daemon that fails to start there
    ///   costs the whole budget, as with [`spawn_and_wait`].
    ///
    /// No probe starts once `deadline` has passed, and a success from a
    /// probe that ends after it does not count, as in
    /// [`readiness::wait_until`].
    ///
    /// `is_live` must attempt a connect or a protocol probe and bound its own
    /// blocking. An error means the exit could not be observed; the daemon
    /// may still be running.
    pub fn wait_until_live(
        &mut self,
        deadline: Instant,
        mut is_live: impl FnMut() -> bool,
    ) -> io::Result<Startup> {
        loop {
            match probe_by(deadline, &mut is_live) {
                Some(true) => return Ok(Startup::Live),
                Some(false) => {}
                None => return Ok(Startup::TimedOut),
            }
            let now = Instant::now();
            if self.exits_by(deadline.min(now + POLL))? {
                break;
            }
        }
        let live = if self.exit_failed(deadline) {
            probe_by(deadline, &mut is_live) == Some(true)
        } else {
            crate::backoff::poll(
                || Ok(probe_by(deadline, &mut is_live) == Some(true)),
                Some(deadline),
            )?
        };
        Ok(if live { Startup::Live } else { Startup::Exited })
    }

    /// Whether the daemon, whose exit was seen, exited with a nonzero code or
    /// of a signal. False when its status was discarded.
    fn exit_failed(&mut self, deadline: Instant) -> bool {
        let mut status = None;
        // On macOS the exit event can arrive just before the status can be
        // collected. An error (ECHILD) means the kernel reaped the daemon.
        let _ = crate::backoff::poll(
            || {
                status = self.try_wait()?;
                Ok(status.is_some())
            },
            Some(deadline),
        );
        status.is_some_and(|status| !status.success())
    }

    /// Stop the daemon forcibly: SIGKILL on Unix, `TerminateProcess` on
    /// Windows. A daemon that already exited is not an error.
    ///
    /// On Unix a daemon whose exit the handle has seen is not signalled, and
    /// on Linux a running one is killed through its pidfd. A process that
    /// ignores SIGCHLD has an exited daemon reaped by the kernel, and its PID
    /// may then name another process; a kill by PID would reach that one.
    /// macOS and the BSDs still kill by PID once the handle says the daemon
    /// runs, so the daemon exiting, being reaped and its PID being reused
    /// between that check and the signal would still misdirect it.
    pub fn kill(&mut self) -> io::Result<()> {
        #[cfg(unix)]
        {
            crate::local::kill_child(|| lock(&self.inner).kill(), Some(&mut self.exit))
        }
        #[cfg(windows)]
        {
            lock(&self.inner).kill()
        }
    }
}

/// One probe made before `deadline`: `None` once it has passed, also when
/// the probe itself ran past it.
fn probe_by(deadline: Instant, is_live: &mut impl FnMut() -> bool) -> Option<bool> {
    let passed = || deadline.saturating_duration_since(Instant::now()).is_zero();
    if passed() {
        return None;
    }
    let live = is_live();
    (!passed()).then_some(live)
}

/// Poll `is_live` until it succeeds or `deadline` is reached.
///
/// `is_live` must attempt a connect or a protocol probe. Do not use
/// `path.exists()`. Application proofs with errors use
/// [`readiness::wait_until`] directly.
pub fn wait_until_live(deadline: Instant, mut is_live: impl FnMut() -> bool) -> bool {
    readiness::wait_until(deadline, |_| Ok::<_, Infallible>(is_live().then_some(())))
        .ok()
        .flatten()
        .is_some()
}

/// Detach-spawn `command`, then wait on `is_live` for `budget`.
///
/// Exec failure is not fatal: another shim may already have started the peer.
/// The caller logs `spawn_error` if it wants a diagnostic. For the same
/// reason the wait does not end when the spawned child exits: the peer
/// another shim started may still be coming up. A caller that owns the only
/// start uses [`DaemonCommand`] and [`DaemonChild::wait_until_live`].
///
/// On Unix the child is reaped once it exits, as a dropped [`DaemonChild`]
/// is, so a long-lived caller is not left with zombies. A budget longer than
/// 30 years, such as [`Duration::MAX`], waits 30 years.
pub fn spawn_and_wait(
    command: &mut Command,
    budget: Duration,
    is_live: impl FnMut() -> bool,
) -> SpawnWait {
    let (child, spawn_error) = match spawn_detached(command) {
        Ok(child) => (Some(child), None),
        Err(error) => (None, Some(error)),
    };
    let live = wait_until_live(crate::backoff::deadline(Instant::now(), budget), is_live);
    // Reaped after the wait, so a child that has exited by then, such as one
    // that lost the bind election, needs no thread. Windows has no zombies.
    #[cfg(unix)]
    let child = child.map(crate::candidate::Reaped::new);
    drop(child);
    SpawnWait { live, spawn_error }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_until_live_fails_when_the_probe_never_succeeds() {
        let started = Instant::now();
        assert!(!wait_until_live(
            Instant::now() + Duration::from_millis(300),
            || false,
        ));
        assert!(started.elapsed() >= Duration::from_millis(250));
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn wait_until_live_returns_as_soon_as_the_probe_succeeds() {
        let mut n = 0;
        assert!(wait_until_live(
            Instant::now() + Duration::from_secs(2),
            || {
                n += 1;
                n >= 2
            }
        ));
        assert!(n >= 2);
    }

    #[test]
    fn a_missing_binary_is_reported_on_spawn_error() {
        let mut command = Command::new("/this/does/not/exist-kunobi-daemon-launch");
        let outcome = spawn_and_wait(&mut command, Duration::from_millis(80), || false);
        assert!(!outcome.live);
        assert!(outcome.spawn_error.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn a_stale_socket_file_is_not_live() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("b.sock");
        {
            let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
            drop(listener);
        }
        assert!(sock.exists());
        let stale_deadline = Instant::now() + Duration::from_secs(1);
        while std::os::unix::net::UnixStream::connect(&sock).is_ok() {
            assert!(
                Instant::now() < stale_deadline,
                "closed listener stayed live"
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "Bounded test probe waits for the closed Unix listener to stop accepting."
            )]
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!wait_until_live(
            Instant::now() + Duration::from_millis(300),
            || std::os::unix::net::UnixStream::connect(&sock).is_ok(),
        ));
    }

    #[cfg(unix)]
    #[test]
    fn spawn_and_wait_still_sees_a_peer_another_client_started() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("b.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let mut command = Command::new("/this/does/not/exist-kunobi-daemon-launch");
        let outcome = spawn_and_wait(&mut command, Duration::from_secs(2), || {
            std::os::unix::net::UnixStream::connect(&sock).is_ok()
        });
        assert!(outcome.live);
        assert!(outcome.spawn_error.is_some());
        drop(listener);
    }

    #[cfg(unix)]
    #[test]
    fn spawn_and_wait_waits_for_a_peer_that_binds_later() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("b.sock");
        let delayed_socket = sock.clone();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel();
        let delayed = std::thread::spawn(move || {
            #[expect(
                clippy::disallowed_methods,
                reason = "The fixture binds after startup to exercise retrying a failed liveness probe."
            )]
            std::thread::sleep(Duration::from_millis(250));
            let listener = std::os::unix::net::UnixListener::bind(delayed_socket).unwrap();
            let _ = stop_rx.recv_timeout(Duration::from_secs(2));
            listener
        });
        let mut command = Command::new("/this/does/not/exist-kunobi-daemon-launch");
        let outcome = spawn_and_wait(&mut command, Duration::from_secs(2), || {
            std::os::unix::net::UnixStream::connect(&sock).is_ok()
        });
        stop_tx.send(()).unwrap();
        drop(delayed.join().unwrap());
        assert!(outcome.live);
    }

    #[cfg(unix)]
    fn sleeper() -> DaemonChild {
        let mut command = DaemonCommand::new("/bin/sleep");
        command.arg("30");
        command.spawn().unwrap()
    }

    /// Run by [`a_daemon_survives_sigint_to_its_callers_process_group`] as the
    /// caller whose group receives SIGINT. Does nothing in a normal test run.
    #[cfg(unix)]
    #[test]
    #[ignore = "helper process for the SIGINT test"]
    fn detach_sigint_helper() {
        let Some(out) = std::env::var_os("KDAEMON_DETACH_HELPER_OUT") else {
            return;
        };
        let child = sleeper();
        std::fs::write(&out, child.id().to_string()).unwrap();
        // Stay alive until the signal ends this process.
        #[expect(
            clippy::disallowed_methods,
            reason = "The signal-test helper must stay alive until the parent sends SIGINT."
        )]
        std::thread::sleep(Duration::from_secs(30));
    }

    #[cfg(unix)]
    #[test]
    fn a_daemon_survives_sigint_to_its_callers_process_group() {
        use std::os::unix::process::CommandExt;
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("pid");
        // The helper leads a process group of its own, standing in for the
        // terminal's foreground group that Ctrl-C signals.
        let mut helper = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "launch::tests::detach_sigint_helper",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("KDAEMON_DETACH_HELPER_OUT", &out)
            .stdout(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let daemon: u32 = loop {
            if let Ok(pid) = std::fs::read_to_string(&out)
                && let Ok(pid) = pid.trim().parse()
            {
                break pid;
            }
            assert!(Instant::now() < deadline, "helper never started the daemon");
            #[expect(
                clippy::disallowed_methods,
                reason = "The cross-process fixture reports its daemon PID through a file, with a deadline."
            )]
            std::thread::sleep(Duration::from_millis(20));
        };
        // Opened while the daemon certainly runs, so it follows that process.
        let mut daemon_exit = ProcessHandle::open(crate::ProcessId::new(daemon).unwrap()).unwrap();
        crate::local::unix::interrupt_process_group(helper.id()).unwrap();
        let status = helper.wait().unwrap();
        // A daemon that shared the group dies of the same SIGINT; give it
        // time to.
        let died = daemon_exit
            .wait_until(Instant::now() + Duration::from_secs(2))
            .unwrap();
        let _ = Command::new("kill")
            .args(["-KILL", &daemon.to_string()])
            .status();
        assert!(!status.success(), "SIGINT did not reach the helper's group");
        assert!(!died, "the daemon died with its caller's process group");
    }

    /// True if every write end is gone within `timeout`: a read then ends.
    #[cfg(unix)]
    fn reaches_eof_within(read: File, timeout: Duration) -> bool {
        use std::io::Read;
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut read = read;
            let mut buffer = [0u8; 64];
            while matches!(read.read(&mut buffer), Ok(n) if n > 0) {}
            let _ = done.send(());
        });
        finished.recv_timeout(timeout).is_ok()
    }

    #[cfg(unix)]
    #[test]
    fn a_daemon_does_not_keep_the_callers_pipe_open() {
        let (read, write) = crate::local::unix::inheritable_pipe();
        let mut child = sleeper();
        drop(write);
        let eof = reaches_eof_within(read, Duration::from_secs(5));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(eof, "the daemon kept the caller's pipe open");
    }

    /// The control for the test above: a plain spawn does keep the pipe open,
    /// so a pass there is the descriptor sweep working.
    #[cfg(unix)]
    #[test]
    fn a_plain_spawn_would_keep_the_callers_pipe_open() {
        let (read, write) = crate::local::unix::inheritable_pipe();
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        drop(write);
        let eof = reaches_eof_within(read, Duration::from_secs(1));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!eof, "a plain spawn is expected to inherit the write end");
    }

    #[cfg(unix)]
    #[test]
    fn a_daemon_gets_its_output_file_env_and_directory() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("daemon.log");
        let file = File::create(&log).unwrap();
        // Cargo sets CARGO_MANIFEST_DIR for the test process and no shell
        // invents it, so its absence in the child proves the removal.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        let mut command = DaemonCommand::new("/bin/sh");
        command
            .args([
                "-c",
                "echo \"$KDAEMON_SET|${CARGO_MANIFEST_DIR:-unset}|$(pwd)\" >&2",
            ])
            .env("KDAEMON_SET", "set-by-builder")
            .env_remove("CARGO_MANIFEST_DIR")
            .current_dir(dir.path())
            .stderr(DaemonOutput::File(file));
        let mut child = command.spawn().unwrap();
        assert!(child.wait().unwrap().success());
        let written = std::fs::read_to_string(&log).unwrap();
        let expected_dir = dir.path().canonicalize().unwrap();
        assert_eq!(
            written.trim(),
            format!("set-by-builder|unset|{}", expected_dir.display())
        );
    }

    #[test]
    fn a_daemon_command_takes_a_command_s_program_arguments_environment_and_directory() {
        let mut command = Command::new("exampled");
        command
            .args(["serve", "--quiet"])
            .env("KDAEMON_SET", "set-by-command")
            .env_remove("KDAEMON_REMOVED")
            .current_dir("daemon-dir");
        let daemon = DaemonCommand::from(&command);
        assert_eq!(daemon.program, Path::new("exampled"));
        assert_eq!(daemon.args, ["serve", "--quiet"]);
        // `Command` reports its changes by name, not in the order they were made.
        assert_eq!(daemon.env.len(), 2);
        assert!(daemon.env.contains(&EnvChange::Set(
            "KDAEMON_SET".into(),
            "set-by-command".into()
        )));
        assert!(
            daemon
                .env
                .contains(&EnvChange::Remove("KDAEMON_REMOVED".into()))
        );
        assert_eq!(daemon.current_dir.as_deref(), Some(Path::new("daemon-dir")));
    }

    #[test]
    fn a_missing_daemon_binary_is_a_spawn_error() {
        let error = DaemonCommand::new("/this/does/not/exist-kunobi-daemon")
            .spawn()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    /// A FIFO that holds a daemon from [`held_daemon`] until released.
    #[cfg(unix)]
    struct Held {
        fifo: PathBuf,
        _dir: tempfile::TempDir,
    }

    #[cfg(unix)]
    impl Held {
        /// Let the daemon exit. Blocks until it has opened the FIFO.
        fn release(&self) {
            std::fs::write(&self.fifo, b"go\n").unwrap();
        }
    }

    #[cfg(unix)]
    impl Drop for Held {
        /// Release a daemon a failed test left waiting, without blocking.
        fn drop(&mut self) {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            if let Ok(mut fifo) = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&self.fifo)
            {
                let _ = fifo.write_all(b"go\n");
            }
        }
    }

    /// A daemon that runs until [`Held::release`], then exits with code 3.
    /// Opening a FIFO to read blocks until a writer opens it, so nothing but
    /// the release lets it finish.
    #[cfg(unix)]
    fn held_daemon() -> (DaemonChild, Held) {
        held_daemon_exiting(3)
    }

    /// As [`held_daemon`], exiting with `code` once released.
    #[cfg(unix)]
    fn held_daemon_exiting(code: i32) -> (DaemonChild, Held) {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("release");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let mut command = DaemonCommand::new("/bin/sh");
        command
            .args(["-c", "read line < \"$1\"; exit \"$2\"", "sh"])
            .arg(&fifo)
            .arg(code.to_string());
        (command.spawn().unwrap(), Held { fifo, _dir: dir })
    }

    #[cfg(unix)]
    #[test]
    fn a_daemon_that_exits_before_it_is_live_ends_the_wait() {
        let (mut child, held) = held_daemon();
        held.release();
        let started = Instant::now();
        let outcome = child
            .wait_until_live(started + Duration::from_secs(10), || false)
            .unwrap();
        assert_eq!(outcome, Startup::Exited);
        // A failed exit ends the wait well before the deadline.
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(child.wait().unwrap().code(), Some(3));
    }

    #[cfg(unix)]
    #[test]
    fn a_live_daemon_is_reported_as_soon_as_a_probe_succeeds() {
        let (mut child, held) = held_daemon();
        let mut probes = 0;
        let started = Instant::now();
        let outcome = child
            .wait_until_live(started + Duration::from_secs(60), || {
                probes += 1;
                probes == 3
            })
            .unwrap();
        assert_eq!(outcome, Startup::Live);
        assert_eq!(probes, 3);
        assert!(started.elapsed() < Duration::from_secs(30));

        assert!(child.wait_until(Instant::now()).unwrap().is_none());
        held.release();
        let status = child
            .wait_until(Instant::now() + Duration::from_secs(30))
            .unwrap()
            .expect("the daemon exited once released");
        assert_eq!(status.code(), Some(3));
    }

    #[cfg(unix)]
    #[test]
    fn a_daemon_that_never_becomes_live_times_out_without_busy_probing() {
        let (mut child, held) = held_daemon();
        let mut probes = 0;
        let deadline = Instant::now() + Duration::from_millis(200);
        let outcome = child
            .wait_until_live(deadline, || {
                probes += 1;
                false
            })
            .unwrap();
        assert_eq!(outcome, Startup::TimedOut);
        assert!(Instant::now() >= deadline);
        // The exit wait spaces the probes by up to POLL.
        assert!(probes <= 20, "{probes} probes in 200 ms");
        held.release();
        child.wait().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_daemon_that_fails_while_another_serves_is_live() {
        // A failed exit still gets one probe, which can reach another daemon.
        let (mut child, held) = held_daemon();
        held.release();
        assert!(child.exits_by(Instant::now() + SILENCE).unwrap());
        assert_eq!(child.exit_handle().pid(), child.id());
        let mut probes = 0;
        let outcome = child
            .wait_until_live(Instant::now() + Duration::from_secs(60), || {
                probes += 1;
                probes == 2
            })
            .unwrap();
        assert_eq!(outcome, Startup::Live);
        assert_eq!(child.wait().unwrap().code(), Some(3));
    }

    #[cfg(unix)]
    #[test]
    fn a_daemon_that_exits_cleanly_before_the_winner_serves_is_live() {
        // A daemon that lost the bind election exits with code zero, and the
        // winner may bind only after that. Here it binds 100 ms after the
        // exit, so a single probe after the exit cannot reach it.
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("winner.sock");
        let (mut child, held) = held_daemon_exiting(0);
        let mut exit = ProcessHandle::open(child.id()).unwrap();
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let winner = {
            let sock = sock.clone();
            std::thread::spawn(move || {
                exit.wait().unwrap();
                #[expect(
                    clippy::disallowed_methods,
                    reason = "The stand-in winner binds a fixed time after the loser's exit."
                )]
                std::thread::sleep(Duration::from_millis(100));
                let listener = std::os::unix::net::UnixListener::bind(sock).unwrap();
                let _ = stopped.recv_timeout(SILENCE);
                drop(listener);
            })
        };
        held.release();
        let started = Instant::now();
        let outcome = child
            .wait_until_live(started + SILENCE, || {
                std::os::unix::net::UnixStream::connect(&sock).is_ok()
            })
            .unwrap();
        stop.send(()).unwrap();
        winner.join().unwrap();
        assert_eq!(outcome, Startup::Live);
        assert!(started.elapsed() < Duration::from_secs(30));
        assert_eq!(child.wait().unwrap().code(), Some(0));
    }

    #[cfg(unix)]
    #[test]
    fn a_daemon_that_exits_cleanly_with_nobody_serving_ends_at_the_deadline() {
        let (mut child, held) = held_daemon_exiting(0);
        held.release();
        assert!(child.exits_by(Instant::now() + SILENCE).unwrap());
        let mut probes = 0;
        let deadline = Instant::now() + Duration::from_millis(300);
        let outcome = child
            .wait_until_live(deadline, || {
                probes += 1;
                false
            })
            .unwrap();
        assert_eq!(outcome, Startup::Exited);
        assert!(Instant::now() >= deadline);
        // Probing went on after the exit, at a pause of at most 50 ms.
        assert!(probes >= 4, "{probes} probes in 300 ms");
        assert_eq!(child.wait().unwrap().code(), Some(0));
    }

    #[cfg(unix)]
    #[test]
    fn a_probe_that_succeeds_late_does_not_make_the_daemon_live() {
        let (mut child, held) = held_daemon();
        let mut probes = 0;
        let outcome = child
            .wait_until_live(Instant::now(), || {
                probes += 1;
                true
            })
            .unwrap();
        assert_eq!(outcome, Startup::TimedOut);
        assert_eq!(probes, 0, "a probe started after the deadline");

        let deadline = Instant::now() + Duration::from_millis(50);
        let outcome = child
            .wait_until_live(deadline, || {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "The probe overruns the deadline on purpose."
                )]
                std::thread::sleep(Duration::from_millis(100));
                true
            })
            .unwrap();
        assert_eq!(outcome, Startup::TimedOut);
        held.release();
        assert_eq!(child.wait().unwrap().code(), Some(3));
    }

    /// Run by [`a_daemon_reaped_by_the_kernel_is_neither_signalled_nor_waited_for`]
    /// in a process that ignores SIGCHLD. Does nothing in a normal test run.
    #[cfg(unix)]
    #[test]
    #[ignore = "helper process for the SIGCHLD-ignored test"]
    fn auto_reap_helper() {
        if std::env::var_os("KDAEMON_AUTO_REAP_HELPER").is_none() {
            return;
        }
        crate::local::unix::auto_reap_children().unwrap();
        let exits = |code: &str| {
            let mut command = DaemonCommand::new("/bin/sh");
            command.args(["-c", "exit \"$1\"", "sh", code]);
            command.spawn().unwrap()
        };

        // The kernel reaps the daemon as it exits, and its PID is free for
        // another process. Killing it must not signal that PID, nor fail.
        let mut child = exits("3");
        assert!(child.exits_by(Instant::now() + SILENCE).unwrap());
        assert!(
            reaped_soon(child.id()),
            "the kernel did not reap the daemon"
        );
        child.kill().unwrap();
        // The status is gone, so waiting fails, at once.
        let started = Instant::now();
        assert!(child.wait().is_err());
        assert!(started.elapsed() < Duration::from_secs(5));

        // Without a status the exit counts as clean, so probing goes on.
        let mut child = exits("3");
        assert!(child.exits_by(Instant::now() + SILENCE).unwrap());
        let deadline = Instant::now() + Duration::from_millis(300);
        let outcome = child.wait_until_live(deadline, || false).unwrap();
        assert_eq!(outcome, Startup::Exited);
        assert!(Instant::now() >= deadline);

        // A failed exit whose status the kernel discarded does not end a
        // selection on the daemon's readiness channel: it may have lost the
        // bind election, so the probes go on until a winner answers.
        let mut command = DaemonCommand::new("/bin/sh");
        command.args(["-c", "exit 3"]).readiness_channel();
        let mut child = command.spawn().unwrap();
        let channel = child.take_readiness().unwrap();
        assert!(child.exits_by(Instant::now() + SILENCE).unwrap());
        assert!(reaped_soon(child.id()));
        let winner = Winner {
            probes: 0,
            answers: 3,
        };
        let mut signaled = Signaled::new(winner, channel, SILENCE);
        assert_eq!(
            await_selection(SELECTION, &mut signaled),
            Ok(Selection::Current(3))
        );

        // An unselected candidate that already exited is dropped without a
        // signal or a hang, whichever way it was started.
        let mut candidate = crate::Candidate::from(exits("0"));
        assert!(candidate.exits_by(Instant::now() + SILENCE).unwrap());
        assert!(reaped_soon(candidate.id()));
        let started = Instant::now();
        drop(candidate);
        assert!(started.elapsed() < Duration::from_secs(5));

        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exit 0"]);
        let mut candidate = crate::Candidate::new(spawn(&mut command).unwrap());
        assert!(candidate.exits_by(Instant::now() + SILENCE).unwrap());
        assert!(reaped_soon(candidate.id()));
        let started = Instant::now();
        drop(candidate);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[cfg(unix)]
    #[test]
    fn a_daemon_reaped_by_the_kernel_is_neither_signalled_nor_waited_for() {
        // In its own process: ignoring SIGCHLD here would change every other
        // test that runs in this one.
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "launch::tests::auto_reap_helper",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("KDAEMON_AUTO_REAP_HELPER", "1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn spawn_and_wait_reaps_its_child() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("pid");
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "echo $$ > \"$1\"", "sh"]).arg(&out);
        let mut pid = None;
        let outcome = spawn_and_wait(&mut command, SILENCE, || {
            pid = std::fs::read_to_string(&out)
                .ok()
                .and_then(|pid| pid.trim().parse().ok())
                .and_then(crate::ProcessId::new);
            pid.is_some()
        });
        assert!(outcome.live);
        assert!(outcome.spawn_error.is_none());
        assert!(reaped_soon(pid.unwrap()), "the child was left a zombie");
    }

    #[test]
    fn a_budget_too_long_to_represent_waits_without_panicking() {
        let mut command = Command::new("/this/does/not/exist-kunobi-daemon-launch");
        let outcome = spawn_and_wait(&mut command, Duration::MAX, || true);
        assert!(outcome.live);
    }

    /// True once no process, not even a zombie, has `pid`.
    #[cfg(unix)]
    #[allow(unsafe_code)]
    fn reaped(pid: crate::ProcessId) -> bool {
        let pid = libc::pid_t::try_from(pid.get()).unwrap();
        // SAFETY: signal 0 delivers nothing; kill only checks that a process
        // with this PID exists and may be signalled.
        let result = unsafe { libc::kill(pid, 0) };
        result == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }

    /// Whether `pid` is reaped within ten seconds.
    #[cfg(unix)]
    fn reaped_soon(pid: crate::ProcessId) -> bool {
        let deadline = Instant::now() + Duration::from_secs(10);
        crate::backoff::poll(|| Ok(reaped(pid)), Some(deadline)).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn a_dropped_daemon_keeps_running_and_is_reaped_once_it_exits() {
        let (child, held) = held_daemon();
        let pid = child.id();
        let mut exit = ProcessHandle::open(pid).unwrap();
        drop(child);
        assert!(
            !exit
                .wait_until(Instant::now() + Duration::from_millis(200))
                .unwrap(),
            "dropping the daemon's handle stopped it"
        );
        held.release();
        assert!(exit.wait_until(Instant::now() + SILENCE).unwrap());
        assert!(reaped_soon(pid), "the exited daemon was left a zombie");
    }

    #[test]
    fn a_daemon_taken_as_a_candidate_is_stopped_when_dropped_unselected() {
        let child = silent_daemon().spawn().unwrap();
        let pid = child.id();
        let mut exit = ProcessHandle::open(pid).unwrap();
        let mut candidate = crate::Candidate::from(child);
        assert_eq!(candidate.id(), pid);
        assert_eq!(candidate.exit_handle().unwrap().pid(), pid);
        assert!(candidate.try_wait().unwrap().is_none());
        assert!(candidate.wait_until(Instant::now()).unwrap().is_none());
        drop(candidate);
        assert!(
            exit.has_exited().unwrap(),
            "the unselected daemon was not stopped"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_selected_daemon_candidate_keeps_running_and_is_reaped_once_it_exits() {
        let (child, held) = held_daemon();
        let pid = child.id();
        let mut exit = ProcessHandle::open(pid).unwrap();
        let mut candidate = crate::Candidate::from(child);
        candidate.selected();
        drop(candidate);
        assert!(
            !exit
                .wait_until(Instant::now() + Duration::from_millis(200))
                .unwrap(),
            "dropping a selected candidate stopped it"
        );
        held.release();
        assert!(exit.wait_until(Instant::now() + SILENCE).unwrap());
        assert!(reaped_soon(pid), "the exited daemon was left a zombie");
    }

    #[cfg(unix)]
    #[test]
    fn spawn_detached_execs() {
        let bin = ["/usr/bin/true", "/bin/true"]
            .into_iter()
            .find(|path| std::path::Path::new(path).exists());
        let Some(bin) = bin else {
            return;
        };
        let mut command = Command::new(bin);
        let mut child = spawn_detached(&mut command).unwrap();
        assert!(child.wait().unwrap().success());
    }

    // ── Readiness channel ───────────────────────────────────────────

    use crate::readiness::channel::{NotReady, Notifier, Signaled, SignaledError};
    #[cfg(feature = "async")]
    use crate::selection::{AsyncEvidence, await_selection_async};
    use crate::selection::{Budget, Evidence, Selection, await_selection};

    /// Long enough never to pass in a test that expects an answer first.
    const SILENCE: Duration = Duration::from_secs(60);

    fn progress_then_ready(mut notifier: Notifier) -> io::Result<()> {
        notifier.progress("")?;
        notifier.progress("loading")?;
        notifier.ready()
    }

    /// Run by the readiness tests as the daemon, which reports what it found
    /// in the file the test names. Does nothing in a normal test run.
    #[test]
    #[ignore = "helper process for the readiness tests"]
    #[allow(unsafe_code)]
    fn readiness_helper() {
        let (Some(mode), Some(out)) = (
            std::env::var_os("KDAEMON_READY_HELPER"),
            std::env::var_os("KDAEMON_READY_HELPER_OUT"),
        ) else {
            return;
        };
        // SAFETY: this process runs this one test; libtest's main thread only
        // waits for it and does not touch the environment. The launcher that
        // set the variable is the test that started this process.
        let taken = unsafe { Notifier::from_env() };
        // Taking the channel removes the variable, so nothing else sees it.
        let left = std::env::var_os(ENV).is_some();
        // SAFETY: as above.
        let again = unsafe { Notifier::from_env() };
        let report = match (mode.to_str(), taken) {
            _ if left => "the variable was left in the environment".to_owned(),
            _ if !matches!(again, Ok(None)) => format!("taken twice: {again:?}"),
            (Some("progress-then-ready"), Ok(Some(notifier))) => {
                match progress_then_ready(notifier) {
                    Ok(()) => "sent".to_owned(),
                    Err(error) => error.to_string(),
                }
            }
            (Some("exit-before-ready"), Ok(Some(_notifier))) => "exiting".to_owned(),
            (Some("fail-before-ready"), Ok(Some(_notifier))) => {
                std::fs::write(out, "failing").unwrap();
                std::process::exit(3);
            }
            (Some("no-channel"), Ok(None)) => "no channel".to_owned(),
            (mode, taken) => format!("unexpected: {mode:?} {taken:?}"),
        };
        std::fs::write(out, report).unwrap();
    }

    /// This test binary as a daemon running [`readiness_helper`] in `mode`.
    fn readiness_helper_daemon(mode: &str, out: &Path) -> DaemonCommand {
        let mut command = DaemonCommand::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "launch::tests::readiness_helper",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("KDAEMON_READY_HELPER", mode)
            .env("KDAEMON_READY_HELPER_OUT", out.as_os_str());
        command
    }

    /// A daemon that runs for 30 seconds unless it is killed, and says nothing.
    fn silent_daemon() -> DaemonCommand {
        #[cfg(unix)]
        {
            let mut command = DaemonCommand::new("/bin/sleep");
            command.arg("30");
            command
        }
        #[cfg(windows)]
        {
            let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
            let mut command =
                DaemonCommand::new(PathBuf::from(root).join("System32").join("PING.EXE"));
            command.args(["-n", "30", "127.0.0.1"]);
            command
        }
    }

    #[test]
    fn kill_stops_a_running_daemon() {
        let mut child = silent_daemon().spawn().unwrap();
        // Unix has no job objects to leave the daemon in.
        #[cfg(unix)]
        assert!(!child.in_callers_job());
        child.kill().unwrap();
        // Bounded, so a kill that sent nothing fails instead of waiting for
        // the daemon's own 30 seconds.
        let deadline = Instant::now() + Duration::from_secs(10);
        assert!(
            child.exits_by(deadline).unwrap(),
            "the daemon still runs after kill"
        );
        // A second kill of the exited daemon is not an error.
        child.kill().unwrap();
        let status = child.wait().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(status.signal(), Some(libc::SIGKILL));
        }
        #[cfg(windows)]
        assert!(!status.success());
    }

    /// The exit handle is lent out shared, so callers wait through the
    /// daemon, or through the candidate that took it.
    #[cfg(feature = "async")]
    #[tokio::test]
    async fn an_async_caller_waits_for_the_daemons_exit_through_the_daemon() {
        let mut child = silent_daemon().spawn().unwrap();
        assert_eq!(child.exit_handle().pid(), child.id());
        assert!(!child.exits_by(Instant::now()).unwrap());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), child.exited())
                .await
                .is_err(),
            "the exit future completed while the daemon was still running"
        );
        child.kill().unwrap();
        tokio::time::timeout(Duration::from_secs(10), child.exited())
            .await
            .expect("the daemon still runs after kill")
            .unwrap();
        assert!(child.exits_by(Instant::now()).unwrap());
        assert!(!child.wait().unwrap().success());

        let mut candidate = crate::Candidate::from(silent_daemon().spawn().unwrap());
        assert_eq!(candidate.exit_handle().unwrap().pid(), candidate.id());
        assert!(!candidate.exits_by(Instant::now()).unwrap());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), candidate.exited())
                .await
                .is_err(),
            "the exit future completed while the candidate was still running"
        );
    }

    #[test]
    fn a_daemon_reports_progress_then_ready() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("report");
        let mut child = readiness_helper_daemon("progress-then-ready", &out)
            .readiness_channel()
            .spawn()
            .unwrap();
        let mut channel = child.take_readiness().expect("the channel was asked for");
        assert!(
            child.take_readiness().is_none(),
            "the channel is taken once"
        );
        assert_eq!(channel.wait(SILENCE), Ok(()));
        assert_eq!(channel.progress_reports(), 2);
        assert_eq!(channel.last_progress().as_deref(), Some("loading"));
        assert!(child.wait().unwrap().success());
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "sent");
    }

    #[test]
    fn a_daemon_that_exits_before_ready_is_noticed_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("report");
        let mut child = readiness_helper_daemon("exit-before-ready", &out)
            .readiness_channel()
            .spawn()
            .unwrap();
        let mut channel = child.take_readiness().unwrap();
        // Both observers follow the same daemon: opening its exit handle
        // must neither lose the readiness descriptor nor keep it alive.
        assert!(child.exits_by(Instant::now() + SILENCE).unwrap());
        assert_eq!(channel.wait(SILENCE), Err(NotReady::Died));
        // It exited with code zero, as a daemon that lost the bind election
        // does, so probing goes on until the deadline.
        let deadline = Instant::now() + Duration::from_millis(200);
        assert_eq!(
            child.wait_until_live(deadline, || false).unwrap(),
            Startup::Exited,
        );
        assert!(Instant::now() >= deadline);
        assert!(child.wait().unwrap().success());
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "exiting");
    }

    #[test]
    fn a_killed_daemon_ends_its_channel() {
        let mut child = silent_daemon().readiness_channel().spawn().unwrap();
        let mut channel = child.take_readiness().unwrap();
        // The daemon holds its end while it runs.
        assert_eq!(channel.wait(Duration::ZERO), Err(NotReady::Silent));
        child.kill().unwrap();
        child.wait().unwrap();
        // The launcher kept no copy of the daemon's end, so the kill ends it.
        assert_eq!(channel.wait(SILENCE), Err(NotReady::Died));
    }

    #[test]
    fn dropping_the_channel_of_a_silent_daemon_ends_its_reader_at_once() {
        // The daemon runs and says nothing. The reader used to wait for its
        // next message or its exit, so every abandoned launch left a thread
        // and the pipe behind for as long as the daemon ran.
        let mut child = silent_daemon().readiness_channel().spawn().unwrap();
        let mut channel = child.take_readiness().unwrap();
        let reading = channel.reader_thread();
        drop(channel);
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = reading.join();
            let _ = done.send(());
        });
        let ended = finished.recv_timeout(Duration::from_secs(10)).is_ok();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(ended, "the reader outlived its channel");
    }

    /// Evidence for a daemon another launcher started: no probe reaches it
    /// before the `answers`th.
    struct Winner {
        probes: usize,
        answers: usize,
    }

    impl Evidence for Winner {
        type Proof = usize;
        type Error = Infallible;
        fn committed(&mut self) -> Result<bool, Infallible> {
            Ok(false)
        }
        fn probe(&mut self, _: Instant) -> Result<Option<usize>, Infallible> {
            self.probes += 1;
            Ok((self.probes >= self.answers).then_some(self.probes))
        }
    }

    #[cfg(feature = "async")]
    impl AsyncEvidence for Winner {
        type Proof = usize;
        type Error = Infallible;
        async fn committed(&mut self) -> Result<bool, Infallible> {
            Ok(false)
        }
        async fn probe(&mut self) -> Result<Option<usize>, Infallible> {
            self.probes += 1;
            Ok((self.probes >= self.answers).then_some(self.probes))
        }
    }

    const SELECTION: Budget = Budget {
        commit: SILENCE,
        proof: Duration::ZERO,
    };

    /// A daemon with a readiness channel that exits before it is ready, in
    /// `mode`, wrapped for selection with evidence that a winner answers on
    /// the third probe. The channel's end and the exit status are both in
    /// before the selection starts.
    fn exited_before_ready(mode: &str, out: &Path) -> (DaemonChild, Signaled<Winner>) {
        let mut child = readiness_helper_daemon(mode, out)
            .readiness_channel()
            .spawn()
            .unwrap();
        let mut channel = child.take_readiness().unwrap();
        assert_eq!(channel.wait(SILENCE), Err(NotReady::Died));
        child.wait().unwrap();
        let winner = Winner {
            probes: 0,
            answers: 3,
        };
        (child, Signaled::new(winner, channel, SILENCE))
    }

    #[test]
    fn a_daemon_that_exits_cleanly_before_the_winner_serves_is_not_a_failed_selection() {
        // A daemon that lost the bind election exits with code zero, and the
        // winner may serve only after that. Its dead channel used to end the
        // selection with Died at the first probe that missed the winner.
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("report");
        let (mut child, mut signaled) = exited_before_ready("exit-before-ready", &out);
        assert_eq!(
            await_selection(SELECTION, &mut signaled),
            Ok(Selection::Current(3))
        );
        assert!(child.wait().unwrap().success());
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "exiting");
    }

    #[test]
    fn a_daemon_that_fails_before_ready_ends_the_selection_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("report");
        let (mut child, mut signaled) = exited_before_ready("fail-before-ready", &out);
        assert_eq!(
            await_selection(SELECTION, &mut signaled),
            Err(SignaledError::NotReady(NotReady::Died))
        );
        assert_eq!(signaled.into_parts().0.probes, 1);
        assert_eq!(child.wait().unwrap().code(), Some(3));
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "failing");

        // Not waited for: the channel may end before the status is there,
        // and the round that finds it ends the wait, long before the budget.
        let mut child = readiness_helper_daemon("fail-before-ready", &out)
            .readiness_channel()
            .spawn()
            .unwrap();
        let channel = child.take_readiness().unwrap();
        let never = Winner {
            probes: 0,
            answers: usize::MAX,
        };
        let mut signaled = Signaled::new(never, channel, SILENCE);
        let started = Instant::now();
        assert_eq!(
            await_selection(SELECTION, &mut signaled),
            Err(SignaledError::NotReady(NotReady::Died))
        );
        assert!(started.elapsed() < Duration::from_secs(30));
        assert_eq!(child.wait().unwrap().code(), Some(3));
    }

    #[cfg(feature = "async")]
    #[tokio::test]
    async fn an_awaited_selection_outlasts_a_clean_exit_but_not_a_failed_one() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("report");
        let (mut child, mut signaled) = exited_before_ready("exit-before-ready", &out);
        assert_eq!(
            await_selection_async(SELECTION, &mut signaled).await,
            Ok(Selection::Current(3))
        );
        assert!(child.wait().unwrap().success());

        let (mut child, mut signaled) = exited_before_ready("fail-before-ready", &out);
        assert_eq!(
            await_selection_async(SELECTION, &mut signaled).await,
            Err(SignaledError::NotReady(NotReady::Died))
        );
        assert_eq!(signaled.into_parts().0.probes, 1);
        assert_eq!(child.wait().unwrap().code(), Some(3));
    }

    #[test]
    fn without_opting_in_the_daemon_gets_no_channel() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("report");
        let mut command = readiness_helper_daemon("no-channel", &out);
        // A value in the caller's own environment never reaches the daemon.
        command.env(ENV, "5");
        let mut child = command.spawn().unwrap();
        assert!(child.take_readiness().is_none());
        assert!(child.wait().unwrap().success());
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "no channel");
    }

    #[cfg(unix)]
    #[test]
    fn a_daemon_with_a_readiness_channel_still_does_not_keep_the_callers_pipe_open() {
        let (read, write) = crate::local::unix::inheritable_pipe();
        let mut command = DaemonCommand::new("/bin/sleep");
        command.arg("30").readiness_channel();
        let mut child = command.spawn().unwrap();
        drop(write);
        let eof = reaches_eof_within(read, Duration::from_secs(5));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(eof, "the channel's exception let the caller's pipe through");
    }

    #[cfg(feature = "async")]
    #[tokio::test]
    async fn a_daemon_s_readiness_can_be_awaited() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("report");
        let mut child = readiness_helper_daemon("progress-then-ready", &out)
            .readiness_channel()
            .spawn()
            .unwrap();
        let mut channel = child.take_readiness().unwrap();
        assert_eq!(channel.wait_async(SILENCE).await, Ok(()));
        assert_eq!(channel.progress_reports(), 2);
        assert!(child.wait().unwrap().success());
    }
}
