//! Unix stream adapters with peer checks and setup deadlines.

use std::cell::Cell;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use super::{ConnectError, Endpoint};
use crate::local::{Duplex, ReadHalf};
use crate::transport::WriteHalf;

/// A Unix connection whose setup deadline is shared by its independent halves.
pub struct UnixDuplex {
    stream: UnixStream,
    read_deadline: Cell<Option<Instant>>,
}

/// SIGCHLD's current action: handler, flags and mask.
fn child_action() -> io::Result<libc::sigaction> {
    let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: a null new action makes sigaction only read. It writes the
    // current action into `action`, a valid slot, or fails and writes nothing.
    checked(unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), action.as_mut_ptr()) })?;
    // SAFETY: sigaction succeeded, so it initialised `action`.
    Ok(unsafe { action.assume_init() })
}

/// Install `action` for SIGCHLD.
///
/// `action` is either one [`child_action`] read, so the handler, flags and
/// mask it installs are the ones the process had, or a [`disposition`].
fn set_child_action(action: &libc::sigaction) -> io::Result<()> {
    // SAFETY: `action` points to an initialised sigaction, and the old-action
    // slot is null. Its handler is SIG_DFL, SIG_IGN, or a handler the process
    // itself installed earlier with these same flags, read back by
    // `child_action`; this crate never installs code of its own.
    checked(unsafe { libc::sigaction(libc::SIGCHLD, action, std::ptr::null_mut()) }).map(drop)
}

/// The action for `handler`, SIG_DFL or SIG_IGN, with no flags and an empty
/// mask.
fn disposition(handler: libc::sighandler_t) -> libc::sigaction {
    // SAFETY: sigaction is a plain C struct of integers, a signal set and, on
    // some targets, an optional function pointer; all zeroes is a valid value
    // of each, and means no flags.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = handler;
    // SAFETY: sigemptyset only writes the set it is given, a valid field.
    unsafe { libc::sigemptyset(&mut action.sa_mask) };
    action
}

/// Whether the kernel reaps children as they exit under `action`, so they
/// cannot be waited for: SIGCHLD ignored, or `SA_NOCLDWAIT` set.
fn reaps_children(action: &libc::sigaction) -> bool {
    action.sa_sigaction == libc::SIG_IGN || action.sa_flags & libc::SA_NOCLDWAIT != 0
}

/// The relay never waits for peer exit. Let the kernel reap it while this
/// relay is idle on stdin, without another thread or periodic polling.
pub fn auto_reap_children() -> io::Result<()> {
    set_child_action(&disposition(libc::SIG_IGN))
}

/// Restore normal child waiting in the peer: it owns and verifies candidate
/// child processes. This only calls async-signal-safe sigaction(2) and
/// sigemptyset(3).
pub fn restore_child_waiting() -> io::Result<()> {
    set_child_action(&disposition(libc::SIG_DFL))
}

/// Spawn with normal child waiting, then restore the relay's reaping policy.
///
/// Rust may wait for a failed exec's child inside `Command::spawn`. Ignoring
/// SIGCHLD during that wait makes it panic instead of returning the exec error.
/// The peer also inherits normal waiting without a fork-only pre-exec hook.
///
/// Only a process whose children the kernel reaps, because it ignores SIGCHLD
/// or set `SA_NOCLDWAIT`, has its SIGCHLD action changed: to the default for
/// the spawn, then back to exactly the action it had, flags and mask included.
/// A process with the default action or its own handler keeps it throughout,
/// so its handler sees every child exit.
///
/// The spawn waits while this crate creates a listening socket, so the child
/// cannot inherit one that is not yet close-on-exec; see
/// [`crate::local::unix_socket::acquire`].
pub fn spawn_with_child_waiting(
    command: &mut std::process::Command,
) -> io::Result<std::process::Child> {
    spawn_then(command, |_| Ok(())).map(|(child, ())| child)
}

/// Spawn as [`spawn_with_child_waiting`] does, and run `watch` on the child
/// while the kernel does not reap it. Until the child is waited for, its PID
/// cannot name another process even if it has exited, so an exit handle
/// opened here follows the child. With SIGCHLD ignored the kernel reaps the
/// child as it exits, and the PID is free once that happens.
///
/// A failed `watch` stops the child and returns the error.
fn spawn_then<T>(
    command: &mut std::process::Command,
    watch: impl FnOnce(&std::process::Child) -> io::Result<T>,
) -> io::Result<(std::process::Child, T)> {
    // Signal actions are process-wide. Serialize relay launches until both
    // the previous action and any exits during this window are handled.
    let _spawn = crate::spawn_lock::spawning();
    let previous = child_action()?;
    let reaping = reaps_children(&previous);
    if reaping {
        set_child_action(&disposition(libc::SIG_DFL))?;
    }
    let child = command.spawn().and_then(|child| watched(child, watch));
    if reaping {
        set_child_action(&previous)?;
        reap_exited_children();
    }
    child
}

fn watched<T>(
    mut child: std::process::Child,
    watch: impl FnOnce(&std::process::Child) -> io::Result<T>,
) -> io::Result<(std::process::Child, T)> {
    match watch(&child) {
        Ok(watching) => Ok((child, watching)),
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(error)
        }
    }
}

fn reap_exited_children() {
    // A peer can exit while SIGCHLD is temporarily default. Reap those
    // zombies after restoring the reaping action; later exits are
    // kernel-reaped.
    //
    // With WNOHANG the call never waits, so no signal can interrupt it: it
    // returns a reaped PID, 0 while every remaining child is running, or -1
    // with ECHILD once there are none.
    //
    // SAFETY: -1 selects any child of this process. POSIX allows a null
    // `stat_loc`, which discards the exit status rather than writing through
    // the pointer. WNOHANG makes the call return immediately instead of
    // blocking here.
    while unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) } > 0 {}
}

use std::os::fd::{AsRawFd, RawFd};

/// Read a socket option the kernel returns as exactly one `T`.
///
/// Any other length is an error rather than a partly written `T`: the option
/// read is not the one meant, as when a number names another option on this
/// target.
///
/// # Safety
///
/// Every bit pattern must be a valid `T`, as it is for the C structs of
/// integers that socket options return.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
unsafe fn socket_option<T>(fd: RawFd, level: libc::c_int, name: libc::c_int) -> io::Result<T> {
    let size = std::mem::size_of::<T>();
    let mut value = std::mem::MaybeUninit::<T>::zeroed();
    let mut len = size as libc::socklen_t;
    // SAFETY: `value` is a writable slot of `len` bytes, and `len` a valid
    // in-out length. A number that is not an open socket fails with EBADF or
    // ENOTSOCK and writes nothing.
    checked(unsafe { libc::getsockopt(fd, level, name, value.as_mut_ptr().cast(), &mut len) })?;
    if len as usize != size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("socket option {level}:{name} returned {len} bytes, not {size}"),
        ));
    }
    // SAFETY: `value` started zeroed and the kernel wrote all of it. The
    // caller guarantees that any bytes are a valid `T`.
    Ok(unsafe { value.assume_init() })
}

/// The PID `LOCAL_PEERPID` reports: the socket's most recent owner.
#[cfg(target_vendor = "apple")]
fn macos_peer_pid(fd: RawFd) -> io::Result<u32> {
    // SAFETY: LOCAL_PEERPID returns a pid_t, an integer.
    let pid: libc::pid_t = unsafe { socket_option(fd, libc::SOL_LOCAL, libc::LOCAL_PEERPID) }?;
    u32::try_from(pid)
        .ok()
        .filter(|pid| *pid > 0)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("LOCAL_PEERPID reported PID {pid}"),
            )
        })
}

/// [`Credentials`](crate::peer::Credentials) for a connected Unix socket. See
/// [`super::peer`] for what they describe on each platform.
#[cfg(not(target_vendor = "apple"))]
pub(crate) fn fd_credentials(fd: RawFd) -> io::Result<crate::peer::Credentials> {
    let (pid, uid) = peer_credentials(fd)?;
    Ok(crate::peer::Credentials::new(
        pid.and_then(crate::ProcessId::new),
        uid == own_uid(),
    ))
}

/// [`Credentials`](crate::peer::Credentials) for a connected Unix socket. See
/// [`super::peer`] for what they describe on each platform.
#[cfg(target_vendor = "apple")]
pub(crate) fn macos_credentials(fd: RawFd) -> io::Result<crate::peer::Credentials> {
    let same_user = macos_peer_uid(fd)? == own_uid();
    let pid = crate::ProcessId::new(macos_peer_pid(fd)?);
    Ok(crate::peer::Credentials::new(pid, same_user))
}

#[cfg(target_vendor = "apple")]
pub(crate) use macos_credentials as fd_credentials;

/// The peer's PID, when visible in this PID namespace, and its user ID, from
/// `SO_PEERCRED`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_credentials(fd: RawFd) -> io::Result<(Option<u32>, u32)> {
    // SAFETY: SO_PEERCRED returns a `ucred`, three integers.
    let cred: libc::ucred = unsafe { socket_option(fd, libc::SOL_SOCKET, libc::SO_PEERCRED) }?;
    Ok((visible_pid(cred.pid), cred.uid))
}

/// The peer's PID and user ID from `LOCAL_PEERCRED`. FreeBSD before 13
/// reports no PID there, read as none.
#[cfg(target_os = "freebsd")]
fn freebsd_peer_credentials(fd: RawFd) -> io::Result<(Option<u32>, u32)> {
    // SAFETY: LOCAL_PEERCRED returns an `xucred`: integers, and a union of a
    // PID with an unused pointer.
    let cred: libc::xucred = unsafe { socket_option(fd, libc::SOL_LOCAL, libc::LOCAL_PEERCRED) }?;
    if cred.cr_version != libc::XUCRED_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("LOCAL_PEERCRED returned xucred version {}", cred.cr_version),
        ));
    }
    // SAFETY: the union started zeroed and both of its members are plain
    // data, so its PID is initialised whichever one the kernel wrote.
    let pid = unsafe { cred.cr_pid__c_anonymous_union.cr_pid };
    Ok((visible_pid(pid), cred.cr_uid))
}

#[cfg(target_os = "freebsd")]
use freebsd_peer_credentials as peer_credentials;

/// The peer's PID and user ID from `SO_PEERCRED`.
#[cfg(target_os = "openbsd")]
fn openbsd_peer_credentials(fd: RawFd) -> io::Result<(Option<u32>, u32)> {
    // SAFETY: SO_PEERCRED returns a `sockpeercred`, three integers.
    let cred: libc::sockpeercred =
        unsafe { socket_option(fd, libc::SOL_SOCKET, libc::SO_PEERCRED) }?;
    Ok((visible_pid(cred.pid), cred.uid))
}

#[cfg(target_os = "openbsd")]
use openbsd_peer_credentials as peer_credentials;

/// The peer's PID and effective user ID from `LOCAL_PEEREID`.
#[cfg(target_os = "netbsd")]
fn netbsd_peer_credentials(fd: RawFd) -> io::Result<(Option<u32>, u32)> {
    // NetBSD's own getpeereid(3) reads LOCAL_PEEREID at level 0, the local
    // domain's level, which libc does not name on NetBSD.
    const SOL_LOCAL: libc::c_int = 0;
    // SAFETY: LOCAL_PEEREID returns an `unpcbid`, three integers.
    let id: libc::unpcbid = unsafe { socket_option(fd, SOL_LOCAL, libc::LOCAL_PEEREID) }?;
    Ok((visible_pid(id.unp_pid), id.unp_euid))
}

#[cfg(target_os = "netbsd")]
use netbsd_peer_credentials as peer_credentials;

/// The peer's user ID from `getpeereid`. DragonFly reports no PID there.
#[cfg(target_os = "dragonfly")]
fn dragonfly_peer_credentials(fd: RawFd) -> io::Result<(Option<u32>, u32)> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: both output pointers are valid writable IDs. A number that is
    // not an open socket fails and writes nothing.
    checked(unsafe { libc::getpeereid(fd, &mut uid, &mut gid) })?;
    Ok((None, uid))
}

#[cfg(target_os = "dragonfly")]
use dragonfly_peer_credentials as peer_credentials;

/// No peer-credential call is read on this system, so every check fails
/// rather than guessing at a same-user peer.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
fn unsupported_peer_credentials(_fd: RawFd) -> io::Result<(Option<u32>, u32)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "reading a Unix socket peer's credentials is not supported on this system",
    ))
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
use unsupported_peer_credentials as peer_credentials;

/// The PID the kernel reported, or `None` for none: Linux reports PID 0, with
/// a valid user ID, for a peer outside this PID namespace.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
fn visible_pid(raw: libc::pid_t) -> Option<u32> {
    u32::try_from(raw).ok().filter(|pid| *pid > 0)
}

/// Current effective OS user ID.
pub(crate) fn own_uid() -> u32 {
    // SAFETY: geteuid takes no arguments and dereferences nothing. POSIX
    // specifies it as always successful, so there is no error case and no
    // errno to read afterwards.
    unsafe { libc::geteuid() }
}

/// Open or create a lock file private to the effective user.
///
/// The final component must not be a symlink and the file must belong to this
/// user. Either refusal is `PermissionDenied`. The mode becomes 0600.
pub(crate) fn open_private(path: &std::path::Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| {
            // O_NOFOLLOW reports a symlink as ELOOP.
            if error.raw_os_error() == Some(libc::ELOOP) {
                io::ErrorKind::PermissionDenied.into()
            } else {
                error
            }
        })?;
    if file.metadata()?.uid() != own_uid() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

/// The user `getpeereid` reports for a connected socket, captured at connect.
#[cfg(target_vendor = "apple")]
fn macos_peer_uid(fd: RawFd) -> io::Result<u32> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: both output pointers are valid writable IDs. A number that is
    // not an open socket fails and writes nothing.
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

/// What `kill(pid, 0)` and, on Linux, `/proc` establish about `pid`.
///
/// The fallback where no exit event is available: see
/// [`super::ProcessHandle`]. Outside Linux it reads a child that exited but
/// has not been waited for as alive.
pub(crate) fn signal_state(pid: u32) -> super::ProcessState {
    use super::ProcessState;
    if pid == 0 || pid > i32::MAX as u32 {
        return ProcessState::Unknown;
    }
    // A container's PID 1 may leave an exited orphan unreaped. kill(pid, 0)
    // still succeeds for that zombie, although it cannot own any more work.
    #[cfg(target_os = "linux")]
    if std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(") ")
            .is_some_and(|(_, fields)| fields.starts_with("Z ") || fields.starts_with("X "))
    }) {
        return ProcessState::Exited;
    }
    // SAFETY: signal 0 checks process existence without delivering a signal.
    if unsafe { libc::kill(pid as libc::pid_t, 0) } == 0 {
        return ProcessState::Alive;
    }
    liveness_from_errno(io::Error::last_os_error().raw_os_error())
}

/// `kill(pid, 0)` failed: ESRCH means no such process, and EPERM means one
/// exists that this user may not signal. Anything else proves nothing.
fn liveness_from_errno(errno: Option<i32>) -> super::ProcessState {
    use super::ProcessState;
    match errno {
        Some(libc::ESRCH) => ProcessState::Exited,
        Some(libc::EPERM) => ProcessState::Alive,
        _ => ProcessState::Unknown,
    }
}

/// Send SIGINT to every process in group `pgid`, as Ctrl-C in a terminal
/// does to its foreground group. Test support for the launch module.
#[cfg(all(test, feature = "launch"))]
pub(crate) fn interrupt_process_group(pgid: u32) -> io::Result<()> {
    let pgid = libc::pid_t::try_from(pgid).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: a negative PID addresses the process group; the caller passes
    // the ID of a group it created for the test.
    if unsafe { libc::kill(-pgid, libc::SIGINT) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Spawn `command` as the leader of a new session.
///
/// `setsid` in the child, before exec, gives it its own session and process
/// group and no controlling terminal. So Ctrl-C in the terminal that started
/// the caller does not reach it (SIGINT goes to the terminal's foreground
/// process group), and neither does the hangup when that terminal closes. A
/// new process group alone would stop the first but keep the terminal as the
/// child's controlling terminal.
///
/// Every descriptor above stderr is also marked close-on-exec in the child, so
/// the new program starts with only its standard streams. Without this a
/// descriptor the caller left inheritable, such as a make jobserver pipe or a
/// build tool's output pipe, stays open for the daemon's whole life, and the
/// process waiting for its other end never sees EOF. The descriptors are
/// marked rather than closed because the standard library reports a failed
/// exec back to the parent through a close-on-exec pipe of its own; closing it
/// before exec would make a missing binary look like a successful spawn.
///
/// Each call adds its hook to `command`, so a `Command` spawned this way
/// more than once runs the hook once per call. A hook that finds the child
/// already leading its own session leaves it there. A child that
/// `CommandExt::process_group(0)` made a group leader first returns to the
/// caller's group, which a group leader must leave before `setsid` accepts
/// it; its new session's group then has its PID, as that option asked.
///
/// Child waiting is handled as in [`spawn_with_child_waiting`].
pub fn spawn_in_new_session(
    command: &mut std::process::Command,
) -> io::Result<std::process::Child> {
    in_new_session(command, None);
    spawn_with_child_waiting(command)
}

/// [`spawn_in_new_session`], with the child's exit handle opened before
/// anything can reap the child. `keep` preserves the readiness channel across
/// exec; the caller owns it and closes its copy after the spawn.
#[cfg(feature = "launch")]
pub(crate) fn spawn_in_new_session_watched(
    command: &mut std::process::Command,
    keep: Option<RawFd>,
) -> io::Result<(std::process::Child, super::ProcessHandle)> {
    in_new_session(command, keep);
    spawn_then(command, super::ProcessHandle::for_child)
}

/// Make `command` lead a new session, preserving only standard descriptors
/// and the optional readiness channel.
fn in_new_session(command: &mut std::process::Command, keep: Option<RawFd>) {
    use std::os::unix::process::CommandExt;
    // Computed here, in the parent: getrlimit is not on the async-signal-safe
    // list, and the child may only make such calls between fork and exec.
    let descriptor_limit = descriptor_limit();
    // SAFETY: getpgrp takes no arguments and cannot fail.
    let caller_group = unsafe { libc::getpgrp() };
    let prepare = move || {
        enter_new_session(caller_group)?;
        mark_inherited_descriptors_cloexec(descriptor_limit);
        if let Some(fd) = keep {
            // SAFETY: F_SETFD with no flags only clears close-on-exec on this
            // one descriptor, which the fork copied from the parent's open
            // channel end. A number that is not open fails with EBADF.
            checked(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) })?;
        }
        Ok(())
    };
    // SAFETY: the hook runs in the forked child between fork and exec. It
    // calls only setsid, getpid, getsid, getpgrp, setpgid, close_range
    // (Linux) and fcntl, and builds an `io::Error` from errno, which does not
    // allocate. All but getsid are async-signal-safe; getsid is a bare system
    // call on Linux and macOS that takes no lock. It touches no memory shared
    // with the parent.
    unsafe {
        command.pre_exec(prepare);
    }
}

/// Make this forked child lead a new session. Runs between fork and exec.
///
/// `setsid` refuses a process group leader with EPERM. A child is one only if
/// an earlier hook on the same `Command` already made it a session leader, or
/// if `process_group(0)` made it lead a group of its own. The first is the
/// outcome wanted. The second returns to `caller_group`, which is in this
/// child's session, and tries again.
fn enter_new_session(caller_group: libc::pid_t) -> io::Result<()> {
    // SAFETY: setsid takes no arguments and only changes the calling
    // process's own session and process group.
    if unsafe { libc::setsid() } != -1 {
        return Ok(());
    }
    let refused = io::Error::last_os_error();
    if refused.raw_os_error() != Some(libc::EPERM) {
        return Err(refused);
    }
    // SAFETY: getpid, getsid and getpgrp only read IDs of the calling
    // process; 0 names the calling process.
    let (pid, session, group) = unsafe { (libc::getpid(), libc::getsid(0), libc::getpgrp()) };
    if session == pid {
        return Ok(());
    }
    if group != pid {
        return Err(refused);
    }
    // SAFETY: setpgid only moves the calling process (0) into `caller_group`,
    // the group of the parent that forked it, so the group is in this
    // process's session.
    checked(unsafe { libc::setpgid(0, caller_group) })?;
    // SAFETY: as for the first setsid call. The child no longer leads a
    // group, so this one can succeed.
    checked(unsafe { libc::setsid() }).map(drop)
}

/// A libc call's result, or the error it set. Only -1 reports failure.
///
/// Safe in a pre-exec hook: it reads `errno` and allocates nothing.
fn checked(result: libc::c_int) -> io::Result<libc::c_int> {
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

/// A readiness channel: the launcher's end, the writer whose drop stops a
/// read of it, and the daemon's end as a close-on-exec descriptor above
/// stderr.
///
/// The daemon's end is moved to 3 or above, because a child's standard
/// streams are set up before the descriptor sweep and would replace a channel
/// at 0, 1 or 2, which a caller with a closed standard stream can be handed.
///
/// # Spawning while creating the pipe
///
/// Linux creates the pipe close-on-exec in one step (`pipe2`). macOS takes
/// two, and a child spawned by another thread between them inherits both
/// ends. A child holding the write end keeps the channel open for its whole
/// life, so the launcher sees neither the daemon's exit nor its end of the
/// channel.
///
/// The pipe is created while no spawn by this crate is under way, as a
/// listener is in [`crate::local::unix_socket::acquire`]. Other spawns can
/// still capture it. A process that spawns another way while it may be
/// launching a daemon should have each child close, or mark close-on-exec,
/// every descriptor above stderr before it execs.
///
/// The stop pipe is made at the same time, for the same reason: a child that
/// inherited its write end would keep a dropped channel's reader waiting.
#[cfg(feature = "launch")]
pub(crate) fn ready_pipe() -> io::Result<(ReadyReader, std::io::PipeWriter, std::os::fd::OwnedFd)> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let ((reader, writer), (wake, stop)) = crate::spawn_lock::without_spawns(|| {
        Ok::<_, io::Error>((std::io::pipe()?, std::io::pipe()?))
    })?;
    let writer = OwnedFd::from(writer);
    // SAFETY: F_DUPFD_CLOEXEC only duplicates this process's open `writer`
    // onto the lowest free number from 3 up, close-on-exec in the same step.
    let raised = checked(unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) })?;
    // SAFETY: fcntl returned a new open descriptor that nothing else owns.
    let daemon_end = unsafe { OwnedFd::from_raw_fd(raised) };
    Ok((ReadyReader { pipe: reader, wake }, stop, daemon_end))
}

/// The launcher's end of a readiness pipe.
///
/// A read waits for the pipe and for the stop pipe [`ready_pipe`] returns
/// with it. Dropping that pipe's writer makes a waiting or later read fail,
/// so the thread reading a dropped channel ends at once instead of at the
/// daemon's next message or exit.
#[cfg(feature = "launch")]
#[derive(Debug)]
pub(crate) struct ReadyReader {
    pipe: std::io::PipeReader,
    wake: std::io::PipeReader,
}

#[cfg(feature = "launch")]
impl Read for ReadyReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut fds = [
            libc::pollfd {
                fd: self.pipe.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.wake.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `fds` is a valid array of two pollfd entries for both open
        // descriptors this reader owns; poll writes only their `revents`.
        // An interrupted poll fails with EINTR, which the caller retries.
        checked(unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) })?;
        // Nothing is ever written to the stop pipe: any event on it is its
        // writer closing.
        if fds[1].revents != 0 {
            return Err(io::Error::other("the readiness channel was dropped"));
        }
        self.pipe.read(buf)
    }
}

/// Take over the daemon's end of a readiness channel, named by the decimal
/// descriptor number `value`.
///
/// Refuses, without touching it, anything but the write end of a pipe above
/// stderr. The descriptor becomes close-on-exec, so programs the daemon
/// starts do not hold the channel open.
///
/// # Safety
///
/// A descriptor `value` names must be this process's channel end, which
/// nothing else in the process owns or closes: the returned writer closes it
/// when dropped. The checks catch a value that names no pipe, not one that
/// names some other pipe's write end.
pub(crate) unsafe fn take_ready_descriptor(value: &str) -> io::Result<std::io::PipeWriter> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let refuse = |message: &'static str| io::Error::new(io::ErrorKind::InvalidInput, message);
    let fd: RawFd = value
        .parse()
        .map_err(|_| refuse("the readiness channel is not a descriptor number"))?;
    if fd <= 2 {
        return Err(refuse("a standard stream is not a readiness channel"));
    }
    let mut status = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat writes a `stat` into this valid slot, or fails with EBADF
    // for a number that is not an open descriptor and writes nothing.
    checked(unsafe { libc::fstat(fd, status.as_mut_ptr()) })?;
    // SAFETY: fstat succeeded, so it initialised `status`.
    let status = unsafe { status.assume_init() };
    if (status.st_mode & libc::S_IFMT) != libc::S_IFIFO {
        return Err(refuse("the readiness channel is not a pipe"));
    }
    // SAFETY: F_GETFL only reads the open file's status flags.
    let flags = checked(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
    if (flags & libc::O_ACCMODE) != libc::O_WRONLY {
        return Err(refuse(
            "the readiness channel is not the write end of a pipe",
        ));
    }
    // SAFETY: F_SETFD sets only this descriptor's close-on-exec flag, the
    // only descriptor flag there is.
    checked(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) })?;
    // SAFETY: the descriptor is open (checked above), and the caller
    // guarantees that nothing else in this process owns it.
    Ok(std::io::PipeWriter::from(unsafe {
        OwnedFd::from_raw_fd(fd)
    }))
}

/// The highest descriptor number to consider, from the soft RLIMIT_NOFILE.
///
/// An unlimited or very large limit is capped: the fallback loop costs one
/// system call per number, and descriptors that high are not something a
/// caller hands to a daemon by accident.
fn descriptor_limit() -> libc::c_int {
    const CAP: libc::rlim_t = 65_536;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid output slot for getrlimit.
    let known = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0;
    let current = if known { limit.rlim_cur } else { 1024 };
    // The cap fits a c_int, so the fallback is never taken.
    libc::c_int::try_from(current.min(CAP)).unwrap_or(65_536)
}

/// A pipe with neither end close-on-exec, as a build tool's jobserver or
/// output pipe is when it runs a compiler that starts the daemon. Test support.
#[cfg(all(test, feature = "launch"))]
pub(crate) fn inheritable_pipe() -> (std::fs::File, std::fs::File) {
    use std::os::fd::FromRawFd;
    let mut fds = [0; 2];
    // SAFETY: `fds` is a valid two-element output array for pipe(2).
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: pipe succeeded, so both descriptors are open and now ours.
    unsafe {
        (
            std::fs::File::from_raw_fd(fds[0]),
            std::fs::File::from_raw_fd(fds[1]),
        )
    }
}

/// Mark every descriptor from 3 up close-on-exec. Async-signal-safe.
fn mark_inherited_descriptors_cloexec(limit: libc::c_int) {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: close_range with CLOSE_RANGE_CLOEXEC only sets a flag on
        // this process's descriptors; it frees nothing. Linux 5.11 and later
        // support it; older kernels return ENOSYS or EINVAL and the loop
        // below does the same job.
        let done = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            )
        } == 0;
        if done {
            return;
        }
    }
    for fd in 3..limit {
        // SAFETY: fcntl on a number that is not an open descriptor fails with
        // EBADF and changes nothing. FD_CLOEXEC is the only descriptor flag,
        // so setting it outright loses nothing.
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
    }
}

/// One-time compatibility fallback for a protocol-v1 peer that cannot drain:
/// send it SIGTERM.
///
/// The signal reaches whichever process has `pid` now. Take the PID from the
/// credentials of a live connection to that peer, and prefer draining: a PID
/// can be reused once its process has exited.
pub fn terminate_legacy_peer(pid: crate::ProcessId) -> io::Result<()> {
    // A PID above i32::MAX would turn negative and address a process group.
    let pid = libc::pid_t::try_from(pid.get())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "PID out of range"))?;
    // SAFETY: kill takes two integers and dereferences nothing; `pid` is
    // positive, so it names one process rather than a group.
    if unsafe { libc::kill(pid, libc::SIGTERM) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Wait for this process to be asked to stop.
///
/// The future completes on SIGTERM or SIGINT on Unix. On Windows it completes
/// on Ctrl+C, or when the console closes, the user logs off or the system
/// shuts down.
///
/// Handlers are installed before this returns, so a request that arrives
/// afterwards is not lost even if the future has not been polled yet. On Unix,
/// SIGTERM and SIGINT then no longer end the process by themselves, even after
/// the future is dropped: the caller decides when to exit.
///
/// On Windows the future listens to Tokio's console streams. For close,
/// logoff and shutdown Tokio's handler does not return while a listener
/// exists, so the process runs until it exits on its own or until Windows'
/// timeout for the event ends it, and `local::windows::session_end_requested`
/// reports the event once the future completes on it.
///
/// Call it inside a Tokio runtime with I/O enabled (`enable_io` or
/// `enable_all`); it panics outside one.
#[cfg(feature = "async")]
pub fn shutdown_signal() -> io::Result<impl Future<Output = ()> + Send + 'static> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

impl super::peer::PeerCredentials for UnixDuplex {
    fn credentials(&self) -> io::Result<crate::peer::Credentials> {
        fd_credentials(self.stream.as_raw_fd())
    }
}

impl Duplex for UnixDuplex {
    type Reader = UnixReader;
    type Writer = UnixWriter;

    /// Make one connection attempt bounded by the caller's absolute deadline.
    fn connect_once_until(path: &Endpoint, deadline: Instant) -> Result<Self, ConnectError> {
        // `SockAddr::unix` would refuse it with an invalid argument, which read
        // as a timeout and was retried until the deadline.
        if crate::socket_path::check_socket_path(path).is_err() {
            return Err(ConnectError::EndpointTooLong);
        }
        let connect = || -> io::Result<UnixStream> {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
            socket.connect_timeout(&socket2::SockAddr::unix(path)?, remaining)?;
            let fd: std::os::fd::OwnedFd = socket.into();
            let stream = UnixStream::from(fd);
            stream.peer_addr()?;
            Ok(stream)
        };
        connect()
            .map(|stream| Self {
                stream,
                read_deadline: Cell::new(None),
            })
            .map_err(|error| super::connect_error(&error))
    }

    /// Arm one absolute deadline for the whole session-establishment phase.
    fn set_read_deadline(&self, timeout: Option<Duration>) -> io::Result<()> {
        let deadline = timeout
            .map(|duration| {
                Instant::now().checked_add(duration).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "read deadline overflow")
                })
            })
            .transpose()?;
        self.stream.set_nonblocking(deadline.is_some())?;
        self.read_deadline.set(deadline);
        Ok(())
    }

    fn split(self) -> io::Result<(Self::Reader, Self::Writer)> {
        let deadline = self.read_deadline.get();
        let writer = self.stream.try_clone()?;
        let setup = Arc::new(Setup {
            active: AtomicBool::new(deadline.is_some()),
            transition: Mutex::new(()),
        });
        Ok((
            UnixReader {
                stream: self.stream,
                read_deadline: deadline,
                setup: Arc::clone(&setup),
            },
            UnixWriter {
                stream: writer,
                deadline,
                setup,
            },
        ))
    }
}

// Only setup-mode transitions serialize with setup writes. Ordinary transport
// I/O never acquires this mutex, and a read never holds a writer's lock.
struct Setup {
    active: AtomicBool,
    transition: Mutex<()>,
}

/// Unix receive half with an optional absolute setup deadline.
pub struct UnixReader {
    stream: UnixStream,
    read_deadline: Option<Instant>,
    setup: Arc<Setup>,
}

impl ReadHalf for UnixReader {
    /// Return to ordinary blocking reads and writes before entering the byte
    /// pump.
    fn clear_read_deadline(&mut self) -> io::Result<()> {
        let _transition = self
            .setup
            .transition
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.stream.set_nonblocking(false)?;
        self.read_deadline = None;
        self.setup.active.store(false, Ordering::Release);
        Ok(())
    }
}

impl Read for UnixReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(deadline) = self.read_deadline else {
            return self.stream.read(buf);
        };
        read_until(&self.stream, buf, deadline)
    }
}

fn establishment_timeout() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "Unix-socket session establishment timed out",
    )
}

/// Unix send half; shutdown leaves the receive direction alive.
pub struct UnixWriter {
    stream: UnixStream,
    deadline: Option<Instant>,
    setup: Arc<Setup>,
}

impl Write for UnixWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.setup.active.load(Ordering::Acquire) {
            return self.stream.write(buf);
        }
        let transition = self
            .setup
            .transition
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if self.setup.active.load(Ordering::Acquire) {
            let deadline = self.deadline.expect("setup has a deadline");
            write_until(&self.stream, buf, deadline)
        } else {
            drop(transition);
            self.stream.write(buf)
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        // A socket keeps no user-space buffer, so there is nothing to flush.
        Ok(())
    }
}

impl WriteHalf for UnixWriter {
    fn shutdown_write(&mut self) -> io::Result<()> {
        self.stream.shutdown(Shutdown::Write)
    }
}

impl Read for UnixDuplex {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.read_deadline.get() {
            Some(deadline) => read_until(&self.stream, buf, deadline),
            None => self.stream.read(buf),
        }
    }
}

impl Write for UnixDuplex {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.read_deadline.get() {
            Some(deadline) => write_until(&self.stream, buf, deadline),
            None => self.stream.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        // A socket keeps no user-space buffer, so there is nothing to flush.
        Ok(())
    }
}

fn read_until(stream: &UnixStream, bytes: &mut [u8], deadline: Instant) -> io::Result<usize> {
    if bytes.is_empty() {
        return Ok(0);
    }
    let fd = stream.as_raw_fd();
    bounded_io(fd, libc::POLLIN, deadline, || {
        // SAFETY: the owned socket and writable slice stay alive through recv.
        unsafe {
            libc::recv(
                fd,
                bytes.as_mut_ptr().cast(),
                bytes.len(),
                libc::MSG_DONTWAIT,
            )
        }
    })
}
fn write_until(stream: &UnixStream, bytes: &[u8], deadline: Instant) -> io::Result<usize> {
    if bytes.is_empty() {
        return Ok(0);
    }
    let fd = stream.as_raw_fd();
    bounded_io(fd, libc::POLLOUT, deadline, || {
        // SAFETY: the owned socket and immutable slice stay alive through send.
        // Setup holds the socket in nonblocking mode; the transition guard
        // prevents clearing that mode during this write. MSG_NOSIGNAL avoids SIGPIPE.
        unsafe {
            libc::send(
                fd,
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        }
    })
}
fn bounded_io(
    fd: RawFd,
    events: libc::c_short,
    deadline: Instant,
    mut operation: impl FnMut() -> isize,
) -> io::Result<usize> {
    loop {
        if Instant::now() >= deadline {
            return Err(establishment_timeout());
        }
        let count = operation();
        if count >= 0 {
            if Instant::now() >= deadline {
                return Err(establishment_timeout());
            }
            return Ok(count as usize);
        }
        let error = io::Error::last_os_error();
        match error.kind() {
            io::ErrorKind::Interrupted => continue,
            io::ErrorKind::WouldBlock => {}
            _ => return Err(error),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let millis = remaining.as_millis().max(1).min(i32::MAX as u128) as i32;
        let mut poll = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        // SAFETY: poll receives one live, initialized entry for this owned socket.
        let result = unsafe { libc::poll(&mut poll, 1, millis) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        // recv/send remains nonblocking after readiness, including spurious wakeups.
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_minus_one_is_a_failed_call() {
        assert_eq!(super::checked(0).unwrap(), 0);
        assert_eq!(super::checked(1).unwrap(), 1);
        assert_eq!(super::checked(3).unwrap(), 3);
        assert!(super::checked(-1).is_err());
    }

    use super::*;
    use crate::local::peer::PeerCredentials as _;
    use std::os::unix::net::UnixListener;

    #[test]
    fn a_closed_peer_does_not_hide_the_buffered_final_response() {
        let (stream, mut peer) = UnixStream::pair().unwrap();
        let duplex = UnixDuplex {
            stream,
            read_deadline: Cell::new(None),
        };
        duplex
            .set_read_deadline(Some(Duration::from_secs(1)))
            .unwrap();
        let (mut read, _write) = duplex.split().unwrap();
        peer.write_all(b"final response").unwrap();
        drop(peer);
        let mut bytes = Vec::new();
        read.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"final response");
        read.clear_read_deadline().unwrap();
    }

    #[test]
    fn generic_code_runs_setup_unsplit_and_leaves_it_after_the_split() {
        let setup = Duration::from_millis(200);
        let (stream, peer) = UnixStream::pair().unwrap();
        let peer = std::thread::spawn(move || crate::local::test_setup_peer(peer, setup));
        let duplex = UnixDuplex {
            stream,
            read_deadline: Cell::new(None),
        };
        crate::local::test_setup_then_steady_state(duplex, setup);
        peer.join().unwrap();
    }

    #[test]
    fn an_unsplit_socket_also_honors_its_setup_deadline() {
        let (stream, _peer) = UnixStream::pair().unwrap();
        let mut duplex = UnixDuplex {
            stream,
            read_deadline: Cell::new(None),
        };
        duplex
            .set_read_deadline(Some(Duration::from_millis(10)))
            .unwrap();
        let started = Instant::now();
        assert_eq!(
            duplex.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    #[ignore = "child fixture for legacy peer termination"]
    fn legacy_peer_waits_for_input() {
        let mut byte = [0];
        std::io::stdin().read_exact(&mut byte).unwrap();
    }

    #[test]
    fn legacy_termination_signals_only_its_child_and_reports_os_failures() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "local::unix::tests::legacy_peer_waits_for_input",
                "--ignored",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut child = crate::Candidate::new(child);
        terminate_legacy_peer(child.id()).unwrap();
        let status = child
            .wait_until(Instant::now() + Duration::from_secs(10))
            .unwrap()
            .unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(libc::SIGTERM));
        let missing = crate::ProcessId::new(i32::MAX as u32).unwrap();
        assert_eq!(
            terminate_legacy_peer(missing).unwrap_err().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    #[test]
    fn terminating_a_pid_outside_the_process_range_is_refused() {
        let error = terminate_legacy_peer(crate::ProcessId::new(u32::MAX).unwrap()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn process_state_reports_alive_exited_and_unknown() {
        use super::super::{ProcessState, process_has_exited, process_state};
        use crate::ProcessId;
        assert_eq!(process_state(ProcessId::current()), ProcessState::Alive);
        assert_eq!(
            process_state(ProcessId::new(u32::MAX).unwrap()),
            ProcessState::Unknown
        );
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = ProcessId::of(&child);
        child.wait().unwrap();
        // Reaped, so the PID is gone (barring reuse within this test).
        assert_eq!(process_state(pid), ProcessState::Exited);
        assert!(process_has_exited(pid));
    }

    /// Hand `fd` back to an owner after a refused take.
    fn reclaim(fd: RawFd) {
        use std::os::fd::{FromRawFd, OwnedFd};
        // SAFETY: the test owned `fd` and the refused take did not close it.
        drop(unsafe { OwnedFd::from_raw_fd(fd) });
    }

    #[test]
    fn only_the_write_end_of_a_pipe_is_taken_as_a_readiness_channel() {
        use std::os::fd::{IntoRawFd, OwnedFd};
        for value in ["", "x", "-1", "0", "1", "2"] {
            // SAFETY: refused before any descriptor is touched.
            let error = unsafe { take_ready_descriptor(value) }.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{value:?}");
        }

        let file = tempfile::tempfile().unwrap().into_raw_fd();
        // SAFETY: the test owns `file`, and a refused take leaves it alone.
        let error = unsafe { take_ready_descriptor(&file.to_string()) }.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        reclaim(file);

        let (reader, writer) = std::io::pipe().unwrap();
        let read_end = OwnedFd::from(reader).into_raw_fd();
        // SAFETY: the test owns `read_end`, and a refused take leaves it alone.
        let error = unsafe { take_ready_descriptor(&read_end.to_string()) }.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        reclaim(read_end);
        drop(writer);
    }

    #[test]
    fn a_taken_readiness_channel_is_not_inherited_and_carries_messages() {
        use std::os::fd::{IntoRawFd, OwnedFd};
        let (mut reader, writer) = std::io::pipe().unwrap();
        let write_end = OwnedFd::from(writer);
        // SAFETY: clears close-on-exec on an open descriptor this test owns,
        // as the launcher's child sees its channel end after the exec.
        let cleared = unsafe { libc::fcntl(write_end.as_raw_fd(), libc::F_SETFD, 0) };
        assert_ne!(cleared, -1);
        let write_end = write_end.into_raw_fd();
        // SAFETY: the test gave up ownership of `write_end` just above.
        let mut pipe = unsafe { take_ready_descriptor(&write_end.to_string()) }.unwrap();
        // SAFETY: F_GETFD only reads the descriptor's flags.
        let flags = unsafe { libc::fcntl(write_end, libc::F_GETFD) };
        assert_ne!(
            flags & libc::FD_CLOEXEC,
            0,
            "programs the daemon starts would hold it"
        );
        pipe.write_all(b"ready\n").unwrap();
        let mut received = [0u8; 6];
        reader.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"ready\n");
    }

    #[cfg(feature = "launch")]
    #[test]
    fn a_readiness_pipe_leaves_the_standard_streams_alone() {
        let (_reader, _stop, child_end) = ready_pipe().unwrap();
        let fd = child_end.as_raw_fd();
        assert!(fd > 2, "{fd}");
        // SAFETY: F_GETFD only reads the descriptor's flags.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert_ne!(
            flags & libc::FD_CLOEXEC,
            0,
            "another child could inherit it"
        );
    }

    #[cfg(feature = "launch")]
    #[test]
    fn a_readiness_reader_reads_until_the_daemon_closes_or_the_stop_is_dropped() {
        let (mut reader, _stop, child_end) = ready_pipe().unwrap();
        let mut daemon = std::io::PipeWriter::from(child_end);
        daemon.write_all(b"ready\n").unwrap();
        drop(daemon);
        let mut received = Vec::new();
        reader.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"ready\n");

        // The daemon holds its end and says nothing: only the stop can end
        // this read.
        let (mut reader, stop, child_end) = ready_pipe().unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(reader.read(&mut [0u8; 8]).map_err(|error| error.kind()));
        });
        drop(stop);
        let read = finished.recv_timeout(Duration::from_secs(20));
        drop(child_end);
        assert_eq!(read, Ok(Err(io::ErrorKind::Other)));
    }

    #[test]
    fn the_signal_fallback_reports_alive_exited_and_unknown() {
        use super::super::ProcessState;
        assert_eq!(signal_state(std::process::id()), ProcessState::Alive);
        assert_eq!(signal_state(0), ProcessState::Unknown);
        assert_eq!(signal_state(u32::MAX), ProcessState::Unknown);
        // The largest PID kill(2) can name as one process is still asked
        // about; one more would turn negative and name a process group.
        assert_eq!(signal_state(i32::MAX as u32), ProcessState::Exited);
        assert_eq!(signal_state(i32::MAX as u32 + 1), ProcessState::Unknown);
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        assert_eq!(signal_state(pid), ProcessState::Exited);
    }

    /// Linux reads a zombie's state from /proc, so the fallback reports it.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_signal_fallback_reports_an_unreaped_child_as_exited_on_linux() {
        use super::super::{ProcessHandle, ProcessState};
        let mut child = std::process::Command::new("true").spawn().unwrap();
        ProcessHandle::for_child(&child).unwrap().wait().unwrap();
        assert_eq!(signal_state(child.id()), ProcessState::Exited);
        child.wait().unwrap();
    }

    #[cfg(feature = "launch")]
    #[test]
    fn a_new_session_child_is_watched_from_its_spawn() {
        let mut command = std::process::Command::new("true");
        let (mut child, mut exit) = spawn_in_new_session_watched(&mut command, None).unwrap();
        assert_eq!(exit.pid(), crate::ProcessId::of(&child));
        exit.wait().unwrap();
        assert!(child.wait().unwrap().success());
    }

    #[test]
    fn a_failed_watch_stops_the_child_and_returns_the_error() {
        let mut command = std::process::Command::new("sleep");
        command.arg("30");
        let mut pid = None;
        let error = spawn_then(&mut command, |child| {
            pid = Some(crate::ProcessId::of(child));
            Err::<(), _>(io::Error::other("watch failed"))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "watch failed");
        // Stopped and reaped: no process has the PID any more.
        assert_eq!(
            super::super::process_state(pid.unwrap()),
            super::super::ProcessState::Exited
        );
    }

    /// Run the ignored test `name` alone in a new process of this test
    /// binary, and fail if it fails.
    ///
    /// SIGCHLD's action is process-wide. Changed while other tests run as
    /// threads of one process, as `cargo test` runs them, it would have the
    /// kernel reap their children before they wait for them.
    fn in_own_process(name: &str) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("local::unix::tests::{name}"),
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{name} failed: {}\n{stdout}{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        // A filter that matches nothing also exits successfully.
        assert!(stdout.contains("1 passed"), "{name} did not run:\n{stdout}");
    }

    /// SIGCHLD's action, read with sigaction(2).
    fn sigchld_action() -> libc::sigaction {
        let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
        // SAFETY: a null new action only reads the current one into `action`.
        let read = unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), action.as_mut_ptr()) };
        assert_eq!(read, 0);
        // SAFETY: sigaction succeeded, so it initialised `action`.
        unsafe { action.assume_init() }
    }

    /// Install `action` for SIGCHLD.
    fn install_sigchld(action: &libc::sigaction) {
        // SAFETY: `action` is SIG_DFL, SIG_IGN or `on_child_exit`, which does
        // nothing and so is safe to run as a handler.
        let set = unsafe { libc::sigaction(libc::SIGCHLD, action, std::ptr::null_mut()) };
        assert_eq!(set, 0);
    }

    /// A host's own SIGCHLD handler, installed as Tokio's is: three
    /// arguments, `SA_SIGINFO` and more flags, and a mask.
    fn install_host_handler(extra_flags: libc::c_int) -> libc::sigaction {
        extern "C" fn on_child_exit(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
        }
        let mut action = disposition(libc::SIG_DFL);
        action.sa_sigaction = on_child_exit as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_SIGINFO | libc::SA_NOCLDSTOP | libc::SA_RESTART | extra_flags;
        // SAFETY: sigaddset only writes the set it is given.
        let added = unsafe { libc::sigaddset(&mut action.sa_mask, libc::SIGUSR1) };
        assert_eq!(added, 0);
        install_sigchld(&action);
        sigchld_action()
    }

    /// Whether `left` and `right` install the same handler, flags and mask.
    fn same_action(left: &libc::sigaction, right: &libc::sigaction) -> bool {
        let masked = |action: &libc::sigaction, signal| {
            // SAFETY: sigismember only reads the set it is given.
            unsafe { libc::sigismember(&action.sa_mask, signal) }
        };
        left.sa_sigaction == right.sa_sigaction
            && left.sa_flags == right.sa_flags
            && [libc::SIGUSR1, libc::SIGUSR2, libc::SIGTERM, libc::SIGHUP]
                .into_iter()
                .all(|signal| masked(left, signal) == masked(right, signal))
    }

    /// Block until `child` has exited, leaving it unreaped.
    fn wait_for_exit_unreaped(child: &std::process::Child) -> io::Result<()> {
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        loop {
            // SAFETY: `info` is a writable siginfo_t. WNOWAIT leaves the
            // child waitable, so its owner still reaps it.
            let waited = unsafe {
                libc::waitid(
                    libc::P_PID,
                    child.id() as libc::id_t,
                    info.as_mut_ptr(),
                    libc::WEXITED | libc::WNOWAIT,
                )
            };
            match checked(waited) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                other => return other.map(drop),
            }
        }
    }

    /// Whether `pid` is still an unreaped child of this process. Reaps it.
    fn reap_zombie(pid: u32) -> bool {
        let pid = pid as libc::pid_t;
        // SAFETY: a null status is allowed and WNOHANG makes this return at
        // once.
        let reaped = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
        reaped == pid
    }

    #[test]
    fn a_spawn_keeps_the_hosts_sigchld_handler_flags_and_mask() {
        in_own_process("a_spawn_keeps_the_hosts_sigchld_handler_flags_and_mask_fixture");
    }

    #[test]
    #[ignore = "child fixture: changes the process-wide SIGCHLD action"]
    fn a_spawn_keeps_the_hosts_sigchld_handler_flags_and_mask_fixture() {
        let host = install_host_handler(0);
        let mut command = std::process::Command::new("true");
        let mut child = spawn_with_child_waiting(&mut command).unwrap();
        assert!(child.wait().unwrap().success());
        assert!(
            same_action(&sigchld_action(), &host),
            "the spawn replaced the host's SIGCHLD action"
        );
        // A failed exec takes the same path.
        let mut missing = std::process::Command::new("/nonexistent/kunobi-daemon-test");
        assert!(spawn_with_child_waiting(&mut missing).is_err());
        assert!(same_action(&sigchld_action(), &host));
    }

    #[test]
    fn a_hosts_sigchld_handler_stays_installed_during_the_spawn() {
        in_own_process("a_hosts_sigchld_handler_stays_installed_during_the_spawn_fixture");
    }

    #[test]
    #[ignore = "child fixture: changes the process-wide SIGCHLD action"]
    fn a_hosts_sigchld_handler_stays_installed_during_the_spawn_fixture() {
        let host = install_host_handler(0);
        let mut command = std::process::Command::new("true");
        let (mut child, during) = spawn_then(&mut command, |_| Ok(sigchld_action())).unwrap();
        assert!(child.wait().unwrap().success());
        assert!(
            same_action(&during, &host),
            "child exits during the spawn would not reach the host's handler"
        );
    }

    #[test]
    fn an_ignoring_process_waits_for_its_spawn_and_reaps_it_afterwards() {
        in_own_process("an_ignoring_process_waits_for_its_spawn_and_reaps_it_afterwards_fixture");
    }

    #[test]
    #[ignore = "child fixture: changes the process-wide SIGCHLD action"]
    fn an_ignoring_process_waits_for_its_spawn_and_reaps_it_afterwards_fixture() {
        auto_reap_children().unwrap();
        let mut command = std::process::Command::new("true");
        let (child, during) = spawn_then(&mut command, |child| {
            // Exits while waitable, so it is a zombie until reaped.
            wait_for_exit_unreaped(child)?;
            Ok(sigchld_action())
        })
        .unwrap();
        assert_eq!(during.sa_sigaction, libc::SIG_DFL);
        assert_eq!(sigchld_action().sa_sigaction, libc::SIG_IGN);
        assert!(!reap_zombie(child.id()), "the spawn left a zombie");
    }

    #[test]
    fn a_process_with_nocldwait_waits_for_its_spawn_and_gets_its_action_back() {
        in_own_process(
            "a_process_with_nocldwait_waits_for_its_spawn_and_gets_its_action_back_fixture",
        );
    }

    #[test]
    #[ignore = "child fixture: changes the process-wide SIGCHLD action"]
    fn a_process_with_nocldwait_waits_for_its_spawn_and_gets_its_action_back_fixture() {
        let host = install_host_handler(libc::SA_NOCLDWAIT);
        let mut command = std::process::Command::new("true");
        let (child, during) = spawn_then(&mut command, |child| {
            wait_for_exit_unreaped(child)?;
            Ok(sigchld_action())
        })
        .unwrap();
        assert_eq!(during.sa_sigaction, libc::SIG_DFL);
        assert_eq!(during.sa_flags & libc::SA_NOCLDWAIT, 0);
        assert!(same_action(&sigchld_action(), &host));
        assert!(!reap_zombie(child.id()), "the spawn left a zombie");
    }

    #[test]
    fn only_ignoring_sigchld_or_nocldwait_reaps_children() {
        assert!(!reaps_children(&disposition(libc::SIG_DFL)));
        assert!(reaps_children(&disposition(libc::SIG_IGN)));
        let mut no_wait = disposition(libc::SIG_DFL);
        no_wait.sa_flags = libc::SA_NOCLDWAIT;
        assert!(reaps_children(&no_wait));
        let mut stop_only = disposition(libc::SIG_DFL);
        stop_only.sa_flags = libc::SA_NOCLDSTOP;
        assert!(!reaps_children(&stop_only));
    }

    #[test]
    fn restoring_child_waiting_clears_an_ignored_sigchld() {
        in_own_process("restoring_child_waiting_clears_an_ignored_sigchld_fixture");
    }

    #[test]
    #[ignore = "child fixture: changes the process-wide SIGCHLD action"]
    fn restoring_child_waiting_clears_an_ignored_sigchld_fixture() {
        auto_reap_children().unwrap();
        assert_eq!(sigchld_action().sa_sigaction, libc::SIG_IGN);
        restore_child_waiting().unwrap();
        let action = sigchld_action();
        assert_eq!(action.sa_sigaction, libc::SIG_DFL);
        assert!(!reaps_children(&action));
    }

    /// Run `reap_exited_children` on another thread, and fail if it has not
    /// returned in 20 s rather than hang the test.
    fn reap_within_bound() {
        let (done, returned) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            reap_exited_children();
            let _ = done.send(());
        });
        returned
            .recv_timeout(Duration::from_secs(20))
            .expect("reaping did not return");
    }

    #[test]
    fn reaping_takes_every_exited_child_and_leaves_running_ones() {
        in_own_process("reaping_takes_every_exited_child_and_leaves_running_ones_fixture");
    }

    #[test]
    #[ignore = "child fixture: reaps any child of the process"]
    #[expect(
        clippy::zombie_processes,
        reason = "The reaping under test waits for the exited children."
    )]
    fn reaping_takes_every_exited_child_and_leaves_running_ones_fixture() {
        let first = std::process::Command::new("true").spawn().unwrap();
        let second = std::process::Command::new("true").spawn().unwrap();
        wait_for_exit_unreaped(&first).unwrap();
        wait_for_exit_unreaped(&second).unwrap();
        let mut running = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();

        reap_within_bound();

        assert!(!reap_zombie(first.id()), "the first zombie was left");
        assert!(!reap_zombie(second.id()), "the second zombie was left");
        running.kill().unwrap();
        assert!(running.wait().is_ok(), "a running child was reaped");
        // With no children left at all, it still returns.
        reap_within_bound();
    }

    #[test]
    fn the_descriptor_limit_follows_the_soft_limit() {
        in_own_process("the_descriptor_limit_follows_the_soft_limit_fixture");
    }

    #[test]
    #[ignore = "child fixture: changes the process-wide descriptor limit"]
    fn the_descriptor_limit_follows_the_soft_limit_fixture() {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a valid output slot for getrlimit.
        let read = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
        assert_eq!(read, 0);
        // Below every default soft limit, and below any hard limit.
        limit.rlim_cur = 200;
        // SAFETY: setrlimit only reads `limit`.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
        assert_eq!(descriptor_limit(), 200);
    }

    #[test]
    fn a_setup_write_to_a_closed_peer_fails_without_sigpipe() {
        in_own_process("a_setup_write_to_a_closed_peer_fails_without_sigpipe_fixture");
    }

    #[test]
    #[ignore = "child fixture: restores the default SIGPIPE action"]
    fn a_setup_write_to_a_closed_peer_fails_without_sigpipe_fixture() {
        // Rust programs ignore SIGPIPE; a host written another way may not,
        // and the signal's default action ends the process.
        // SAFETY: SIG_DFL runs no code of this process.
        let previous = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        assert_ne!(previous, libc::SIG_ERR);
        let (stream, peer) = UnixStream::pair().unwrap();
        drop(peer);
        let mut duplex = UnixDuplex {
            stream,
            read_deadline: Cell::new(None),
        };
        duplex
            .set_read_deadline(Some(Duration::from_secs(10)))
            .unwrap();
        assert_eq!(
            duplex.write(b"x").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    /// Set `errno` as a failed call does.
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    fn set_errno(value: libc::c_int) {
        // SAFETY: the location is this thread's errno, valid for the thread's
        // life.
        unsafe {
            #[cfg(target_os = "linux")]
            let location = libc::__errno_location();
            #[cfg(target_vendor = "apple")]
            let location = libc::__error();
            *location = value;
        }
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[test]
    fn an_interrupted_send_or_receive_is_tried_again() {
        let mut calls = 0;
        let deadline = Instant::now() + Duration::from_secs(30);
        let result = bounded_io(-1, libc::POLLIN, deadline, || {
            calls += 1;
            if calls == 1 {
                set_errno(libc::EINTR);
                -1
            } else {
                3
            }
        });
        assert_eq!(result.unwrap(), 3);
        assert_eq!(calls, 2);
    }

    #[test]
    fn a_signal_while_waiting_for_the_peer_does_not_end_the_wait() {
        in_own_process("a_signal_while_waiting_for_the_peer_does_not_end_the_wait_fixture");
    }

    #[test]
    #[ignore = "child fixture: installs a SIGUSR1 handler"]
    fn a_signal_while_waiting_for_the_peer_does_not_end_the_wait_fixture() {
        extern "C" fn on_signal(_: libc::c_int) {}
        // Without SA_RESTART, so a signal interrupts the wait with EINTR.
        let mut action = disposition(libc::SIG_DFL);
        action.sa_sigaction = on_signal as *const () as libc::sighandler_t;
        // SAFETY: `on_signal` does nothing, so it is safe to run as a handler.
        let set = unsafe { libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut()) };
        assert_eq!(set, 0);

        let (stream, mut peer) = UnixStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        // SAFETY: pthread_self only names the calling thread.
        let reader = unsafe { libc::pthread_self() } as usize;
        let signaller = std::thread::spawn(move || {
            // The reader spends nearly all of this in poll, so these signals
            // land there.
            for _ in 0..100 {
                // SAFETY: the reader thread joins this one before it ends, so
                // the thread it names is alive.
                let sent = unsafe { libc::pthread_kill(reader as libc::pthread_t, libc::SIGUSR1) };
                assert_eq!(sent, 0);
                #[expect(
                    clippy::disallowed_methods,
                    reason = "Spaces the signals out so the reader is back in poll for the next."
                )]
                std::thread::sleep(Duration::from_millis(2));
            }
            peer.write_all(b"late").unwrap();
            peer
        });
        let mut bytes = [0u8; 4];
        let read = read_until(
            &stream,
            &mut bytes,
            Instant::now() + Duration::from_secs(30),
        );
        let _peer = signaller.join().unwrap();
        assert_eq!(read.unwrap(), 4);
        assert_eq!(&bytes, b"late");
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    #[test]
    fn a_socket_option_of_another_size_is_refused() {
        let (stream, _peer) = UnixStream::pair().unwrap();
        let fd = stream.as_raw_fd();
        // SAFETY: SO_TYPE returns an int; any bytes are a valid int array.
        let kind: libc::c_int =
            unsafe { socket_option(fd, libc::SOL_SOCKET, libc::SO_TYPE) }.unwrap();
        assert_eq!(kind, libc::SOCK_STREAM);
        // An int read where three were expected, as SO_PEERCRED's number on
        // Linux powerpc names SO_SNDLOWAT and returned four bytes of a ucred.
        // SAFETY: as above.
        let error =
            unsafe { socket_option::<[libc::c_int; 3]>(fd, libc::SOL_SOCKET, libc::SO_TYPE) }
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    /// Spawn `command` in a new session and check that the child leads its
    /// own session and process group.
    fn assert_spawns_a_session_leader(command: &mut std::process::Command) {
        let mut child = spawn_in_new_session(command).unwrap();
        let pid = child.id() as i32;
        // SAFETY: both only read the session and group IDs of a live PID
        // (our child, not yet waited) and of this process (0).
        let (child_sid, child_pgid, own_sid) =
            unsafe { (libc::getsid(pid), libc::getpgid(pid), libc::getsid(0)) };
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(child_sid, pid, "not a session leader");
        assert_eq!(child_pgid, pid, "not a process group leader");
        assert_ne!(child_sid, own_sid, "still in the caller's session");
    }

    #[test]
    fn a_new_session_child_leads_its_own_session_and_process_group() {
        let mut command = std::process::Command::new("sleep");
        command.arg("30");
        assert_spawns_a_session_leader(&mut command);
    }

    #[test]
    fn a_command_spawned_in_a_new_session_twice_starts_both_children() {
        // Each spawn adds a hook, so the second child ran setsid twice and the
        // second call failed with EPERM.
        let mut command = std::process::Command::new("sleep");
        command.arg("30");
        assert_spawns_a_session_leader(&mut command);
        assert_spawns_a_session_leader(&mut command);
        assert_spawns_a_session_leader(&mut command);
    }

    #[test]
    fn a_command_with_its_own_process_group_still_gets_a_new_session() {
        // process_group(0) runs before the hook and makes the child a group
        // leader, which setsid refuses with EPERM.
        use std::os::unix::process::CommandExt;
        let mut command = std::process::Command::new("sleep");
        command.arg("30").process_group(0);
        assert_spawns_a_session_leader(&mut command);
    }

    #[test]
    fn a_process_this_user_may_not_signal_is_alive_not_exited() {
        use super::super::ProcessState;
        assert_eq!(liveness_from_errno(Some(libc::EPERM)), ProcessState::Alive);
        assert_eq!(liveness_from_errno(Some(libc::ESRCH)), ProcessState::Exited);
        assert_eq!(
            liveness_from_errno(Some(libc::EINVAL)),
            ProcessState::Unknown
        );
        assert_eq!(liveness_from_errno(None), ProcessState::Unknown);
    }

    fn temp_socket(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "daemon-transport-test-{}-{}.sock",
            std::process::id(),
            name
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn setup_write_deadline_bounds_a_peer_that_never_reads() {
        let path = temp_socket("write-deadline");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let (release, wait) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (_peer, _) = listener.accept().unwrap();
            let _ = wait.recv_timeout(Duration::from_secs(2));
        });
        let transport = UnixDuplex::connect(&path).unwrap();
        assert!(transport.credentials().unwrap().same_user);
        transport
            .set_read_deadline(Some(Duration::from_millis(100)))
            .unwrap();
        let (_read, mut write) = transport.split().unwrap();
        let error = write.write_all(&vec![0; 16 << 20]).unwrap_err();
        release.send(()).ok();
        server.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn clearing_setup_restores_writes_after_the_original_deadline() {
        let (stream, mut peer) = UnixStream::pair().unwrap();
        let transport = UnixDuplex {
            stream,
            read_deadline: Cell::new(None),
        };
        assert!(transport.credentials().unwrap().same_user);
        assert!(fd_credentials(-1).is_err());
        transport
            .set_read_deadline(Some(Duration::from_millis(1)))
            .unwrap();
        let (mut read, mut write) = transport.split().unwrap();
        read.clear_read_deadline().unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "The test must read after the cleared socket deadline has passed."
        )]
        std::thread::sleep(Duration::from_millis(5));
        write.write_all(b"long job").unwrap();
        let mut bytes = [0; 8];
        peer.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"long job");
    }

    #[test]
    fn an_absent_socket_times_out_rather_than_hanging() {
        let path = temp_socket("absent");
        let started = Instant::now();
        // A short budget: the point is that it gives up, not how long it waits.
        let err = UnixDuplex::connect_until(&path, Instant::now() + Duration::from_millis(150));
        assert_eq!(err.err(), Some(ConnectError::ConnectTimeout));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "connect did not respect its deadline"
        );
    }

    #[test]
    fn an_overlong_endpoint_fails_at_once_instead_of_timing_out() {
        // It used to read as a timeout and be retried for the whole budget.
        let path = std::path::PathBuf::from(format!(
            "/{}",
            "a".repeat(super::super::unix_socket::MAX_PATH_BYTES)
        ));
        let started = Instant::now();
        let err = UnixDuplex::connect_until(&path, Instant::now() + Duration::from_secs(5));
        assert_eq!(err.err(), Some(ConnectError::EndpointTooLong));
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "it retried a path that cannot work"
        );
    }

    #[test]
    fn a_listening_socket_connects_and_splits() {
        let path = temp_socket("listen");
        let listener = UnixListener::bind(&path).unwrap();

        let accept = std::thread::spawn(move || listener.accept().map(|(s, _)| s));

        let duplex = UnixDuplex::connect(&path).expect("connect");
        let (mut r, mut w) = duplex.split().expect("split");

        let mut server = accept.join().unwrap().unwrap();

        w.write_all(b"ping").unwrap();
        w.shutdown_write().unwrap();

        let mut got = [0u8; 4];
        server.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
        // The writer is still open, so only the half-close ends the stream.
        server
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        assert_eq!(server.read(&mut [0u8; 1]).unwrap(), 0, "no end of stream");

        // The half-close must not have torn down the reply direction.
        server.write_all(b"pong").unwrap();
        drop(server);

        let mut back = Vec::new();
        r.read_to_end(&mut back).unwrap();
        assert_eq!(back, b"pong");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_two_halves_are_independent_file_descriptors() {
        // If `split` handed back the same fd behind a lock, the parked read
        // below would block the write and this test would hang.
        let path = temp_socket("split");
        let listener = UnixListener::bind(&path);
        let accept = std::thread::spawn(move || listener.unwrap().accept().map(|(s, _)| s));

        let (mut r, mut w) = UnixDuplex::connect(&path).unwrap().split().unwrap();
        let mut server = accept.join().unwrap().unwrap();

        let reader = std::thread::spawn(move || {
            let mut buf = [0u8; 4];
            r.read_exact(&mut buf).map(|_| buf)
        });

        // Written while the reader thread is parked in `read`.
        w.write_all(b"up__").unwrap();
        let mut got = [0u8; 4];
        server.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"up__");

        server.write_all(b"down").unwrap();
        assert_eq!(&reader.join().unwrap().unwrap(), b"down");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_deadline_bounds_a_peer_that_never_answers_the_preamble() {
        // The wedge this exists for: the kernel completed the connection, so
        // `connect` succeeded, but nothing ever writes an acknowledgement.
        // Without the deadline the relay would park here forever during client setup.
        let path = temp_socket("silent");
        let listener = UnixListener::bind(&path).unwrap();
        let accept = std::thread::spawn(move || listener.accept().map(|(s, _)| s));

        let duplex = UnixDuplex::connect(&path).expect("the kernel-level connect succeeds");
        duplex
            .set_read_deadline(Some(Duration::from_millis(100)))
            .expect("arm");
        let mut server = accept.join().unwrap().unwrap();

        let (mut r, mut w) = duplex.split().expect("split");
        let started = Instant::now();
        let outcome = crate::local::test_handshake(&mut w, &mut r, "test");
        let elapsed = started.elapsed();

        assert!(outcome.is_err(), "a silent peer must not pass");
        assert!(
            elapsed < Duration::from_secs(2),
            "handshake ignored its deadline: {elapsed:?}"
        );
        // Disarming restores ordinary pump semantics: EOF arrives when the
        // peer closes, rather than every read failing with a timeout error.
        r.clear_read_deadline().unwrap();
        // The server never read our preamble. On Linux, dropping a socket
        // that still holds unread data surfaces to the peer as ECONNRESET
        // rather than EOF - so drain exactly what was written before closing,
        // and the client sees the clean EOF a healthy teardown produces.
        // `PREAMBLE_LEN` is the fixed wire size INCLUDING the identity.
        let mut drained = 0;
        while drained < 6 {
            match server.read(&mut [0u8; 64]) {
                Ok(0) => break,
                Ok(n) => drained += n,
                Err(e) => panic!("server drain failed: {e}"),
            }
        }
        drop(server);
        let mut sink = [0u8; 1];
        assert_eq!(r.read(&mut sink).unwrap(), 0);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_drip_fed_ack_cannot_extend_the_establishment_deadline() {
        let path = temp_socket("drip");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            let mut preamble = [0u8; 6];
            connection.read_exact(&mut preamble).unwrap();
            for byte in *b"ready\n" {
                if connection.write_all(&[byte]).is_err() {
                    break;
                }
                connection.flush().unwrap();
                #[expect(
                    clippy::disallowed_methods,
                    reason = "The fixture trickles bytes to verify the handshake uses one total deadline."
                )]
                std::thread::sleep(Duration::from_millis(30));
            }
        });

        let duplex = UnixDuplex::connect(&path).unwrap();
        duplex
            .set_read_deadline(Some(Duration::from_millis(150)))
            .unwrap();
        let (mut read, mut write) = duplex.split().unwrap();
        let started = Instant::now();
        let outcome = crate::local::test_handshake(&mut write, &mut read, "test");
        let elapsed = started.elapsed();

        assert!(outcome.is_err(), "a slow drip must not reset the deadline");
        assert!(
            elapsed < Duration::from_millis(350),
            "drip feed extended the absolute deadline: {elapsed:?}"
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_socket_with_no_permissions_is_reported_as_permission_denied() {
        // Mode 0000 is enforced on connect (verified on macOS 26.5), and this
        // must short-circuit rather than spend the whole retry budget.
        use std::os::unix::fs::PermissionsExt;

        let path = temp_socket("perms");
        let _listener = UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();

        let started = Instant::now();
        let result = UnixDuplex::connect(&path);
        let elapsed = started.elapsed();

        // Root ignores file modes, so on a root CI container this legitimately
        // connects; the assertion is conditional rather than flaky.
        if let Err(e) = result {
            assert_eq!(e, ConnectError::PermissionDenied);
            assert!(
                elapsed < crate::local::CONNECT_BUDGET,
                "permission failure burned the retry budget instead of short-circuiting"
            );
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_live_endpoint_connect_once_does_not_retry_sleep() {
        use super::super::{Duplex, RETRY_INTERVAL};

        let path = temp_socket("live-once");
        let listener = UnixListener::bind(&path).unwrap();
        let accept = std::thread::spawn(move || listener.accept());
        let started = std::time::Instant::now();
        let duplex = UnixDuplex::connect_once(&path).expect("live endpoint");
        let elapsed = started.elapsed();
        assert!(
            elapsed < RETRY_INTERVAL,
            "live connect inserted a retry sleep: {elapsed:?}"
        );
        drop(duplex);
        let _ = accept.join();
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(all(
    test,
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )
))]
mod visible_pid_tests {
    use super::visible_pid;

    #[test]
    fn pid_zero_and_negative_values_are_not_visible_pids() {
        assert_eq!(visible_pid(0), None);
        assert_eq!(visible_pid(-1), None);
        assert_eq!(visible_pid(42), Some(42));
    }
}
