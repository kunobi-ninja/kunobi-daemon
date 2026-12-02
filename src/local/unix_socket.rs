//! Unix listener acquisition and guarded endpoint cleanup.
use crate::ProcessLock;
use std::{
    io,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixListener,
    },
    path::{Path, PathBuf},
};

pub use super::Bound;
/// Failed acquisition, preserving filesystem errors separately from contention.
#[derive(Debug)]
#[non_exhaustive]
pub enum BindError {
    /// Failed to prepare the private parent directory.
    Directory(io::Error),
    /// Failed to bind, acquire the serialization lock, or probe the existing socket.
    Bind(io::Error),
    /// Failed to remove a proven stale socket.
    Unlink(io::Error),
}
/// Longest socket path, in bytes, that fits in a Unix socket address on this
/// platform: `sockaddr_un.sun_path` less the NUL that terminates it.
pub const MAX_PATH_BYTES: usize = match crate::socket_path::MAX_SOCKET_PATH_BYTES {
    Some(limit) => limit,
    None => unreachable!(),
};

/// Fails when `socket` is too long to bind or connect to as a Unix socket.
///
/// The OS reports this only as an invalid argument, naming neither the length
/// nor the limit, and a deep application directory hits it without warning.
/// Prefer [`crate::socket_path::SocketDir`], which checks a directory against
/// every socket it will hold before any of them is created.
pub fn check_path(socket: &Path) -> io::Result<()> {
    crate::socket_path::check_socket_path(socket)
}
/// Take the lock that serializes binding, recovery and cleanup at `socket`.
///
/// The lock file sits beside the socket, in a directory other users may be
/// able to write, so a symlink or another user's file there is refused.
fn bind_lock(socket: &Path) -> io::Result<Option<ProcessLock>> {
    let mut path = socket.as_os_str().to_owned();
    path.push(".bind.lock");
    ProcessLock::try_from_file(super::unix::open_private(Path::new(&path))?)
}
/// Prepare an application-owned directory before creating its socket.
pub use crate::ensure_private_dir;

/// Create the socket's directory if it is missing, then check it.
///
/// Returns whether only this user can enter the directory. Directories this
/// call creates are 0700; a directory that already exists keeps its mode.
fn prepare_dir(dir: &Path) -> io::Result<bool> {
    crate::publication::create_private_dirs(dir)?;
    let metadata = std::fs::symlink_metadata(dir)?;
    if !metadata.is_dir() || metadata.uid() != super::unix::own_uid() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(metadata.mode() & 0o077 == 0)
}

/// Bind `socket` so that no other user can connect to it at any point.
///
/// A new socket takes its mode from the umask until it is set to 0600. In a
/// directory only this user can enter, nobody else can reach it meanwhile.
/// Otherwise the socket is bound in a new 0700 directory inside `dir`, set to
/// 0600 there and then linked into place. A link never replaces an existing
/// file, so an occupied path still fails with `AddrInUse`.
fn bind_private(socket: &Path, dir: &Path, private_dir: bool) -> io::Result<UnixListener> {
    if private_dir {
        return bind_owner_only(socket);
    }
    let staging = Staging::create(dir)?;
    let listener = bind_owner_only(&staging.socket)?;
    std::fs::hard_link(&staging.socket, socket).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            io::ErrorKind::AddrInUse.into()
        } else {
            error
        }
    })?;
    Ok(listener)
}

/// Bind, then make the socket 0600 without touching the process-wide umask.
fn bind_owner_only(socket: &Path) -> io::Result<UnixListener> {
    let listener = crate::spawn_lock::without_spawns(|| UnixListener::bind(socket))?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// A private directory to bind in, removed with its socket name on drop.
struct Staging {
    dir: PathBuf,
    socket: PathBuf,
}
impl Staging {
    fn create(parent: &Path) -> io::Result<Self> {
        use std::hash::BuildHasher;
        use std::os::unix::fs::DirBuilderExt;
        // `<parent>/.<tag>/s` must fit in a socket address as well.
        let room = MAX_PATH_BYTES.saturating_sub(parent.as_os_str().len() + "/./s".len());
        // The tag is the last hexadecimal digits, up to 16, of a randomly
        // keyed hash plus the attempt, so even one digit tries all 16 names.
        let length = room.min(16);
        if length == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no room beside this socket path for a private directory to bind in",
            ));
        }
        let seed = std::collections::hash_map::RandomState::new()
            .hash_one((std::process::id(), std::time::SystemTime::now()));
        for attempt in 0..16u64 {
            let tag = format!("{:016x}", seed.wrapping_add(attempt));
            let dir = parent.join(format!(".{}", &tag[16 - length..]));
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {
                    let staging = Self {
                        socket: dir.join("s"),
                        dir,
                    };
                    // The umask can narrow 0700 further; the owner needs all of it.
                    std::fs::set_permissions(&staging.dir, std::fs::Permissions::from_mode(0o700))?;
                    return Ok(staging);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }
}
impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Whether a socket is still bound to the file at `path`.
///
/// A stream connection is refused both when nothing is bound and, on macOS
/// and the BSDs, when a live listener's accept queue is full. A datagram
/// connection tells them apart: it is refused only when nothing is bound, and
/// a bound stream socket fails it with `EPROTOTYPE` whatever its queue holds.
fn socket_is_bound(path: &Path) -> io::Result<bool> {
    let probe = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::DGRAM, None)?;
    match probe.connect(&socket2::SockAddr::unix(path)?) {
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => Ok(false),
        Err(error) if error.raw_os_error() != Some(libc::EPROTOTYPE) => Err(error),
        _ => Ok(true),
    }
}

/// Bind `socket` and listen, or report that a live process already does.
///
/// # Directory
///
/// Missing directories are created with mode 0700. A directory that already
/// exists keeps its mode, and must belong to the effective user and not be a
/// symlink; otherwise the result is [`BindError::Directory`] with
/// `PermissionDenied`. A bare file name binds in the current directory. Call
/// [`ensure_private_dir`] first to make an existing application directory
/// private.
///
/// The socket is 0600 before any other user could connect to it. In a
/// directory that group or others can enter, such as `/run` for a root
/// daemon, it is bound in a temporary 0700 directory beside the final path
/// and hard-linked into place. The listener's `local_addr` then reports that
/// temporary path, which no longer exists.
///
/// # Stale sockets
///
/// A lock file beside the socket (`<socket>.bind.lock`) serializes binding,
/// recovery and [`SocketGuard`] cleanup. When the path is taken, the existing
/// socket is removed only if a stream connection is refused and no socket is
/// bound to the file any more, which is what a process that exited leaves
/// behind. A live listener is never removed, including one whose accept
/// queue is full: macOS and the BSDs refuse connections to it as they would to
/// a dead socket. This check needs no [`SocketGuard`] and holds whether or not
/// the owner keeps one. Permission failures and files that are not sockets
/// are errors, and nothing is removed.
///
/// # Spawning while binding
///
/// Linux creates the socket close-on-exec in one step. macOS takes two, and a
/// child spawned by another thread between them inherits the listener. It
/// keeps accepting for the child's whole life, after the returned listener is
/// dropped or this process exits, so a successor gets `AlreadyRunning`.
///
/// Every spawn this crate makes waits while the socket is created:
/// [`super::unix::spawn_with_child_waiting`], the `launch` spawns built on it,
/// and [`crate::warmup`]. Other spawns can still capture it. A process that
/// spawns another way while it may be binding should have each child close,
/// or mark close-on-exec, every descriptor above stderr before it execs.
pub fn acquire(socket: &Path) -> Result<Bound<UnixListener>, BindError> {
    // Before creating the directory or taking the lock: a path that cannot be
    // bound should leave nothing behind.
    check_path(socket).map_err(BindError::Bind)?;
    let dir = match socket.parent() {
        Some(dir) if dir.as_os_str().is_empty() => Path::new("."),
        Some(dir) => dir,
        None => return Err(BindError::Directory(io::ErrorKind::InvalidInput.into())),
    };
    let private_dir = prepare_dir(dir).map_err(BindError::Directory)?;
    let Some(_lock) = bind_lock(socket).map_err(BindError::Bind)? else {
        return Ok(Bound::AlreadyRunning);
    };
    match bind_private(socket, dir, private_dir) {
        Ok(listener) => return Ok(Bound::Won(listener)),
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
        Err(error) => return Err(BindError::Bind(error)),
    }
    let metadata = std::fs::symlink_metadata(socket).map_err(BindError::Bind)?;
    if !metadata.file_type().is_socket() {
        return Err(BindError::Bind(io::ErrorKind::AlreadyExists.into()));
    }
    let probe = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)
        .map_err(BindError::Bind)?;
    let address = socket2::SockAddr::unix(socket).map_err(BindError::Bind)?;
    // A Unix stream connection completes or fails at once, except that Linux
    // blocks a blocking one while the listener's queue is full. Non-blocking,
    // that is `EAGAIN`, which only a live listener reports.
    probe.set_nonblocking(true).map_err(BindError::Bind)?;
    match probe.connect(&address) {
        Ok(()) => return Ok(Bound::AlreadyRunning),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            return Ok(Bound::AlreadyRunning);
        }
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {}
        Err(error) => return Err(BindError::Bind(error)),
    }
    if socket_is_bound(socket).map_err(BindError::Bind)? {
        return Ok(Bound::AlreadyRunning);
    }
    std::fs::remove_file(socket).map_err(BindError::Unlink)?;
    bind_private(socket, dir, private_dir)
        .map(Bound::Won)
        .map_err(BindError::Bind)
}

/// What tells one socket file from a later one at the same path.
///
/// ext4 and XFS commonly give a new file the inode number of one just
/// deleted, so the device and inode alone can match a successor's socket. The
/// times the kernel gives a new file come from a clock that Linux advances
/// only every few milliseconds, so two sockets created close together can
/// share them as well. [`SocketGuard::capture`] therefore sets the times
/// itself from the system clock, to the nanosecond where the file system
/// keeps it, and a later socket does not carry the same values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity {
    device: u64,
    inode: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}
impl Identity {
    fn of(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

/// Set the access and modification times of the file at `path`, not
/// following a symlink.
fn set_times(path: &Path, time: std::time::SystemTime) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let since_epoch = time
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?;
    let stamp = libc::timespec {
        tv_sec: libc::time_t::try_from(since_epoch.as_secs()).map_err(io::Error::other)?,
        tv_nsec: since_epoch.subsec_nanos() as libc::c_long,
    };
    let times = [stamp, stamp];
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `path` is a NUL-terminated string and `times` holds the two
    // timespec values utimensat reads; both outlive the call.
    let status = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Remove the socket at `path` when dropped, if it is still the one captured.
///
/// The check runs under the bind lock, so it cannot interleave with
/// [`acquire`] binding or reclaiming the path. An exiting generation does not
/// unlink an endpoint its successor created, even one that reuses the inode
/// number; see [`Self::capture`].
///
/// A guard does not reserve the path. [`acquire`] decides whether an existing
/// socket is still in use from the kernel, with or without a guard, so a
/// process that closes its listener but keeps its guard may be replaced.
pub struct SocketGuard {
    path: PathBuf,
    identity: Identity,
}
impl SocketGuard {
    /// Capture immediately after binding, before publishing discovery.
    ///
    /// Sets the socket's access and modification times to now, then records
    /// its device, inode and times. Drop removes the socket only if all of
    /// them still match, so a metadata change made by someone else in the
    /// meantime, such as a `chmod`, leaves the socket in place for [`acquire`]
    /// to reclaim.
    pub fn capture(path: &Path) -> io::Result<Self> {
        if !std::fs::symlink_metadata(path)?.file_type().is_socket() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        set_times(path, std::time::SystemTime::now())?;
        Ok(Self {
            path: path.to_owned(),
            identity: Identity::of(&std::fs::symlink_metadata(path)?),
        })
    }
}
impl Drop for SocketGuard {
    fn drop(&mut self) {
        let Ok(Some(_lock)) = bind_lock(&self.path) else {
            return;
        };
        if std::fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            metadata.file_type().is_socket() && Identity::of(&metadata) == self.identity
        }) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::Duration;

    /// Wait until no process holds the socket at `path` bound. A child
    /// that another test thread forks keeps a copy of a close-on-exec
    /// listener until it execs, so a listener dropped here can stay bound
    /// briefly.
    fn wait_until_unbound(path: &Path) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while socket_is_bound(path).unwrap() {
            assert!(
                std::time::Instant::now() < deadline,
                "socket stayed bound after its listener closed"
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "Nothing signals when another process closes its copy of a socket; the deadline bounds the poll."
            )]
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("daemon-single-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn a_path_fits_up_to_the_limit_and_not_one_byte_more() {
        let fits = format!("/{}", "a".repeat(MAX_PATH_BYTES - 1));
        assert_eq!(fits.len(), MAX_PATH_BYTES);
        check_path(Path::new(&fits)).unwrap();

        let error = check_path(Path::new(&format!("{fits}b"))).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let message = error.to_string();
        assert!(
            message.contains(&format!(
                "{} bytes, but a Unix socket path can be at most {MAX_PATH_BYTES}",
                MAX_PATH_BYTES + 1
            )),
            "{message}"
        );
    }

    #[test]
    fn the_limit_matches_this_platform_socket_address() {
        let expected = if cfg!(any(target_os = "linux", target_os = "android")) {
            107
        } else {
            103
        };
        assert_eq!(MAX_PATH_BYTES, expected);
    }

    #[test]
    fn the_limit_is_the_one_the_os_enforces() {
        let dir = temp_dir("limit");
        std::fs::create_dir_all(&dir).unwrap();
        let prefix = dir.join("s").as_os_str().len();
        // Pad the name so the whole path lands exactly on the limit, then one past it.
        let at_limit = dir.join(format!("s{}", "a".repeat(MAX_PATH_BYTES - prefix)));
        assert_eq!(at_limit.as_os_str().len(), MAX_PATH_BYTES);
        UnixListener::bind(&at_limit).expect("the limit itself binds");
        let past = dir.join(format!("s{}", "a".repeat(MAX_PATH_BYTES - prefix + 1)));
        assert!(
            UnixListener::bind(&past).is_err(),
            "one byte past the limit must not bind"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_overlong_path_is_refused_before_anything_is_created() {
        let dir = temp_dir("overlong");
        let sock = dir.join("a".repeat(MAX_PATH_BYTES));
        match acquire(&sock) {
            Err(BindError::Bind(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                assert!(error.to_string().contains("at most"), "{error}");
            }
            other => panic!("expected a bind error, got {other:?}"),
        }
        assert!(
            !dir.exists(),
            "no directory may be created for a path that cannot bind"
        );
    }

    #[test]
    fn the_first_binder_wins() {
        let dir = temp_dir("first");
        let sock = dir.join("b.sock");
        match acquire(&sock).unwrap() {
            Bound::Won(_l) => {}
            other => panic!("expected to win, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_second_binder_stands_down_while_the_first_is_listening() {
        let dir = temp_dir("second");
        let sock = dir.join("b.sock");
        let _first = match acquire(&sock).unwrap() {
            Bound::Won(l) => l,
            other => panic!("first should win, got {other:?}"),
        };

        match acquire(&sock).unwrap() {
            Bound::AlreadyRunning => {}
            other => panic!("second should stand down, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stale_socket_left_by_a_dead_broker_is_reclaimed() {
        // Without this the system is permanently brokerless after any crash:
        // the path exists so `bind` fails, but nothing is listening so no client
        // can ever connect.
        let dir = temp_dir("stale");
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("b.sock");

        // Leave a socket inode that nothing is bound to, as a killed process
        // does. Create it while this crate's spawns wait: on macOS a child
        // spawned between creating the socket and marking it close-on-exec
        // would keep it bound, and acquire would rightly stand down.
        {
            let never_listened = crate::spawn_lock::without_spawns(|| {
                socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap()
            });
            never_listened
                .bind(&socket2::SockAddr::unix(&sock).unwrap())
                .unwrap();
        }
        assert!(sock.exists(), "fixture should leave the inode behind");

        match acquire(&sock).unwrap() {
            Bound::Won(_l) => {}
            other => panic!("a stale socket should be reclaimed, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_live_broker_is_never_unlinked() {
        // The dangerous mistake: unlinking on EADDRINUSE alone. That races a
        // healthy broker and silently detaches every client attached to it.
        let dir = temp_dir("nounlink");
        let sock = dir.join("b.sock");
        let _first = match acquire(&sock).unwrap() {
            Bound::Won(l) => l,
            other => panic!("{other:?}"),
        };

        let before = std::fs::metadata(&sock).unwrap();
        let _ = acquire(&sock).unwrap();
        let after = std::fs::metadata(&sock).unwrap();

        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            before.ino(),
            after.ino(),
            "the live broker's socket was replaced"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_regular_file_at_the_socket_path_is_preserved() {
        // An unrelated regular file must survive a failed acquisition.
        let dir = temp_dir("regular");
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("b.sock");
        let mut f = std::fs::File::create(&sock).unwrap();
        f.write_all(b"not a socket").unwrap();
        drop(f);

        assert!(acquire(&sock).is_err());
        assert_eq!(std::fs::read(&sock).unwrap(), b"not a socket");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_socket_is_owner_only() {
        let dir = temp_dir("perms");
        let sock = dir.join("b.sock");
        let _l = match acquire(&sock).unwrap() {
            Bound::Won(l) => l,
            other => panic!("{other:?}"),
        };

        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "socket is 0o{mode:o}, expected 0o600");

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn an_existing_parent_keeps_its_mode() {
        // A root daemon binding /run/x.sock must not make /run 0700 for
        // everyone, and a user binding in their home must not close it.
        let dir = temp_dir("dirperms");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sock = dir.join("b.sock");
        let Bound::Won(listener) = acquire(&sock).unwrap() else {
            panic!("a free path in a shared directory should be won")
        };

        assert_eq!(mode(&dir), 0o755, "the existing directory's mode changed");
        assert_eq!(mode(&sock), 0o600);
        // The socket was bound in a private directory, which is gone again.
        assert_ne!(
            listener.local_addr().unwrap().as_pathname(),
            Some(sock.as_path())
        );
        assert_eq!(entries(&dir), ["b.sock", "b.sock.bind.lock"]);
        let _client = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        listener.accept().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_private_parent_is_bound_in_place() {
        let dir = temp_dir("inplace");
        let sock = dir.join("b.sock");
        let Bound::Won(listener) = acquire(&sock).unwrap() else {
            panic!("first binder should win")
        };
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(
            listener.local_addr().unwrap().as_pathname(),
            Some(sock.as_path())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_occupied_path_in_a_shared_parent_is_not_replaced() {
        // A link never replaces a file, so a live socket at the final path
        // still decides the election.
        let dir = temp_dir("sharedbusy");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sock = dir.join("b.sock");
        let _first = UnixListener::bind(&sock).unwrap();
        let before = std::fs::metadata(&sock).unwrap().ino();

        assert!(matches!(acquire(&sock).unwrap(), Bound::AlreadyRunning));
        assert_eq!(std::fs::metadata(&sock).unwrap().ino(), before);
        assert_eq!(entries(&dir), ["b.sock", "b.sock.bind.lock"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_shared_parent_binds_up_to_the_path_limit() {
        // The temporary directory and socket inside it must fit in a socket
        // address whenever the final path does and its name leaves room.
        let dir = temp_dir("shl");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let prefix = dir.as_os_str().len() + 1;
        // A ten-byte name at the limit leaves seven bytes for `.<tag>/s`.
        let parent = dir.join("p".repeat(MAX_PATH_BYTES - prefix - 11));
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sock = parent.join("abcdefghij");
        assert_eq!(sock.as_os_str().len(), MAX_PATH_BYTES);
        let Bound::Won(listener) = acquire(&sock).unwrap() else {
            panic!("a free path at the limit should be won")
        };
        let _client = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        listener.accept().unwrap();
        drop(listener);

        // Three bytes leave no room for even a one-letter directory.
        let squeezed = dir.join("q".repeat(MAX_PATH_BYTES - prefix - 4));
        std::fs::create_dir(&squeezed).unwrap();
        std::fs::set_permissions(&squeezed, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sock = squeezed.join("abc");
        assert_eq!(sock.as_os_str().len(), MAX_PATH_BYTES);
        match acquire(&sock) {
            Err(BindError::Bind(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
            }
            other => panic!("expected a bind error, got {other:?}"),
        }
        assert!(!sock.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_taken_name_for_the_private_directory_is_skipped() {
        // A path that leaves room for a one-digit tag has 16 candidate names.
        // With 15 taken, binding still succeeds, whichever name it tries first.
        let dir = temp_dir("taken");
        std::fs::create_dir_all(&dir).unwrap();
        let prefix = dir.as_os_str().len() + 1;
        let parent = dir.join("p".repeat(MAX_PATH_BYTES - 5 - prefix));
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        for digit in "0123456789abcdef".chars().filter(|&digit| digit != '7') {
            std::fs::create_dir(parent.join(format!(".{digit}"))).unwrap();
        }
        let sock = parent.join("s");
        // A first guess that happens to be free proves nothing; repeat.
        for _ in 0..8 {
            let Bound::Won(listener) = acquire(&sock).unwrap() else {
                panic!("a free path should be won")
            };
            drop(listener);
            std::fs::remove_file(&sock).unwrap();
            assert!(!parent.join(".7").exists(), "the private directory stayed");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_parent_that_is_not_a_directory_is_refused() {
        let dir = temp_dir("notdir");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("file");
        std::fs::write(&file, b"").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        for parent in [file, link] {
            match acquire(&parent.join("b.sock")) {
                Err(BindError::Directory(error)) => {
                    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                }
                other => panic!(
                    "{}: expected a directory error, got {other:?}",
                    parent.display()
                ),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn directories_that_cannot_be_created_are_errors() {
        if crate::local::unix::own_uid() == 0 {
            // Directory modes do not restrict root.
            return;
        }
        let dir = temp_dir("readonly");
        std::fs::create_dir_all(&dir).unwrap();
        // The lock file opens, but nothing new can be created beside it.
        std::fs::write(dir.join("b.sock.bind.lock"), b"").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        match acquire(&dir.join("new").join("b.sock")) {
            Err(BindError::Directory(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
            }
            other => panic!("expected a directory error, got {other:?}"),
        }
        // Nor the private directory that a shared directory binds in.
        match acquire(&dir.join("b.sock")) {
            Err(BindError::Bind(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
            }
            other => panic!("expected a bind error, got {other:?}"),
        }

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Run `fixture` in a child process with `variables` set, so that changing
    /// the umask or working directory there cannot reach other tests.
    fn in_child(fixture: &str, variables: &[(&str, &std::ffi::OsStr)]) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("local::unix_socket::tests::{fixture}"),
                "--ignored",
                "--nocapture",
            ])
            .envs(variables.iter().copied())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{fixture} failed:\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        // An exact name that matched nothing would also succeed.
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{fixture} did not run"
        );
    }

    #[test]
    #[ignore = "child fixture: changes the process umask"]
    fn acquire_under_umask() {
        let Some(sock) = std::env::var_os("KUNOBI_DAEMON_TEST_SOCKET") else {
            return;
        };
        let umask = std::env::var("KUNOBI_DAEMON_TEST_UMASK").unwrap();
        let umask = libc::mode_t::from_str_radix(&umask, 8).unwrap();
        // SAFETY: umask only replaces this process's file creation mask.
        unsafe { libc::umask(umask) };
        let Bound::Won(_listener) = acquire(Path::new(&sock)).unwrap() else {
            panic!("a free path should be won")
        };
    }

    #[test]
    fn new_parents_are_private_whatever_the_umask() {
        for (name, umask) in [("umask0", "0"), ("umask277", "277")] {
            let root = temp_dir(name);
            std::fs::create_dir_all(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
            let sock = root.join("a").join("b").join("d.sock");
            in_child(
                "acquire_under_umask",
                &[
                    ("KUNOBI_DAEMON_TEST_SOCKET", sock.as_os_str()),
                    ("KUNOBI_DAEMON_TEST_UMASK", umask.as_ref()),
                ],
            );
            assert_eq!(mode(&root), 0o755, "umask {umask}");
            assert_eq!(mode(&root.join("a")), 0o700, "umask {umask}");
            assert_eq!(mode(&root.join("a").join("b")), 0o700, "umask {umask}");
            assert_eq!(mode(&sock), 0o600, "umask {umask}");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    #[ignore = "child fixture: changes the working directory"]
    fn acquire_a_bare_name() {
        let Some(dir) = std::env::var_os("KUNOBI_DAEMON_TEST_DIR") else {
            return;
        };
        std::env::set_current_dir(dir).unwrap();
        let Bound::Won(_listener) = acquire(Path::new("daemon.sock")).unwrap() else {
            panic!("a free path should be won")
        };
    }

    #[test]
    fn a_bare_file_name_binds_in_the_current_directory() {
        let dir = temp_dir("bare");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        in_child(
            "acquire_a_bare_name",
            &[("KUNOBI_DAEMON_TEST_DIR", dir.as_os_str())],
        );
        assert!(
            std::fs::symlink_metadata(dir.join("daemon.sock"))
                .unwrap()
                .file_type()
                .is_socket()
        );
        assert_eq!(mode(&dir), 0o700);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Shrink `listener`'s accept queue and connect until it refuses more.
    fn fill_queue(listener: &UnixListener, path: &Path) -> Vec<socket2::Socket> {
        socket2::SockRef::from(listener).listen(1).unwrap();
        let address = socket2::SockAddr::unix(path).unwrap();
        let mut pending = Vec::new();
        for _ in 0..64 {
            let client =
                socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
            client.set_nonblocking(true).unwrap();
            match client.connect(&address) {
                Ok(()) => pending.push(client),
                // macOS and the BSDs refuse; Linux reports it would block.
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::WouldBlock
                    ) =>
                {
                    return pending;
                }
                Err(error) => panic!("connect: {error}"),
            }
        }
        panic!("the accept queue never filled");
    }

    #[test]
    fn a_live_listener_with_a_full_queue_is_not_replaced() {
        // A server that stops accepting, for instance while it is out of
        // descriptors, fills its queue. macOS then refuses connections to it
        // exactly as to a dead socket.
        let dir = temp_dir("fullqueue");
        let sock = dir.join("b.sock");
        let Bound::Won(first) = acquire(&sock).unwrap() else {
            panic!("first binder should win")
        };
        let before = std::fs::metadata(&sock).unwrap().ino();
        let pending = fill_queue(&first, &sock);

        match acquire(&sock).unwrap() {
            Bound::AlreadyRunning => {}
            Bound::Won(_) => panic!("a busy listener's socket was replaced"),
        }
        assert_eq!(std::fs::metadata(&sock).unwrap().ino(), before);
        // The first listener still owns the path and its queued clients.
        first.accept().unwrap();
        drop(pending);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bound_socket_that_refuses_connections_is_not_replaced() {
        // A socket that is bound but not listening refuses every stream
        // connection on every platform, yet it belongs to a live process.
        let dir = temp_dir("notlistening");
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("b.sock");
        let bound = crate::spawn_lock::without_spawns(|| {
            socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap()
        });
        bound
            .bind(&socket2::SockAddr::unix(&sock).unwrap())
            .unwrap();
        let before = std::fs::metadata(&sock).unwrap().ino();

        assert!(matches!(acquire(&sock).unwrap(), Bound::AlreadyRunning));
        assert_eq!(std::fs::metadata(&sock).unwrap().ino(), before);

        drop(bound);
        wait_until_unbound(&sock);
        assert!(matches!(acquire(&sock).unwrap(), Bound::Won(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_live_socket_of_another_type_is_an_error_and_is_kept() {
        // A stream connection to a datagram socket fails with EPROTOTYPE,
        // not ECONNREFUSED: something else owns the path, and it is not a
        // daemon that could be reached or replaced.
        let dir = temp_dir("datagram");
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("b.sock");
        let datagram =
            crate::spawn_lock::without_spawns(|| std::os::unix::net::UnixDatagram::bind(&sock))
                .unwrap();
        let before = std::fs::metadata(&sock).unwrap().ino();

        match acquire(&sock) {
            Err(BindError::Bind(error)) => {
                assert_eq!(error.raw_os_error(), Some(libc::EPROTOTYPE), "{error}");
            }
            other => panic!("expected a bind error, got {other:?}"),
        }
        assert_eq!(std::fs::metadata(&sock).unwrap().ino(), before);

        drop(datagram);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bound_socket_is_told_from_a_dead_one() {
        let dir = temp_dir("probe");
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("b.sock");
        let listener = crate::spawn_lock::without_spawns(|| UnixListener::bind(&sock)).unwrap();
        assert!(socket_is_bound(&sock).unwrap());
        drop(listener);
        wait_until_unbound(&sock);
        std::fs::remove_file(&sock).unwrap();
        // Anything else is an error, not a verdict.
        assert_eq!(
            socket_is_bound(&sock).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn capture_stamps_the_socket_with_the_current_time() {
        let dir = temp_dir("stamp");
        let sock = dir.join("b.sock");
        let Bound::Won(_listener) = acquire(&sock).unwrap() else {
            panic!("first binder should win")
        };
        let long_ago = std::time::UNIX_EPOCH + Duration::from_secs(1);
        set_times(&sock, long_ago).unwrap();
        let guard = SocketGuard::capture(&sock).unwrap();
        let modified = std::fs::symlink_metadata(&sock)
            .unwrap()
            .modified()
            .unwrap();
        assert!(modified > long_ago + Duration::from_secs(1_000_000));
        assert_eq!(
            guard.identity,
            Identity::of(&std::fs::symlink_metadata(&sock).unwrap())
        );
        drop(guard);
        assert!(!sock.exists(), "the guard should remove its own socket");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_guard_leaves_a_socket_whose_times_differ() {
        // A successor's socket can reuse the inode number of the one the guard
        // captured. Its times differ, and that is what the guard sees here.
        let dir = temp_dir("identity");
        let sock = dir.join("b.sock");
        let Bound::Won(_listener) = acquire(&sock).unwrap() else {
            panic!("first binder should win")
        };
        let guard = SocketGuard::capture(&sock).unwrap();
        set_times(&sock, std::time::UNIX_EPOCH + Duration::from_secs(1)).unwrap();
        drop(guard);
        assert!(
            sock.exists(),
            "a different file at the same inode was removed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn many_concurrent_acquirers_produce_exactly_one_winner() {
        // The thundering herd: N relays start at once against no broker. Exactly
        // one must win; every other must stand down cleanly rather than error.
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = temp_dir("herd");
        std::fs::create_dir_all(&dir).unwrap();
        let sock = Arc::new(dir.join("b.sock"));

        let won = Arc::new(AtomicUsize::new(0));
        let stood_down = Arc::new(AtomicUsize::new(0));
        let failed = Arc::new(AtomicUsize::new(0));

        let acquired = Arc::new(std::sync::Barrier::new(15));
        let handles: Vec<_> = (0..15)
            .map(|_| {
                let sock = Arc::clone(&sock);
                let won = Arc::clone(&won);
                let stood_down = Arc::clone(&stood_down);
                let failed = Arc::clone(&failed);
                let acquired = Arc::clone(&acquired);
                std::thread::spawn(move || {
                    let outcome = acquire(&sock);
                    match &outcome {
                        Ok(Bound::Won(_)) => {
                            won.fetch_add(1, Ordering::SeqCst);
                        }
                        Ok(Bound::AlreadyRunning) => {
                            stood_down.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(_) => {
                            failed.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    // Keep the winning listener alive until every contender
                    // has inspected it, regardless of how it is scheduled.
                    acquired.wait();
                    drop(outcome);
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(failed.load(Ordering::SeqCst), 0, "some acquirers errored");
        assert_eq!(
            won.load(Ordering::SeqCst),
            1,
            "expected exactly one winner, got {} (stood down: {})",
            won.load(Ordering::SeqCst),
            stood_down.load(Ordering::SeqCst)
        );
        assert_eq!(stood_down.load(Ordering::SeqCst), 14);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
