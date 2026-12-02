//! Optional OS adapters. Unsafe calls are confined to these platform boundaries.
//!
//! [`ProcessHandle`] waits for a process to exit without polling its PID.
use std::io;
use std::time::{Duration, Instant};

/// What names a local endpoint on this platform.
///
/// A Unix socket is a filesystem path; a named pipe is a name in its own
/// namespace, with its own length limit and no directory. The crate does not
/// derive one from the other: the endpoint name is where processes agree to
/// meet, so a scheme imposed here would move the rendezvous of every consumer
/// that already has one. A new Windows service can take its pipe name from
/// `local::pipe_name::for_current_user`, which scopes it by user and service.
#[cfg(unix)]
pub type Endpoint = std::path::Path;
/// What names a local endpoint on this platform.
#[cfg(windows)]
pub type Endpoint = str;

/// How long to keep retrying a refused connection before giving up.
///
/// The peer may be up while it is still binding, so a single attempt is too
/// strict. "Not running at all" is detected earlier and separately, so this
/// budget is only ever spent on the genuinely transient case.
pub const CONNECT_BUDGET: Duration = Duration::from_secs(5);

/// Gap between connection attempts.
pub const RETRY_INTERVAL: Duration = Duration::from_millis(50);

/// A local connection: how to open one, who is on the far end, and how to take
/// its halves apart.
///
/// Every method here has to exist on both platforms, which is the point. While
/// connection setup lived in inherent methods the two adapters drifted: Windows
/// never grew `connect_once_until`, and it carried its own copies of the budget
/// and retry interval above. The compiler now compares them.
///
/// Before [`Self::split`] the connection is itself a byte stream: it
/// implements `Read` and `Write`, and both honor the deadline from
/// [`Self::set_read_deadline`].
pub trait Duplex: Sized + peer::PeerCredentials + io::Read + io::Write {
    /// Receive half owned by the downstream pump.
    type Reader: ReadHalf;
    /// Send half with an explicit half-close operation.
    type Writer: crate::transport::WriteHalf;

    /// Make one connection attempt bounded by an absolute deadline.
    ///
    /// Planned handoff wants exactly this: one try at one endpoint, without
    /// spending the recovery retry budget on an endpoint that has moved.
    fn connect_once_until(endpoint: &Endpoint, deadline: Instant) -> Result<Self, ConnectError>;

    /// Retry availability until the deadline passes.
    ///
    /// Only [`ConnectError::is_transient`] failures are retried: a denial, an
    /// endpoint too long to address or any other OS failure does not resolve by
    /// waiting, and spending the budget first only makes the diagnosis slower.
    fn connect_until(endpoint: &Endpoint, deadline: Instant) -> Result<Self, ConnectError> {
        loop {
            match Self::connect_once_until(endpoint, deadline) {
                Ok(connected) => return Ok(connected),
                Err(error) if !error.is_transient() => return Err(error),
                Err(error) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(error);
                    }
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "A missing endpoint has no event to await; retry connects within the caller deadline."
                    )]
                    std::thread::sleep(RETRY_INTERVAL.min(remaining));
                }
            }
        }
    }

    /// One attempt under [`CONNECT_BUDGET`].
    fn connect_once(endpoint: &Endpoint) -> Result<Self, ConnectError> {
        Self::connect_once_until(endpoint, Instant::now() + CONNECT_BUDGET)
    }

    /// Retry under [`CONNECT_BUDGET`].
    fn connect(endpoint: &Endpoint) -> Result<Self, ConnectError> {
        Self::connect_until(endpoint, Instant::now() + CONNECT_BUDGET)
    }

    /// Arm or clear one absolute deadline for session establishment.
    ///
    /// The deadline bounds reads and writes until it is cleared, here or,
    /// after [`Self::split`], with [`ReadHalf::clear_read_deadline`].
    fn set_read_deadline(&self, timeout: Option<Duration>) -> io::Result<()>;

    /// Split ownership without serializing reads and writes.
    fn split(self) -> io::Result<(Self::Reader, Self::Writer)>;
}

/// The receive half of a split [`Duplex`].
pub trait ReadHalf: io::Read + Send + 'static {
    /// Leave setup mode: end the deadline [`Duplex::set_read_deadline`] armed
    /// before the split, for this half and for its writer, so the
    /// steady-state pump reads and writes without one.
    fn clear_read_deadline(&mut self) -> io::Result<()>;
}

/// The outcome of trying to own an endpoint. Busy is ownership evidence, never
/// application readiness proof.
///
/// Shared across platforms because the outcome has the same shape everywhere.
/// `BindError` deliberately is not: a Unix socket can fail to prepare its parent
/// directory or to unlink a proven stale inode, and a named pipe has neither.
#[derive(Debug)]
pub enum Bound<L> {
    /// The caller owns this listener.
    Won(L),
    /// A listener or another serialized binder already owns the endpoint.
    AlreadyRunning,
}

/// This platform's [`Duplex`].
///
/// Safe to name without a `cfg` because the trait fixes what both adapters
/// offer; they cannot drift apart behind this alias.
#[cfg(unix)]
pub use unix::UnixDuplex as PlatformDuplex;
/// This platform's [`Duplex`].
#[cfg(windows)]
pub use windows::WindowsDuplex as PlatformDuplex;

#[cfg(feature = "async")]
pub(crate) use process::child_exited;
pub use process::{ProcessHandle, process_has_exited, process_state};
pub(crate) use process::{kill_child, wait_child};
// Same name, same signature on both platforms. Everything else in `unix` and
// `windows` differs (uid and child-reaping helpers on one side, a session-end
// handler and an inherit guard on the other) and stays behind its module.
#[cfg(all(unix, feature = "async"))]
pub use unix::shutdown_signal;
#[cfg(unix)]
pub use unix::terminate_legacy_peer;
#[cfg(all(windows, feature = "async"))]
pub use windows::shutdown_signal;
#[cfg(windows)]
pub use windows::terminate_legacy_peer;

/// What the OS can establish about a PID.
///
/// `Unknown` is its own state because the two useful answers need proof in
/// opposite directions. Retiring a process's work needs proof it exited;
/// treating it as still serving needs proof it runs. A denied or failed query
/// proves neither, and a caller that folds it into either side eventually acts
/// on a guess: waiting forever for a process that is gone, or starting a
/// second owner next to one that is not.
///
/// `Alive` is about a PID, not a program: a PID is reused once its process is
/// gone, on Unix and on Windows alike, so a PID that reads as alive may belong
/// to an unrelated process by now. Before treating it as the daemon you
/// started, confirm through its endpoint (connect and check the peer). To
/// follow one process rather than a PID, keep a [`ProcessHandle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessState {
    /// A process with this PID exists and has not exited. It may be a
    /// different process from the one that first had the PID.
    Alive,
    /// The process exited, or no process has this PID any more.
    Exited,
    /// The OS did not say, for example because access to the process was
    /// denied. Neither alive nor exited can be assumed.
    Unknown,
}

/// Listener ownership for this platform.
///
/// Both sides now offer `acquire` under `local`, returning a blocking listener,
/// and both accept an [`Endpoint`]. Only Windows also offers `acquire_tokio`: a named pipe needs the Tokio
/// wrapper chosen at creation, while a Unix descriptor converts to one
/// afterwards, so asking this crate to do it would pull `interprocess` into
/// every Unix build to save the caller two lines.
#[cfg(unix)]
pub use unix_socket as socket;
/// Listener ownership for this platform.
#[cfg(windows)]
pub use windows_socket as socket;

/// Connection establishment failure, before application traffic is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectError {
    /// Nothing accepted the connection in time: the endpoint does not exist
    /// yet, refused the connection, is busy, or the deadline passed.
    ConnectTimeout,
    /// The OS denied access to the endpoint.
    PermissionDenied,
    /// The endpoint path does not fit in a Unix socket address, so no attempt
    /// can succeed. See [`crate::socket_path`].
    EndpointTooLong,
    /// The OS failed the attempt for another reason, which waiting does not fix.
    Failed(io::ErrorKind),
}
impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConnectTimeout => f.write_str("daemon connection timed out"),
            Self::PermissionDenied => f.write_str("daemon endpoint permission denied"),
            Self::EndpointTooLong => {
                f.write_str("daemon endpoint path is too long for a Unix socket")
            }
            Self::Failed(kind) => write!(f, "daemon connection failed: {kind}"),
        }
    }
}
impl std::error::Error for ConnectError {}
impl ConnectError {
    /// Whether a later attempt can succeed: nothing accepted the connection in
    /// time, which includes an endpoint that does not exist yet. Every failure
    /// [`is_transient`] lists becomes [`Self::ConnectTimeout`].
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::ConnectTimeout)
    }
}

/// Whether a local connection or exchange that failed with `error` can
/// succeed if repeated.
///
/// True when the endpoint does not exist yet or refused the connection, when
/// the peer left mid-exchange, or when a deadline passed. A departing peer
/// shows up as a reset, an end of stream or a broken pipe depending on timing
/// the caller does not control, so all of them count: retrying only one makes
/// surviving the same event a matter of chance. A denial and every other
/// failure are final. [`ConnectError`] classifies connection setup through
/// this list.
pub fn is_transient(error: &io::Error) -> bool {
    use io::ErrorKind::{
        BrokenPipe, ConnectionAborted, ConnectionRefused, ConnectionReset, Interrupted,
        NotConnected, NotFound, TimedOut, UnexpectedEof, WouldBlock,
    };
    matches!(
        error.kind(),
        NotFound
            | ConnectionRefused
            | ConnectionReset
            | ConnectionAborted
            | NotConnected
            | UnexpectedEof
            | BrokenPipe
            | TimedOut
            | WouldBlock
            | Interrupted
    ) || busy_pipe(error)
}

#[cfg(windows)]
use windows::busy_pipe;
/// Only a named pipe can be busy; Unix reports nothing outside the portable
/// kinds above.
#[cfg(unix)]
fn busy_pipe(_: &io::Error) -> bool {
    false
}

/// Classify a failed connection attempt, the same way on every platform.
pub(crate) fn connect_error(error: &io::Error) -> ConnectError {
    if error.kind() == io::ErrorKind::PermissionDenied {
        ConnectError::PermissionDenied
    } else if is_transient(error) {
        ConnectError::ConnectTimeout
    } else {
        ConnectError::Failed(error.kind())
    }
}

pub mod peer;
mod process;
pub mod security;
#[cfg(unix)]
pub mod unix;
#[cfg(unix)]
pub mod unix_socket;
#[cfg(windows)]
pub mod windows;

/// Drive a connection through setup and into the steady state using only the
/// [`Duplex`] and [`ReadHalf`] traits, as generic code does. The peer answers
/// `hello\n` with `ready\n`, then echoes `steady\n` once it has waited past
/// the setup deadline.
#[cfg(test)]
fn test_setup_then_steady_state<D: Duplex>(mut connection: D, setup: Duration) {
    use io::{Read, Write};
    connection.set_read_deadline(Some(setup)).unwrap();
    // Unsplit, the connection is a stream bounded by the setup deadline.
    connection.write_all(b"hello\n").unwrap();
    connection.flush().unwrap();
    let mut reply = [0; 6];
    connection.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"ready\n");
    let (mut read, mut write) = connection.split().unwrap();
    read.clear_read_deadline().unwrap();
    // The peer answers only after the old deadline, so this read and write
    // succeed only because setup mode ended.
    write.write_all(b"steady\n").unwrap();
    let mut echo = [0; 7];
    read.read_exact(&mut echo).unwrap();
    assert_eq!(&echo, b"steady\n");
}

/// The peer side of [`test_setup_then_steady_state`].
#[cfg(test)]
fn test_setup_peer(mut peer: impl io::Read + io::Write, setup: Duration) {
    let mut hello = [0; 6];
    peer.read_exact(&mut hello).unwrap();
    assert_eq!(&hello, b"hello\n");
    peer.write_all(b"ready\n").unwrap();
    peer.flush().unwrap();
    let mut steady = [0; 7];
    peer.read_exact(&mut steady).unwrap();
    #[expect(
        clippy::disallowed_methods,
        reason = "The reply must arrive after the cleared setup deadline has passed."
    )]
    std::thread::sleep(setup + Duration::from_millis(100));
    peer.write_all(&steady).unwrap();
    peer.flush().unwrap();
}

#[cfg(test)]
fn test_handshake(write: &mut impl io::Write, read: &mut impl io::Read, _: &str) -> io::Result<()> {
    write.write_all(b"hello\n")?;
    write.flush()?;
    let mut reply = [0; 6];
    read.read_exact(&mut reply)?;
    if reply != *b"ready\n" {
        return Err(io::Error::other("invalid test reply"));
    }
    Ok(())
}

#[cfg(windows)]
pub mod windows_socket;

#[cfg(windows)]
pub mod pipe_name;
// Composing a name needs no Windows call, so the other platforms test it too,
// including the Linux mutation runs.
#[cfg(all(test, not(windows)))]
mod pipe_name;

#[cfg(any(all(windows, feature = "launch"), test))]
pub(crate) mod command_line;
#[cfg(all(windows, feature = "launch"))]
pub(crate) mod windows_spawn;

#[cfg(test)]
mod connect_error_tests {
    use super::{ConnectError, connect_error};
    use std::io::{self, ErrorKind};

    #[test]
    fn an_absent_or_departing_peer_is_worth_retrying() {
        // A departing peer surfaces as a reset, an end of stream or a broken
        // pipe depending on timing the caller does not control, so all three
        // must be retried for a retry to be deterministic.
        for kind in [
            ErrorKind::NotFound,
            ErrorKind::ConnectionRefused,
            ErrorKind::TimedOut,
            ErrorKind::WouldBlock,
            ErrorKind::Interrupted,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::NotConnected,
            ErrorKind::UnexpectedEof,
            ErrorKind::BrokenPipe,
        ] {
            assert!(super::is_transient(&kind.into()), "{kind:?}");
            let error = connect_error(&kind.into());
            assert_eq!(error, ConnectError::ConnectTimeout, "{kind:?}");
            assert!(error.is_transient());
        }
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::InvalidInput,
            ErrorKind::InvalidData,
            ErrorKind::AddrInUse,
            ErrorKind::Other,
        ] {
            assert!(!super::is_transient(&kind.into()), "{kind:?}");
        }
        assert_eq!(
            connect_error(&ErrorKind::PermissionDenied.into()),
            ConnectError::PermissionDenied
        );
        let other = connect_error(&ErrorKind::InvalidInput.into());
        assert_eq!(other, ConnectError::Failed(ErrorKind::InvalidInput));
        assert!(!other.is_transient());
        assert!(!ConnectError::PermissionDenied.is_transient());
        assert!(!ConnectError::EndpointTooLong.is_transient());
    }

    #[test]
    fn a_busy_pipe_is_retried_only_on_windows() {
        let busy = connect_error(&io::Error::from_raw_os_error(231));
        if cfg!(windows) {
            assert_eq!(busy, ConnectError::ConnectTimeout);
        } else {
            assert_ne!(busy, ConnectError::ConnectTimeout);
        }
        assert_eq!(
            super::is_transient(&io::Error::from_raw_os_error(231)),
            cfg!(windows)
        );
    }

    #[test]
    fn a_temporary_connection_failure_is_retried_until_the_endpoint_accepts() {
        use super::{Duplex, Endpoint, PlatformDuplex, peer::PeerCredentials};
        use std::sync::atomic::{AtomicUsize, Ordering};
        static ATTEMPTS: AtomicUsize = AtomicUsize::new(0);
        struct StartsAfterOneAttempt;
        impl PeerCredentials for StartsAfterOneAttempt {
            fn credentials(&self) -> io::Result<crate::peer::Credentials> {
                unreachable!()
            }
        }
        impl io::Read for StartsAfterOneAttempt {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                unreachable!()
            }
        }
        impl io::Write for StartsAfterOneAttempt {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                unreachable!()
            }
            fn flush(&mut self) -> io::Result<()> {
                unreachable!()
            }
        }
        impl Duplex for StartsAfterOneAttempt {
            type Reader = <PlatformDuplex as Duplex>::Reader;
            type Writer = <PlatformDuplex as Duplex>::Writer;
            fn connect_once_until(
                _: &Endpoint,
                _: std::time::Instant,
            ) -> Result<Self, ConnectError> {
                if ATTEMPTS.fetch_add(1, Ordering::Relaxed) == 0 {
                    Err(ConnectError::ConnectTimeout)
                } else {
                    Ok(Self)
                }
            }
            fn set_read_deadline(&self, _: Option<std::time::Duration>) -> io::Result<()> {
                unreachable!()
            }
            fn split(self) -> io::Result<(Self::Reader, Self::Writer)> {
                unreachable!()
            }
        }
        #[cfg(unix)]
        let endpoint = std::path::Path::new("unused");
        #[cfg(windows)]
        let endpoint = "unused";
        assert!(
            StartsAfterOneAttempt::connect_until(
                endpoint,
                std::time::Instant::now() + std::time::Duration::from_secs(1)
            )
            .is_ok()
        );
        assert_eq!(ATTEMPTS.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn every_failure_says_what_happened() {
        let cases = [
            (ConnectError::ConnectTimeout, "daemon connection timed out"),
            (
                ConnectError::PermissionDenied,
                "daemon endpoint permission denied",
            ),
            (
                ConnectError::EndpointTooLong,
                "daemon endpoint path is too long for a Unix socket",
            ),
            (
                ConnectError::Failed(ErrorKind::InvalidInput),
                "daemon connection failed: invalid input parameter",
            ),
        ];
        for (error, text) in cases {
            assert_eq!(error.to_string(), text);
        }
    }
}

mod readiness;
