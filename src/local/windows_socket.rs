//! Named-pipe ownership with an explicit local owner ACL.
use std::ffi::OsStr;
use std::io;
use std::time::Duration;

use super::Duplex;

use interprocess::local_socket::{GenericNamespaced, ListenerOptions, ToNsName};
use interprocess::os::windows::local_socket::ListenerOptionsExt;
use interprocess::os::windows::security_descriptor::SecurityDescriptor;
use widestring::u16cstr;

pub use super::Bound;

/// An OS error that is not normal listener contention.
#[derive(Debug)]
#[non_exhaustive]
pub enum BindError {
    /// Bind, naming or security descriptor failure.
    Io(io::Error),
}

/// Owner, SYSTEM and Administrators only.
///
/// Windows' default named-pipe ACL grants read access more broadly than the
/// same-user trust boundary permits. Remote clients are disabled by
/// interprocess as well.
fn options(name: &str) -> Result<ListenerOptions<'_>, BindError> {
    let name = name
        .to_ns_name::<GenericNamespaced>()
        .map_err(BindError::Io)?;
    let security =
        SecurityDescriptor::deserialize(u16cstr!("D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)"))
            .map_err(BindError::Io)?;
    Ok(ListenerOptions::new()
        .name(name)
        .security_descriptor(security))
}

const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_PIPE_BUSY: i32 = 231;

/// Pauses between bind attempts while `ACCESS_DENIED` meets no live peer.
///
/// A listener that just closed can leave pipe instances in the kernel for a
/// moment, and `FILE_FLAG_FIRST_PIPE_INSTANCE` refuses a new first instance
/// with `ACCESS_DENIED` until they go. Retrying for about a third of a second
/// rides that out; a denial that outlasts it is a real one.
const CLOSING_PIPE_BACKOFF: [Duration; 4] = [
    Duration::from_millis(25),
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(200),
];

/// What to do after a failed bind.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// Another listener owns the endpoint.
    Contended,
    /// Wait this long, then try to bind again.
    Retry(Duration),
    /// A real error: report it.
    Fail,
}

/// Decide what a failed bind means.
///
/// `FILE_FLAG_FIRST_PIPE_INSTANCE` reports `ACCESS_DENIED` for an existing
/// listener too, so that case is only contention once a same-user live peer
/// answers on the endpoint. Without one it is usually a listener still
/// closing, so it is retried a few times before it counts as an error.
fn next_step(
    kind: io::ErrorKind,
    code: Option<i32>,
    peer_answered: bool,
    retries_used: usize,
) -> Next {
    if kind == io::ErrorKind::AddrInUse || code == Some(ERROR_PIPE_BUSY) {
        return Next::Contended;
    }
    if code != Some(ERROR_ACCESS_DENIED) {
        return Next::Fail;
    }
    if peer_answered {
        return Next::Contended;
    }
    CLOSING_PIPE_BACKOFF
        .get(retries_used)
        .map_or(Next::Fail, |pause| Next::Retry(*pause))
}

fn live_same_user_peer(endpoint: &str) -> bool {
    matches!(
        super::windows::WindowsDuplex::connect_once(endpoint),
        Ok(peer) if crate::local::peer::PeerCredentials::credentials(&peer)
            .is_ok_and(|credentials| credentials.same_user)
    )
}

/// Run `create` until it binds, meets another owner, or fails for good.
fn bind<L>(
    endpoint: &str,
    mut create: impl FnMut() -> io::Result<L>,
) -> Result<Bound<L>, BindError> {
    let mut retries_used = 0;
    loop {
        let error = match create() {
            Ok(listener) => return Ok(Bound::Won(listener)),
            Err(error) => error,
        };
        let peer_answered =
            error.raw_os_error() == Some(ERROR_ACCESS_DENIED) && live_same_user_peer(endpoint);
        match next_step(
            error.kind(),
            error.raw_os_error(),
            peer_answered,
            retries_used,
        ) {
            Next::Contended => return Ok(Bound::AlreadyRunning),
            Next::Retry(pause) => {
                retries_used += 1;
                #[expect(
                    clippy::disallowed_methods,
                    reason = "Windows can retain a retiring pipe name briefly; the retry policy bounds this backoff."
                )]
                std::thread::sleep(pause);
            }
            Next::Fail => return Err(BindError::Io(error)),
        }
    }
}

/// The pipe name `endpoint` gives, refused with `InvalidInput` unless it is
/// Unicode.
///
/// A lossy conversion would bind a different name from the one clients
/// connect to. [`crate::local::Endpoint`] is `str` on Windows, and taking
/// `AsRef<OsStr>` lets callers that hold a `&Path` keep passing it.
fn endpoint_name(endpoint: &OsStr) -> Result<&str, BindError> {
    endpoint.to_str().ok_or_else(|| {
        BindError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a named-pipe endpoint must be Unicode",
        ))
    })
}

/// Bind a local pipe, blocking, as the Unix side does.
///
/// `endpoint` is the pipe name, a [`crate::local::Endpoint`]; a `&Path`
/// holding the same name is accepted too. A name that is not Unicode is an
/// `InvalidInput` error.
///
/// Every instance interprocess creates is opened `FILE_FLAG_OVERLAPPED`
/// regardless, so this differs from [`acquire_tokio`] only in which listener
/// wrapper owns the handle, not in how the pipe is created.
pub fn acquire(
    endpoint: impl AsRef<OsStr>,
) -> Result<Bound<interprocess::local_socket::Listener>, BindError> {
    let endpoint = endpoint_name(endpoint.as_ref())?;
    // Checked once so a bad name or descriptor is reported, not retried.
    options(endpoint)?;
    bind(endpoint, || match options(endpoint) {
        Ok(options) => options.create_sync(),
        Err(BindError::Io(error)) => Err(error),
    })
}

/// Bind the same pipe for a Tokio accept loop. `endpoint` is read as in
/// [`acquire`].
///
/// Async because a bind that meets a listener still closing waits for it
/// (at most the few hundred milliseconds in `CLOSING_PIPE_BACKOFF`), and that
/// wait must not hold a runtime worker. It needs a Tokio runtime with the time
/// driver enabled.
#[cfg(feature = "local-async")]
pub async fn acquire_tokio(
    endpoint: impl AsRef<OsStr>,
) -> Result<Bound<interprocess::local_socket::tokio::Listener>, BindError> {
    let endpoint = endpoint_name(endpoint.as_ref())?.to_owned();
    options(&endpoint)?;
    let mut retries_used = 0;
    loop {
        let error = match options(&endpoint) {
            Ok(options) => match options.create_tokio() {
                Ok(listener) => return Ok(Bound::Won(listener)),
                Err(error) => error,
            },
            Err(BindError::Io(error)) => error,
        };
        let peer_answered = if error.raw_os_error() == Some(ERROR_ACCESS_DENIED) {
            // The probe connects with a blocking deadline; keep it off the
            // runtime's workers.
            let probe = endpoint.clone();
            tokio::task::spawn_blocking(move || live_same_user_peer(&probe))
                .await
                .unwrap_or(false)
        } else {
            false
        };
        match next_step(
            error.kind(),
            error.raw_os_error(),
            peer_answered,
            retries_used,
        ) {
            Next::Contended => return Ok(Bound::AlreadyRunning),
            Next::Retry(pause) => {
                retries_used += 1;
                #[expect(
                    clippy::disallowed_methods,
                    reason = "Windows can retain a retiring pipe name briefly; the retry policy bounds this backoff."
                )]
                tokio::time::sleep(pause).await;
            }
            Next::Fail => return Err(BindError::Io(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contention_is_reported_without_retrying() {
        assert_eq!(
            next_step(io::ErrorKind::AddrInUse, None, false, 0),
            Next::Contended
        );
        assert_eq!(
            next_step(io::ErrorKind::Other, Some(ERROR_PIPE_BUSY), false, 0),
            Next::Contended
        );
        assert_eq!(
            next_step(
                io::ErrorKind::PermissionDenied,
                Some(ERROR_ACCESS_DENIED),
                true,
                0
            ),
            Next::Contended
        );
    }

    #[test]
    fn a_denial_with_no_peer_is_retried_then_fails() {
        let denied = |used| {
            next_step(
                io::ErrorKind::PermissionDenied,
                Some(ERROR_ACCESS_DENIED),
                false,
                used,
            )
        };
        for (used, pause) in CLOSING_PIPE_BACKOFF.iter().enumerate() {
            assert_eq!(denied(used), Next::Retry(*pause));
        }
        assert_eq!(denied(CLOSING_PIPE_BACKOFF.len()), Next::Fail);
    }

    #[test]
    fn other_errors_fail_at_once() {
        assert_eq!(
            next_step(io::ErrorKind::NotFound, Some(2), false, 0),
            Next::Fail
        );
    }

    #[test]
    fn a_denial_that_clears_binds_on_a_later_attempt() {
        let name = unique_name("closing");
        let mut attempts = 0;
        let bound = bind(&name, || {
            attempts += 1;
            if attempts < 3 {
                Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED))
            } else {
                Ok("listener")
            }
        })
        .unwrap();
        assert!(matches!(bound, Bound::Won("listener")));
        assert_eq!(attempts, 3);
    }

    #[test]
    fn a_denial_that_never_clears_is_the_original_error() {
        let name = unique_name("denied");
        let mut attempts = 0;
        let result = bind::<()>(&name, || {
            attempts += 1;
            Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED))
        });
        let Err(BindError::Io(error)) = result else {
            panic!("a lasting denial must fail")
        };
        assert_eq!(error.raw_os_error(), Some(ERROR_ACCESS_DENIED));
        assert_eq!(attempts, CLOSING_PIPE_BACKOFF.len() + 1);
    }

    fn unique_name(tag: &str) -> String {
        let unique = tempfile::tempdir().unwrap();
        format!(
            "daemon-{tag}-{}-{}",
            std::process::id(),
            unique.path().file_name().unwrap().to_string_lossy()
        )
    }

    /// Keep the only instance occupied until the probe returns. On failure,
    /// drop both handles before reporting it so a broken connector can wake.
    fn with_busy_pipe<T: Send + 'static>(
        tag: &str,
        probe: impl FnOnce(String) -> T + Send + 'static,
    ) -> (T, Duration) {
        use interprocess::local_socket::Stream;
        use interprocess::local_socket::traits::Stream as _;

        let name = unique_name(tag);
        let listener = options(&name).unwrap().create_sync().unwrap();
        let first = Stream::connect(name.as_str().to_ns_name::<GenericNamespaced>().unwrap())
            .expect("the first client takes the available instance");
        let (done, finished) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let result = probe(name);
            let _ = done.send((result, started.elapsed()));
        });
        let observed = finished.recv_timeout(Duration::from_secs(3));
        drop(first);
        drop(listener);
        if observed.is_ok() {
            worker.join().unwrap();
        }
        observed.expect("a one-attempt connect or ownership probe waited on a busy pipe")
    }

    #[test]
    fn a_one_attempt_connection_does_not_wait_for_a_busy_pipe() {
        let (result, elapsed) = with_busy_pipe("busy-connect", |name| {
            super::super::windows::WindowsDuplex::connect_once_until(
                &name,
                std::time::Instant::now() + Duration::from_secs(30),
            )
            .map(|_| ())
        });
        assert_eq!(result, Err(super::super::ConnectError::ConnectTimeout));
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    }

    #[test]
    fn a_busy_owner_probe_fails_without_claiming_an_unverified_peer() {
        let (result, elapsed) = with_busy_pipe("busy-owner", |name| {
            acquire(std::path::Path::new(&name))
                .map(|_| ())
                .map_err(|BindError::Io(error)| error.raw_os_error())
        });
        assert_eq!(result, Err(Some(ERROR_ACCESS_DENIED)));
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    }

    #[cfg(feature = "local-async")]
    #[test]
    fn a_busy_tokio_owner_probe_releases_its_blocking_task_before_runtime_drop() {
        let (result, elapsed) = with_busy_pipe("busy-tokio-owner", |name| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let result = runtime
                .block_on(acquire_tokio(std::path::Path::new(&name)))
                .map(|_| ())
                .map_err(|BindError::Io(error)| error.raw_os_error());
            drop(runtime);
            result
        });
        assert_eq!(result, Err(Some(ERROR_ACCESS_DENIED)));
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    }

    #[test]
    fn invalid_names_and_expired_deadlines_still_fail_before_connecting() {
        use super::super::ConnectError;
        use super::super::windows::WindowsDuplex;
        let deadline = std::time::Instant::now();
        assert!(matches!(
            WindowsDuplex::connect_once_until("invalid\0endpoint", deadline),
            Err(ConnectError::Failed(io::ErrorKind::InvalidInput))
        ));
        let name = unique_name("expired");
        assert!(matches!(
            WindowsDuplex::connect_once_until(&name, deadline),
            Err(ConnectError::ConnectTimeout)
        ));
    }

    #[test]
    fn a_pipe_another_user_created_is_an_error_not_a_running_service() {
        // The squatter's server is this process. A probe that looked the
        // server up by PID found this user and reported AlreadyRunning, so the
        // real service never started and said nothing.
        let name = unique_name("squatted");
        let Some(_squatter) = super::super::windows::test_pipes::squatted_listener(&name) else {
            return;
        };
        let result = acquire(&name)
            .map(|_| ())
            .map_err(|BindError::Io(error)| error.raw_os_error());
        assert_eq!(result, Err(Some(ERROR_ACCESS_DENIED)));
    }

    #[test]
    fn a_live_pipe_owner_excludes_another_listener_and_drop_releases_it() {
        let name = unique_name("owner");
        let endpoint: &crate::local::Endpoint = &name;
        let Bound::Won(owner) = acquire(endpoint).unwrap() else {
            panic!("first owner")
        };
        // A `&Path` holding the same name names the same pipe.
        assert!(matches!(
            acquire(std::path::Path::new(endpoint)).unwrap(),
            Bound::AlreadyRunning
        ));
        let other_name = format!("{name}-other");
        assert!(matches!(acquire(&other_name).unwrap(), Bound::Won(_)));
        drop(owner);
        assert!(matches!(acquire(endpoint).unwrap(), Bound::Won(_)));
    }

    #[test]
    fn a_name_that_is_not_unicode_is_refused_rather_than_altered() {
        // It was converted lossily, so the listener bound a name with U+FFFD
        // in place of the unpaired surrogate, which no client asked for.
        use std::os::windows::ffi::OsStringExt;
        let unique = unique_name("not-unicode");
        let mut wide: Vec<u16> = unique.encode_utf16().collect();
        wide.push(0xD800);
        let name = std::ffi::OsString::from_wide(&wide);
        let Err(BindError::Io(error)) = acquire(&name) else {
            panic!("a name that is not Unicode must be refused")
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let lossy = name.to_string_lossy().into_owned();
        assert!(matches!(acquire(&lossy).unwrap(), Bound::Won(_)));
    }

    #[cfg(feature = "local-async")]
    #[tokio::test]
    async fn the_tokio_acquisition_refuses_a_name_that_is_not_unicode() {
        use std::os::windows::ffi::OsStringExt;
        let name = std::ffi::OsString::from_wide(&[u16::from(b'x'), 0xDC00]);
        let Err(BindError::Io(error)) = acquire_tokio(name).await else {
            panic!("a name that is not Unicode must be refused")
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[cfg(feature = "local-async")]
    #[tokio::test]
    async fn the_tokio_acquisition_contends_with_the_blocking_one_for_the_same_endpoint() {
        let name = unique_name("tokio-owner");
        let endpoint = name.as_str();
        let Bound::Won(owner) = acquire_tokio(endpoint).await.unwrap() else {
            panic!("first owner")
        };
        // Same kernel object: a blocking binder must see the Tokio owner.
        assert!(matches!(acquire(endpoint).unwrap(), Bound::AlreadyRunning));
        drop(owner);
        assert!(matches!(
            acquire_tokio(endpoint).await.unwrap(),
            Bound::Won(_)
        ));
    }
}
