//! The blocking control client against a real control service, and against a
//! server that misreports its process.

#![cfg(all(unix, feature = "wire-async", feature = "local-async"))]

use kunobi_daemon::ProcessId;
use kunobi_daemon::{
    Lifecycle, ServiceIdentity,
    admission::{Admission, Limits, Pool},
    client::{self, RequestError},
    control::ControlService,
    local::unix_socket::{self, Bound},
    peer::{Rejected, SameUser},
    serve::{ServeError, Served, serve},
    wire::{self, Health, Hello, capability},
};
use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

fn offer() -> Hello {
    let identity = ServiceIdentity::new([0x71; 16], "client-test", "demo", "default").unwrap();
    Hello::new(
        &identity,
        capability::HEALTH | capability::HEALTH_DETAILS | capability::DRAIN,
        capability::HEALTH | capability::HEALTH_DETAILS,
    )
}

fn own_pid() -> ProcessId {
    ProcessId::new(std::process::id()).unwrap()
}

fn bind(dir: &Path) -> (PathBuf, tokio::net::UnixListener) {
    let path = dir.join("control.sock");
    let Bound::Won(listener) = unix_socket::acquire(&path).unwrap() else {
        panic!("first owner")
    };
    listener.set_nonblocking(true).unwrap();
    (path, tokio::net::UnixListener::from_std(listener).unwrap())
}

/// A control service that answers every connection until the test ends.
fn spawn_service(listener: tokio::net::UnixListener) -> Arc<Lifecycle> {
    let lifecycle = Arc::new(Lifecycle::default());
    let service = Arc::new(ControlService::new(
        Arc::clone(&lifecycle),
        1,
        "client-test".into(),
        1,
    ));
    service.mark_ready();
    tokio::spawn(
        serve(
            listener,
            Arc::clone(&lifecycle),
            Arc::new(Admission::new(Limits::default())),
            SameUser,
        )
        .run(
            |()| Pool::Control,
            move |stream, permit| {
                let service = Arc::clone(&service);
                async move {
                    let _permit = permit;
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                    let _ = service.serve(stream, &offer(), deadline).await;
                }
            },
        ),
    );
    lifecycle
}

/// Run a blocking client call off the async runtime.
async fn call<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[tokio::test(flavor = "multi_thread")]
async fn health_from_the_expected_process_is_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let (path, listener) = bind(dir.path());
    spawn_service(listener);
    let health = call(move || client::health(&path, &offer(), Some(own_pid()), soon()))
        .await
        .unwrap();
    assert_eq!(health.process_id, own_pid().get());
    assert!(health.ready);
    assert!(!health.draining);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_is_not_the_expected_process_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (path, listener) = bind(dir.path());
    spawn_service(listener);
    let other = ProcessId::new(1).unwrap();
    let error = call(move || client::health(&path, &offer(), Some(other), soon()))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            RequestError::Peer(Rejected::OtherProcess { expected, observed })
                if expected == other && observed == own_pid()
        ),
        "{error:?}"
    );
    assert!(!error.is_transient());
}

#[tokio::test(flavor = "multi_thread")]
async fn drain_closes_admission_and_reports_it() {
    let dir = tempfile::tempdir().unwrap();
    let (path, listener) = bind(dir.path());
    let lifecycle = spawn_service(listener);
    let health = call(move || client::drain(&path, &offer(), None, soon()))
        .await
        .unwrap();
    assert!(health.draining);
    assert!(!lifecycle.accepting_calls());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_endpoint_nothing_serves_yet_is_unavailable_and_worth_retrying() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("absent.sock");
    let error = call(move || {
        client::health(
            &path,
            &offer(),
            None,
            Instant::now() + Duration::from_millis(200),
        )
    })
    .await
    .unwrap_err();
    assert!(matches!(error, RequestError::Unavailable(_)), "{error:?}");
    assert!(error.is_transient());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_naming_another_process_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let (path, listener) = bind(dir.path());
    // Answers like a control service, but claims to be PID 1.
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut session = wire::AsyncSession::accept(stream, &offer()).await.unwrap();
        let request = session.receive().await.unwrap();
        let lie = Health {
            process_id: 1,
            ready: true,
            ..Default::default()
        };
        session
            .send(&lie.response(&request).unwrap())
            .await
            .unwrap();
    });
    let error = call(move || client::health(&path, &offer(), None, soon()))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            RequestError::ProcessMismatch { peer, reported: 1 } if peer == own_pid()
        ),
        "{error:?}"
    );
}

/// An offer with these capabilities, for the same service as [`offer`].
fn offering(supported: u64, required: u64) -> Hello {
    let mut offer = offer();
    offer.supported = supported;
    offer.required = required;
    offer
}

/// Accept one connection, negotiate with `offer`, and report whether a request
/// followed before the client closed.
fn spawn_silent_peer(
    listener: tokio::net::UnixListener,
    offer: Hello,
) -> tokio::task::JoinHandle<bool> {
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut session = wire::AsyncSession::accept(stream, &offer).await.unwrap();
        session.receive().await.is_ok()
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_drain_reply_that_reports_open_admission_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let (path, listener) = bind(dir.path());
    // Acknowledges the drain from the right process, but still admits work.
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut session = wire::AsyncSession::accept(stream, &offer()).await.unwrap();
        let request = session.receive().await.unwrap();
        let open = Health {
            process_id: own_pid().get(),
            ..Default::default()
        };
        session
            .send(&open.response(&request).unwrap())
            .await
            .unwrap();
    });
    let error = call(move || client::drain(&path, &offer(), Some(own_pid()), soon()))
        .await
        .unwrap_err();
    assert!(
        matches!(&error, RequestError::Protocol(error) if error.kind() == std::io::ErrorKind::InvalidData),
        "{error:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn typed_health_is_requested_only_when_negotiated() {
    let dir = tempfile::tempdir().unwrap();
    let (path, listener) = bind(dir.path());
    // A peer that keeps its own reply format: HEALTH without HEALTH_DETAILS.
    let peer = spawn_silent_peer(
        listener,
        offering(capability::HEALTH | capability::DRAIN, capability::HEALTH),
    );
    let optional = offering(
        capability::HEALTH | capability::HEALTH_DETAILS | capability::DRAIN,
        capability::HEALTH,
    );
    let error = call(move || client::health(&path, &optional, None, soon()))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            RequestError::NotNegotiated { capability } if capability == capability::HEALTH_DETAILS
        ),
        "{error:?}"
    );
    assert!(!error.is_transient());
    assert!(!peer.await.unwrap(), "the request was sent anyway");
}

#[tokio::test(flavor = "multi_thread")]
async fn drain_is_not_sent_to_a_peer_that_did_not_negotiate_it() {
    let dir = tempfile::tempdir().unwrap();
    let (path, listener) = bind(dir.path());
    let peer = spawn_silent_peer(
        listener,
        offering(
            capability::HEALTH | capability::HEALTH_DETAILS,
            capability::HEALTH,
        ),
    );
    let error = call(move || client::drain(&path, &offer(), None, soon()))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            RequestError::NotNegotiated { capability } if capability == capability::DRAIN
        ),
        "{error:?}"
    );
    assert!(!peer.await.unwrap(), "the request was sent anyway");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_offer_may_leave_typed_health_optional_when_the_peer_agrees() {
    let dir = tempfile::tempdir().unwrap();
    let (path, listener) = bind(dir.path());
    spawn_service(listener);
    let optional = offering(
        capability::HEALTH | capability::HEALTH_DETAILS | capability::DRAIN,
        capability::HEALTH,
    );
    let endpoint = path.clone();
    let offer = optional.clone();
    let health = call(move || client::health(&endpoint, &offer, None, soon()))
        .await
        .unwrap();
    assert!(health.ready);
    let health = call(move || client::drain(&path, &optional, None, soon()))
        .await
        .unwrap();
    assert!(health.draining);
}

/// Ask for health with a short deadline from a peer that holds the connection
/// open after `script`, until the client has given up.
async fn health_from_a_stalled_peer<F, T>(
    script: impl FnOnce(tokio::net::UnixStream) -> F + Send + 'static,
) -> RequestError
where
    F: std::future::Future<Output = T> + Send,
    T: Send,
{
    let dir = tempfile::tempdir().unwrap();
    let (path, listener) = bind(dir.path());
    let (done, finished) = tokio::sync::oneshot::channel::<()>();
    let peer = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let held = script(stream).await;
        let _ = finished.await;
        drop(held);
    });
    let deadline = Instant::now() + Duration::from_millis(300);
    let error = call(move || client::health(&path, &offer(), None, deadline))
        .await
        .unwrap_err();
    assert!(Instant::now() >= deadline, "gave up early: {error:?}");
    let _ = done.send(());
    peer.await.unwrap();
    error
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_never_negotiates_is_late() {
    let error = health_from_a_stalled_peer(|stream| async move { stream }).await;
    assert!(matches!(error, RequestError::Late), "{error:?}");
    assert!(!error.is_transient());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_never_replies_is_late() {
    let error = health_from_a_stalled_peer(|stream| async move {
        let mut session = wire::AsyncSession::accept(stream, &offer()).await.unwrap();
        session.receive().await.unwrap();
        session
    })
    .await;
    assert!(matches!(error, RequestError::Late), "{error:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_closes_without_a_reply_is_a_protocol_failure() {
    let dir = tempfile::tempdir().unwrap();
    let (path, listener) = bind(dir.path());
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut session = wire::AsyncSession::accept(stream, &offer()).await.unwrap();
        session.receive().await.unwrap();
    });
    let error = call(move || client::health(&path, &offer(), None, soon()))
        .await
        .unwrap_err();
    assert!(
        matches!(&error, RequestError::Protocol(error) if error.kind() == std::io::ErrorKind::UnexpectedEof),
        "{error:?}"
    );
}

/// Serve the control service, offering WATCH as well, until the lifecycle
/// drains, and give running handlers a long drain budget.
fn spawn_draining_service(
    listener: tokio::net::UnixListener,
) -> tokio::task::JoinHandle<Result<Served, ServeError>> {
    let lifecycle = Arc::new(Lifecycle::default());
    let service = Arc::new(ControlService::new(
        Arc::clone(&lifecycle),
        1,
        "client-test".into(),
        1,
    ));
    service.mark_ready();
    tokio::spawn(
        serve(
            listener,
            lifecycle,
            Arc::new(Admission::new(Limits::default())),
            SameUser,
        )
        .drain_budget(Duration::from_secs(60))
        .run(
            |()| Pool::Control,
            move |stream, permit| {
                let service = Arc::clone(&service);
                async move {
                    let _permit = permit;
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
                    let _ = service.serve(stream, &watch_offer(), deadline).await;
                }
            },
        ),
    )
}

fn watch_offer() -> Hello {
    let mut offer = offer();
    offer.supported |= capability::WATCH;
    offer
}

#[tokio::test(flavor = "multi_thread")]
async fn after_a_drain_new_clients_are_refused_at_once_and_a_successor_can_bind() {
    let dir = tempfile::tempdir().unwrap();
    let (path, listener) = bind(dir.path());
    let server = spawn_draining_service(listener);
    // A peer that never negotiates keeps a handler running through the drain.
    let idle = tokio::net::UnixStream::connect(&path).await.unwrap();
    // Accepted after the idle peer, so its reply shows the idle one is served.
    let endpoint = path.clone();
    call(move || client::health(&endpoint, &offer(), None, soon()))
        .await
        .unwrap();
    let endpoint = path.clone();
    let health = call(move || client::drain(&endpoint, &offer(), None, soon()))
        .await
        .unwrap();
    assert!(health.draining);
    // The accept loop closes the listener just after draining starts. A
    // connect made before then is either refused by the server as draining
    // or queued and reset when the listener closes. Within a short window
    // every new client is refused at connect.
    let refused_by = Instant::now() + Duration::from_secs(2);
    let error = loop {
        let endpoint = path.clone();
        let error = call(move || {
            client::health(
                &endpoint,
                &offer(),
                None,
                Instant::now() + Duration::from_secs(2),
            )
        })
        .await
        .unwrap_err();
        let queued = matches!(
            &error,
            RequestError::Protocol(error) if wire::Refused::of(error).is_some() || matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
            )
        );
        if !queued || Instant::now() >= refused_by {
            break error;
        }
    };
    assert!(matches!(error, RequestError::Unavailable(_)), "{error:?}");
    assert!(error.is_transient());
    // The endpoint is free for a successor while the incumbent drains.
    assert!(matches!(
        unix_socket::acquire(&path).unwrap(),
        Bound::Won(_)
    ));
    drop(idle);
    let served = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("the drain did not finish")
        .unwrap()
        .unwrap();
    assert_eq!((served.admitted, served.aborted), (3, 0), "{served:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_watcher_does_not_hold_the_drain_open() {
    use kunobi_daemon::{control::WatchClient, wire::LifecycleChange};
    let dir = tempfile::tempdir().unwrap();
    let (path, listener) = bind(dir.path());
    let server = spawn_draining_service(listener);
    let stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    let mut watcher = WatchClient::connect(
        stream,
        &watch_offer(),
        tokio::time::Instant::now() + Duration::from_secs(5),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(watcher.snapshot().ready);
    let endpoint = path.clone();
    call(move || client::drain(&endpoint, &offer(), None, soon()))
        .await
        .unwrap();
    let served = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("an idle watcher held the drain open")
        .unwrap()
        .unwrap();
    assert_eq!((served.admitted, served.aborted), (2, 0), "{served:?}");
    let event = watcher.changed().await.unwrap().unwrap();
    assert_eq!(event.change, LifecycleChange::Draining);
    assert!(watcher.changed().await.unwrap().is_none());
}
