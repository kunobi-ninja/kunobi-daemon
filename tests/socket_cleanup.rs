//! Successor-safe cleanup on real Unix sockets.
#![cfg(all(unix, feature = "local"))]
use kunobi_daemon::local::unix_socket::{self, Bound, SocketGuard};
use std::os::unix::{fs::MetadataExt, net::UnixStream};

#[test]
fn late_cleanup_cannot_unlink_the_successor() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("service.sock");
    let Bound::Won(old) = unix_socket::acquire(&socket).unwrap() else {
        panic!("first owner")
    };
    let cleanup = SocketGuard::capture(&socket).unwrap();
    let old_inode = std::fs::metadata(&socket).unwrap().ino();
    std::fs::remove_file(&socket).unwrap();
    let Bound::Won(new) = unix_socket::acquire(&socket).unwrap() else {
        panic!("successor")
    };
    assert_ne!(std::fs::metadata(&socket).unwrap().ino(), old_inode);
    drop(cleanup);
    assert!(UnixStream::connect(&socket).is_ok());
    let cleanup = SocketGuard::capture(&socket).unwrap();
    drop(new);
    drop(cleanup);
    assert!(!socket.exists());
    drop(old);
}

#[test]
fn a_guarded_owner_with_a_full_queue_keeps_its_path() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("service.sock");
    let Bound::Won(owner) = unix_socket::acquire(&socket).unwrap() else {
        panic!("first owner")
    };
    let _cleanup = SocketGuard::capture(&socket).unwrap();
    // The owner stops accepting, as `serve` does while out of descriptors,
    // and its queue fills. macOS then refuses connections as if it were dead.
    socket2::SockRef::from(&owner).listen(1).unwrap();
    let address = socket2::SockAddr::unix(&socket).unwrap();
    let mut pending = Vec::new();
    loop {
        let client =
            socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        client.set_nonblocking(true).unwrap();
        if client.connect(&address).is_err() {
            break;
        }
        pending.push(client);
        assert!(pending.len() < 64, "the accept queue never filled");
    }
    let inode = std::fs::metadata(&socket).unwrap().ino();
    assert!(matches!(
        unix_socket::acquire(&socket).unwrap(),
        Bound::AlreadyRunning
    ));
    assert_eq!(std::fs::metadata(&socket).unwrap().ino(), inode);
    owner.accept().unwrap();
}

#[test]
fn a_crashed_owner_is_reclaimed() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("service.sock");
    let Bound::Won(owner) = unix_socket::acquire(&socket).unwrap() else {
        panic!("first owner")
    };
    // A crash runs no destructors: the socket file stays, nothing is bound.
    std::mem::forget(SocketGuard::capture(&socket).unwrap());
    drop(owner);
    assert!(socket.exists());
    let Bound::Won(successor) = unix_socket::acquire(&socket).unwrap() else {
        panic!("a dead owner's socket should be reclaimed")
    };
    let _client = UnixStream::connect(&socket).unwrap();
    successor.accept().unwrap();
}
