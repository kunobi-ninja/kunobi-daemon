//! Read [`Credentials`] for the other end of a local connection.
//!
//! [`PeerCredentials`] serves a listener checking an accepted connection and a
//! client checking the service it reached. Pass the result to
//! [`crate::peer::authenticate`] with a [`crate::peer::Policy`], while the
//! connection is still open and before dispatching anything. See
//! [`crate::peer`] for what the credentials do and do not prove.
//!
//! On Unix, `same_user` compares this process's effective user with the user
//! the kernel recorded for the connection; failing to read it is an error,
//! never a same-user result. `pid` is `None` when the kernel reports none, for
//! example for a Linux peer in another PID namespace, which
//! [`crate::peer::ExpectedProcess`] rejects. Linux reports the PID and user
//! captured when the peer connected, listened or created the socket pair.
//! macOS reports the user captured then but the PID of the socket's most recent
//! owner, so after a descriptor is passed or inherited the two can describe
//! different processes. FreeBSD, NetBSD and OpenBSD report the user and PID
//! captured at connect or listen; FreeBSD before 13 and DragonFly report no
//! PID. On other Unix systems reading credentials fails with
//! [`io::ErrorKind::Unsupported`].
//!
//! On Windows, a server sees its client's PID and a client sees the server's,
//! reported as `pid`. A server reads its client's user from the connection
//! itself when it can: it impersonates the client, reads that token's user,
//! and returns the thread to the token it had before on every path, a panic
//! included. The connection carries no user while a client under dynamic
//! context tracking has not had a message read by the server yet, or when the client allows only
//! anonymous impersonation; the server then looks the user up by PID instead.
//! A lookup by PID describes whichever process has the PID now: if the peer
//! has exited while another process holds its handle, a process that reused
//! the PID is checked instead. `user_evidence` says which of the two answered,
//! and a policy that must not rest on a PID can require
//! [`crate::peer::UserEvidence::Connection`].
//!
//! A client has no call that reads its server's context, and any local user
//! can create a pipe of any name, so a client reads the pipe's owner through
//! its own handle. Windows sets the owner when the pipe's first instance is
//! created, from the creating token, and a token can only assign an owner it
//! holds. The owner decides:
//!
//! - This process's token user, or the default owner its token gives new
//!   objects: `same_user` is true. An elevated administrator's pipes can be
//!   owned by the Administrators group instead of the user.
//! - The Administrators group or LocalSystem, as for a pipe an elevated
//!   process or a service created, seen by a client that is not elevated: the
//!   server is looked up by PID, and `user_evidence` says so. Only a process
//!   that can already act as an administrator can create such a pipe, so a
//!   squatter without that power cannot reach this lookup.
//! - Anyone else: `same_user` is false.
//!
//! The first and last are [`crate::peer::UserEvidence::Connection`]. The owner
//! describes who created the pipe, not the process serving this instance:
//! SYSTEM and administrators may add instances to a pipe from
//! [`super::socket::acquire`]. A pipe that reports no PID, or a user or owner
//! that cannot be read, is an error.

use crate::peer::Credentials;
use std::io;

#[cfg(windows)]
mod windows;

/// A connection that can report [`Credentials`] for its peer: the crate's
/// adapters, std and Tokio Unix streams, and `interprocess` local sockets on
/// Windows. [`super::Duplex`] and the accept loop in `serve` require it.
pub trait PeerCredentials {
    /// What the OS reports about the other end. See the module docs.
    fn credentials(&self) -> io::Result<Credentials>;
}

#[cfg(unix)]
impl PeerCredentials for std::os::unix::net::UnixStream {
    fn credentials(&self) -> io::Result<Credentials> {
        use std::os::fd::AsRawFd;
        super::unix::fd_credentials(self.as_raw_fd())
    }
}

#[cfg(all(unix, feature = "async"))]
impl PeerCredentials for tokio::net::UnixStream {
    fn credentials(&self) -> io::Result<Credentials> {
        use std::os::fd::AsRawFd;
        super::unix::fd_credentials(self.as_raw_fd())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::ProcessId;

    #[test]
    fn a_socket_pair_reports_this_process_as_the_same_user_peer() {
        let (left, right) = std::os::unix::net::UnixStream::pair().unwrap();
        for end in [&left, &right] {
            assert_eq!(
                end.credentials().unwrap(),
                Credentials::new(Some(ProcessId::current()), true)
            );
        }
    }
}
