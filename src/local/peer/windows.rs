//! Named-pipe credentials. Built and tested by the Windows jobs.

use crate::{
    ProcessId,
    peer::{Credentials, UserEvidence},
};
use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle, RawHandle};

/// Errors that mean the connection carries no client user to read:
/// `ERROR_CANNOT_IMPERSONATE`, a client under dynamic context tracking whose
/// first message the server has not read yet, and `ERROR_CANT_OPEN_ANONYMOUS`, a client that allows
/// only anonymous impersonation. Both fall back to the lookup by PID.
const NO_CONNECTION_USER: [i32; 2] = [1368, 1347];

/// Credentials for a connected named pipe whose handle is `pipe`. On the
/// server's end the client's user is read from the connection when it carries
/// one, and looked up by PID otherwise. On a client's end the server's user is
/// the pipe's owner, never a lookup by PID: any local user can create a pipe of
/// any name, and the process that now has the server's PID need not be the
/// one serving this pipe. See the parent module for what they describe.
fn pipe_credentials(
    stream: &impl interprocess::local_socket::traits::StreamCommon,
    pipe: RawHandle,
    server_end: bool,
) -> io::Result<Credentials> {
    use super::super::windows::{
        pipe_client_runs_as_this_user, pipe_server_runs_as_this_user, process_runs_as_this_user,
    };
    let pid = stream
        .peer_creds()?
        .pid()
        .and_then(ProcessId::new)
        .ok_or_else(|| io::Error::other("named-pipe peer has no PID"))?;
    let (same_user, evidence) = if !server_end {
        // A failed owner query is an error: falling back to the PID here
        // would bring back the check a squatted pipe defeats.
        (
            pipe_server_runs_as_this_user(pipe)?,
            UserEvidence::Connection,
        )
    } else {
        match pipe_client_runs_as_this_user(pipe) {
            Ok(same_user) => (same_user, UserEvidence::Connection),
            Err(error)
                if !error
                    .raw_os_error()
                    .is_some_and(|code| NO_CONNECTION_USER.contains(&code)) =>
            {
                return Err(error);
            }
            Err(_) => (process_runs_as_this_user(pid)?, UserEvidence::PidLookup),
        }
    };
    Ok(Credentials::new(Some(pid), same_user).with_user_evidence(evidence))
}

impl super::PeerCredentials for interprocess::local_socket::Stream {
    fn credentials(&self) -> io::Result<Credentials> {
        let Self::NamedPipe(pipe) = self;
        pipe_credentials(
            self,
            pipe.as_handle().as_raw_handle(),
            pipe.inner().is_server(),
        )
    }
}

#[cfg(feature = "local-async")]
impl super::PeerCredentials for interprocess::local_socket::tokio::Stream {
    fn credentials(&self) -> io::Result<Credentials> {
        let Self::NamedPipe(pipe) = self;
        pipe_credentials(
            self,
            pipe.as_handle().as_raw_handle(),
            pipe.inner().is_server(),
        )
    }
}
