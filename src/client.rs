//! Ask a running service for its health, or tell it to drain, over its binary
//! control endpoint.
//!
//! [`health`] and [`drain`] check the kernel-reported peer PID against the
//! reply and, when supplied, the expected PID. A PID match does not identify
//! an executable or the author of a discovery record; see [`crate::peer`].
//! The client also checks that the peer runs as this OS user and the reply
//! arrives before the deadline.
//!
//! The reply is decoded as the typed [`Health`] payload, so the session must
//! negotiate [`capability::HEALTH_DETAILS`] as well as the operation's own
//! capability. The offer may leave them optional; a peer that does not agree
//! to them gets no request, and the call fails with
//! [`RequestError::NotNegotiated`]. A DRAIN reply must report draining.
//!
//! A failure after the service advertised its binary endpoint is final for
//! that attempt: retry the same endpoint when [`RequestError::is_transient`]
//! says so, or rediscover it, but never fall back to an older protocol.
//!
//! [`capability::HEALTH_DETAILS`]: wire::capability::HEALTH_DETAILS

use crate::{
    ProcessId,
    local::{ConnectError, Duplex, Endpoint, PlatformDuplex, peer::PeerCredentials},
    peer::{ExpectedProcess, Policy, Rejected, SameUser},
    transport::SplitIo,
    wire::{self, Control, Health, Hello, capability, operation},
};
use std::{fmt, io, time::Instant};

/// Why a control request did not produce a trusted reply.
#[derive(Debug)]
#[non_exhaustive]
pub enum RequestError {
    /// Nothing accepted the connection in time.
    Unavailable(ConnectError),
    /// The peer runs as another user or is not the expected process.
    Peer(Rejected),
    /// The OS could not read the peer credentials.
    Credentials(io::Error),
    /// The reply names a different process than the one on the connection.
    ProcessMismatch {
        /// The PID the kernel reports for the connection.
        peer: ProcessId,
        /// The PID the reply claims.
        reported: u32,
    },
    /// The deadline passed before a reply arrived: the peer accepted the
    /// connection but stopped answering during negotiation or the request.
    /// A DRAIN may still have closed admission.
    Late,
    /// The negotiated session lacks a capability the request needs, so the
    /// request was not sent. A peer without
    /// [`HEALTH_DETAILS`](wire::capability::HEALTH_DETAILS) replies in a
    /// format this client cannot decode.
    NotNegotiated {
        /// The missing capability bit.
        capability: u64,
    },
    /// Negotiation, framing or the reply itself failed. A server that refused
    /// the connection says why through [`wire::Refused::of`].
    Protocol(io::Error),
}

impl RequestError {
    /// Whether retrying the same endpoint can succeed: nothing was serving it
    /// yet. Every other failure needs rediscovery or a different decision.
    /// [`Late`](Self::Late) is not transient: the peer is hung or overloaded,
    /// and a DRAIN it received must not be sent again.
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Unavailable(error) if error.is_transient())
    }
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(error) => write!(f, "control endpoint unavailable: {error}"),
            Self::Peer(rejected) => write!(f, "control peer refused: {rejected}"),
            Self::ProcessMismatch { peer, reported } => write!(
                f,
                "control reply names process {reported}, but the connection belongs to {peer}"
            ),
            Self::Late => f.write_str("control reply arrived after the deadline"),
            Self::NotNegotiated { capability } => write!(
                f,
                "control peer did not negotiate capability {capability:#x}"
            ),
            Self::Credentials(error) => write!(f, "control peer credentials failed: {error}"),
            Self::Protocol(error) => write!(f, "control exchange failed: {error}"),
        }
    }
}

impl std::error::Error for RequestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unavailable(error) => Some(error),
            Self::Peer(rejected) => Some(rejected),
            Self::Protocol(error) | Self::Credentials(error) => Some(error),
            Self::ProcessMismatch { .. } | Self::Late | Self::NotNegotiated { .. } => None,
        }
    }
}

/// Ask for health. See the module documentation.
pub fn health(
    endpoint: &Endpoint,
    offer: &Hello,
    expected: Option<ProcessId>,
    deadline: Instant,
) -> Result<Health, RequestError> {
    request(
        endpoint,
        offer,
        (operation::HEALTH, capability::HEALTH),
        expected,
        deadline,
    )
}

/// Close the service's admission. The reply reports draining and the requests
/// still active; it does not wait for them. See the module documentation.
pub fn drain(
    endpoint: &Endpoint,
    offer: &Hello,
    expected: Option<ProcessId>,
    deadline: Instant,
) -> Result<Health, RequestError> {
    request(
        endpoint,
        offer,
        (operation::DRAIN, capability::DRAIN),
        expected,
        deadline,
    )
}

/// Send one lifecycle `operation`, which needs `capability`, to the binary
/// control endpoint and return the reply, once the peer is this OS user, is
/// `expected` when given, and the reply names that same process. Everything
/// happens before `deadline`.
fn request(
    endpoint: &Endpoint,
    offer: &Hello,
    (operation, capability): (u32, u64),
    expected: Option<ProcessId>,
    deadline: Instant,
) -> Result<Health, RequestError> {
    let stream = PlatformDuplex::connect_once_until(endpoint, deadline)
        .map_err(RequestError::Unavailable)?;
    let evidence = stream.credentials().map_err(RequestError::Credentials)?;
    match expected {
        Some(pid) => ExpectedProcess::new(move || Some(pid))
            .grant(&evidence)
            .map(drop),
        None => SameUser.grant(&evidence),
    }
    .map_err(RequestError::Peer)?;
    let peer = evidence
        .pid
        .ok_or(RequestError::Peer(Rejected::Unreported))?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(RequestError::Late);
    }
    let failed = |error| exchange_failed(error, deadline);
    stream.set_read_deadline(Some(remaining)).map_err(failed)?;
    let (read, write) = stream.split().map_err(failed)?;
    let mut session = wire::Session::connect(SplitIo { read, write }, offer).map_err(failed)?;
    let agreed = session.agreement().capabilities;
    if let Some(capability) = [capability, wire::capability::HEALTH_DETAILS]
        .into_iter()
        .find(|bit| agreed & bit == 0)
    {
        return Err(RequestError::NotNegotiated { capability });
    }
    // One request per connection, so the reply needs no correlation ID.
    let message = Control {
        operation,
        ..Default::default()
    };
    session.send(&message).map_err(failed)?;
    let reply = session.receive().map_err(failed)?;
    let health = Health::from_response(&reply, &message).map_err(RequestError::Protocol)?;
    if health.process_id != peer.get() {
        return Err(RequestError::ProcessMismatch {
            peer,
            reported: health.process_id,
        });
    }
    if Instant::now() >= deadline {
        return Err(RequestError::Late);
    }
    Ok(health)
}

/// Classify an I/O failure during the exchange. The transport times out only
/// once the armed deadline has passed, which means the peer stopped answering.
/// Any other failure, or a timeout before the deadline, is a protocol failure.
fn exchange_failed(error: io::Error, deadline: Instant) -> RequestError {
    if error.kind() == io::ErrorKind::TimedOut && Instant::now() >= deadline {
        RequestError::Late
    } else {
        RequestError::Protocol(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_endpoint_nothing_served_yet_is_worth_retrying() {
        assert!(RequestError::Unavailable(ConnectError::ConnectTimeout).is_transient());
        assert!(!RequestError::Unavailable(ConnectError::PermissionDenied).is_transient());
        assert!(!RequestError::Unavailable(ConnectError::EndpointTooLong).is_transient());
        assert!(!RequestError::Late.is_transient());
        assert!(!RequestError::NotNegotiated { capability: 16 }.is_transient());
        assert!(!RequestError::Peer(Rejected::OtherUser).is_transient());
        assert!(!RequestError::Protocol(io::ErrorKind::Other.into()).is_transient());
    }

    #[test]
    fn only_a_timeout_once_the_deadline_passed_is_late() {
        let passed = Instant::now();
        let ahead = Instant::now() + std::time::Duration::from_secs(60);
        let timeout = || io::Error::from(io::ErrorKind::TimedOut);
        assert!(matches!(
            exchange_failed(timeout(), passed),
            RequestError::Late
        ));
        assert!(matches!(
            exchange_failed(timeout(), ahead),
            RequestError::Protocol(error) if error.kind() == io::ErrorKind::TimedOut
        ));
        assert!(matches!(
            exchange_failed(io::ErrorKind::InvalidData.into(), passed),
            RequestError::Protocol(error) if error.kind() == io::ErrorKind::InvalidData
        ));
    }

    #[test]
    fn nested_control_errors_keep_their_sources() {
        for error in [
            RequestError::Unavailable(ConnectError::Failed(io::ErrorKind::InvalidInput)),
            RequestError::Peer(Rejected::OtherUser),
            RequestError::Credentials(io::Error::other("credential query denied")),
            RequestError::Protocol(io::Error::other("bad frame")),
        ] {
            assert!(std::error::Error::source(&error).is_some());
            assert!(!error.is_transient());
        }
        assert!(
            std::error::Error::source(&RequestError::ProcessMismatch {
                peer: ProcessId::new(7).unwrap(),
                reported: 9,
            })
            .is_none()
        );
    }

    #[test]
    fn every_failure_says_what_happened() {
        let peer = ProcessId::new(7).unwrap();
        let cases: [(RequestError, &str); 7] = [
            (
                RequestError::Credentials(io::Error::other("denied")),
                "control peer credentials failed: denied",
            ),
            (
                RequestError::Unavailable(ConnectError::ConnectTimeout),
                "control endpoint unavailable: daemon connection timed out",
            ),
            (
                RequestError::Peer(Rejected::OtherUser),
                "control peer refused: the peer runs as another OS user",
            ),
            (
                RequestError::ProcessMismatch { peer, reported: 9 },
                "control reply names process 9, but the connection belongs to 7",
            ),
            (
                RequestError::Late,
                "control reply arrived after the deadline",
            ),
            (
                RequestError::NotNegotiated { capability: 16 },
                "control peer did not negotiate capability 0x10",
            ),
            (
                RequestError::Protocol(io::Error::other("bad frame")),
                "control exchange failed: bad frame",
            ),
        ];
        for (error, text) in cases {
            assert_eq!(error.to_string(), text);
        }
        assert!(std::error::Error::source(&RequestError::Late).is_none());
        assert!(
            std::error::Error::source(&RequestError::NotNegotiated { capability: 2 }).is_none()
        );
        assert!(std::error::Error::source(&RequestError::Peer(Rejected::OtherUser)).is_some());
    }
}
