//! Binary framing, negotiation, and schema compatibility.
#![cfg(feature = "wire")]

use buffa::Message;
use kunobi_daemon::wire::{
    self, Control, Endpoint, Framed, Hello, Refusal, Refused, Session, capability as c,
    operation as o,
};
use std::{
    io::{self, Cursor, Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};

fn offer() -> Hello {
    Hello::new(
        &kunobi_daemon::ServiceIdentity::new([1; 16], "fixture", "stable", "default").unwrap(),
        c::HEALTH | c::DRAIN,
        c::HEALTH,
    )
}
fn health() -> Control {
    Control {
        operation: o::HEALTH,
        request_id: 42,
        ..Default::default()
    }
}

fn sockets() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    for socket in [&client, &server] {
        socket.set_nodelay(true).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    }
    (client, server)
}

#[test]
fn a_live_negotiated_session_reuses_the_connection_and_correlates_replies() {
    let (client, server) = sockets();
    let server = std::thread::spawn(move || {
        let mut session = Session::accept(server, &offer()).unwrap();
        assert_eq!(session.agreement().capabilities, c::HEALTH);
        assert_eq!(session.agreement().max_frame, 512);
        for id in [42, 43] {
            let request = session.receive().unwrap();
            assert_eq!(request.request_id, id);
            session
                .send(&Control {
                    payload: b"ready".to_vec(),
                    ..request
                })
                .unwrap();
        }
    });
    let mut hello = offer();
    hello.supported = c::HEALTH | (1 << 50);
    hello.max_frame = 512;
    let mut session = Session::connect(client, &hello).unwrap();
    for id in [42, 43] {
        session
            .send(&Control {
                request_id: id,
                ..health()
            })
            .unwrap();
        let response = session.receive().unwrap();
        assert_eq!(response.request_id, id);
        assert_eq!(response.payload, b"ready");
    }
    server.join().unwrap();
}

#[test]
fn negotiation_rejects_incompatible_peers_before_dispatch() {
    let local = offer();
    let cases = [
        Hello {
            minimum: 3,
            maximum: 3,
            ..offer()
        },
        Hello {
            minimum: 1,
            maximum: 1,
            ..offer()
        },
        Hello {
            minimum: 3,
            maximum: 2,
            ..offer()
        },
        Hello {
            supported: c::HEALTH | (1 << 40),
            required: 1 << 40,
            ..offer()
        },
        Hello {
            supported: 0,
            ..offer()
        },
        Hello {
            max_frame: 0,
            ..offer()
        },
        Hello {
            max_frame: wire::MAX_FRAME + 1,
            ..offer()
        },
        Hello {
            application: "different-app".into(),
            ..offer()
        },
    ];
    for remote in cases {
        assert!(wire::negotiate(&local, &remote).is_err(), "{remote:?}");
        assert!(wire::negotiate(&remote, &local).is_err(), "{remote:?}");
    }
    let (client, server) = sockets();
    let server = std::thread::spawn(move || {
        assert!(Session::accept(server, &offer()).is_err());
    });
    assert!(
        Session::connect(
            client,
            &Hello::new(
                &kunobi_daemon::ServiceIdentity::new([1; 16], "wrong-app", "stable", "default")
                    .unwrap(),
                c::HEALTH,
                0
            )
        )
        .is_err()
    );
    server.join().unwrap();
}

#[test]
fn operation_support_is_not_inferred_from_decodability() {
    let (client, server) = sockets();
    let server = std::thread::spawn(move || {
        let mut session = Session::accept(server, &offer()).unwrap();
        assert_eq!(session.receive().unwrap(), health());
    });
    let hello = Hello::new(
        &kunobi_daemon::ServiceIdentity::new([1; 16], "fixture", "stable", "default").unwrap(),
        c::HEALTH,
        c::HEALTH,
    );
    let mut session = Session::connect(client, &hello).unwrap();
    assert!(
        session
            .send(&Control {
                operation: o::DRAIN,
                ..health()
            })
            .is_err()
    );
    assert!(
        session
            .send(&Control {
                operation: 99,
                ..health()
            })
            .is_err()
    );
    session.send(&health()).unwrap();
    server.join().unwrap();
}

/// Every handoff operation rides on the one HANDOFF capability: a session that
/// negotiated it carries each of them, and one that did not carries none.
#[test]
fn the_handoff_capability_carries_every_handoff_operation() {
    let handoff = [o::PREPARE, o::PAUSED, o::READY, o::COMMIT, o::ABORT];
    let mut hello = offer();
    hello.supported |= c::HANDOFF;
    let (client, server) = sockets();
    let server_hello = hello.clone();
    let server = std::thread::spawn(move || {
        let mut session = Session::accept(server, &server_hello).unwrap();
        for operation in handoff {
            assert_eq!(session.receive().unwrap().operation, operation);
        }
    });
    let mut session = Session::connect(client, &hello).unwrap();
    for operation in handoff {
        session
            .send(&Control {
                operation,
                ..health()
            })
            .unwrap();
    }
    server.join().unwrap();

    let (client, server) = sockets();
    let server = std::thread::spawn(move || Session::accept(server, &offer()).map(drop));
    let mut session = Session::connect(client, &hello).unwrap();
    for operation in handoff {
        assert!(
            session
                .send(&Control {
                    operation,
                    ..health()
                })
                .is_err(),
            "operation {operation} sent without HANDOFF"
        );
    }
    server.join().unwrap().unwrap();
}

#[rustfmt::skip]
#[allow(clippy::all, dead_code)]
mod future { include!("fixtures/future.rs"); }
use future::FutureControl;

#[test]
fn future_optional_fields_and_old_messages_decode_in_both_directions() {
    let future = FutureControl {
        operation: o::HEALTH,
        request_id: 42,
        optional_trace: "new-field".into(),
        ..Default::default()
    };
    let old_reader = Control::decode_from_slice(&future.encode_to_vec()).unwrap();
    assert_eq!(old_reader.operation, o::HEALTH);
    assert_eq!(old_reader.request_id, 42);
    assert_eq!(
        FutureControl::decode_from_slice(&old_reader.encode_to_vec()).unwrap(),
        future
    );
    let old = FutureControl::decode_from_slice(health().encode_to_vec().as_slice()).unwrap();
    assert_eq!(old.optional_trace, "");
    assert_eq!(old.request_id, 42);
}

#[derive(Default)]
struct Memory {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
    fragment: bool,
    reads: usize,
}
impl Read for Memory {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        let n = if self.fragment {
            buf.len().min(1)
        } else {
            buf.len()
        };
        self.input.read(&mut buf[..n])
    }
}
impl Write for Memory {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = if self.fragment {
            bytes.len().min(1)
        } else {
            bytes.len()
        };
        self.output.extend_from_slice(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn fragmented_and_coalesced_frames_preserve_exact_message_boundaries() {
    let mut io = Memory {
        fragment: true,
        ..Default::default()
    };
    {
        let mut writer = Framed::new(&mut io, 256).unwrap();
        writer.send(&health()).unwrap();
        writer
            .send(&Control {
                request_id: 43,
                ..health()
            })
            .unwrap();
    }
    io.input = Cursor::new(std::mem::take(&mut io.output));
    let mut reader = Framed::new(&mut io, 256).unwrap();
    assert_eq!(reader.receive::<Control>().unwrap().request_id, 42);
    assert_eq!(reader.receive::<Control>().unwrap().request_id, 43);
}

#[test]
fn oversized_and_truncated_frames_poison_the_connection() {
    for bytes in [
        u32::MAX.to_le_bytes().to_vec(),
        vec![0, 0, 0, 0],
        vec![5, 0, 0, 0, 1],
        vec![1, 0],
    ] {
        let mut io = Memory {
            input: Cursor::new(bytes),
            ..Default::default()
        };
        {
            let mut reader = Framed::new(&mut io, 256).unwrap();
            assert!(reader.receive::<Control>().is_err());
            assert!(reader.receive::<Control>().is_err());
            assert!(reader.send(&health()).is_err());
        }
        assert!(io.output.is_empty());
        assert!(io.reads <= 3, "must stop reading on invalid framing");
    }
}

#[test]
fn every_truncation_of_a_valid_frame_is_rejected() {
    let mut io = Memory::default();
    Framed::new(&mut io, 256).unwrap().send(&health()).unwrap();
    for end in 0..io.output.len() {
        let bytes = Cursor::new(io.output[..end].to_vec());
        assert!(
            Framed::new(bytes, 256)
                .unwrap()
                .receive::<Control>()
                .is_err()
        );
    }
}

#[test]
fn local_oversize_is_rejected_before_writing_any_bytes() {
    let mut io = Memory::default();
    let mut writer = Framed::new(&mut io, 256).unwrap();
    assert!(
        writer
            .send(&Control {
                payload: vec![0; 257],
                ..health()
            })
            .is_err()
    );
    assert!(io.output.is_empty());
}

#[test]
fn legacy_discovery_never_selects_binary_and_advertisements_cannot_alias() {
    assert_eq!(
        wire::select_endpoint("old.sock", None).unwrap(),
        Endpoint::Legacy("old.sock")
    );
    assert_eq!(
        wire::select_endpoint("old.sock", Some("new.sock")).unwrap(),
        Endpoint::Binary("new.sock")
    );
    assert!(wire::select_endpoint("old.sock", Some("old.sock")).is_err());
    assert!(wire::select_endpoint("old.sock", Some("")).is_err());
}

#[test]
fn a_write_failure_never_replays_a_partially_sent_request() {
    struct PartialWriter {
        written: usize,
    }
    impl Read for PartialWriter {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("no reads")
        }
    }
    impl Write for PartialWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.written != 0 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.written += bytes.len().min(2);
            Ok(self.written)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut io = PartialWriter { written: 0 };
    let mut writer = Framed::new(&mut io, 256).unwrap();
    assert!(writer.send(&health()).is_err());
    assert!(writer.send(&health()).is_err());
    assert_eq!(io.written, 2);
}

#[cfg(feature = "wire-async")]
#[tokio::test]
async fn async_and_blocking_peers_speak_the_same_wire() {
    use wire::AsyncSession;
    let (client, server) = sockets();
    server.set_nonblocking(true).unwrap();
    let server = tokio::net::TcpStream::from_std(server).unwrap();
    let client = tokio::task::spawn_blocking(move || {
        let mut session = Session::connect(client, &offer()).unwrap();
        session.send(&health()).unwrap();
        assert_eq!(session.receive().unwrap(), health());
    });
    let mut session = AsyncSession::accept(server, &offer()).await.unwrap();
    let request = session.receive().await.unwrap();
    session.send(&request).await.unwrap();
    client.await.unwrap();
}

#[cfg(feature = "wire-async")]
#[tokio::test]
async fn cancelling_a_partial_async_read_prevents_stream_reuse() {
    use wire::AsyncSession;
    let (client, server) = tokio::io::duplex(128);
    let hello = offer();
    let (client, server) = tokio::join!(
        AsyncSession::connect(client, &hello),
        AsyncSession::accept(server, &hello),
    );
    let _client = client.unwrap();
    let mut server = server.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(10), server.receive())
            .await
            .is_err()
    );
    assert!(server.receive().await.is_err());
    assert!(server.send(&health()).await.is_err());
}

#[cfg(feature = "wire-async")]
#[tokio::test]
async fn an_async_session_sends_and_accepts_only_negotiated_operations() {
    use wire::AsyncSession;
    let drain = Control {
        operation: o::DRAIN,
        ..health()
    };
    let (client, server) = sockets();
    client.set_nonblocking(true).unwrap();
    let client = tokio::net::TcpStream::from_std(client).unwrap();
    let unsent = drain.clone();
    let server = tokio::task::spawn_blocking(move || {
        let mut raw = server.try_clone().unwrap();
        let mut session = Session::accept(server, &offer()).unwrap();
        assert_eq!(session.receive().unwrap(), health());
        // The codec would refuse to send this; write the frame directly.
        raw.write_all(&frame(&unsent)).unwrap();
        session
    });
    let hello = Hello::new(
        &kunobi_daemon::ServiceIdentity::new([1; 16], "fixture", "stable", "default").unwrap(),
        c::HEALTH,
        c::HEALTH,
    );
    let mut session = AsyncSession::connect(client, &hello).await.unwrap();
    assert!(session.send(&drain).await.is_err(), "sent DRAIN");
    session.send(&health()).await.unwrap();
    let _server = server.await.unwrap();
    assert!(session.receive().await.is_err(), "accepted DRAIN");
}

#[cfg(feature = "wire-async")]
#[tokio::test]
async fn an_async_session_reads_a_frame_at_its_bound_and_refuses_one_past_it() {
    use wire::{AsyncSession, MAX_FRAME};
    /// A HEALTH request whose encoding is exactly `length` bytes.
    fn sized(length: u32) -> Control {
        let mut control = Control {
            payload: vec![0; length as usize - 16],
            ..health()
        };
        while control.encoded_len() < length {
            control.payload.push(0);
        }
        assert_eq!(control.encoded_len(), length);
        control
    }
    let (client, server) = sockets();
    client.set_nonblocking(true).unwrap();
    let client = tokio::net::TcpStream::from_std(client).unwrap();
    let (close, closed) = std::sync::mpsc::channel::<()>();
    let server = tokio::task::spawn_blocking(move || {
        let mut raw = server.try_clone().unwrap();
        let mut session = Session::accept(server, &offer()).unwrap();
        session.send(&sized(MAX_FRAME)).unwrap();
        // Only the header of an oversized frame, and the connection stays
        // open: a reader that waits for its body never returns.
        raw.write_all(&(MAX_FRAME + 1).to_le_bytes()).unwrap();
        let _ = closed.recv();
    });
    let mut session = AsyncSession::connect(client, &offer()).await.unwrap();
    assert_eq!(session.agreement().max_frame, MAX_FRAME);
    assert_eq!(session.receive().await.unwrap(), sized(MAX_FRAME));
    let oversized = tokio::time::timeout(Duration::from_secs(5), session.receive())
        .await
        .expect("waited for the body of an oversized frame");
    assert_eq!(oversized.unwrap_err().kind(), io::ErrorKind::InvalidData);
    drop(close);
    server.await.unwrap();
}

#[test]
fn first_binary_version_keeps_its_golden_health_frame() {
    let golden = vec![4, 0, 0, 0, 8, 1, 16, 42];
    let mut io = Memory::default();
    Framed::new(&mut io, 256).unwrap().send(&health()).unwrap();
    assert_eq!(io.output, golden);
    assert_eq!(
        Framed::new(Cursor::new(golden), 256)
            .unwrap()
            .receive::<Control>()
            .unwrap(),
        health()
    );
}

#[test]
fn a_drain_acknowledgement_must_report_closed_admission() {
    let observed = |draining| wire::Health {
        process_id: 7,
        draining,
        ..Default::default()
    };
    let drain = Control {
        operation: o::DRAIN,
        ..health()
    };
    for (request, draining, accepted) in [
        (&drain, true, true),
        (&drain, false, false),
        (&health(), false, true),
        (&health(), true, true),
    ] {
        let reply = observed(draining).response(request).unwrap();
        assert_eq!(
            wire::Health::from_response(&reply, request).is_ok(),
            accepted,
            "operation {} draining {draining}",
            request.operation
        );
    }
}

#[test]
fn protoc_golden_bodies_preserve_all_fields_and_explicit_zero() {
    let hello = Hello {
        supported: (1 << 63) | c::HEALTH | c::HANDOFF,
        required: c::HANDOFF,
        reads_refusal: true,
        refusal: Refusal::ServerRetiring.into(),
        ..offer()
    };
    let hello_bytes = include_bytes!("fixtures/wire/hello.bin");
    assert_eq!(Hello::decode_from_slice(hello_bytes).unwrap(), hello);
    assert_eq!(hello.encode_to_vec(), hello_bytes);
    let control = Control {
        operation: o::READY,
        request_id: u64::MAX,
        generation: 1 << 32,
        token: b"\0\xfftoken".to_vec(),
        offset: Some(0),
        payload: b"\xff\0payload".to_vec(),
        ..Default::default()
    };
    let control_bytes = include_bytes!("fixtures/wire/control.bin");
    assert_eq!(Control::decode_from_slice(control_bytes).unwrap(), control);
    assert_eq!(control.encode_to_vec(), control_bytes);
    let absent = Control {
        offset: None,
        ..control
    };
    assert_ne!(absent.encode_to_vec(), control_bytes);
    assert_eq!(
        Control::decode_from_slice(&absent.encode_to_vec())
            .unwrap()
            .offset,
        None
    );
}

#[test]
fn wrong_service_identity_gets_no_server_reply() {
    let mut mismatches = Vec::new();
    let mut remote = offer();
    remote.service_id = vec![2; 16];
    mismatches.push(remote);
    let mut remote = offer();
    remote.application = "different.service".into();
    mismatches.push(remote);
    let mut remote = offer();
    remote.profile = "dev".into();
    mismatches.push(remote);
    let mut remote = offer();
    remote.instance = "other".into();
    mismatches.push(remote);
    let mut remote = offer();
    remote.service_id.clear();
    mismatches.push(remote);
    let mut remote = offer();
    remote.service_id = vec![0; 16];
    mismatches.push(remote);
    let mut remote = offer();
    remote.service_id = vec![1; 15];
    mismatches.push(remote);
    let mut remote = offer();
    remote.service_id = vec![1; 17];
    mismatches.push(remote);
    for remote in mismatches {
        assert!(wire::negotiate(&offer(), &remote).is_err());
        assert!(wire::negotiate(&remote, &offer()).is_err());
        let (mut client, server) = sockets();
        let server =
            std::thread::spawn(move || assert!(Session::accept(server, &offer()).is_err()));
        client.write_all(&wire::MAGIC).unwrap();
        Framed::new(&mut client, 1024)
            .unwrap()
            .send(&remote)
            .unwrap();
        let mut reply = [0; 1];
        assert_eq!(
            client.read(&mut reply).unwrap(),
            0,
            "wrong identity received a reply"
        );
        server.join().unwrap();
    }
}

/// An offer that reads refusals.
fn reading() -> Hello {
    Hello {
        reads_refusal: true,
        ..offer()
    }
}

/// A client whose newest version predates the server's.
fn outdated() -> Hello {
    Hello {
        minimum: 1,
        maximum: 1,
        ..reading()
    }
}

fn refusal(reason: Refusal) -> Hello {
    Hello {
        refusal: reason.into(),
        ..Default::default()
    }
}

fn frame<M: Message>(message: &M) -> Vec<u8> {
    let mut io = Memory::default();
    Framed::new(&mut io, 1024).unwrap().send(message).unwrap();
    io.output
}

/// Send `client` as an offer on a raw connection while `server` handles the
/// other end, and return every byte the server wrote before closing.
fn reply_to(client: &Hello, server: impl FnOnce(TcpStream) + Send + 'static) -> Vec<u8> {
    let (mut stream, peer) = sockets();
    let server = std::thread::spawn(move || server(peer));
    stream.write_all(&wire::MAGIC).unwrap();
    stream.write_all(&frame(client)).unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).unwrap();
    server.join().unwrap();
    reply
}

fn accept_fails(peer: TcpStream) {
    assert!(Session::accept(peer, &offer()).is_err());
}

#[test]
fn a_new_offer_reads_refusals_and_refuses_nothing() {
    let hello = offer();
    assert!(hello.reads_refusal);
    assert_eq!(hello.refusal, Refusal::NotRefused);
}

#[test]
fn each_refusal_reaches_the_client_as_its_own_error() {
    for refused in [
        Refused::ProtocolTooOld,
        Refused::PeerRejected,
        Refused::Retiring,
    ] {
        let (client, server) = sockets();
        let server =
            std::thread::spawn(move || Session::refuse(server, &offer(), refused).unwrap());
        let error = Session::connect(client, &reading()).err().unwrap();
        server.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(Refused::of(&error), Some(refused));
    }
}

#[test]
fn a_client_too_old_for_the_server_is_told_so_and_nothing_else() {
    let (client, server) = sockets();
    let server = std::thread::spawn(move || accept_fails(server));
    let error = Session::connect(client, &outdated()).err().unwrap();
    server.join().unwrap();
    assert_eq!(Refused::of(&error), Some(Refused::ProtocolTooOld));
    // The server requires HEALTH.
    let lacking = Hello {
        supported: c::DRAIN,
        required: 0,
        ..reading()
    };
    for client in [outdated(), lacking] {
        assert_eq!(
            reply_to(&client, accept_fails),
            frame(&refusal(Refusal::ProtocolTooOld)),
            "{client:?}"
        );
    }
}

#[test]
fn every_other_failed_negotiation_gets_only_the_close() {
    let cases = [
        // The server is the older side: the client requires what it lacks.
        Hello {
            supported: c::HEALTH | (1 << 40),
            required: 1 << 40,
            ..reading()
        },
        Hello {
            minimum: 0,
            ..outdated()
        },
        // An older client, which reads no refusals.
        Hello {
            reads_refusal: false,
            ..outdated()
        },
        Hello {
            application: "different.service".into(),
            ..outdated()
        },
    ];
    for client in cases {
        assert!(reply_to(&client, accept_fails).is_empty(), "{client:?}");
    }
}

#[test]
fn a_refusal_goes_only_to_a_client_of_this_service_that_reads_it() {
    let retire = |peer: TcpStream| Session::refuse(peer, &offer(), Refused::Retiring).unwrap();
    assert_eq!(
        reply_to(&reading(), retire),
        frame(&refusal(Refusal::ServerRetiring))
    );
    let older = Hello {
        reads_refusal: false,
        ..offer()
    };
    let stranger = Hello {
        application: "different.service".into(),
        ..reading()
    };
    for client in [older, stranger] {
        assert!(reply_to(&client, retire).is_empty(), "{client:?}");
    }
}

/// Offers from this service that read refusals but that `accept` would drop
/// as malformed.
fn malformed() -> [Hello; 3] {
    [
        Hello {
            minimum: 0,
            ..reading()
        },
        Hello {
            minimum: 3,
            maximum: 2,
            ..reading()
        },
        Hello {
            max_frame: 0,
            ..reading()
        },
    ]
}

#[test]
fn refuse_gives_a_malformed_offer_only_the_close() {
    for reason in [Refused::PeerRejected, Refused::Retiring] {
        for client in malformed() {
            let refuse = move |peer: TcpStream| Session::refuse(peer, &offer(), reason).unwrap();
            assert!(
                reply_to(&client, refuse).is_empty(),
                "{reason:?} {client:?}"
            );
        }
    }
}

#[test]
fn an_older_server_closing_without_a_reason_stays_an_ordinary_error() {
    let (client, mut server) = sockets();
    let server = std::thread::spawn(move || {
        // What every server did with a failed negotiation before refusals.
        server.read_exact(&mut [0; 8]).unwrap();
        Framed::new(&mut server, 1024)
            .unwrap()
            .receive::<Hello>()
            .unwrap();
    });
    let error = Session::connect(client, &reading()).err().unwrap();
    server.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert_eq!(Refused::of(&error), None);
}

#[test]
fn a_refusal_for_an_unknown_reason_still_refuses() {
    let (client, mut server) = sockets();
    let server = std::thread::spawn(move || {
        server.read_exact(&mut [0; 8]).unwrap();
        let mut frames = Framed::new(&mut server, 1024).unwrap();
        frames.receive::<Hello>().unwrap();
        frames
            .send(&Hello {
                refusal: buffa::EnumValue::from(9),
                ..Default::default()
            })
            .unwrap();
    });
    let error = Session::connect(client, &reading()).err().unwrap();
    server.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(Refused::of(&error), None);
}

#[test]
fn a_refusal_says_what_the_client_should_do() {
    for (refused, text) in [
        (
            Refused::ProtocolTooOld,
            "the server requires a newer protocol than this client offers",
        ),
        (
            Refused::PeerRejected,
            "the server's peer policy rejected this client",
        ),
        (
            Refused::Retiring,
            "the server is retiring; read discovery again",
        ),
    ] {
        assert_eq!(refused.to_string(), text);
        assert_eq!(Refused::of(&refused.into()), Some(refused));
    }
    assert_eq!(Refused::of(&io::Error::other("closed")), None);
    assert_eq!(Refused::of(&io::ErrorKind::UnexpectedEof.into()), None);
}

#[cfg(feature = "wire-async")]
#[tokio::test]
async fn async_peers_send_and_read_refusals() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wire::AsyncSession;
    fn within<F: std::future::Future>(future: F) -> tokio::time::Timeout<F> {
        tokio::time::timeout(Duration::from_secs(5), future)
    }
    let (server_offer, reading, outdated) = (offer(), reading(), outdated());
    for refused in [
        Refused::ProtocolTooOld,
        Refused::PeerRejected,
        Refused::Retiring,
    ] {
        let (client, server) = tokio::io::duplex(1024);
        let (client, server) = within(async {
            tokio::join!(
                AsyncSession::connect(client, &reading),
                AsyncSession::refuse(server, &server_offer, refused),
            )
        })
        .await
        .unwrap();
        server.unwrap();
        assert_eq!(Refused::of(&client.err().unwrap()), Some(refused));
    }
    let (client, server) = tokio::io::duplex(1024);
    let (client, server) = within(async {
        tokio::join!(
            AsyncSession::connect(client, &outdated),
            AsyncSession::accept(server, &server_offer),
        )
    })
    .await
    .unwrap();
    assert!(server.is_err());
    assert_eq!(
        Refused::of(&client.err().unwrap()),
        Some(Refused::ProtocolTooOld)
    );
    // An older client sees only the close.
    let older = frame(&Hello {
        reads_refusal: false,
        ..offer()
    });
    let (mut client, server) = tokio::io::duplex(1024);
    let (reply, server) = within(async {
        tokio::join!(
            async {
                client.write_all(&wire::MAGIC).await?;
                client.write_all(&older).await?;
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await?;
                Ok::<_, io::Error>(reply)
            },
            AsyncSession::refuse(server, &server_offer, Refused::Retiring),
        )
    })
    .await
    .unwrap();
    server.unwrap();
    assert!(reply.unwrap().is_empty());
}

#[cfg(feature = "wire-async")]
#[tokio::test]
async fn async_refuse_gives_a_malformed_offer_only_the_close() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server_offer = offer();
    for client_offer in malformed() {
        let sent = frame(&client_offer);
        let (mut client, server) = tokio::io::duplex(1024);
        let (reply, server) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                async {
                    client.write_all(&wire::MAGIC).await?;
                    client.write_all(&sent).await?;
                    let mut reply = Vec::new();
                    client.read_to_end(&mut reply).await?;
                    Ok::<_, io::Error>(reply)
                },
                wire::AsyncSession::refuse(server, &server_offer, Refused::Retiring),
            )
        })
        .await
        .unwrap();
        server.unwrap();
        assert!(reply.unwrap().is_empty(), "{client_offer:?}");
    }
}

#[test]
fn application_operation_one_is_separate_from_lifecycle_operation_one() {
    use wire::MessageKind;
    let (client, server) = sockets();
    let mut hello = offer();
    hello.supported = c::HEALTH | c::APPLICATION | (1 << 16);
    hello.required = hello.supported;
    let server_hello = hello.clone();
    let server = std::thread::spawn(move || {
        let mut session = Session::accept(server, &server_hello).unwrap();
        let lifecycle = session.receive().unwrap();
        let application = session.receive().unwrap();
        assert_eq!(lifecycle.operation, 1);
        assert_eq!(lifecycle.kind, MessageKind::Lifecycle);
        assert_eq!(application.operation, 1);
        assert_eq!(application.kind, MessageKind::Application);
    });
    let mut session = Session::connect(client, &hello).unwrap();
    for (kind, operation) in [
        (99.into(), 1),
        (MessageKind::Application.into(), 0),
        (MessageKind::Lifecycle.into(), 1024),
    ] {
        assert!(
            session
                .send(&Control {
                    kind,
                    operation,
                    ..Default::default()
                })
                .is_err()
        );
    }
    session.send(&health()).unwrap();
    session
        .send(&Control {
            kind: MessageKind::Application.into(),
            ..health()
        })
        .unwrap();
    server.join().unwrap();
    let mut unsupported = hello.clone();
    unsupported.supported = c::HEALTH | c::APPLICATION;
    unsupported.required = c::HEALTH;
    assert!(
        wire::negotiate(&hello, &unsupported).is_err(),
        "generic envelope support must not imply support for application operation 1"
    );
}

#[test]
fn malformed_protobuf_and_excess_unknown_fields_poison_the_session() {
    for body in [
        vec![0],          // Invalid field number.
        vec![8, 0x80],    // Truncated varint.
        vec![0x22, 5, 1], // Truncated bytes field.
        [vec![8, 1], [0xa0, 6, 1].repeat(129)].concat(),
        [vec![8, 1], [0xa3, 6].repeat(33), [0xa4, 6].repeat(33)].concat(),
    ] {
        let mut frame = (body.len() as u32).to_le_bytes().to_vec();
        frame.extend(body);
        let mut reader = Framed::new(Cursor::new(frame), 1024).unwrap();
        assert!(reader.receive::<Control>().is_err());
        assert!(reader.send(&health()).is_err());
    }
}

#[test]
fn the_unreleased_non_protobuf_preamble_is_rejected() {
    let (mut client, server) = sockets();
    let server = std::thread::spawn(move || assert!(Session::accept(server, &offer()).is_err()));
    client.write_all(b"KNDAEM02").unwrap();
    assert_eq!(client.read(&mut [0; 1]).unwrap(), 0);
    server.join().unwrap();
}

/// Properties over generated messages, byte strings and offers, beyond the
/// fixed cases above.
mod properties {
    use super::*;
    use buffa::EnumValue;
    use proptest::prelude::*;
    use wire::{Health, MAX_FRAME, MIN_FRAME, VERSION};

    fn config(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(any::<u8>(), 0..max)
    }

    /// Zero is worth its own weight: protobuf omits it on the wire.
    fn number() -> impl Strategy<Value = u64> {
        prop_oneof![Just(0), 1u64..300, any::<u64>()]
    }

    fn control() -> impl Strategy<Value = Control> {
        (
            prop_oneof![Just(0), Just(1), any::<i32>()],
            number(),
            number(),
            number(),
            bytes(64),
            proptest::option::of(number()),
            bytes(1_100),
        )
            .prop_map(
                |(kind, operation, request_id, generation, token, offset, payload)| Control {
                    kind: EnumValue::from(kind),
                    operation: operation as u32,
                    request_id,
                    generation,
                    token,
                    offset,
                    payload,
                    ..Default::default()
                },
            )
    }

    fn text() -> impl Strategy<Value = String> {
        "\\PC{0,24}"
    }

    fn hello() -> impl Strategy<Value = Hello> {
        (
            (number(), number(), number(), number(), number()),
            (text(), text(), text(), bytes(20)),
        )
            .prop_map(
                |(
                    (minimum, maximum, supported, required, max_frame),
                    (application, profile, instance, service_id),
                )| Hello {
                    minimum: minimum as u32,
                    maximum: maximum as u32,
                    supported,
                    required,
                    max_frame: max_frame as u32,
                    application,
                    profile,
                    instance,
                    service_id,
                    ..Default::default()
                },
            )
    }

    fn observation() -> impl Strategy<Value = Health> {
        (
            number(),
            number(),
            text(),
            number(),
            any::<bool>(),
            any::<bool>(),
            number(),
        )
            .prop_map(
                |(process_id, generation, build, revision, ready, draining, active)| Health {
                    process_id: process_id as u32,
                    generation,
                    build,
                    revision,
                    ready,
                    draining,
                    active,
                    ..Default::default()
                },
            )
    }

    /// Frame limits around the smallest, a typical and the largest bound.
    fn limit() -> impl Strategy<Value = u32> {
        prop_oneof![MIN_FRAME..=1_024, Just(MAX_FRAME)]
    }

    /// Send each message in its own frame, then read the stream back. A message
    /// that is empty or over the limit is refused without writing a byte.
    /// `fragment` moves one byte per read and write call.
    fn frames_round_trip<M>(messages: &[M], limit: u32, fragment: bool) -> Result<(), TestCaseError>
    where
        M: Message + Default + PartialEq + std::fmt::Debug,
    {
        let mut io = Memory {
            fragment,
            ..Default::default()
        };
        let mut sent = Vec::new();
        for message in messages {
            let before = io.output.len();
            let result = Framed::new(&mut io, limit).unwrap().send(message);
            let length = message.encoded_len();
            if (1..=limit).contains(&length) {
                prop_assert!(result.is_ok(), "{:?}", result);
                let expected = [length.to_le_bytes().to_vec(), message.encode_to_vec()].concat();
                prop_assert_eq!(io.output[before..].to_vec(), expected);
                sent.push(message);
            } else {
                prop_assert!(result.is_err());
                prop_assert_eq!(io.output.len(), before, "a refused message wrote bytes");
            }
        }
        io.input = Cursor::new(std::mem::take(&mut io.output));
        let mut reader = Framed::new(&mut io, limit).unwrap();
        for message in sent {
            prop_assert_eq!(&reader.receive::<M>().unwrap(), message);
        }
        prop_assert!(reader.receive::<M>().is_err(), "read past the last frame");
        Ok(())
    }

    fn varint(mut value: u64, out: &mut Vec<u8>) {
        loop {
            let low = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(low);
                return;
            }
            out.push(low | 0x80);
        }
    }

    /// A frame whose header matches its body, and a body made of protobuf
    /// fields: known and unknown numbers, every wire type including groups,
    /// and lengths that may lie. Uniform noise rarely gets past the first tag.
    fn protobuf_frame() -> impl Strategy<Value = Vec<u8>> {
        let field = (1u64..20, 0u64..6, any::<u64>(), bytes(16)).prop_map(
            |(number, wire_type, value, data)| {
                let mut out = Vec::new();
                varint((number << 3) | wire_type, &mut out);
                match wire_type {
                    0 => varint(value, &mut out),
                    1 => out.extend_from_slice(&value.to_le_bytes()),
                    2 => {
                        let honest = !value.is_multiple_of(4);
                        varint(
                            if honest {
                                data.len() as u64
                            } else {
                                value % 64
                            },
                            &mut out,
                        );
                        out.extend(data);
                    }
                    5 => out.extend_from_slice(&(value as u32).to_le_bytes()),
                    // Group start and end tags carry no payload.
                    _ => {}
                }
                out
            },
        );
        proptest::collection::vec(field, 0..24).prop_map(|fields| {
            let body = fields.concat();
            [(body.len() as u32).to_le_bytes().to_vec(), body].concat()
        })
    }

    /// A frame whose header is the limit or one either side of it, followed by
    /// the whole body it advertises.
    fn edge_frame(limit: u32) -> impl Strategy<Value = Vec<u8>> {
        (limit - 1..=limit + 1)
            .prop_map(|length| [length.to_le_bytes().to_vec(), vec![0; length as usize]].concat())
    }

    /// One way a reply fails to answer the request it is checked against.
    #[derive(Clone, Copy, Debug)]
    enum Mismatch {
        /// The reply is not a lifecycle message.
        Kind(i32),
        /// The reply carries a different operation from the request.
        Operation(u32),
        /// Both carry the same operation, but it is neither HEALTH nor DRAIN.
        Unanswerable(u32),
        /// The reply carries a token.
        Token,
        /// The reply carries an offset.
        Offset(u64),
    }

    fn mismatch() -> impl Strategy<Value = Mismatch> {
        prop_oneof![
            prop_oneof![Just(1), any::<i32>()]
                .prop_filter("lifecycle", |kind| *kind != 0)
                .prop_map(Mismatch::Kind),
            prop_oneof![Just(o::HEALTH), Just(o::DRAIN), any::<u32>()]
                .prop_map(Mismatch::Operation),
            prop_oneof![Just(0), o::PREPARE..=o::WATCH, any::<u32>()]
                .prop_filter("health or drain", |op| !matches!(*op, o::HEALTH | o::DRAIN))
                .prop_map(Mismatch::Unanswerable),
            Just(Mismatch::Token),
            number().prop_map(Mismatch::Offset),
        ]
    }

    /// Receive once from `input`. Whatever the bytes, the reader consumes at
    /// most the one frame the header advertises, and nothing when the header
    /// is out of bounds. A failure poisons the codec for both directions.
    fn receive_is_bounded<M: Message + Default>(
        input: &[u8],
        limit: u32,
        fragment: bool,
    ) -> Result<(), TestCaseError> {
        let mut io = Memory {
            input: Cursor::new(input.to_vec()),
            fragment,
            ..Default::default()
        };
        let failed = {
            let mut reader = Framed::new(&mut io, limit).unwrap();
            let failed = reader.receive::<M>().is_err();
            if failed {
                prop_assert!(reader.receive::<M>().is_err());
                prop_assert!(reader.send(&health()).is_err());
            }
            failed
        };
        // Where the reader must stop, and whether a whole frame was there.
        let (end, complete) = match input.get(..4) {
            Some(header) => match u32::from_le_bytes(header.try_into().unwrap()) {
                length if (1..=limit).contains(&length) => {
                    let frame = 4 + length as usize;
                    (input.len().min(frame), input.len() >= frame)
                }
                _ => (4, false),
            },
            None => (input.len(), false),
        };
        prop_assert_eq!(io.input.position(), end as u64);
        prop_assert!(io.output.is_empty(), "a poisoned codec wrote");
        prop_assert!(
            complete || failed,
            "accepted a truncated or out-of-bounds frame"
        );
        Ok(())
    }

    proptest! {
        #![proptest_config(config(256))]

        #[test]
        fn control_messages_round_trip_through_frames(
            messages in proptest::collection::vec(control(), 1..4),
            limit in limit(),
            fragment in any::<bool>(),
        ) {
            frames_round_trip(&messages, limit, fragment)?;
        }

        #[test]
        fn hello_and_health_messages_round_trip_through_frames(
            hellos in proptest::collection::vec(hello(), 1..3),
            healths in proptest::collection::vec(observation(), 1..3),
            limit in limit(),
            fragment in any::<bool>(),
        ) {
            frames_round_trip(&hellos, limit, fragment)?;
            frames_round_trip(&healths, limit, fragment)?;
        }

        #[test]
        fn arbitrary_input_never_reads_past_the_advertised_frame(
            input in prop_oneof![bytes(1_200), protobuf_frame()],
            limit in limit(),
            fragment in any::<bool>(),
        ) {
            receive_is_bounded::<Control>(&input, limit, fragment)?;
            receive_is_bounded::<Hello>(&input, limit, fragment)?;
            receive_is_bounded::<Health>(&input, limit, fragment)?;
        }

        #[test]
        fn a_header_at_the_limit_is_read_and_one_past_it_is_not(
            (limit, input) in limit().prop_flat_map(|limit| (Just(limit), edge_frame(limit))),
            fragment in any::<bool>(),
        ) {
            receive_is_bounded::<Control>(&input, limit, fragment)?;
        }

        #[test]
        fn only_a_lifecycle_health_or_drain_request_gets_a_health_reply(
            observed in observation(),
            kind in prop_oneof![Just(0), Just(1), any::<i32>()],
            operation in prop_oneof![Just(o::HEALTH), Just(o::DRAIN), any::<u32>()],
        ) {
            let request = Control { kind: EnumValue::from(kind), operation, ..health() };
            let answerable = kind == 0 && matches!(operation, o::HEALTH | o::DRAIN);
            prop_assert_eq!(observed.response(&request).is_ok(), answerable);
        }

        #[test]
        fn a_coherent_health_reply_to_another_request_is_refused(
            mut observed in observation(),
            operation in prop_oneof![Just(o::HEALTH), Just(o::DRAIN)],
            mismatch in mismatch(),
        ) {
            observed.process_id = observed.process_id.max(1);
            observed.draining |= operation == o::DRAIN;
            observed.ready &= !observed.draining;
            let mut request = Control { operation, ..health() };
            let mut reply = observed.response(&request).unwrap();
            prop_assert_eq!(Health::from_response(&reply, &request).unwrap(), observed.clone());
            match mismatch {
                Mismatch::Kind(kind) => reply.kind = EnumValue::from(kind),
                Mismatch::Operation(other) => {
                    prop_assume!(other != operation);
                    reply.operation = other;
                }
                Mismatch::Unanswerable(other) => {
                    request.operation = other;
                    reply.operation = other;
                }
                Mismatch::Token => reply.token = b"token".to_vec(),
                Mismatch::Offset(offset) => reply.offset = Some(offset),
            }
            prop_assert!(
                Health::from_response(&reply, &request).is_err(),
                "accepted {:?}",
                mismatch
            );
        }

        #[test]
        fn a_health_reply_is_accepted_exactly_when_it_is_coherent_and_correlated(
            observed in observation(),
            operation in prop_oneof![Just(o::HEALTH), Just(o::DRAIN)],
            request_id in number(),
            other_id in number(),
        ) {
            let request = Control { operation, request_id, ..Default::default() };
            let reply = observed.response(&request).unwrap();
            let coherent = observed.process_id != 0
                && !(observed.ready && observed.draining)
                && (operation == o::HEALTH || observed.draining);
            match Health::from_response(&reply, &request) {
                Ok(decoded) => prop_assert!(coherent && decoded == observed),
                Err(_) => prop_assert!(!coherent),
            }
            if other_id != request_id {
                let other = Control { request_id: other_id, ..request.clone() };
                prop_assert!(Health::from_response(&reply, &other).is_err());
            }
        }
    }

    /// Something wrong with one offer that negotiation must refuse.
    #[derive(Clone, Copy, Debug)]
    enum Flaw {
        NoVersion,
        InvertedVersions,
        UnsupportedRequirement,
        FrameTooSmall,
        FrameTooLarge,
        BadName,
        NilId,
        ShortId,
    }

    fn flaw() -> impl Strategy<Value = Option<Flaw>> {
        use Flaw::*;
        proptest::option::weighted(
            0.25,
            proptest::sample::select(vec![
                NoVersion,
                InvertedVersions,
                UnsupportedRequirement,
                FrameTooSmall,
                FrameTooLarge,
                BadName,
                NilId,
                ShortId,
            ]),
        )
    }

    fn name() -> impl Strategy<Value = &'static str> {
        proptest::sample::select(vec!["fixture", "stable", "default", "ninja.kunobi.kache"])
    }

    type Identity = ([u8; 16], &'static str, &'static str, &'static str);

    fn identity() -> impl Strategy<Value = Identity> {
        (
            proptest::sample::select(vec![[1u8; 16], [2; 16]]),
            name(),
            name(),
            name(),
        )
    }

    /// Versions, supported and required capabilities, and the frame limit of
    /// a valid offer.
    type Terms = ((u32, u32), u64, u64, u32);

    fn terms() -> impl Strategy<Value = Terms> {
        (
            (1u32..=3, 1u32..=3).prop_map(|(a, b)| (a.min(b), a.max(b))),
            prop_oneof![3 => 0u64..32, 1 => any::<u64>()],
            prop_oneof![Just(0u64), 0u64..32, any::<u64>()],
            prop_oneof![Just(MIN_FRAME), MIN_FRAME..=MAX_FRAME, Just(MAX_FRAME)],
        )
    }

    fn offer_with(identity: Identity, terms: Terms, flaw: Option<Flaw>) -> Hello {
        let (id, application, profile, instance) = identity;
        let ((minimum, maximum), supported, required, max_frame) = terms;
        let identity =
            kunobi_daemon::ServiceIdentity::new(id, application, profile, instance).unwrap();
        let mut hello = Hello::new(&identity, supported, supported & required);
        hello.minimum = minimum;
        hello.maximum = maximum;
        hello.max_frame = max_frame;
        match flaw {
            None => {}
            Some(Flaw::NoVersion) => hello.minimum = 0,
            Some(Flaw::InvertedVersions) => hello.minimum = maximum + 1,
            Some(Flaw::UnsupportedRequirement) => {
                hello.supported &= !(1 << 40);
                hello.required |= 1 << 40;
            }
            Some(Flaw::FrameTooSmall) => hello.max_frame = MIN_FRAME - 1,
            Some(Flaw::FrameTooLarge) => hello.max_frame = MAX_FRAME + 1,
            Some(Flaw::BadName) => hello.profile = "Stable".into(),
            Some(Flaw::NilId) => hello.service_id = vec![0; 16],
            Some(Flaw::ShortId) => hello.service_id.truncate(15),
        }
        hello
    }

    /// An offer and the flaw it was given, if any.
    type Peer = (Hello, Option<Flaw>);

    /// Two offers that usually share an identity, each sometimes flawed.
    fn peers() -> impl Strategy<Value = (Peer, Peer)> {
        (
            (identity(), identity(), proptest::bool::weighted(0.75)),
            (terms(), flaw()),
            (terms(), flaw()),
        )
            .prop_map(|((ours, theirs, shared), (a, a_flaw), (b, b_flaw))| {
                let theirs = if shared { ours } else { theirs };
                (
                    (offer_with(ours, a, a_flaw), a_flaw),
                    (offer_with(theirs, b, b_flaw), b_flaw),
                )
            })
    }

    fn same_identity(a: &Hello, b: &Hello) -> bool {
        (&a.service_id, &a.application, &a.profile, &a.instance)
            == (&b.service_id, &b.application, &b.profile, &b.instance)
    }

    proptest! {
        #![proptest_config(config(512))]

        // Kani proves the agreement rules over the numeric terms. This covers
        // the public entry point, offer validation and identity included.
        #[test]
        fn negotiation_is_symmetric_and_stays_within_both_offers(
            ((a, a_flaw), (b, b_flaw)) in peers(),
        ) {
            let agreed = wire::negotiate(&a, &b);
            let mirrored = wire::negotiate(&b, &a);
            prop_assert_eq!(
                agreed.is_ok(),
                mirrored.is_ok(),
                "one peer agreed and the other refused"
            );
            if let (Ok(agreed), Ok(mirrored)) = (agreed, mirrored) {
                prop_assert_eq!(agreed, mirrored);
                prop_assert!(a_flaw.is_none() && b_flaw.is_none(), "a flawed offer negotiated");
                prop_assert!(same_identity(&a, &b), "different services negotiated");
                prop_assert_eq!(agreed.version, VERSION);
                for offer in [&a, &b] {
                    prop_assert!((offer.minimum..=offer.maximum).contains(&agreed.version));
                    prop_assert_eq!(agreed.capabilities & !offer.supported, 0);
                    prop_assert_eq!(offer.required & !agreed.capabilities, 0);
                    prop_assert!(agreed.max_frame <= offer.max_frame);
                }
                prop_assert!((MIN_FRAME..=MAX_FRAME).contains(&agreed.max_frame));
            }
        }
    }

    proptest! {
        // Each case opens a loopback connection and a thread.
        #![proptest_config(config(24))]

        #[test]
        fn a_live_handshake_establishes_exactly_what_negotiate_computes(
            ((client_offer, _), (server_offer, _)) in peers(),
        ) {
            let expected = wire::negotiate(&client_offer, &server_offer).ok();
            let (client, server) = sockets();
            let server = std::thread::spawn(move || {
                Session::accept(server, &server_offer).map(|session| session.agreement())
            });
            let client = Session::connect(client, &client_offer).map(|session| session.agreement());
            let server = server.join().unwrap();
            prop_assert_eq!(client.ok(), expected);
            prop_assert_eq!(server.ok(), expected);
        }
    }
}
