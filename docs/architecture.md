# Daemon lifecycle and replacement

Applications use this crate to coordinate a local process without implementing
another startup or upgrade state machine. The crate does not interpret application
messages. In particular, it has no MCP, compiler, cache database or exporter dependency.

## Ownership

Each service instance has two persistent lock paths: process ownership and upgrade
serialization. A process keeps ownership until its work and endpoint cleanup finish.
An updater keeps the upgrade lock through candidate verification and selection.
Lock contention is a normal outcome; I/O and permission failures are errors.
Never unlink or replace a lock file while another participant may use its inode.

`ProcessLock::try_from_file` preserves an application's secure open policy and
legacy lock path. `ProcessLock::is_held` observes without creating a lock file.
`acquire_until` waits for a holder until a deadline, and `wait_released_until`
waits for the release without keeping the lock. The OS does not signal a release,
so both recheck after a pause that grows to 50 ms. Each check takes the lock for
a moment, as `is_held` does: a process that tries to acquire it then sees
contention. With `local`, `acquire_private_until` refuses a symlinked lock file
and, on Unix, one that another user owns.
A lock is coordination, not authentication. An application chooses an OS-protected
instance directory and authenticates the socket peer separately from service UUID
validation. A UUID prevents accidental cross-service dispatch; it is not a secret.

## Authenticate and serve

`ProcessId` names one nonzero OS process. Read `peer::Credentials` through
`local::peer::PeerCredentials` on the connection before dispatch. `peer::Policy`
grants access or returns a typed rejection. `SameUser`, `ExpectedProcess` and
`First` compose with consumer policies; `First` can map a process match to full
access and other same-user peers to a redacted view. A PID match establishes
numeric agreement, not executable identity or authorship of a discovery record.

`serve::serve(listener, lifecycle, admission, policy)` configures the accept loop.
Set its `drain_budget`, then call `run(pool, handler)`. Authentication precedes
capacity assignment. Its counts distinguish unauthenticated peers from full pools
and from peers turned away because draining started while they were checked.
A fatal accept error starts the drain and retains those counts after handlers
drain. Rejections are recorded when the lifecycle has observations attached.

`client::health` and `client::drain` check the same-user peer, an optional expected
PID, and the PID in the reply before accepting it. Credential-query failures,
policy rejections and protocol failures are distinct errors. A peer that does
not answer by the deadline is `Late`, not a protocol failure. Only unavailable
endpoints are transient; a malformed endpoint or denied connection fails at once.
`local::is_transient` holds the list of retryable I/O failures, and connection
setup classifies through it.

## Client attach

Features compose as the destination for shared process code:

| Feature | Role |
| --- | --- |
| `local` | Blocking OS transport, bind, peer checks, session-end, spawn inherit guard, process exit events |
| `local-async` | Authenticated `serve` accept loop and Tokio Windows listener |
| `launch` | Client-side spawn primitives on top of `local` |
| `async` (default) | Tokio lifecycle, generation and async coordinator |
| `wire` | Blocking binary lifecycle messages; with `local`, the `client` API |
| `wire-async` | Tokio binary messages and `ControlService` |

`replacement` and `readiness` are modules available without extra features.

A byte-pump shim enables `launch` and can call `spawn_and_wait` with a connect
probe. A cache daemon already uses `local-async`, `replacement` and
`readiness`; it can later call `launch::spawn` after setting argv, env and
stderr, and keep its health/epoch probe. It does not replace `ensure` with
connect-is-live.

The kernel bind is the election. `local::unix_socket::acquire` and
`local::windows_socket::acquire` return `Won` or `AlreadyRunning`. Clients never
unlink the endpoint. An advisory `ProcessLock` on a sibling path is layer two:
it reduces a thundering herd of client forks. If the lock and the kernel
disagree, the kernel is right.

`launch::spawn` does not change stdio. `spawn_detached` nulls stdin, stdout and
stderr for shims whose protocol owns those streams. Windows inherit of the
caller's pipes is suppressed around spawn (`StdioInheritGuard`).

A daemon that loses the election exits, and it can do so before the winner
serves: the election is decided when the winner takes the bind lock, before it
binds. `DaemonChild::wait_until_live` therefore ends early only on a failed
exit (a nonzero code or a signal). After exit code zero, or a status the kernel
discarded because SIGCHLD is ignored, it keeps probing until the deadline.

Killing a child the crate started (`DaemonChild::kill`, an unselected
`Candidate`, a runaway warmup child) first asks the child's exit handle. A child
it saw exit is not signalled: with SIGCHLD ignored the kernel has reaped it and
its PID may name another process. On Linux the signal goes through the pidfd;
elsewhere it goes by PID right after the handle reported the child running.

`local::shutdown_signal` waits for SIGTERM or SIGINT on Unix, and on Windows
for Tokio's Ctrl+C, Ctrl+Break, close, logoff and shutdown streams. Ctrl+Break
is the only console event a supervisor can send to one process group, and a
daemon `DaemonCommand` started runs in its own group with Ctrl+C turned off.
Handlers are installed before the function returns, so an early request is not
lost.

Windows ends a process as soon as a console handler returns for close, logoff
or shutdown. Tokio's handler parks instead while it delivers the event to a
listener, so the process runs on until it exits or Windows' time limit for the
event ends it. `local::windows::install_session_end_handler` does the same for
a process that does not use `shutdown_signal`: its handler sets
`session_end_requested` and parks. While a `shutdown_signal` future is alive
it only sets the flag and passes the event on, so the two can be installed in
either order.

## Readiness and request admission

A discovery record, an accepted connection and a zero process exit code are not
readiness proofs. A verifier must check a fresh response from the intended service,
process and generation against its protocol/build policy. `readiness` bounds that
verifier by an absolute deadline. Blocking probes must honor their supplied budget;
async probes are also enclosed by the timeout.

A daemon started through `launch::DaemonCommand` can also say when a probe is
worth making, over the optional `readiness::channel`. It writes `ready` once
serving and may report `progress` before that. The launcher's bound is the
longest silence between messages, not a total, and the channel ending before
`ready` reports the daemon dead at once instead of at the deadline. The
signal is not a proof either: a fresh probe still follows it. On Unix the
channel's write end is the one controlled exception to closing descriptors
above stderr across the exec. On Windows the daemon opens a named pipe that
only the current user can open, so it inherits nothing, and the launcher
watches its process as well as the pipe.

A process that launches or awaits a candidate without holding the upgrade lock
uses `selection` instead of its own loop. Each round reads the published
selection before probing, so a probe that reached the incumbent is never paired
with a commit that landed while it ran. A fresh accepted probe is the only way to
report `Current`. Without one, the record decides between `Committed`, which is
authoritative and must not be rolled back, and `NotCommitted`, which may be
discarded. `NotCommitted` also needs a read of the record after the last probe,
so a commit that lands while that probe runs out the budget is reported as
`Committed`. The commit budget covers startup. The proof budget starts when a
round reads the commit and bounds the probes after it. Polling is the default
wait between rounds; a source that can be woken replaces it without changing
these rules. A candidate's exit is such a source: `Candidate::exits_by`, or
`Candidate::exited` with `async`, waits on its exit between probes, so a
candidate that dies before it is ready ends the wait at once instead of after
the budget. The exit handle itself is only lent out shared, so a caller cannot
swap it for one that follows another process.
`Candidate::from` takes a daemon started by `launch::DaemonCommand`, so a
replacement started detached and with a readiness channel is still stopped if
dropped before selection; take the channel before converting. A dropped
`launch::DaemonChild` keeps running and, on Unix, is reaped once it exits.

`readiness::channel::Signaled` is one: before the daemon says it
is ready, a round starts on the channel's news. A silent or malformed channel
ends the wait only when that round's probe also fails and the record does not
name the candidate, so a probe that reaches another instance still reports it
current, and a committed candidate is still reported `Committed`. A dead
channel ends it the same way only if the daemon exited with a nonzero code or
a signal. The loser of the bind election exits with code zero, possibly before
the winner serves, so after a clean exit, or a status discarded because
SIGCHLD is ignored, the probes go on until the budget runs out.

`Lifecycle` owns one irreversible admission gate. Acquire a request guard at the
application's operation boundary and keep it until the reply has been delivered or
the application has durably accepted responsibility for it. Start drain before
closing listeners; persistent connections must acquire guards too. `draining()`
wakes both existing and later observers. `drain()` waits without a deadline.
A `drain_until` timeout reports remaining guards and does not cancel their work.

Background work is a separate application obligation. Persisting an upload can
complete its request while the upload continues under the application's durable
queue. The crate does not infer that a completed handler means a flushed reply or
that a cancelled future has stopped blocking I/O.

## Replacement ordering

`replacement::run` and `run_async` execute the same transition machine while the
caller retains its upgrade lock. A driver implements individual effects; it does
not choose the order. The steps are:

| Step | Required application effect |
| --- | --- |
| Recheck | Re-read current selection and readiness under the lock; Pending waits for a compatible initializing owner, Unchanged reuses a ready owner. |
| Prepare | Validate the selected executable and capture application preparation state. Do not stop the incumbent yet. |
| Drain | Exclusive mode only: close admission and release resources the replacement needs. |
| Start | Launch exactly once, through the service manager when it owns the process. |
| Verify | Obtain a fresh candidate proof. Pending retries only this step. |
| Validate | Recheck mutable selection and prepared application state before commit. |
| Commit | Atomically publish the verified selection. Never report failure after publication succeeded. |
| Retire | Overlap mode only: close incumbent admission and initiate session retirement. Pending reports that the incumbent must remain alive. |

```mermaid
flowchart LR
  R[Recheck] --> P[Prepare]
  P -->|Exclusive| D[Drain incumbent]
  P -->|Overlap| S[Start candidate]
  D --> S
  S --> V[Verify live candidate]
  V --> C[Validate and commit selection]
  C -->|Exclusive| F[Complete]
  C -->|Overlap| T[Retire incumbent]
  T --> F
```

Overlap permits B to serve while A finishes its obligations. Exclusive replacement
releases A's mutable resources before B starts; it must not silently become overlap
when startup fails. The application chooses the mode based on its resource ownership,
not a performance preference.

Setup has a short shared deadline. Exclusive drain has an independent optional
budget; after it completes, candidate setup gets a fresh budget. Thus a two-hour
operation need not exhaust an eight-second startup allowance. A timeout never
selects an unverified candidate or automatically kills admitted work.

## Failure boundaries

- Before selection, the candidate can be discarded. A live incumbent remains
  selected. An exclusive replacement may already have stopped A: report unavailable
  or execute an explicit recovery policy; do not pretend A is still serving.
- At selection, the adapter performs one atomic publication. It must not
  await after publication or conflate a failed convenience-copy update with failed
  selection. Cancellation cannot roll back an application operation. A durable
  publication can fail after the record is visible; `record_published` is true
  for that error. The selection has then happened: return `Done` and report the
  durability failure separately.
- After selection, B is authoritative. A failed or pending retirement cannot
  authorize killing A while it holds obligations, selecting A again, or replaying
  requests whose outcomes are unknown. `Failure::committed` identifies this boundary.
- A successful transaction is not a guarantee that B will never crash. Recovery
  requires another verified, serialized transaction with the application's policy.

Generation discovery, candidate preparation and compatibility adapters must feed
this transaction. They must not wrap it in a competing restart loop. Support for
older binaries retains their agreed lock and wire contracts until the minimum
supported client version permits removal.

## Ending the requests

When a relay's client stops sending, the peer must learn that no more requests
will come, while replies to requests already sent must still arrive.
`WriterSlot::shutdown` half-closes the connection for that, and the peer answers
what it has and then closes. A Windows named pipe has no half-close:
`WindowsWriter::shutdown_write` flushes and returns `Unsupported`, and
`WriterSlot::shutdown` and `close` return that error instead of dropping it.

Without the signal the session ends from the relay side. `Outstanding` tracks
the requests sent to the peer. After the client leaves, the relay waits in
`Outstanding::wait_settled` until every one is settled, then closes the
connection. A consumer settles a request only once its whole reply, including
any record delimiter, has been flushed to the client. The wait also holds off
while failures are still being reported (`fail`) and while the session moves
between peers (`transition`). After more requests than its capacity it cannot
prove it is settled, and waits until the requests are failed or cleared. Each
request counts separately, even when a client reuses its key. A settlement
names the epoch its peer connection started in, and failing or clearing the
requests starts a new one, so a late reply from a failed peer cannot settle a
newer request.

## Protocol and observation boundaries

The binary lifecycle protocol uses Buffa Protobuf. Application message schemas and
request semantics remain in the consumer. Control and application operation IDs
are separate namespaces. Authenticate peers and validate identity before dispatch;
never downgrade to a legacy protocol after a failed advertised binary handshake.

Peer authentication is one flow on both ends of a connection.
`local::peer::PeerCredentials::credentials` reads what the OS reports for the peer: its PID and
whether it runs as this user. A `peer::Policy` turns that evidence into a
consumer-defined grant or a rejection; `SameUser`, `ExpectedProcess` and the
tiered `First` are built in, and consumers implement the trait for anything
else. `peer::authenticate` returns an `Authenticated` connection that carries
its grant into dispatch. A PID match is numeric agreement with a PID the
consumer expects, such as one its peer published in a record. A process
running as the same OS user can publish its own PID in that record, so a match
does not authenticate the record's writer or the peer's executable. The
consumer decides what a grant allows.

Windows applications that delegate work can separately compare primary-token
contexts with `local::security::compare_with_current_process`. The caller supplies
a retained process handle obtained from its authenticated peer. The result
distinguishes matching contexts, a known process-identity difference, a
difference between ordinary default DACLs, and incompatible contexts. Failed
queries return an error.

Different `TSA://ProcUnique` values can still affect access rules. The shared
comparison reports the difference; the application decides whether to trust the
other process's access context.

Cygwin and MSYS2 give every process they start another default DACL, so a client
started from Git Bash differs from a daemon started at login. The comparison
reports this only when both DACLs hold nothing but plain allow entries for the
user, the logon session, `SYSTEM` and Administrators. A default DACL decides who
may open a new object that is given no descriptor and inherits no entry.

This helper does not change `SameUser`, connection
admission or dispatch. It compares supported token fields, not arbitrary process
sandboxes or mitigations, and callers must recheck before delegating work.

`serve::serve` is the accept loop built on that flow. It authenticates each
connection before taking an admission permit, so a rejected peer never holds
capacity; picks the pool from the grant; pauses briefly when the process runs
out of file descriptors; closes the listener as soon as `Lifecycle` drains; and
gives running handlers a drain budget before aborting them. A client that
connects during the drain is refused at once, which `client::health` reports as
a transient `Unavailable`, and a successor can bind the endpoint. It reports
admitted, rejected, refused and aborted connections. Persistent connections use
`Lifecycle::unless_draining` to stop reading new requests once draining starts.
A WATCH subscription ends with its draining event, so it does not hold the
drain open.

`client::health` and `client::drain` are the blocking control client built
on that flow. Before trusting a reply they require the
peer to run as this user, to be the expected process when the caller passes
one, and the reply's `Health::process_id` to name that same process, all
before one deadline. They send the request only when the session negotiated
the operation's capability and `HEALTH_DETAILS`, which the offer may leave
optional; otherwise they return `RequestError::NotNegotiated`. A DRAIN reply
must report draining. A transport timeout once the deadline has passed is
`Late`; it is not transient, because a hung peer may already have received a
DRAIN. Their `RequestError::is_transient` is true only when nothing
accepted the connection yet; any other failure after an advertised binary
endpoint is final for that attempt and never falls back to a legacy protocol.

What the evidence describes differs by platform. Linux reports the PID and
user captured when the peer connected, listened or created the socket pair.
macOS reports the user captured then but the PID of the socket's most recent
owner. A named pipe reports the other end's PID, the client to a server and
the server to a client. A server reads its client's user from the connection
itself by impersonating the client. Windows records that context from the
last message the server read, so until the server has read from a client
under dynamic context tracking there is none, and the server falls back to
opening the client's PID. A lookup by PID can describe an unrelated process
when the peer has exited while another process holds its handle and the PID
was reused. `Credentials::user_evidence` says which check answered, so a
policy can require the connection's own.

A client starts from the pipe, not the PID. Any local user can create a pipe
of any name, and a squatter could create one from a short-lived process and
wait for one of the victim's processes to reuse that PID. The client reads
the pipe's owner through its own handle, with `GetSecurityInfo`. Windows sets
the owner from the token that created the pipe's first instance, and a token
can only assign an owner it holds. An owner that is this process's token user
or its token's default owner is the same user; an elevated administrator's
objects can be owned by the Administrators group instead of the user. An
owner that is the Administrators group or LocalSystem is what an elevated
process or a service leaves, seen by a client that is not elevated, so the
client then looks the server up by PID and reports `PidLookup`. Only a
process that can already act as an administrator can create such a pipe. Any
other owner is another user. A failed owner query is an error, never a
fallback to the PID. The owner names who created the pipe, not the process
serving this instance;
SYSTEM and administrators may add instances to a pipe `socket::acquire`
created. On every platform a passed or inherited descriptor carries the
connection to another process.

Byte counters and receipt boundaries do not establish exactly-once application
execution. A relay may reconnect a transport; the application decides how to rebuild
its session and whether a particular operation can be retried.

Admission separates handshake, application and control capacity. Observation APIs
provide local counters and bounded events. Consumers decide retention and export.
No exporter, application payload, credential or user callback belongs in the common
state machine. Long writes must not prevent reading its observation snapshot.

## Platform boundary and control service

The `local` feature contains the OS-specific unsafe calls for peer credentials,
process lifetime evidence, half-close and Windows overlapped I/O. Unsafe code is
denied elsewhere.

Process exit is an event, not a PID check. `ProcessHandle` holds a pidfd on
Linux, a kqueue registered for `NOTE_EXIT` on macOS and the BSDs, and a process
handle on Windows. Once opened, each refers to that process, so a later reuse
of its PID does not reach it. A child is watched from its spawn, before anything
can reap it; another process is watched from a PID taken from a live
connection's peer credentials, such as an incumbent about to retire. Open that
handle while the connection is still open: the connection does not reserve the
PID, so a handle opened after the peer has exited may name a different process.
Opening it while connected narrows that window; it does not prove the PID still
names the original peer. Where no event exists (Linux before 5.3,
a seccomp policy that refuses `pidfd_open`, FreeBSD for another user's process),
the handle falls back to checking the PID and reports that it did.
`process_state` answers once for a PID on the same mechanism.

Unix listener acquisition creates missing parent directories as 0700 and
leaves the mode of an existing one alone, so binding `/run/x.sock` as root does
not close `/run` to everyone. The socket is 0600 before another user could
connect, without changing the process-wide umask. In a directory only the owner
can enter it is bound in place. Otherwise it is bound in a fresh 0700 directory
beside the final path and hard-linked into place, and a link never replaces an
existing file.

A persistent bind lock serializes stale-socket recovery and guarded cleanup.
An existing socket is reclaimed only when a stream connection is refused and a
datagram connection is refused too. The second check matters on macOS and the
BSDs, which refuse a stream connection to a live listener whose accept queue is
full just as they refuse one to a dead socket. A datagram connection fails with
`EPROTOTYPE` while any stream socket is still bound to the file, so busy
listeners do not authorize removal. The evidence is the kernel's, and it holds
whether or not the owner keeps a `SocketGuard`. Permission errors and unrelated
files do not authorize removal either.

A `SocketGuard` removes the socket on drop only if the file still has the
device, inode and times it recorded. Capture sets the modification time to the
current time, so a successor's socket that reuses the inode number, as ext4 and
XFS commonly do, does not match.

A Unix socket path fits in 103 bytes on macOS and 107 on Linux, and the OS
reports an overflow only as an invalid argument. `socket_path` checks it where
it is decided rather than where it fails: `SocketName::new` is a `const fn`, so
a bad name fails the build, and `SocketDir::new` checks a directory once
against every socket it will hold, including names a service derives at
runtime. `ServiceIdentity::paths` does the same for `control.sock`. Bind and
connect check again; an endpoint too long to address fails at once with
`ConnectError::EndpointTooLong` instead of being retried until the deadline.

Named pipes share one namespace across the machine. `local::pipe_name` builds a
Windows pipe name from the user SID in this process's token, never from the
environment, and the service's UUID, profile, instance and endpoint name. The
name is checked against the 256-character pipe path when it is built. The SID
keeps users' names apart but does not reserve them: another user can still
create the pipe first. Unless that user can act as an administrator, clients
reject the pipe because its owner is another user, and `socket::acquire`
reports the bind's `ACCESS_DENIED` instead of a running service. The squatter still keeps the service from binding until its
pipe closes.

`local::windows_socket::acquire` and `acquire_tokio` take the pipe name as
anything that is an `OsStr`, so a `&str` endpoint and a `&Path` holding the
name both work. A name that is not Unicode is refused with `InvalidInput`
rather than converted lossily into a different pipe.

Windows `Duplex::connect_once_until` makes one immediate named-pipe attempt;
`connect_until` owns any retries within the caller's deadline. An occupied
pipe does not leave a blocking task waiting for a free instance. The listener
ownership probe uses the same one-attempt connector. After `ACCESS_DENIED`,
an occupied pipe cannot authenticate its owner, so acquisition retains the
closing-pipe backoff and then reports the denial instead of claiming a
same-user peer. A connection that succeeds still undergoes the existing peer
credential check.

`local::Duplex` fixes the setup sequence on both platforms. `set_read_deadline`
arms one deadline; until the split, the connection itself reads and writes
within it. After the split, `local::ReadHalf::clear_read_deadline` on the
reader ends setup mode for both halves, so code generic over `Duplex` can
leave it before the byte pump starts.

Use `RecordSlot` when a publication can race an older owner's cleanup. Every
publisher and conditional remover of that slot must use it. `publish_record` is
the lower-level atomic-write primitive for callers already holding shared ownership.
`RecordOptions` sets the record mode, a read limit and durability; the defaults
are the original behaviour. A durable publication syncs the directory after the
rename on Unix. Windows has no directory sync, so the record is flushed again
after the rename, through the publisher's own handle: reopening it by name could
find it missing while another publisher renames. An error from that step comes
after the record is visible. It wraps `NotDurable`, keeps the failure's kind,
and `record_published` is true for it; every earlier error leaves the old record
in place. `replace_if` and `remove_if` read the record and decide under
the slot lock, and `read` refuses anything but a regular file within the limit.
`repair` and `remove_if_matches` open the record the same way, without
following a symlink or waiting on a FIFO; anything that is not a regular file
does not match, so `repair` replaces it and `remove_if_matches` leaves it.
On Windows no rename replaces a name atomically for an open running at the same
time: the open can be refused, or find the name missing while a slow rename is
in progress. The slot's reads retry a refused open and wait, briefly, while a
recent temporary file of the record shows a publication in progress. Readers
outside the crate must retry the same way.
`ensure_private_dir` prepares the directory these records and their locks live in.
Legacy binaries do not participate in newly introduced serialization locks; retain
their original election locks and bound the supported transition in consumer tests.

`ControlService` starts in the initializing state. `mark_ready` records application
readiness; starting drain makes subsequent snapshots non-ready permanently. HEALTH
and DRAIN use a typed Protobuf payload only after HEALTH_DETAILS negotiation.
DRAIN acknowledges closed admission immediately and reports outstanding guards;
it does not wait for their completion. The listener authenticates OS peers and
reserves independent control capacity before calling `serve`.

`Generation::run_until_retired` owns refresh scheduling and session notifications.
The refresh callback reads application manifests and maps reports. Selection only
wakes observers when it advances. Session leases prevent retirement while a client
still has obligations. Without a drain limit that wait is unbounded, so one lease
that is never released keeps a superseded generation alive and can block later
upgrades. `Generation::with_drain_limit` bounds it: once the limit has passed since
a newer generation was first selected, the generation retires with its remaining
leases and `run_until_retired` returns `Retirement::DrainExpired`. The loop wakes
when the limit passes and checks it before and after each refresh; a refresh
callback that never completes still delays it, so refresh must be bounded. The application decides how to end
those sessions. `Snapshot::superseded_for` reports how long the
drain has been running. Persist `retry::State` against the application's candidate
fingerprint before a recovery launch, including candidates that can die after commit,
and restore it with `retry::State::new`.

## Stable endpoint with listener handoff: not adopted

Each generation binds its own endpoint and clients find the selected one through
the published record. A common alternative keeps one path and passes the
listening socket to the successor (`SCM_RIGHTS` on Unix), so clients never read
discovery and the backlog queues connections during the switch. Issue #28 asked
whether to adopt it. The answer, for now, is no.

- **The bind is the election.** `unix_socket::acquire` and `windows_socket::acquire`
  decide which process runs by who holds the path, and stale-socket recovery may
  reclaim a path only once no socket is bound to it, checked under the bind
  lock. With a shared path the owner changes without a bind, so a successor that dies after
  receiving the listener leaves a path no live process owns, and recovery has to
  tell "handed over" from "abandoned". Per-generation paths keep one owner per
  path for its whole life.
- **`Overlap` still needs a private endpoint.** A candidate must answer a live
  readiness proof before `Commit`, and it cannot answer on a path the incumbent
  still serves. Handoff would add a second endpoint for verification plus a
  transfer step at commit; it removes nothing. `Exclusive` already gives a stable
  path to applications that accept a gap between drain and start.
- **Windows has no equivalent transfer.** Named pipes let several processes create
  instances of the same name, so "handoff" there means the incumbent stops
  creating instances. Only the first instance's creator is protected against
  squatting, so a second creator weakens the peer guarantees the crate gives
  today.
- **The failure it would address has narrower fixes.** A client that reads a
  record naming a retiring generation reconnects after rediscovery. A typed
  `Retiring` refusal (#71) makes that one round trip, and a bounded drain
  (`Generation::with_drain_limit`) stops a superseded generation from holding
  clients indefinitely. Neither changes ownership rules.

Revisit if measurements after those changes still show connections failing on a
stale record often enough to matter, or if a consumer needs a path that never
changes (for example one baked into third-party configuration). Start from an
explicit ownership token handed over with the listener, and keep per-generation
paths for verification.

## Migration map

| Consumer code | Shared mechanism | Consumer responsibility |
| --- | --- | --- |
| Broker request lifecycle | Lifecycle | Define the MCP call/reply boundary |
| Broker generation controller | Generation, replacement, retry, Candidate | Artifact validation, route preparation, reports and legacy discovery decoding |
| Relay platform I/O | local, transport, readiness | MCP bootstrap, request correlation and replay decisions |
| Installer activation of a launched broker | selection | Discovery decoding, runtime reports and what to do with an unproven commit |
| Kache startup/restart | ProcessLock, replacement in exclusive mode | Build revision policy, installed service ownership and launch arguments |
| Kache control listener | ControlService, wire, admission | Cache-instance identity, readiness after initialization and endpoint advertisement |
| Accept loops (broker sessions, Kache control and data listeners) | serve, peer, admission | The handler, the pool for each grant and the policy's grants |
| Control clients (Kache lifecycle requests, installer and relay probes) | client, peer | Which PID to expect, from the consumer's own record, and what to do on each error |
| Kache request shutdown | Lifecycle | Persist accepted uploads and decide which background tasks may stop |

The dependency change alone is not migration completion. Consumer integration,
compatibility tests, publication and installed-artifact rollout are separate gates.

## Runnable adapters

`lifecycle_server DIRECTORY` owns a private Unix endpoint and run lock.
`blocking_health DIRECTORY` authenticates it and verifies a typed health reply;
adding `drain` closes admission and waits for the control acknowledgement.
Build both with `cargo build --all-features --examples`.

`managed_daemon DIRECTORY MANAGER [ARGS...]` demonstrates exclusive replacement
through a caller-supplied service command. The manager must already own that
exact directory and start `lifecycle_server` there. The example never installs a
service. It drains the owner, bounds the manager client, and verifies readiness
independently of the command's exit status. A timed-out manager command may have
been accepted by the manager; retry through discovery instead of assuming it
was cancelled. Production adapters also validate their executable and build policy.

## Client shim warmup

A later client exec still belongs to Cursor, `rustc` or the MCP host; the daemon
cannot hold a pre-spawned shim on those stdio pipes. After `Commit`,
`replacement::run` prefaults `Driver::warmup_paths()` into the file cache and
ignores I/O errors so publication stays authoritative. Only regular files are
read; a FIFO or device path is refused without waiting, so it cannot hold the
replacement between `Commit` and `Retire`. Call
`warm_executable` on daemon start for the same sibling path. Use `warm_spawn`
only with an argv that exits before discovery (`--warmup` in the consumer).
Its caller waits at most `SPAWN_BUDGET`, but the child is not killed then:
macOS's first-run check of a new executable is the work being paid for, and
it can outlast the budget. A reaper thread lets the child finish and kills it
only at `RUNAWAY_LIMIT`. Prefault is not a keepalive loop.
