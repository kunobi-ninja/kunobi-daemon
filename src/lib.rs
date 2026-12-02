//! Shared lifecycle primitives for local background services.
//!
//! [`ProcessLock`] keeps a persistent lock inode across replacements.
//! With the default `async` feature, `Lifecycle` closes request admission and
//! waits for admitted work. `ensure_current` serializes upgrades through
//! the caller's live health protocol. The caller owns service-manager commands,
//! transport, version policy, and the treatment of unfinished work.

#![cfg_attr(feature = "async", doc = include_str!("../README.md"))]

#[cfg(feature = "launch")]
pub mod launch;
#[cfg(feature = "local")]
#[allow(unsafe_code)]
pub mod local;

pub mod admission;
mod backoff;
mod candidate;
#[cfg(feature = "wire-async")]
pub mod control;
mod identity;
pub use candidate::Candidate;
#[cfg(feature = "async")]
pub mod generation;
#[cfg(feature = "async")]
mod lifecycle;
pub mod observation;
mod ownership;
pub mod peer;
mod pid;
mod publication;
pub mod readiness;
pub mod replacement;
pub mod retry;
pub mod selection;
#[cfg(feature = "local-async")]
pub mod serve;
pub mod socket_path;
mod spawn_lock;
pub mod transport;
pub mod warmup;
pub use warmup::{warm_executable, warm_spawn, warm_spawn_until};
#[cfg(feature = "async")]
mod upgrade;

pub use identity::{CONTROL_SOCKET, ServiceIdentity, ServicePaths};
#[cfg(feature = "async")]
pub use lifecycle::{DrainOutcome, Lifecycle, LifecycleSnapshot, RequestGuard};
pub use ownership::ProcessLock;
pub use pid::ProcessId;
#[cfg(feature = "local")]
pub use publication::ensure_private_dir;
pub use publication::{
    NotDurable, RecordOptions, RecordSlot, publish_record, publish_record_with, record_published,
};
#[cfg(feature = "async")]
pub use upgrade::{UpgradeError, ensure_current};

#[cfg(all(feature = "wire", feature = "local"))]
pub mod client;
#[cfg(feature = "wire")]
pub mod wire;
