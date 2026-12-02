//! Wait for a replacement that another process drives.
//!
//! [`crate::replacement`] is for the process holding the upgrade lock. Its
//! observers need a different answer: whether the candidate it launched, or is
//! waiting for, is serving now. They have two kinds of evidence:
//!
//! - the published selection record, which says the candidate was chosen but
//!   is not a readiness proof;
//! - a fresh probe of the service, which is.
//!
//! Pairing them carelessly is a race. If the candidate commits while the
//! observer is still probing the incumbent, the observer holds a stale "not the
//! candidate" probe and a new "candidate committed" record. It then reports an
//! unproven commit although the candidate is already serving.
//!
//! This module fixes the order: every round reads the record first, then
//! probes. [`Selection::Current`] comes only from a fresh accepted probe. The
//! record only decides what to report when no proof arrives:
//! [`Selection::Committed`] (authoritative: never roll back underneath it) or
//! [`Selection::NotCommitted`] (the candidate may be discarded). This is the
//! boundary [`crate::replacement::Failure::committed`] draws for the driver.
//!
//! A commit can also land during the last probe before the commit budget
//! runs out. So `NotCommitted` needs one more read of the record after that
//! probe; if the record names the candidate by then, the answer is
//! `Committed`.
//!
//! Polling is the default wait between rounds. A source that can be woken
//! overrides [`Evidence::wait`], or `AsyncEvidence::wait` with the `async`
//! feature, without changing the decision rules.
//! [`crate::readiness::channel::Signaled`] is one: it wakes on a launched
//! daemon's readiness channel.
use std::time::{Duration, Instant};

use crate::readiness::POLL_INTERVAL;

/// What an observer may report about a candidate it does not drive.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Selection<P> {
    /// A fresh probe proved the candidate is serving.
    Current(P),
    /// The selection names the candidate, but no fresh probe proved it within
    /// [`Budget::proof`]. The candidate is authoritative: do not roll back,
    /// restart or select anything around it.
    Committed,
    /// [`Budget::commit`] passed without the selection naming the candidate,
    /// read after the last probe.
    NotCommitted,
}

/// A startup bound and a separate proof bound beginning at the observed commit.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Budget {
    /// Longest wait for the selection to name the candidate at all. This covers
    /// the candidate's startup, which is the slow part.
    pub commit: Duration,
    /// Once the selection names the candidate, how long to keep probing for a
    /// fresh proof before reporting [`Selection::Committed`]. It starts when a
    /// round reads the commit, before that round's probe, and it also bounds
    /// that probe, so make it cover at least one probe round trip. A driver
    /// commits only after verifying the candidate, so a proof normally arrives
    /// on the first probe after the commit. Zero reports `Committed` as soon as
    /// the commit is read.
    pub proof: Duration,
}
impl Budget {
    /// A `commit` bound and a `proof` bound, as the fields describe.
    pub const fn new(commit: Duration, proof: Duration) -> Self {
        Self { commit, proof }
    }
}

/// Evidence about a candidate, gathered without an async runtime.
pub trait Evidence {
    /// A verified response from the candidate.
    type Proof;
    /// Application, transport or record failure. It ends the wait.
    type Error;

    /// Whether the published selection names the candidate. Read before each
    /// probe, and again before reporting [`Selection::NotCommitted`]; a record
    /// is never treated as a proof.
    fn committed(&mut self) -> Result<bool, Self::Error>;

    /// A fresh proof from the candidate, or `None`. Bound blocking I/O by
    /// `deadline`; a proof returned after it is rejected.
    fn probe(&mut self, deadline: Instant) -> Result<Option<Self::Proof>, Self::Error>;

    /// Block until the next round is worth making, but not past `until`.
    ///
    /// The default sleeps for [`POLL_INTERVAL`]. A source that can be woken
    /// returns as soon as it has news.
    fn wait(&mut self, until: Instant) {
        #[expect(
            clippy::disallowed_methods,
            reason = "Default evidence has no wake source; Signaled overrides this wait for channel events."
        )]
        std::thread::sleep(POLL_INTERVAL.min(until.saturating_duration_since(Instant::now())));
    }
}

/// Wait for a candidate that another process selects.
///
/// Returns the first fresh proof, or, when none arrives in time, whether the
/// candidate was committed. Errors from either source end the wait.
pub fn await_selection<E: Evidence>(
    budget: Budget,
    evidence: &mut E,
) -> Result<Selection<E::Proof>, E::Error> {
    let start = Instant::now();
    let mut watch = Watch::new(budget);
    loop {
        let committed = evidence.committed()?;
        watch.record(start.elapsed(), committed);
        let until = deadline(start, watch.until());
        let proof = evidence.probe(until)?.filter(|_| Instant::now() < until);
        let proven = proof.is_some();
        let mut decision = watch.decide(start.elapsed(), proven);
        if decision == Decision::NotCommitted {
            let committed = evidence.committed()?;
            decision = watch.confirm(start.elapsed(), committed);
        }
        match decision {
            Decision::Current => return Ok(Selection::Current(proof.expect("proven above"))),
            Decision::Committed => return Ok(Selection::Committed),
            Decision::NotCommitted => return Ok(Selection::NotCommitted),
            Decision::Wait => evidence.wait(deadline(start, watch.until())),
        }
    }
}

/// Evidence about a candidate, gathered on a Tokio runtime.
#[cfg(feature = "async")]
pub trait AsyncEvidence {
    /// A verified response from the candidate.
    type Proof;
    /// Application, transport or record failure. It ends the wait.
    type Error;

    /// Whether the published selection names the candidate. Read before each
    /// probe, and again before reporting [`Selection::NotCommitted`]; a record
    /// is never treated as a proof.
    fn committed(&mut self) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send;

    /// A fresh proof from the candidate, or `None`. The caller also enforces the
    /// round's deadline with a timeout, so pending I/O must tolerate cancellation.
    fn probe(
        &mut self,
    ) -> impl std::future::Future<Output = Result<Option<Self::Proof>, Self::Error>> + Send;

    /// Wait until the next round is worth making, but not past `until`.
    ///
    /// The default sleeps for [`POLL_INTERVAL`]. A source that can be woken
    /// completes as soon as it has news.
    #[expect(
        clippy::disallowed_methods,
        reason = "Default evidence has no wake source; Signaled overrides this wait for channel events."
    )]
    fn wait(
        &mut self,
        until: tokio::time::Instant,
    ) -> impl std::future::Future<Output = ()> + Send {
        tokio::time::sleep_until((tokio::time::Instant::now() + POLL_INTERVAL).min(until))
    }
}

/// Async counterpart of [`await_selection`]. Each probe is also bounded by the
/// round's deadline; a probe that times out counts as no proof.
#[cfg(feature = "async")]
pub async fn await_selection_async<E: AsyncEvidence>(
    budget: Budget,
    evidence: &mut E,
) -> Result<Selection<E::Proof>, E::Error> {
    let start = tokio::time::Instant::now();
    let mut watch = Watch::new(budget);
    loop {
        let committed = evidence.committed().await?;
        watch.record(start.elapsed(), committed);
        let until = deadline(start, watch.until());
        let proof = match tokio::time::timeout_at(until, evidence.probe()).await {
            Ok(proof) => proof?.filter(|_| tokio::time::Instant::now() < until),
            Err(_) => None,
        };
        let proven = proof.is_some();
        let mut decision = watch.decide(start.elapsed(), proven);
        if decision == Decision::NotCommitted {
            let committed = evidence.committed().await?;
            decision = watch.confirm(start.elapsed(), committed);
        }
        match decision {
            Decision::Current => return Ok(Selection::Current(proof.expect("proven above"))),
            Decision::Committed => return Ok(Selection::Committed),
            Decision::NotCommitted => return Ok(Selection::NotCommitted),
            Decision::Wait => evidence.wait(deadline(start, watch.until())).await,
        }
    }
}

/// The longest wait a round's deadline expresses. Adding a budget such as
/// [`Duration::MAX`] to an instant panics, so a longer one is cut to this,
/// which no wait reaches. Tokio clamps its own delays to the same 30 years;
/// a century already overflows some platforms' clocks.
// 30 years of 365 days, in seconds.
const FOREVER: Duration = Duration::from_secs(946_080_000);

/// `after` from `start`, on either clock, without overflowing.
fn deadline<I: std::ops::Add<Duration, Output = I>>(start: I, after: Duration) -> I {
    start + after.min(FOREVER)
}

/// The decision after one round, separated from I/O so it can be model-checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decision {
    Current,
    Committed,
    NotCommitted,
    Wait,
}

struct Watch {
    budget: Budget,
    /// When a round first read a committed selection. Selection is never
    /// withdrawn, so a later round that reads an older record keeps this.
    committed_at: Option<Duration>,
}

impl Watch {
    fn new(budget: Budget) -> Self {
        Self {
            budget,
            committed_at: None,
        }
    }

    /// Time from the start by which this wait must end.
    fn until(&self) -> Duration {
        match self.committed_at {
            Some(at) => at.saturating_add(self.budget.proof).min(self.budget.commit),
            None => self.budget.commit,
        }
    }

    /// Note the selection as read at `elapsed`, before this round's probe. The
    /// proof budget runs from here, so it also bounds that probe.
    fn record(&mut self, elapsed: Duration, committed: bool) {
        if committed && self.committed_at.is_none() {
            self.committed_at = Some(elapsed);
        }
    }

    /// Decide after the round's probe finished at `elapsed`.
    fn decide(&self, elapsed: Duration, proven: bool) -> Decision {
        if proven {
            return Decision::Current;
        }
        let expired = elapsed >= self.until();
        match (self.committed_at, expired) {
            (_, false) => Decision::Wait,
            (Some(_), true) => Decision::Committed,
            (None, true) => Decision::NotCommitted,
        }
    }

    /// Decide again from a record read at `elapsed`, after the round's probe.
    ///
    /// [`Decision::NotCommitted`] lets the caller discard the candidate, but
    /// the record it rests on was read before the probe, and a commit may have
    /// landed while the probe ran to the deadline. Only that decision depends
    /// on the record staying unchanged, so only it is confirmed.
    fn confirm(&mut self, elapsed: Duration, committed: bool) -> Decision {
        self.record(elapsed, committed);
        self.decide(elapsed, false)
    }
}

/// Properties of the decision rules for every sequence of evidence, not only
/// the ones a test author thought of. Each restates a promise from the module
/// documentation.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Rounds explored per harness. Durations are small so every ordering of
    /// commit, grace and deadline is reachable within them.
    const ROUNDS: usize = 6;

    fn small() -> Duration {
        Duration::from_millis(u64::from(kani::any::<u8>() % 8))
    }

    #[kani::proof]
    #[kani::unwind(7)]
    fn an_observer_never_claims_what_its_evidence_does_not_show() {
        let budget = Budget {
            commit: small(),
            proof: small(),
        };
        let mut watch = Watch::new(budget);
        let mut elapsed = Duration::ZERO;
        let mut seen_commit = false;

        for _ in 0..ROUNDS {
            // Time never runs backwards: the record is read, then the probe
            // runs for some time, then the next round starts.
            elapsed += small();
            let committed: bool = kani::any();
            watch.record(elapsed, committed);
            seen_commit |= committed;
            // A committed read bounds this round's probe by the proof budget.
            if committed {
                assert!(watch.until() <= elapsed + budget.proof);
            }
            elapsed += small();
            let proven: bool = kani::any();
            let mut decision = watch.decide(elapsed, proven);
            // NotCommitted is confirmed by a read after the probe, which may
            // see a commit that landed while it ran.
            if decision == Decision::NotCommitted {
                elapsed += small();
                let late: bool = kani::any();
                seen_commit |= late;
                decision = watch.confirm(elapsed, late);
                assert!(decision != Decision::Wait);
                if late {
                    assert!(decision == Decision::Committed);
                }
            }

            // Only a fresh proof in this very round reports the candidate current.
            assert_eq!(decision == Decision::Current, proven);
            // Committed needs a record read before an unproven probe.
            if decision == Decision::Committed {
                assert!(seen_commit && !proven);
            }
            // A commit once read, before or after the probe, is never
            // reported as NotCommitted.
            if decision == Decision::NotCommitted {
                assert!(!seen_commit && elapsed >= budget.commit);
            }
            // The wait always ends by the commit budget, and by the proof
            // budget once a commit has been read.
            if elapsed >= budget.commit {
                assert!(decision != Decision::Wait);
            }
            if let Some(at) = watch.committed_at {
                if elapsed >= at + budget.proof {
                    assert!(decision != Decision::Wait);
                }
            }
            if decision != Decision::Wait {
                return;
            }
        }
    }
}

/// The promises of the Kani harness above, which explores six rounds of
/// durations under 8 ms, over long budgets and many rounds.
#[cfg(test)]
mod properties {
    use super::*;
    use proptest::prelude::*;

    fn budget() -> impl Strategy<Value = Duration> {
        prop_oneof![
            Just(Duration::ZERO),
            (0u64..10_000_000).prop_map(Duration::from_micros)
        ]
    }

    /// Mostly short steps, so a wait often runs for many rounds.
    fn step() -> impl Strategy<Value = Duration> {
        prop_oneof![
            4 => (0u64..200_000).prop_map(Duration::from_micros),
            1 => (0u64..5_000_000).prop_map(Duration::from_micros),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 512,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn an_observer_never_claims_what_its_evidence_does_not_show(
            commit in budget(),
            proof in budget(),
            rounds in proptest::collection::vec(
                (step(), any::<bool>(), step(), any::<bool>(), step(), any::<bool>()),
                1..128,
            ),
        ) {
            let budget = Budget { commit, proof };
            let mut watch = Watch::new(budget);
            let mut elapsed = Duration::ZERO;
            let mut seen_commit = false;

            for (before_read, committed, probing, proven, confirming, late) in rounds {
                elapsed += before_read;
                watch.record(elapsed, committed);
                seen_commit |= committed;
                if committed {
                    prop_assert!(watch.until() <= elapsed + budget.proof);
                }
                elapsed += probing;
                let mut decision = watch.decide(elapsed, proven);
                if decision == Decision::NotCommitted {
                    elapsed += confirming;
                    seen_commit |= late;
                    decision = watch.confirm(elapsed, late);
                    prop_assert_ne!(decision, Decision::Wait);
                    if late {
                        prop_assert_eq!(decision, Decision::Committed);
                    }
                }

                prop_assert_eq!(decision == Decision::Current, proven);
                if decision == Decision::Committed {
                    prop_assert!(seen_commit && !proven);
                }
                if decision == Decision::NotCommitted {
                    prop_assert!(!seen_commit && elapsed >= budget.commit);
                }
                if elapsed >= budget.commit {
                    prop_assert_ne!(decision, Decision::Wait);
                }
                if let Some(at) = watch.committed_at
                    && elapsed >= at + budget.proof
                {
                    prop_assert_ne!(decision, Decision::Wait);
                }
                if decision != Decision::Wait {
                    break;
                }
            }
        }
    }
}
