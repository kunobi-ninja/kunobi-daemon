//! Replacement ordering and failure boundaries.
use kunobi_daemon::{
    ProcessLock,
    replacement::{self, Budgets, Driver, Mode, Outcome, Progress, Reason, Step},
};
use std::{
    convert::Infallible,
    time::{Duration, Instant},
};

struct Recorder {
    steps: Vec<Step>,
    fail: Option<Step>,
    pending: Option<Step>,
    warmup: Vec<std::path::PathBuf>,
}
impl Driver for Recorder {
    type Error = &'static str;
    fn warmup_paths(&self) -> Vec<std::path::PathBuf> {
        self.warmup.clone()
    }
    fn perform(&mut self, step: Step, _: Option<Instant>) -> Result<Progress, Self::Error> {
        self.steps.push(step);
        if self.fail == Some(step) {
            return Err("injected failure");
        }
        if self.pending == Some(step) {
            self.pending = None;
            return Ok(Progress::Pending);
        }
        Ok(Progress::Done)
    }
}
fn budgets() -> Budgets {
    Budgets::new(Duration::from_secs(1), None)
}

#[test]
fn exclusive_releases_the_incumbent_before_start_and_overlap_selects_before_retire() {
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    for (mode, expected) in [
        (
            Mode::Exclusive,
            vec![
                Step::Recheck,
                Step::Prepare,
                Step::Drain,
                Step::Start,
                Step::Verify,
                Step::Validate,
                Step::Commit,
            ],
        ),
        (
            Mode::Overlap,
            vec![
                Step::Recheck,
                Step::Prepare,
                Step::Start,
                Step::Verify,
                Step::Validate,
                Step::Commit,
                Step::Retire,
            ],
        ),
    ] {
        let mut driver = Recorder {
            steps: vec![],
            fail: None,
            pending: None,
            warmup: vec![],
        };
        assert_eq!(
            replacement::run(&lock, mode, budgets(), &mut driver).unwrap(),
            Outcome::Complete
        );
        assert_eq!(driver.steps, expected);
    }
}

#[test]
fn failures_do_not_advance_and_report_the_commit_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    for step in [
        Step::Recheck,
        Step::Prepare,
        Step::Start,
        Step::Verify,
        Step::Validate,
        Step::Commit,
        Step::Retire,
    ] {
        let mut driver = Recorder {
            steps: vec![],
            fail: Some(step),
            pending: None,
            warmup: vec![],
        };
        let error = replacement::run(&lock, Mode::Overlap, budgets(), &mut driver).unwrap_err();
        assert_eq!(error.step, step);
        assert_eq!(error.committed, step == Step::Retire);
        assert_eq!(driver.steps.last(), Some(&step));
        assert!(matches!(error.reason, Reason::Adapter("injected failure")));
    }
}

#[test]
fn pending_verification_retries_only_the_probe_and_pending_retirement_is_not_completion() {
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    let mut driver = Recorder {
        steps: vec![],
        fail: None,
        pending: Some(Step::Verify),
        warmup: vec![],
    };
    replacement::run(&lock, Mode::Overlap, budgets(), &mut driver).unwrap();
    assert_eq!(
        driver.steps.iter().filter(|&&s| s == Step::Start).count(),
        1
    );
    assert_eq!(
        driver.steps.iter().filter(|&&s| s == Step::Verify).count(),
        2
    );
    let mut driver = Recorder {
        steps: vec![],
        fail: None,
        pending: Some(Step::Retire),
        warmup: vec![],
    };
    assert_eq!(
        replacement::run(&lock, Mode::Overlap, budgets(), &mut driver).unwrap(),
        Outcome::RetirementPending
    );
}

/// Bytes this process has read through `read` calls, from any thread.
#[cfg(target_os = "linux")]
fn bytes_read() -> u64 {
    let io = std::fs::read_to_string("/proc/self/io").unwrap();
    let rchar = io.lines().find_map(|line| line.strip_prefix("rchar: "));
    rchar.unwrap().parse().unwrap()
}

/// Size of the shim the warming tests prefault.
const SHIM_BYTES: usize = 1_000_000;

#[test]
fn commit_prefaults_warmup_paths_and_ignores_missing_files() {
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    let shim = dir.path().join("shim");
    std::fs::write(&shim, vec![1; SHIM_BYTES]).unwrap();
    let mut driver = Recorder {
        steps: vec![],
        fail: None,
        pending: None,
        warmup: vec![dir.path().join("absent"), shim],
    };
    #[cfg(target_os = "linux")]
    let before = bytes_read();
    assert_eq!(
        replacement::run(&lock, Mode::Exclusive, budgets(), &mut driver).unwrap(),
        Outcome::Complete
    );
    assert_eq!(*driver.steps.last().unwrap(), Step::Commit);
    #[cfg(target_os = "linux")]
    {
        let read = bytes_read() - before;
        assert!(read >= SHIM_BYTES as u64, "read {read} bytes");
    }
}

#[cfg(feature = "async")]
#[tokio::test]
async fn async_commit_prefaults_warmup_paths_and_ignores_missing_files() {
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    let shim = dir.path().join("shim");
    std::fs::write(&shim, vec![1; SHIM_BYTES]).unwrap();
    let mut driver = AsyncRecorder::new(vec![dir.path().join("absent"), shim]);
    #[cfg(target_os = "linux")]
    let before = bytes_read();
    assert_eq!(
        replacement::run_async(&lock, Mode::Exclusive, budgets(), &mut driver)
            .await
            .unwrap(),
        Outcome::Complete
    );
    assert_eq!(driver.0.last().unwrap().0, Step::Commit);
    #[cfg(target_os = "linux")]
    {
        let read = bytes_read() - before;
        assert!(read >= SHIM_BYTES as u64, "read {read} bytes");
    }
}

#[test]
fn a_driver_warms_nothing_unless_it_names_paths() {
    struct Plain;
    impl Driver for Plain {
        type Error = Infallible;
        fn perform(&mut self, _: Step, _: Option<Instant>) -> Result<Progress, Infallible> {
            Ok(Progress::Done)
        }
    }
    assert!(Driver::warmup_paths(&Plain).is_empty());
    #[cfg(feature = "async")]
    {
        impl replacement::AsyncDriver for Plain {
            type Error = Infallible;
            async fn perform(
                &mut self,
                _: Step,
                _: Option<tokio::time::Instant>,
            ) -> Result<Progress, Infallible> {
                Ok(Progress::Done)
            }
        }
        assert!(replacement::AsyncDriver::warmup_paths(&Plain).is_empty());
    }
}

#[test]
fn warming_occurs_once_after_commit_and_never_for_unchanged_selection() {
    struct Warming {
        last: Option<Step>,
        calls: std::cell::Cell<usize>,
        unchanged: bool,
    }
    impl Driver for Warming {
        type Error = Infallible;
        fn perform(&mut self, step: Step, _: Option<Instant>) -> Result<Progress, Infallible> {
            self.last = Some(step);
            Ok(if self.unchanged {
                Progress::Unchanged
            } else {
                Progress::Done
            })
        }
        fn warmup_paths(&self) -> Vec<std::path::PathBuf> {
            assert_eq!(
                self.last,
                Some(Step::Commit),
                "warming preceded the commit or repeated after it"
            );
            self.calls.set(self.calls.get() + 1);
            vec![]
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    for mode in [Mode::Exclusive, Mode::Overlap] {
        for unchanged in [false, true] {
            let mut driver = Warming {
                last: None,
                calls: 0.into(),
                unchanged,
            };
            replacement::run(&lock, mode, budgets(), &mut driver).unwrap();
            assert_eq!(driver.calls.get(), if unchanged { 0 } else { 1 });
        }
    }
}

/// Records each step and the deadline it was given.
struct Deadlines(Vec<(Step, Option<Instant>)>);
impl Driver for Deadlines {
    type Error = Infallible;
    fn perform(&mut self, step: Step, deadline: Option<Instant>) -> Result<Progress, Infallible> {
        self.0.push((step, deadline));
        Ok(Progress::Done)
    }
}

/// Drain and Retire run under the drain budget. Every other step runs under
/// the setup budget, which restarts after Drain.
#[test]
fn drain_and_retire_get_the_drain_budget_and_other_steps_the_setup_budget() {
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    let budgets = Budgets::new(Duration::from_secs(10), Some(Duration::from_secs(3600)));
    for (mode, drains) in [
        (Mode::Exclusive, Step::Drain),
        (Mode::Overlap, Step::Retire),
    ] {
        let mut driver = Deadlines(vec![]);
        let before = Instant::now();
        assert_eq!(
            replacement::run(&lock, mode, budgets, &mut driver).unwrap(),
            Outcome::Complete
        );
        assert!(driver.0.iter().any(|(step, _)| *step == drains), "{mode:?}");
        for (step, deadline) in driver.0 {
            let budget = deadline.unwrap() - before;
            if step == drains {
                assert!(budget > Duration::from_secs(1800), "{mode:?} {step:?}");
            } else {
                assert!(budget < Duration::from_secs(60), "{mode:?} {step:?}");
            }
        }
    }
}

/// A blocking commit that returns after the setup deadline has still selected
/// the candidate. Any other step that overruns fails at that step.
#[test]
fn a_late_commit_is_recorded_but_a_late_verification_fails() {
    struct Late {
        late: Step,
        steps: Vec<Step>,
    }
    impl Driver for Late {
        type Error = Infallible;
        fn perform(
            &mut self,
            step: Step,
            deadline: Option<Instant>,
        ) -> Result<Progress, Infallible> {
            self.steps.push(step);
            if step == self.late {
                let overrun = deadline.unwrap().saturating_duration_since(Instant::now());
                #[expect(
                    clippy::disallowed_methods,
                    reason = "The fixture returns after its deadline to show how the overrun is treated."
                )]
                std::thread::sleep(overrun + Duration::from_millis(1));
            }
            Ok(Progress::Done)
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    let budgets = Budgets::new(Duration::from_millis(500), None);
    let mut driver = Late {
        late: Step::Commit,
        steps: vec![],
    };
    assert_eq!(
        replacement::run(&lock, Mode::Overlap, budgets, &mut driver).unwrap(),
        Outcome::Complete
    );
    assert_eq!(driver.steps.last(), Some(&Step::Retire));
    let mut driver = Late {
        late: Step::Verify,
        steps: vec![],
    };
    let failure = replacement::run(&lock, Mode::Overlap, budgets, &mut driver).unwrap_err();
    assert_eq!(failure.step, Step::Verify);
    assert!(matches!(failure.reason, Reason::Deadline));
    assert!(!failure.committed);
}

#[cfg(feature = "async")]
#[tokio::test(start_paused = true)]
async fn an_async_commit_that_ends_after_the_deadline_is_recorded() {
    struct LateCommit(Vec<Step>);
    impl replacement::AsyncDriver for LateCommit {
        type Error = Infallible;
        async fn perform(
            &mut self,
            step: Step,
            deadline: Option<tokio::time::Instant>,
        ) -> Result<Progress, Infallible> {
            self.0.push(step);
            if step == Step::Commit {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "Paused Tokio time ends the commit after the setup deadline."
                )]
                tokio::time::sleep_until(deadline.unwrap() + Duration::from_millis(1)).await;
            }
            Ok(Progress::Done)
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    let mut driver = LateCommit(vec![]);
    assert_eq!(
        replacement::run_async(&lock, Mode::Overlap, budgets(), &mut driver)
            .await
            .unwrap(),
        Outcome::Complete
    );
    assert_eq!(driver.0.last(), Some(&Step::Retire));
}

#[test]
fn unchanged_and_errors_from_readiness_do_not_spawn() {
    struct Existing;
    impl Driver for Existing {
        type Error = Infallible;
        fn perform(&mut self, step: Step, _: Option<Instant>) -> Result<Progress, Self::Error> {
            assert_eq!(step, Step::Recheck);
            Ok(Progress::Unchanged)
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    assert_eq!(
        replacement::run(&lock, Mode::Overlap, budgets(), &mut Existing).unwrap(),
        Outcome::Unchanged
    );
    let result = kunobi_daemon::readiness::wait_until::<(), _>(
        Instant::now() + Duration::from_secs(1),
        |_| Err("permission denied"),
    );
    assert_eq!(result, Err("permission denied"));
}

#[cfg(feature = "async")]
#[tokio::test(start_paused = true)]
async fn async_exclusive_drain_can_last_hours_without_spending_candidate_startup_budget() {
    use replacement::AsyncDriver;
    struct SlowDrain(Vec<Step>);
    impl AsyncDriver for SlowDrain {
        type Error = Infallible;
        async fn perform(
            &mut self,
            step: Step,
            deadline: Option<tokio::time::Instant>,
        ) -> Result<Progress, Self::Error> {
            self.0.push(step);
            if step == Step::Drain {
                assert!(deadline.is_none());
                #[expect(
                    clippy::disallowed_methods,
                    reason = "Paused Tokio time simulates a long drain without a real wait."
                )]
                tokio::time::sleep(Duration::from_secs(7200)).await;
            } else {
                assert!(deadline.unwrap() > tokio::time::Instant::now());
            }
            Ok(Progress::Done)
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    let mut driver = SlowDrain(vec![]);
    assert_eq!(
        replacement::run_async(&lock, Mode::Exclusive, budgets(), &mut driver)
            .await
            .unwrap(),
        Outcome::Complete
    );
    assert_eq!(driver.0[2..4], [Step::Drain, Step::Start]);
}

#[cfg(feature = "async")]
#[tokio::test(start_paused = true)]
async fn stalled_candidate_cannot_commit_and_failed_preparation_cannot_drain() {
    use replacement::AsyncDriver;
    struct Stalled {
        steps: Vec<Step>,
        failed: bool,
    }
    impl AsyncDriver for Stalled {
        type Error = &'static str;
        async fn perform(
            &mut self,
            step: Step,
            _: Option<tokio::time::Instant>,
        ) -> Result<Progress, Self::Error> {
            self.steps.push(step);
            if step == Step::Prepare && self.failed {
                return Err("bad artifact");
            }
            if step == Step::Verify {
                std::future::pending::<()>().await;
            }
            Ok(Progress::Done)
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    let mut driver = Stalled {
        steps: vec![],
        failed: false,
    };
    let failure = replacement::run_async(&lock, Mode::Overlap, budgets(), &mut driver)
        .await
        .unwrap_err();
    assert!(matches!(failure.reason, Reason::Deadline));
    assert_eq!(failure.step, Step::Verify);
    assert!(!failure.committed);
    assert!(!driver.steps.contains(&Step::Commit));
    let mut driver = Stalled {
        steps: vec![],
        failed: true,
    };
    replacement::run_async(&lock, Mode::Exclusive, budgets(), &mut driver)
        .await
        .unwrap_err();
    assert!(!driver.steps.contains(&Step::Drain));
}

#[test]
fn an_initializing_owner_is_waited_for_without_preparation_or_drain() {
    struct Initializing(bool);
    impl Driver for Initializing {
        type Error = Infallible;
        fn perform(&mut self, step: Step, _: Option<Instant>) -> Result<Progress, Self::Error> {
            assert_eq!(step, Step::Recheck);
            Ok(if std::mem::replace(&mut self.0, true) {
                Progress::Unchanged
            } else {
                Progress::Pending
            })
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    for mode in [Mode::Exclusive, Mode::Overlap] {
        assert_eq!(
            replacement::run(&lock, mode, budgets(), &mut Initializing(false)).unwrap(),
            Outcome::Unchanged
        );
    }
}

#[cfg(feature = "async")]
#[tokio::test(start_paused = true)]
async fn an_initializing_owner_timeout_does_not_drain_or_spawn() {
    /// When Recheck last ran.
    struct Initializing(Option<tokio::time::Instant>);
    impl replacement::AsyncDriver for Initializing {
        type Error = Infallible;
        async fn perform(
            &mut self,
            step: Step,
            _: Option<tokio::time::Instant>,
        ) -> Result<Progress, Self::Error> {
            assert_eq!(step, Step::Recheck);
            let now = tokio::time::Instant::now();
            if let Some(last) = self.0.replace(now) {
                // Pending is retried after the poll interval, not at once.
                assert_eq!(now - last, kunobi_daemon::readiness::POLL_INTERVAL);
            }
            Ok(Progress::Pending)
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    let mut driver = Initializing(None);
    let error = replacement::run_async(&lock, Mode::Exclusive, budgets(), &mut driver)
        .await
        .unwrap_err();
    assert_eq!(error.step, Step::Recheck);
    assert!(!error.committed);
    assert!(matches!(error.reason, Reason::Deadline));
}

#[cfg(feature = "async")]
#[tokio::test(start_paused = true)]
async fn stateful_readiness_retains_the_probe_and_bounds_a_stalled_peer() {
    struct Probe(u8);
    impl kunobi_daemon::readiness::AsyncProbe for Probe {
        type Proof = u8;
        type Error = Infallible;
        async fn probe(&mut self) -> Result<Option<u8>, Infallible> {
            self.0 += 1;
            if self.0 == 3 {
                std::future::pending::<()>().await;
            }
            Ok((self.0 == 2).then_some(self.0))
        }
    }
    let mut probe = Probe(0);
    let result = kunobi_daemon::readiness::wait_until_async(
        tokio::time::Instant::now() + Duration::from_secs(1),
        &mut probe,
    )
    .await
    .unwrap();
    assert_eq!(result, Some(2));
    assert_eq!(probe.0, 2);
    let result = kunobi_daemon::readiness::wait_until_async(
        tokio::time::Instant::now() + Duration::from_secs(1),
        &mut probe,
    )
    .await
    .unwrap();
    assert_eq!(result, None);
    assert_eq!(probe.0, 3);
}

#[cfg(feature = "async")]
#[tokio::test(start_paused = true)]
async fn async_readiness_waits_the_poll_interval_between_probes() {
    struct Probed(Vec<tokio::time::Instant>);
    impl kunobi_daemon::readiness::AsyncProbe for Probed {
        type Proof = ();
        type Error = Infallible;
        async fn probe(&mut self) -> Result<Option<()>, Infallible> {
            self.0.push(tokio::time::Instant::now());
            Ok((self.0.len() == 2).then_some(()))
        }
    }
    let mut probe = Probed(vec![]);
    let result = kunobi_daemon::readiness::wait_until_async(
        tokio::time::Instant::now() + Duration::from_secs(1),
        &mut probe,
    )
    .await;
    assert_eq!(result, Ok(Some(())));
    assert_eq!(
        probe.0[1] - probe.0[0],
        kunobi_daemon::readiness::POLL_INTERVAL
    );
}

#[cfg(feature = "async")]
#[tokio::test]
async fn async_warming_occurs_once_after_commit_and_never_for_unchanged_selection() {
    struct Warming {
        last: Option<Step>,
        calls: std::cell::Cell<usize>,
        unchanged: bool,
    }
    impl replacement::AsyncDriver for Warming {
        type Error = Infallible;
        async fn perform(
            &mut self,
            step: Step,
            _: Option<tokio::time::Instant>,
        ) -> Result<Progress, Infallible> {
            self.last = Some(step);
            Ok(if self.unchanged {
                Progress::Unchanged
            } else {
                Progress::Done
            })
        }
        fn warmup_paths(&self) -> Vec<std::path::PathBuf> {
            assert_eq!(
                self.last,
                Some(Step::Commit),
                "warming preceded the commit or repeated after it"
            );
            self.calls.set(self.calls.get() + 1);
            vec![]
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    for mode in [Mode::Exclusive, Mode::Overlap] {
        for unchanged in [false, true] {
            let mut driver = Warming {
                last: None,
                calls: 0.into(),
                unchanged,
            };
            replacement::run_async(&lock, mode, budgets(), &mut driver)
                .await
                .unwrap();
            assert_eq!(driver.calls.get(), if unchanged { 0 } else { 1 });
        }
    }
}

/// Warmup runs after Commit and before Retire. A FIFO among its paths, with
/// no writer, must not hold the replacement there.
#[cfg(unix)]
#[test]
fn a_fifo_warmup_path_does_not_stall_retirement() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("warming-fifo");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    assert!(made.unwrap().success());
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    let (report, finished) = std::sync::mpsc::channel();
    // On a thread, so warming that waits for a writer fails the test instead
    // of hanging it.
    std::thread::spawn(move || {
        let mut driver = Recorder {
            steps: vec![],
            fail: None,
            pending: None,
            warmup: vec![fifo.clone()],
        };
        let outcome = replacement::run(&lock, Mode::Overlap, budgets(), &mut driver).unwrap();
        let _ = report.send(("run", outcome, driver.steps));
        #[cfg(feature = "async")]
        {
            let mut driver = AsyncRecorder::new(vec![fifo]);
            let outcome = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
                .block_on(replacement::run_async(
                    &lock,
                    Mode::Overlap,
                    budgets(),
                    &mut driver,
                ))
                .unwrap();
            let steps = driver.0.iter().map(|(step, _)| *step).collect();
            let _ = report.send(("run_async", outcome, steps));
        }
    });
    let runs = if cfg!(feature = "async") { 2 } else { 1 };
    for _ in 0..runs {
        let (run, outcome, steps) = finished
            .recv_timeout(Duration::from_secs(10))
            .expect("warming a FIFO waited for a writer");
        assert_eq!(outcome, Outcome::Complete, "{run}");
        assert_eq!(steps.last(), Some(&Step::Retire), "{run}");
    }
}

/// Records each step and the deadline it was given.
#[cfg(feature = "async")]
struct AsyncRecorder(
    Vec<(Step, Option<tokio::time::Instant>)>,
    Vec<std::path::PathBuf>,
);
#[cfg(feature = "async")]
impl AsyncRecorder {
    fn new(warmup: Vec<std::path::PathBuf>) -> Self {
        Self(vec![], warmup)
    }
}
#[cfg(feature = "async")]
impl replacement::AsyncDriver for AsyncRecorder {
    type Error = Infallible;
    async fn perform(
        &mut self,
        step: Step,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Progress, Infallible> {
        self.0.push((step, deadline));
        Ok(Progress::Done)
    }
    fn warmup_paths(&self) -> Vec<std::path::PathBuf> {
        self.1.clone()
    }
}

/// A budget of [`Duration::MAX`] is cut to 30 years instead of overflowing
/// the deadline. Overlap gives Retire, after Commit, the drain budget;
/// exclusive gives it to Drain and then restarts the setup budget.
#[test]
fn the_longest_budgets_do_not_overflow_their_deadlines() {
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    let longest = Budgets::new(Duration::MAX, Some(Duration::MAX));
    let years = Duration::from_secs(20 * 365 * 24 * 3600);
    for (mode, last) in [
        (Mode::Overlap, Step::Retire),
        (Mode::Exclusive, Step::Commit),
    ] {
        let mut driver = Deadlines(vec![]);
        let before = Instant::now();
        assert_eq!(
            replacement::run(&lock, mode, longest, &mut driver).unwrap(),
            Outcome::Complete
        );
        assert_eq!(driver.0.last().unwrap().0, last);
        for (step, deadline) in driver.0 {
            assert!(deadline.unwrap() > before + years, "{mode:?} {step:?}");
        }
    }
}

#[cfg(feature = "async")]
#[tokio::test]
async fn the_longest_budgets_do_not_overflow_async_deadlines() {
    let dir = tempfile::tempdir().unwrap();
    let lock = ProcessLock::try_acquire(dir.path().join("upgrade.lock"))
        .unwrap()
        .unwrap();
    let longest = Budgets::new(Duration::MAX, Some(Duration::MAX));
    let years = Duration::from_secs(20 * 365 * 24 * 3600);
    for (mode, last) in [
        (Mode::Overlap, Step::Retire),
        (Mode::Exclusive, Step::Commit),
    ] {
        let mut driver = AsyncRecorder::new(vec![]);
        let before = tokio::time::Instant::now();
        assert_eq!(
            replacement::run_async(&lock, mode, longest, &mut driver)
                .await
                .unwrap(),
            Outcome::Complete
        );
        assert_eq!(driver.0.last().unwrap().0, last);
        for (step, deadline) in driver.0 {
            assert!(deadline.unwrap() > before + years, "{mode:?} {step:?}");
        }
    }
}
