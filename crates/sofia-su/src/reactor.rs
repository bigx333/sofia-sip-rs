//! Lightweight Tokio-backed root and timer utilities.
//!
//! Upstream Sofia combines a poll reactor, task dispatching, and a timer
//! heap in `su_root_t`.  Rust already has a mature asynchronous runtime, so
//! this module does not recreate the C callback/event-loop API.  [`SuRoot`]
//! is a small owner or borrower of a Tokio runtime handle, while
//! [`SuTimer`] provides resettable and cancellable timers that downstream
//! `tport`, `nta`, and `nua` crates can compose with their own tasks.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::runtime::{Handle, Runtime, RuntimeFlavor};
use tokio::sync::watch;
use tokio::time::{self, Instant};

use crate::error::{Result, SuError};

// Tokio applies the same internal cap before constructing timer deadlines:
// very large durations overflow some platforms' timer representations.
const MAX_TIMER_DELAY: Duration = Duration::from_secs(86_400 * 365 * 30);

fn deadline_after(duration: Duration) -> Instant {
    Instant::now() + duration.min(MAX_TIMER_DELAY)
}

/// A Sofia-style root object backed by Tokio.
///
/// When constructed outside a running Tokio context, [`SuRoot::new`]
/// creates and owns a multi-threaded runtime.  When constructed inside an
/// existing runtime, it borrows that runtime's handle instead.  Use
/// [`SuRoot::owned`] to force creation of an independent runtime.
///
/// Dropping an owned root shuts its runtime down in the background rather
/// than joining every detached downstream task on the dropping thread.
pub struct SuRoot {
    handle: Handle,
    runtime: Option<Runtime>,
}

impl SuRoot {
    /// Creates a root using the current Tokio runtime when one exists, or
    /// an owned multi-threaded runtime otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`SuError::RuntimeBuild`] if an owned runtime must be
    /// created and Tokio cannot initialize it.
    pub fn new() -> Result<Self> {
        if let Ok(handle) = Handle::try_current() {
            return Ok(Self::from_handle(handle));
        }
        Self::owned()
    }

    /// Creates a root that owns a new multi-threaded Tokio runtime.
    ///
    /// # Errors
    ///
    /// Returns [`SuError::RuntimeBuild`] if Tokio cannot initialize the
    /// runtime.
    pub fn owned() -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(SuError::RuntimeBuild)?;
        let handle = runtime.handle().clone();
        Ok(Self {
            handle,
            runtime: Some(runtime),
        })
    }

    /// Creates a root borrowing the current Tokio runtime.
    ///
    /// # Errors
    ///
    /// Returns [`SuError::NoRuntime`] when called outside a Tokio runtime.
    pub fn current() -> Result<Self> {
        Handle::try_current()
            .map(Self::from_handle)
            .map_err(|_| SuError::NoRuntime)
    }

    /// Creates a root from an existing Tokio runtime handle.
    pub fn from_handle(handle: Handle) -> Self {
        Self {
            handle,
            runtime: None,
        }
    }

    /// Returns the Tokio handle used for task and timer operations.
    pub fn handle(&self) -> &Handle {
        &self.handle
    }

    /// Returns true when this root owns its Tokio runtime.
    pub fn owns_runtime(&self) -> bool {
        self.runtime.is_some()
    }

    /// Spawns a future on the root's Tokio runtime.
    pub fn spawn<F>(&self, future: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.handle.spawn(future)
    }

    /// Blocks the current thread until `future` completes.
    ///
    /// This is intended for synchronous applications and tests.  As with
    /// Tokio's own `block_on`, it must not be called from a thread already
    /// executing an async runtime context.
    ///
    /// # Panics
    ///
    /// Panics when called within an asynchronous execution context, when the
    /// future panics, or when this root borrows a current-thread runtime.
    /// Tokio does not let `Handle::block_on` drive that runtime's timers and
    /// I/O, so accepting the call could suspend the future forever.
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        if let Some(runtime) = &self.runtime {
            runtime.block_on(future)
        } else {
            assert!(
                self.handle.runtime_flavor() != RuntimeFlavor::CurrentThread,
                "SuRoot::block_on cannot drive a borrowed current-thread runtime; \
                 await the future or use SuRoot::owned"
            );
            self.handle.block_on(future)
        }
    }

    /// Creates a one-shot timer firing after `duration`.
    pub fn timer(&self, duration: Duration) -> SuTimer {
        SuTimer::oneshot(duration)
    }

    /// Creates a periodic timer firing first after `period` and then once
    /// every `period`.
    ///
    /// # Errors
    ///
    /// Returns [`SuError::ZeroTimerInterval`] for a zero period.
    pub fn periodic_timer(&self, period: Duration) -> Result<SuTimer> {
        SuTimer::periodic(period)
    }
}

impl Drop for SuRoot {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            // A root is a lightweight owner, not a join handle for every
            // downstream task.  Avoid blocking thread shutdown indefinitely
            // on detached tasks when the last root is dropped.
            runtime.shutdown_background();
        }
    }
}

impl std::fmt::Debug for SuRoot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SuRoot")
            .field("owns_runtime", &self.owns_runtime())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TimerMode {
    OneShot,
    Periodic(Duration),
}

#[derive(Debug)]
struct TimerState {
    deadline: Instant,
    mode: TimerMode,
    active: bool,
    cancelled: bool,
}

#[derive(Debug)]
struct TimerShared {
    state: Mutex<TimerState>,
    wait_lock: tokio::sync::Mutex<()>,
    generation_tx: watch::Sender<u64>,
    generation: AtomicU64,
}

impl TimerShared {
    fn bump_and_notify(&self) {
        let generation = self.generation.fetch_add(1, AtomicOrdering::SeqCst) + 1;
        self.generation_tx.send_replace(generation);
    }

    fn cancel(&self) -> bool {
        {
            let mut state = self.state.lock().expect("timer state poisoned");
            if state.cancelled {
                return false;
            }
            state.cancelled = true;
            state.active = false;
        }
        self.bump_and_notify();
        true
    }

    fn reset_at(&self, deadline: Instant, mode: TimerMode) -> bool {
        {
            let mut state = self.state.lock().expect("timer state poisoned");
            if state.cancelled {
                return false;
            }
            state.deadline = deadline;
            state.mode = mode;
            state.active = true;
        }
        self.bump_and_notify();
        true
    }

    fn reset_preserving_mode_at(&self, deadline: Instant) -> bool {
        {
            let mut state = self.state.lock().expect("timer state poisoned");
            if state.cancelled {
                return false;
            }
            state.deadline = deadline;
            state.active = true;
        }
        self.bump_and_notify();
        true
    }

    fn snapshot(&self) -> TimerState {
        let state = self.state.lock().expect("timer state poisoned");
        TimerState {
            deadline: state.deadline,
            mode: state.mode,
            active: state.active,
            cancelled: state.cancelled,
        }
    }

    /// Marks a previously observed expiry as consumed.
    ///
    /// Returns false when a reset or cancellation won the race to update the
    /// shared state after the waiter took its snapshot.  The waiter must then
    /// discard that stale snapshot and observe the replacement state.
    fn mark_fired(&self, deadline: Instant, mode: TimerMode) -> bool {
        let mut state = self.state.lock().expect("timer state poisoned");
        if state.cancelled || !state.active || state.deadline != deadline || state.mode != mode {
            return false;
        }
        match mode {
            TimerMode::OneShot => {
                state.active = false;
            }
            TimerMode::Periodic(period) => {
                // Collapse missed ticks after a long scheduler delay, as
                // upstream's run-for-ever timers do.  The observer receives
                // one notification, then the next expiry is measured from
                // that observation rather than replaying every missed tick.
                state.deadline = Instant::now() + period;
            }
        }
        true
    }
}

/// A resettable, cancellable timer built on `tokio::time`.
///
/// [`SuTimer::wait`] waits for the next expiry.  A one-shot timer becomes
/// inactive after it fires; a later [`TimerHandle::reset_in`] can schedule
/// it again.  A periodic timer stays active and collapses missed ticks after
/// scheduling delays.  Cancellation is permanent and causes current and
/// future waits to return [`SuError::TimerCancelled`].  Very large delays
/// are capped at roughly 30 years, matching Tokio's platform-independent
/// timer range.
#[derive(Debug)]
pub struct SuTimer {
    shared: Arc<TimerShared>,
}

impl SuTimer {
    /// Creates a one-shot timer firing after `duration`.
    pub fn oneshot(duration: Duration) -> Self {
        Self::new(duration, TimerMode::OneShot)
    }

    /// Creates a periodic timer.
    ///
    /// A zero period is rejected because Tokio intervals with a zero period
    /// can busy-loop and starve the runtime.
    ///
    /// # Errors
    ///
    /// Returns [`SuError::ZeroTimerInterval`] for a zero period.
    pub fn periodic(period: Duration) -> Result<Self> {
        if period.is_zero() {
            return Err(SuError::ZeroTimerInterval);
        }
        let period = period.min(MAX_TIMER_DELAY);
        Ok(Self::new(period, TimerMode::Periodic(period)))
    }

    fn new(initial_delay: Duration, mode: TimerMode) -> Self {
        Self {
            shared: Arc::new(TimerShared {
                state: Mutex::new(TimerState {
                    deadline: deadline_after(initial_delay),
                    mode,
                    active: true,
                    cancelled: false,
                }),
                wait_lock: tokio::sync::Mutex::new(()),
                generation_tx: watch::channel(0_u64).0,
                generation: AtomicU64::new(0),
            }),
        }
    }

    /// Returns a clonable handle for resetting or cancelling this timer
    /// from another task.
    pub fn handle(&self) -> TimerHandle {
        TimerHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Returns true if the timer has been permanently cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.shared.snapshot().cancelled
    }

    /// Returns true if a future expiry is currently scheduled.
    pub fn is_active(&self) -> bool {
        self.shared.snapshot().active
    }

    /// Waits until the next timer expiry and returns the scheduled deadline.
    ///
    /// If the timer is inactive but not cancelled (for example, a one-shot
    /// timer that already fired), this future remains pending until a handle
    /// resets the timer.  If cancellation arrives first,
    /// [`SuError::TimerCancelled`] is returned.  Concurrent waits are
    /// serialized, matching upstream's single timer-registration model rather
    /// than delivering one expiry to several observers.
    ///
    /// # Errors
    ///
    /// Returns [`SuError::TimerCancelled`] if the timer is cancelled before
    /// or while waiting.
    pub async fn wait(&self) -> Result<Instant> {
        let _wait_guard = self.shared.wait_lock.lock().await;
        // Subscribe before snapshotting state.  If a reset or cancellation
        // happens anywhere after this point, the watch receiver records the
        // generation change even if this task has not yet been scheduled.
        let mut generation = self.shared.generation_tx.subscribe();
        loop {
            let snapshot = self.shared.snapshot();
            if snapshot.cancelled {
                return Err(SuError::TimerCancelled);
            }

            if !snapshot.active {
                if generation.changed().await.is_err() {
                    return Err(SuError::TimerCancelled);
                }
                continue;
            }

            let now = Instant::now();
            if snapshot.deadline <= now {
                if self.shared.mark_fired(snapshot.deadline, snapshot.mode) {
                    return Ok(snapshot.deadline);
                }
                continue;
            }

            let sleep = time::sleep_until(snapshot.deadline);
            tokio::pin!(sleep);
            tokio::select! {
                biased;
                _ = generation.changed() => {
                    // A reset or cancellation changed the state.  Loop and
                    // re-read it rather than trusting the notification order.
                }
                _ = &mut sleep => {
                    if self
                        .shared
                        .mark_fired(snapshot.deadline, snapshot.mode)
                    {
                        return Ok(snapshot.deadline);
                    }
                }
            }
        }
    }
}

/// Clonable control handle for a [`SuTimer`].
#[derive(Clone, Debug)]
pub struct TimerHandle {
    shared: Arc<TimerShared>,
}

impl TimerHandle {
    /// Cancels the timer permanently.  Returns false when it was already
    /// cancelled.
    pub fn cancel(&self) -> bool {
        self.shared.cancel()
    }

    /// Resets the timer to fire after `duration` while preserving its
    /// one-shot or periodic mode.  Returns false after cancellation.
    pub fn reset_in(&self, duration: Duration) -> bool {
        self.shared
            .reset_preserving_mode_at(deadline_after(duration))
    }

    /// Resets the timer to fire at an absolute Tokio instant while
    /// preserving its mode.  Returns false after cancellation.
    pub fn reset_at(&self, deadline: Instant) -> bool {
        self.shared.reset_preserving_mode_at(deadline)
    }

    /// Converts/resets the timer as a one-shot firing after `duration`.
    pub fn reset_oneshot(&self, duration: Duration) -> bool {
        self.shared
            .reset_at(deadline_after(duration), TimerMode::OneShot)
    }

    /// Converts/resets the timer as periodic with first expiry after
    /// `period`.
    ///
    /// # Errors
    ///
    /// Returns [`SuError::ZeroTimerInterval`] for a zero period.  The
    /// boolean result is false when the timer had already been cancelled.
    pub fn reset_periodic(&self, period: Duration) -> Result<bool> {
        if period.is_zero() {
            return Err(SuError::ZeroTimerInterval);
        }
        let period = period.min(MAX_TIMER_DELAY);
        Ok(self
            .shared
            .reset_at(deadline_after(period), TimerMode::Periodic(period)))
    }

    /// Returns true if the timer has been permanently cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.shared.snapshot().cancelled
    }

    /// Returns true if a future expiry is currently scheduled.
    pub fn is_active(&self) -> bool {
        self.shared.snapshot().active
    }

    /// Returns the currently scheduled deadline, if the timer is active.
    pub fn deadline(&self) -> Option<Instant> {
        let snapshot = self.shared.snapshot();
        snapshot.active.then_some(snapshot.deadline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_fire_snapshot_is_rejected_after_reset() {
        let timer = SuTimer::oneshot(Duration::from_secs(60));
        let original = timer.shared.snapshot();
        let replacement_deadline = original.deadline + Duration::from_secs(1);

        assert!(timer.shared.reset_preserving_mode_at(replacement_deadline));
        assert!(!timer.shared.mark_fired(original.deadline, original.mode));

        let replacement = timer.shared.snapshot();
        assert!(replacement.active);
        assert_eq!(replacement.deadline, replacement_deadline);

        assert!(timer
            .shared
            .mark_fired(replacement.deadline, replacement.mode));
        assert!(!timer.shared.snapshot().active);
    }

    #[test]
    fn stale_fire_snapshot_is_rejected_after_cancellation() {
        let timer = SuTimer::oneshot(Duration::from_secs(60));
        let original = timer.shared.snapshot();

        assert!(timer.shared.cancel());
        assert!(!timer.shared.mark_fired(original.deadline, original.mode));
        assert!(timer.shared.snapshot().cancelled);
    }
}
