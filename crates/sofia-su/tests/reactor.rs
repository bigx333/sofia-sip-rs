//! Timer behavior tests adapted from upstream `torture_su_timer.c`.
//!
//! The C test drives Sofia's callback reactor directly.  These tests verify
//! the corresponding Rust composition primitives: repeated expiry, reset,
//! cancellation, many concurrent timers, and task spawning on `SuRoot`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sofia_su::error::SuError;
use sofia_su::reactor::{SuRoot, SuTimer};
use tokio::time::{timeout, Instant};

#[tokio::test]
async fn oneshot_timer_fires_after_delay() {
    let timer = SuTimer::oneshot(Duration::from_millis(5));
    let started = Instant::now();
    let deadline = timeout(Duration::from_secs(1), timer.wait())
        .await
        .expect("timer timed out")
        .unwrap();

    assert!(deadline <= Instant::now());
    assert!(started.elapsed() >= Duration::from_millis(4));
    assert!(!timer.is_active());
    assert!(!timer.is_cancelled());
}

#[tokio::test]
async fn periodic_timer_repeats_and_can_be_cancelled() {
    let timer = SuTimer::periodic(Duration::from_millis(5)).unwrap();
    assert!(timer.is_active());

    for _ in 0..5 {
        timeout(Duration::from_secs(1), timer.wait())
            .await
            .expect("periodic timer timed out")
            .unwrap();
    }

    let handle = timer.handle();
    assert!(handle.cancel());
    assert!(timer.is_cancelled());
    let result = timer.wait().await;
    assert!(matches!(result, Err(SuError::TimerCancelled)));
}

#[tokio::test]
async fn timer_reset_prevents_original_long_expiry() {
    let timer = SuTimer::oneshot(Duration::from_secs(60));
    let handle = timer.handle();
    assert!(handle.reset_in(Duration::from_millis(5)));

    timeout(Duration::from_secs(1), timer.wait())
        .await
        .expect("reset timer did not fire promptly")
        .unwrap();
}

#[tokio::test]
async fn reset_can_reactivate_expired_oneshot() {
    let timer = SuTimer::oneshot(Duration::from_millis(1));
    timeout(Duration::from_secs(1), timer.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(!timer.is_active());

    let handle = timer.handle();
    assert!(handle.reset_oneshot(Duration::from_millis(5)));
    assert!(timer.is_active());
    timeout(Duration::from_secs(1), timer.wait())
        .await
        .expect("reactivated timer did not fire")
        .unwrap();
}

#[tokio::test]
async fn periodic_reset_validates_zero_period() {
    let timer = SuTimer::oneshot(Duration::from_secs(60));
    let handle = timer.handle();
    assert!(matches!(
        handle.reset_periodic(Duration::ZERO),
        Err(SuError::ZeroTimerInterval)
    ));
    assert!(SuTimer::periodic(Duration::ZERO).is_err());
    handle.cancel();
}

#[tokio::test]
async fn cancellation_wakes_a_pending_wait() {
    let timer = SuTimer::oneshot(Duration::from_secs(60));
    let handle = timer.handle();

    let waiter = tokio::spawn(async move { timer.wait().await });
    tokio::task::yield_now().await;
    assert!(handle.cancel());

    let result = timeout(Duration::from_secs(1), waiter)
        .await
        .expect("cancelled waiter remained pending")
        .unwrap();
    assert!(matches!(result, Err(SuError::TimerCancelled)));
}

#[tokio::test]
async fn cancellation_before_waiter_is_polled_is_not_lost() {
    // Regression coverage for the reset/cancel notification race: the watch
    // generation must record changes even when the waiting task has not yet
    // registered interest with the runtime.
    for _ in 0..32 {
        let timer = SuTimer::oneshot(Duration::from_secs(60));
        let handle = timer.handle();
        let waiter = tokio::spawn(async move { timer.wait().await });
        handle.cancel();
        let result = timeout(Duration::from_secs(1), waiter)
            .await
            .expect("cancellation was lost")
            .unwrap();
        assert!(matches!(result, Err(SuError::TimerCancelled)));
    }
}

#[tokio::test]
async fn very_large_timer_delay_is_capped_instead_of_overflowing() {
    let timer = SuTimer::oneshot(Duration::MAX);
    assert!(timer.is_active());
    assert!(timer.handle().cancel());
}

#[tokio::test]
async fn many_concurrent_timers_all_expire() {
    // torture_su_timer.c uses 500 timers by default.  A smaller count keeps
    // CI fast while exercising the same many-independent-timers behavior.
    const COUNT: usize = 100;
    let expired = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();

    for index in 0..COUNT {
        let expired = Arc::clone(&expired);
        tasks.push(tokio::spawn(async move {
            let timer = SuTimer::oneshot(Duration::from_millis(1 + (index % 10) as u64));
            timer.wait().await.unwrap();
            expired.fetch_add(1, Ordering::SeqCst);
        }));
    }

    for task in tasks {
        timeout(Duration::from_secs(2), task)
            .await
            .expect("timer task timed out")
            .unwrap();
    }
    assert_eq!(expired.load(Ordering::SeqCst), COUNT);
}

#[tokio::test]
async fn su_root_borrows_current_runtime_and_spawns_tasks() {
    let root = SuRoot::new().unwrap();
    assert!(!root.owns_runtime());

    let task = root.spawn(async { 40 + 2 });
    assert_eq!(task.await.unwrap(), 42);

    let timer = root.periodic_timer(Duration::from_millis(5)).unwrap();
    timeout(Duration::from_secs(1), timer.wait())
        .await
        .expect("root periodic timer timed out")
        .unwrap();
    timer.handle().cancel();
}

#[test]
fn owned_su_root_can_block_on_futures() {
    let root = SuRoot::owned().unwrap();
    assert!(root.owns_runtime());
    let value = root.block_on(async {
        let timer = SuTimer::oneshot(Duration::from_millis(1));
        timer.wait().await.unwrap();
        42
    });
    assert_eq!(value, 42);
}

#[test]
fn borrowed_current_thread_root_rejects_block_on() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let root = runtime.block_on(async { SuRoot::current().unwrap() });
    assert!(!root.owns_runtime());

    // Handle::block_on cannot drive a current-thread runtime's timer and I/O
    // drivers.  SuRoot must reject that unsupported use instead of suspending
    // the future indefinitely when no other thread is driving the runtime.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        root.block_on(async {
            let timer = SuTimer::oneshot(Duration::from_millis(1));
            timer.wait().await.unwrap();
        });
    }));
    assert!(result.is_err());
}
