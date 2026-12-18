// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::Duration;
use std::time::Instant;

#[cfg(target_os = "linux")]
const PROBE_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) struct ProbeDeadline {
    pub(crate) deadline: Instant,
    timed_out: AtomicBool,
}

thread_local! {
    static DEADLINE: RefCell<Option<Arc<ProbeDeadline>>> = const { RefCell::new(None) };
}

pub(crate) struct DeadlineScope(Option<Arc<ProbeDeadline>>);

impl Drop for DeadlineScope {
    fn drop(&mut self) {
        DEADLINE.with(|current| current.replace(self.0.take()));
    }
}

pub(crate) fn current() -> Option<Arc<ProbeDeadline>> {
    DEADLINE.with(|current| current.borrow().clone())
}

pub(crate) fn enter(deadline: Option<Arc<ProbeDeadline>>) -> DeadlineScope {
    DeadlineScope(DEADLINE.with(|current| current.replace(deadline)))
}

#[cfg(target_os = "linux")]
pub(crate) fn suspend() -> DeadlineScope {
    enter(None)
}

#[cfg(target_os = "linux")]
pub(crate) fn with_timeout<T>(probe: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    let deadline = Arc::new(ProbeDeadline {
        deadline: Instant::now() + PROBE_TIMEOUT,
        timed_out: AtomicBool::new(false),
    });
    let scope = enter(Some(Arc::clone(&deadline)));
    let result = probe();
    drop(scope);
    if deadline.timed_out.load(Ordering::Acquire) {
        let message = format!(
            "test container timed out after {} seconds",
            PROBE_TIMEOUT.as_secs()
        );
        return Err(match result {
            Ok(_) => message,
            Err(error) => format!("{message}; {error}"),
        });
    }
    result
}

pub(crate) fn limit_deadline(deadline: Instant) -> Instant {
    current().map_or(deadline, |probe| deadline.min(probe.deadline))
}

#[cfg(target_os = "linux")]
pub(crate) fn limit_timeout(timeout: Option<Duration>, started: Instant) -> Option<Duration> {
    match current() {
        Some(probe) => {
            let remaining = probe.deadline.saturating_duration_since(started);
            Some(timeout.map_or(remaining, |timeout| timeout.min(remaining)))
        }
        None => timeout,
    }
}

pub(crate) fn record_timeout() {
    if let Some(probe) = current() {
        if Instant::now() >= probe.deadline {
            probe.timed_out.store(true, Ordering::Release);
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn check_deadline() -> Result<(), String> {
    if current().is_some_and(|probe| Instant::now() >= probe.deadline) {
        record_timeout();
        return Err(format!(
            "test container timed out after {} seconds",
            PROBE_TIMEOUT.as_secs()
        ));
    }
    Ok(())
}
