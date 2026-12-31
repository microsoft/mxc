// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::io::{self, ErrorKind};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use super::lxc_spawn::{spawn_lxc_tool, LxcSpawnError};

/// A version check returns almost instantly; anything slower than this should not block discovery.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

const POLL_INTERVAL: Duration = Duration::from_millis(25);

#[derive(Debug, Clone)]
pub(super) enum LxcLsOutcome {
    ExitedSuccess,
    ExitedFailure,
    NotFound(Arc<io::Error>),
    SpawnFailed(Arc<io::Error>),
    #[cfg(target_os = "linux")]
    ProtectionFailed(Arc<io::Error>),
    TimedOut,
}

/// What execution should conclude from probing the LXC tooling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LxcTooling {
    Available,
    /// `lxc-ls` is absent or reports itself broken.
    Unavailable,

    /// The probe could not determine whether LXC is available.
    ProbeFailed,
}

/// Runs `lxc-ls --version`; only a clean exit counts as available.
pub fn is_lxc_available() -> bool {
    static RESULT: OnceLock<LxcLsOutcome> = OnceLock::new();
    available_from(RESULT.get_or_init(probe_lxc_ls).clone())
}

/// The tooling verdict for execution, separate from the discovery cache.
///
/// Only success is cached: a host that gains the LXC tools later, or whose
/// probe was transiently slow, is re-probed on the next run.
pub fn lxc_tooling_for_execution() -> LxcTooling {
    tooling_from(probe_lxc_tooling_for_execution())
}

pub(super) fn probe_lxc_tooling_for_execution() -> LxcLsOutcome {
    static CONFIRMED: AtomicBool = AtomicBool::new(false);
    if CONFIRMED.load(Ordering::Relaxed) {
        return LxcLsOutcome::ExitedSuccess;
    }
    let outcome = probe_lxc_ls();
    if matches!(outcome, LxcLsOutcome::ExitedSuccess) {
        CONFIRMED.store(true, Ordering::Relaxed);
    }
    outcome
}

fn probe_lxc_ls() -> LxcLsOutcome {
    let mut command = super::lxc_bindings::lxc_tool("lxc-ls");
    command
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "linux")]
    let deadline = Instant::now() + PROBE_TIMEOUT;
    #[cfg(target_os = "linux")]
    let child = spawn_lxc_tool(&mut command, deadline, None);
    #[cfg(not(target_os = "linux"))]
    let child = command.spawn();
    #[cfg(not(target_os = "linux"))]
    let mut child = match child {
        Ok(child) => child,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return LxcLsOutcome::NotFound(Arc::new(error));
        }
        Err(error) => return LxcLsOutcome::SpawnFailed(Arc::new(error)),
    };
    #[cfg(target_os = "linux")]
    let mut child = match child {
        Ok(child) => child,
        Err(LxcSpawnError::Protection(error)) => {
            return LxcLsOutcome::ProtectionFailed(Arc::new(error));
        }
        Err(LxcSpawnError::Spawn(error)) if error.kind() == ErrorKind::NotFound => {
            return LxcLsOutcome::NotFound(Arc::new(error));
        }
        Err(LxcSpawnError::Spawn(error)) => {
            return LxcLsOutcome::SpawnFailed(Arc::new(error));
        }
        Err(LxcSpawnError::TimedOut) => return LxcLsOutcome::TimedOut,
        Err(LxcSpawnError::Cancelled) => {
            return LxcLsOutcome::SpawnFailed(Arc::new(io::Error::new(
                ErrorKind::Interrupted,
                "LXC tooling probe was canceled",
            )));
        }
    };
    #[cfg(not(target_os = "linux"))]
    let deadline = Instant::now() + PROBE_TIMEOUT;
    wait_bounded(&mut child, deadline)
}

fn wait_bounded(child: &mut Child, deadline: Instant) -> LxcLsOutcome {
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return LxcLsOutcome::ExitedSuccess,
            Ok(Some(_)) => return LxcLsOutcome::ExitedFailure,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return LxcLsOutcome::TimedOut;
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(error) => return LxcLsOutcome::SpawnFailed(Arc::new(error)),
        }
    }
}

fn available_from(outcome: LxcLsOutcome) -> bool {
    matches!(outcome, LxcLsOutcome::ExitedSuccess)
}

fn tooling_from(outcome: LxcLsOutcome) -> LxcTooling {
    match outcome {
        LxcLsOutcome::ExitedSuccess => LxcTooling::Available,
        LxcLsOutcome::NotFound(_) | LxcLsOutcome::ExitedFailure => LxcTooling::Unavailable,
        LxcLsOutcome::SpawnFailed(_) | LxcLsOutcome::TimedOut => LxcTooling::ProbeFailed,
        #[cfg(target_os = "linux")]
        LxcLsOutcome::ProtectionFailed(_) => LxcTooling::ProbeFailed,
    }
}

#[cfg(test)]
#[path = "availability_spec.rs"]
mod tests;
