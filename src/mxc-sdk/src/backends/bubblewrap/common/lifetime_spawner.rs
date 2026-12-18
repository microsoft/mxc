// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Launches `bwrap` from a process-lifetime thread so `--die-with-parent`
//! does not tie the sandbox to a temporary caller thread.

use std::io::{self, Write};
use std::process::{Child, Command};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

enum SpawnRequest {
    Spawn(Box<Command>, Sender<io::Result<Child>>),
    Reap,
}

struct DeferredChild {
    child: Child,
    scope: ReapScope,
    reported_error: bool,
    _resources: Box<dyn Send>,
}

pub(crate) enum ReapScope {
    Child,
    BlockedNamespace(Option<u32>),
}

static SPAWNER: Mutex<Option<Sender<SpawnRequest>>> = Mutex::new(None);
static DEFERRED: Mutex<Vec<DeferredChild>> = Mutex::new(Vec::new());
static OCCUPIED_STARTUPS: Mutex<usize> = Mutex::new(0);
static STARTUP_CHANGED: Condvar = Condvar::new();
const STARTUP_LIMIT: usize = 16;

pub(crate) struct StartupPermit {
    state: Mutex<StartupState>,
}

enum StartupState {
    Preparing,
    Prepared,
    Deferred,
}

impl Drop for StartupPermit {
    fn drop(&mut self) {
        if !matches!(
            self.state.get_mut().unwrap_or_else(PoisonError::into_inner),
            StartupState::Prepared
        ) {
            release_startup();
        }
    }
}

impl StartupPermit {
    pub(crate) fn prepared(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*state, StartupState::Preparing) {
            *state = StartupState::Prepared;
            release_startup();
        }
    }

    pub(crate) fn defer(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*state, StartupState::Prepared) {
            *OCCUPIED_STARTUPS
                .lock()
                .unwrap_or_else(PoisonError::into_inner) += 1;
        }
        *state = StartupState::Deferred;
    }
}

fn release_startup() {
    *OCCUPIED_STARTUPS
        .lock()
        .unwrap_or_else(PoisonError::into_inner) -= 1;
    STARTUP_CHANGED.notify_all();
}

pub(crate) fn startup_permit(deadline: Instant) -> io::Result<Arc<StartupPermit>> {
    crate::mxc_common::module_lifetime::pin_current_module().map_err(io::Error::other)?;
    let occupied = || {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("Bubblewrap: all {STARTUP_LIMIT} startup cleanup slots are still occupied"),
        )
    };
    let mut occupied_startups = OCCUPIED_STARTUPS
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    while *occupied_startups >= STARTUP_LIMIT {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(occupied());
        }
        occupied_startups = STARTUP_CHANGED
            .wait_timeout(occupied_startups, remaining)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
    *occupied_startups += 1;
    Ok(Arc::new(StartupPermit {
        state: Mutex::new(StartupState::Preparing),
    }))
}

/// Spawn `command` from the process-lifetime spawner thread.
///
/// Blocks until the spawn completes and returns its result unchanged.
/// Descriptors referenced by `pre_exec` must remain open until this call returns.
pub(crate) fn spawn(command: Command) -> io::Result<Child> {
    let sender = spawner()?;
    let (reply, response) = mpsc::channel();
    if sender
        .send(SpawnRequest::Spawn(Box::new(command), reply))
        .is_err()
    {
        forget_spawner();
        return Err(io::Error::other(
            "Bubblewrap: the spawner thread has exited",
        ));
    }
    response.recv().unwrap_or_else(|_| {
        forget_spawner();
        Err(io::Error::other(
            "Bubblewrap: the spawner thread exited before reporting the spawn result",
        ))
    })
}

/// Keep ownership after a bounded cleanup stops waiting.
pub(crate) fn defer_reap(
    child: Child,
    resources: impl Send + 'static,
    scope: ReapScope,
) -> io::Result<()> {
    retain_child(child, resources, scope);
    if spawner()?.send(SpawnRequest::Reap).is_err() {
        forget_spawner();
        spawner()?.send(SpawnRequest::Reap).map_err(|_| {
            io::Error::other("Bubblewrap: deferred children are retained, but the reaper exited")
        })?;
    }
    Ok(())
}

fn retain_child(child: Child, resources: impl Send + 'static, scope: ReapScope) {
    DEFERRED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(DeferredChild {
            child,
            scope,
            reported_error: false,
            _resources: Box::new(resources),
        });
}

fn reap_deferred() -> bool {
    let mut children = DEFERRED.lock().unwrap_or_else(PoisonError::into_inner);
    let mut index = 0;
    while index < children.len() {
        let pending = &mut children[index];
        let reaped = match pending.child.try_wait() {
            Ok(status) => Ok(status.is_some()),
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => Ok(true),
            Err(error) => Err(error),
        };
        let complete = reaped.and_then(|reaped| {
            if !reaped {
                return Ok(false);
            }
            match pending.scope {
                ReapScope::Child => Ok(true),
                ReapScope::BlockedNamespace(Some(pid)) => namespace_exited(pid),
                ReapScope::BlockedNamespace(None) => Err(io::Error::other(
                    "the blocked namespace PID is unknown; retaining startup resources",
                )),
            }
        });
        match complete {
            Ok(true) => {
                children.swap_remove(index);
            }
            Ok(false) => index += 1,
            Err(error) => {
                if !pending.reported_error {
                    let _ = writeln!(
                        io::stderr(),
                        "Bubblewrap: deferred cleanup retains child {} after a wait error: {error}",
                        pending.child.id(),
                    );
                    pending.reported_error = true;
                }
                index += 1;
            }
        }
    }
    !children.is_empty()
}

fn namespace_exited(pid: u32) -> io::Result<bool> {
    let status = match std::fs::read_to_string(format!("/proc/{pid}/status")) {
        Ok(status) => status,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error),
    };
    let state = status
        .lines()
        .find_map(|line| line.strip_prefix("State:"))
        .and_then(|state| state.split_whitespace().next())
        .ok_or_else(|| io::Error::other("the blocked namespace has no process state"))?;
    Ok(matches!(state, "Z" | "X"))
}

fn spawner() -> io::Result<Sender<SpawnRequest>> {
    let mut slot = SPAWNER.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(sender) = slot.as_ref() {
        return Ok(sender.clone());
    }
    let (sender, requests) = mpsc::channel::<SpawnRequest>();
    thread::Builder::new()
        .name("mxc-bwrap-spawner".to_string())
        .spawn(move || {
            loop {
                let request = if reap_deferred() {
                    requests.recv_timeout(Duration::from_millis(10))
                } else {
                    requests.recv().map_err(|_| RecvTimeoutError::Disconnected)
                };
                match request {
                    Ok(SpawnRequest::Spawn(mut command, reply)) => {
                        let result = command.spawn();
                        // Release the parent's copies of the child's stdio before
                        // the caller resumes, as an inline spawn's scope would.
                        drop(command);
                        if let Err(mpsc::SendError(Ok(child))) = reply.send(result) {
                            retain_child(child, (), ReapScope::Child);
                        }
                    }
                    Ok(SpawnRequest::Reap) | Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        })
        .map_err(|error| {
            io::Error::other(format!(
                "Bubblewrap: failed to start the spawner thread: {error}"
            ))
        })?;
    *slot = Some(sender.clone());
    Ok(sender)
}

/// Drop a dead spawner so the next spawn starts a fresh thread.
fn forget_spawner() {
    SPAWNER
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;

    #[test]
    fn spawn_runs_the_command_and_returns_its_child() {
        let mut command = Command::new("sh");
        command
            .args(["-c", "exit 7"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = spawn(command).expect("spawn");
        assert_eq!(child.wait().expect("wait").code(), Some(7));
    }

    #[test]
    fn spawn_reports_launch_errors() {
        let directory = tempfile::tempdir().expect("create temp directory");
        let absent_binary = directory.path().join("mxc-lifetime-spawner-absent-binary");
        let error = spawn(Command::new(absent_binary)).expect_err("missing binary must fail");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn deferred_cleanup_reaps_a_child_that_exits_later() {
        use std::io::Write;
        use std::time::Instant;

        let mut command = Command::new("sh");
        command
            .args(["-c", "read answer; exit 0"])
            .stdin(Stdio::piped());
        let mut child = spawn(command).expect("spawn deferred child");
        let pid = child.id();
        let mut input = child.stdin.take().expect("child input");
        defer_reap(child, (), ReapScope::Child).expect("retain child for deferred cleanup");
        input.write_all(b"exit\n").expect("release deferred child");
        drop(input);
        let deadline = Instant::now() + Duration::from_secs(2);
        while std::path::Path::new(&format!("/proc/{pid}")).exists() {
            assert!(Instant::now() < deadline, "deferred child was not reaped");
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn deferred_cleanup_retains_resources_until_the_blocked_namespace_exits() {
        struct Retained(Sender<()>);
        impl Drop for Retained {
            fn drop(&mut self) {
                self.0.send(()).unwrap();
            }
        }

        let mut command = Command::new("sh");
        command.args(["-c", "read answer"]).stdin(Stdio::piped());
        let mut namespace = spawn(command).expect("blocked namespace fixture");
        let input = namespace.stdin.take().unwrap();
        let child = spawn(Command::new("true")).expect("exiting launcher fixture");
        let (released, resources) = mpsc::channel();
        defer_reap(
            child,
            Retained(released),
            ReapScope::BlockedNamespace(Some(namespace.id())),
        )
        .expect("retain startup resources");
        assert!(matches!(
            resources.recv_timeout(Duration::from_millis(50)),
            Err(RecvTimeoutError::Timeout)
        ));
        drop(input);
        namespace.wait().expect("reap namespace fixture");
        resources
            .recv_timeout(Duration::from_secs(2))
            .expect("release resources after namespace exit");
    }
}
