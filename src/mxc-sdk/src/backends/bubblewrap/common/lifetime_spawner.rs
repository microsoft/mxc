// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Launches `bwrap` from a process-lifetime thread so `--die-with-parent`
//! does not tie the sandbox to a temporary caller thread.

use std::io;
use std::process::{Child, Command};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::Duration;

enum SpawnRequest {
    Spawn(Box<Command>, Sender<io::Result<Child>>),
    Reap,
}

struct DeferredChild {
    child: Child,
    reported_wait_error: bool,
}

static SPAWNER: Mutex<Option<Sender<SpawnRequest>>> = Mutex::new(None);
static DEFERRED: Mutex<Vec<DeferredChild>> = Mutex::new(Vec::new());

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
pub(crate) fn defer_reap(child: Child) -> io::Result<()> {
    retain_child(child);
    if spawner()?.send(SpawnRequest::Reap).is_err() {
        forget_spawner();
        spawner()?.send(SpawnRequest::Reap).map_err(|_| {
            io::Error::other("Bubblewrap: deferred children are retained, but the reaper exited")
        })?;
    }
    Ok(())
}

fn retain_child(child: Child) {
    DEFERRED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(DeferredChild {
            child,
            reported_wait_error: false,
        });
}

fn reap_deferred() -> bool {
    let mut children = DEFERRED.lock().unwrap_or_else(PoisonError::into_inner);
    let mut index = 0;
    while index < children.len() {
        let pending = &mut children[index];
        match pending.child.try_wait() {
            Ok(Some(_)) => {
                children.swap_remove(index);
            }
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => {
                children.swap_remove(index);
            }
            Ok(None) => index += 1,
            Err(error) => {
                if !pending.reported_wait_error {
                    eprintln!(
                        "Bubblewrap: deferred cleanup retains child {} after a wait error: {error}",
                        pending.child.id(),
                    );
                    pending.reported_wait_error = true;
                }
                index += 1;
            }
        }
    }
    !children.is_empty()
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
                            retain_child(child);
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
        defer_reap(child).expect("retain child for deferred cleanup");
        input.write_all(b"exit\n").expect("release deferred child");
        drop(input);
        let deadline = Instant::now() + Duration::from_secs(2);
        while std::path::Path::new(&format!("/proc/{pid}")).exists() {
            assert!(Instant::now() < deadline, "deferred child was not reaped");
            thread::sleep(Duration::from_millis(1));
        }
    }
}
