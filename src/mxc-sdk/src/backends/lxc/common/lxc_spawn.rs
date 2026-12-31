// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::fmt;
use std::io::{self, Read, Seek};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

#[cfg(all(any(target_env = "gnu", target_env = "musl"), target_has_atomic = "32"))]
#[path = "lxc_child_setup.rs"]
mod child_setup;

#[cfg(all(any(target_env = "gnu", target_env = "musl"), target_has_atomic = "32"))]
pub(super) use child_setup::{lxc_child_setup_key, protect_lxc_child};

#[cfg(not(all(any(target_env = "gnu", target_env = "musl"), target_has_atomic = "32")))]
pub(super) fn lxc_child_setup_key() -> Result<libc::pthread_key_t, i32> {
    Err(libc::ENOTSUP)
}

#[cfg(not(all(any(target_env = "gnu", target_env = "musl"), target_has_atomic = "32")))]
pub(super) fn protect_lxc_child(
    _key: libc::pthread_key_t,
    _realtime_min: i32,
    _realtime_max: i32,
) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(libc::ENOTSUP))
}

#[derive(Debug)]
pub(super) enum LxcSpawnError {
    Protection(io::Error),
    Spawn(io::Error),
    TimedOut,
    Cancelled,
}

impl fmt::Display for LxcSpawnError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protection(error) => {
                write!(formatter, "LXC file descriptor protection failed: {error}")
            }
            Self::Spawn(error) => write!(formatter, "LXC tool could not start: {error}"),
            Self::TimedOut => formatter.write_str("LXC tool setup timed out"),
            Self::Cancelled => formatter.write_str("LXC startup was canceled during tool setup"),
        }
    }
}

impl std::error::Error for LxcSpawnError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protection(error) | Self::Spawn(error) => Some(error),
            Self::TimedOut | Self::Cancelled => None,
        }
    }
}

impl From<LxcSpawnError> for io::Error {
    fn from(error: LxcSpawnError) -> Self {
        match error {
            LxcSpawnError::Spawn(error) => error,
            LxcSpawnError::Protection(error) => {
                Self::new(error.kind(), LxcSpawnError::Protection(error))
            }
            LxcSpawnError::TimedOut => Self::new(io::ErrorKind::TimedOut, error),
            LxcSpawnError::Cancelled => Self::new(io::ErrorKind::Interrupted, error),
        }
    }
}

pub(super) fn spawn_lxc_tool(
    command: &mut Command,
    deadline: Instant,
    cancelled: Option<fn() -> bool>,
) -> Result<Child, LxcSpawnError> {
    if cancelled.is_some_and(|cancelled| cancelled()) {
        return Err(LxcSpawnError::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(LxcSpawnError::TimedOut);
    }
    #[cfg(all(any(target_env = "gnu", target_env = "musl"), target_has_atomic = "32"))]
    {
        child_setup::spawn_lxc_tool(command, deadline, cancelled)
    }
    #[cfg(not(all(any(target_env = "gnu", target_env = "musl"), target_has_atomic = "32")))]
    {
        let _ = command;
        Err(LxcSpawnError::Protection(io::Error::new(
            io::ErrorKind::Unsupported,
            "this C runtime does not support safe LXC child setup",
        )))
    }
}

pub(super) fn capture_lxc_tool_output(
    command: &mut Command,
    deadline: Instant,
    cancelled: Option<fn() -> bool>,
) -> io::Result<Output> {
    let stdout = tempfile::tempfile()?;
    let stderr = tempfile::tempfile()?;
    command
        .stdin(Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?);
    let mut child = spawn_lxc_tool(command, deadline, cancelled).map_err(io::Error::from)?;
    let outcome = loop {
        if cancelled.is_some_and(|cancelled| cancelled()) {
            break Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "LXC startup was canceled",
            ));
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Err(error) => break Err(error),
            Ok(None) => {}
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "LXC tool did not finish before its deadline",
            ));
        }
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    };
    let status = match outcome {
        Ok(status) => status,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
    };
    Ok(Output {
        status,
        stdout: read_captured_file(stdout)?,
        stderr: read_captured_file(stderr)?,
    })
}

fn read_captured_file(mut file: std::fs::File) -> io::Result<Vec<u8>> {
    let length = file.metadata()?.len();
    file.rewind()?;
    let mut output = Vec::new();
    file.take(length).read_to_end(&mut output)?;
    Ok(output)
}
