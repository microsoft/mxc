// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#[cfg(unix)]
#[path = "storage_unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "storage_windows.rs"]
mod platform;

use super::{error, Identity};
use crate::mxc_common::mxc_error::MxcError;
use std::path::PathBuf;

pub(super) use platform::Directory;

pub(super) struct Session {
    root: Directory,
    pub(super) directory: Directory,
    lock: std::fs::File,
}

impl Session {
    pub(super) fn preflight(identity: &Identity, bytes: &[u8]) -> Result<(), MxcError> {
        let root = Directory::root(true)?
            .ok_or_else(|| error("routing_state_io", "state root is missing"))?;
        // Keep the entire local probe and reclamation indivisible with other openers.
        let _namespace = root.lock("namespace.lock", true, true)?;
        let directory = root
            .session(identity, true)?
            .ok_or_else(|| error("routing_state_io", "preflight session directory is missing"))?;
        let lock = directory.lock("connection.lock", true, false)?;
        if directory.read(super::RECORD_NAME)?.is_some() {
            return Err(error(
                "routing_state_conflict",
                "preflight session ID already has a connection record",
            ));
        }
        let session = Self {
            root,
            directory,
            lock,
        };
        let result = super::write_preflight(&session.directory, super::RECORD_NAME, bytes);
        let cleanup = session.reclaim(identity);
        super::finish_preflight(result, cleanup)
    }

    pub(super) fn open(
        identity: &Identity,
        create: bool,
        exclusive: bool,
    ) -> Result<Self, MxcError> {
        let missing = || {
            error(
                "routing_state_missing",
                "no local connection record for this ID; legacy/cross-machine recovery requires service-operator assistance",
            )
        };
        let root = Directory::root(create)?.ok_or_else(missing)?;
        // Publishers must not observe another creator's unfinished directory permissions.
        let namespace = root.lock("namespace.lock", create, create)?;
        let directory = root.session(identity, create)?.ok_or_else(missing)?;
        if !create && directory.read(super::RECORD_NAME)?.is_none() {
            return Err(missing());
        }
        #[cfg(feature = "test-support")]
        if let Some(gate) = std::env::var_os("MXC_W365_TEST_STATE_OPEN_GATE") {
            let gate = std::path::PathBuf::from(gate);
            std::fs::write(gate.with_extension("ready"), [])
                .map_err(|e| error("routing_state_io", e))?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            while gate
                .try_exists()
                .map_err(|e| error("routing_state_io", e))?
            {
                if std::time::Instant::now() >= deadline {
                    return Err(error(
                        "routing_state_io",
                        "fixture session open gate timed out",
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        let lock = directory.lock("connection.lock", exclusive, false)?;
        drop(namespace);
        Ok(Self {
            root,
            directory,
            lock,
        })
    }

    pub(super) fn retire(self, identity: &Identity) -> Result<(), MxcError> {
        // Opening a session and acquiring its record lock is indivisible with retirement.
        // Keep this stable lock out of network operations and never unlink it.
        let _namespace = self.root.lock("namespace.lock", true, false)?;
        #[cfg(feature = "test-support")]
        if let Some(gate) = std::env::var_os("MXC_W365_TEST_STATE_RETIRE_GATE") {
            let gate = std::path::PathBuf::from(gate);
            std::fs::write(gate.with_extension("ready"), [])
                .map_err(|e| error("routing_state_io", e))?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            while gate
                .try_exists()
                .map_err(|e| error("routing_state_io", e))?
            {
                if std::time::Instant::now() >= deadline {
                    return Err(error(
                        "routing_state_io",
                        "fixture retirement gate timed out",
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        self.reclaim(identity)
    }

    fn reclaim(self, identity: &Identity) -> Result<(), MxcError> {
        self.directory.remove(super::RECORD_NAME)?;
        self.directory.reclaim(&self.root, identity, self.lock)
    }
}

fn lock_file(file: std::fs::File, exclusive: bool, wait: bool) -> Result<std::fs::File, MxcError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let result = if exclusive {
            file.try_lock()
        } else {
            file.try_lock_shared()
        };
        match result {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock)
                if wait && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => return Err(error("routing_state_lock", e)),
        }
    }
}

#[cfg(feature = "test-support")]
fn namespace_initialization_gate(name: &str) -> Result<(), MxcError> {
    if name != "namespace.lock" {
        return Ok(());
    }
    initialization_gate("MXC_W365_TEST_STATE_NAMESPACE_CREATE_GATE")
}

#[cfg(feature = "test-support")]
fn initialization_gate(variable: &str) -> Result<(), MxcError> {
    if let Some(gate) = std::env::var_os(variable) {
        let gate = std::path::PathBuf::from(gate);
        if !gate
            .try_exists()
            .map_err(|e| error("routing_state_io", e))?
        {
            return Ok(());
        }
        std::fs::write(gate.with_extension("ready"), [])
            .map_err(|e| error("routing_state_io", e))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while gate
            .try_exists()
            .map_err(|e| error("routing_state_io", e))?
        {
            if std::time::Instant::now() >= deadline {
                return Err(error(
                    "routing_state_io",
                    "fixture state initialization gate timed out",
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    Ok(())
}

fn root_path() -> Result<PathBuf, MxcError> {
    #[cfg(feature = "test-support")]
    if let Some(path) = std::env::var_os("MXC_W365_TEST_STATE_ROOT") {
        let path = PathBuf::from(path);
        if !path.is_absolute() {
            return Err(error("routing_state_root", "fixture root must be absolute"));
        }
        let path = resolve_base(&path)?;
        return Ok(path.join("Microsoft").join("MXC").join("w365"));
    }
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    #[cfg(target_os = "linux")]
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".local").join("share"))
        });
    #[cfg(target_os = "macos")]
    let base = std::env::var_os("HOME")
        .map(|p| PathBuf::from(p).join("Library").join("Application Support"));
    let base = base.filter(|p| p.is_absolute()).ok_or_else(|| {
        error(
            "routing_state_root",
            "cannot resolve an absolute per-user data directory",
        )
    })?;
    let base = resolve_base(&base)?;
    Ok(base.join("Microsoft").join("MXC").join("w365"))
}

fn resolve_base(base: &std::path::Path) -> Result<PathBuf, MxcError> {
    for ancestor in base.ancestors() {
        match ancestor.canonicalize() {
            Ok(resolved) => {
                let tail = base
                    .strip_prefix(ancestor)
                    .map_err(|e| error("routing_state_root", e))?;
                return Ok(resolved.join(tail));
            }
            Err(error_value) if error_value.kind() == std::io::ErrorKind::NotFound => {}
            Err(error_value) => return Err(error("routing_state_root", error_value)),
        }
    }
    Err(error(
        "routing_state_root",
        "cannot resolve the per-user data directory",
    ))
}
