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

fn root_path() -> Result<PathBuf, MxcError> {
    #[cfg(feature = "test-support")]
    if let Some(path) = std::env::var_os("MXC_W365_TEST_STATE_ROOT") {
        let path = PathBuf::from(path);
        if !path.is_absolute() {
            return Err(error("routing_state_root", "fixture root must be absolute"));
        }
        #[cfg(unix)]
        let path = path
            .canonicalize()
            .map_err(|e| error("routing_state_root", e))?;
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
    #[cfg(unix)]
    let base = resolve_base(&base)?;
    Ok(base.join("Microsoft").join("MXC").join("w365"))
}

#[cfg(unix)]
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
