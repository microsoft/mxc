// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Stage the privileged controller where workloads cannot execute its image.

use std::os::windows::process::CommandExt;
use std::path::Path;

use anyhow::{ensure, Context, Result};
use mxc_sdk::mxc_common::{filesystem_security, system_dir};
use mxc_sdk::windows_sandbox_common::guest_paths;
use windows::Win32::System::LibraryLoader::{
    SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

pub(crate) fn prepare(private: bool) -> Result<()> {
    let root = if private {
        guest_paths::CONTROLLER
    } else {
        guest_paths::PAYLOAD
    };
    let expected = Path::new(root).join(guest_paths::BINARY);
    ensure!(
        std::env::current_exe()?
            .to_string_lossy()
            .eq_ignore_ascii_case(&expected.to_string_lossy()),
        "guest controller started from an unexpected executable location"
    );
    std::env::set_current_dir(system_dir::system_directory())
        .context("set trusted controller working directory")?;
    // SAFETY: both search roots are protected from workload writes.
    unsafe {
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
    }
    .context("protect controller DLL resolution")?;
    crate::identity::protect_controller_process()?;
    Ok(())
}

pub(crate) fn private_root() -> Result<filesystem_security::LockedDirectoryPath> {
    filesystem_security::lock_owner_only_directory_path(
        Path::new(r"C:\"),
        &[std::ffi::OsStr::new("MxcController")],
        0,
    )
    .context("protect guest controller root")
}

pub(crate) fn stage() -> Result<()> {
    let _root = private_root()?;
    let source = Path::new(guest_paths::PAYLOAD).join(guest_paths::BINARY);
    let destination = Path::new(guest_paths::CONTROLLER).join(guest_paths::BINARY);
    let mut source = std::fs::File::open(source).context("open immutable controller payload")?;
    let mut destination_file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&destination)
        .context("create fresh private controller image")?;
    std::io::copy(&mut source, &mut destination_file).context("stage private controller image")?;
    destination_file
        .sync_all()
        .context("flush private controller image")?;
    drop(destination_file);
    // A distinct protected image path makes program-bound firewall exceptions
    // unavailable even to a workload that injects into its own bootstrap image.
    let status = std::process::Command::new(destination)
        .arg("--controller")
        .creation_flags(windows::Win32::System::Threading::CREATE_NO_WINDOW.0)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .context("start protected guest controller")?;
    ensure!(
        status.success(),
        "protected guest controller exited with {status}"
    );
    Ok(())
}
