// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Standalone test proxy binary for external integration harnesses.
//!
//! **This is a testing-only tool.** It launches a minimal HTTP CONNECT proxy
//! on an OS-assigned port, writes the port to a ready file, and waits for a
//! cleanup event or parent process exit before shutting down.

use std::fs;
use std::path::PathBuf;

use clap::Parser;

mod proxy;
mod windows;

#[derive(Parser)]
#[command(
    name = "wxc-test-proxy",
    about = "Standalone test proxy for integration testing (NOT for production use)"
)]
struct Cli {
    /// Path where the proxy writes its port number once ready.
    #[arg(long = "ready-file")]
    ready_file: PathBuf,

    /// Name of the Windows event to wait on for cleanup signal.
    #[arg(long = "cleanup-event")]
    cleanup_event: String,

    /// PID of the parent process — proxy exits if the parent dies.
    #[arg(long = "parent-pid")]
    parent_pid: u32,
}

#[tokio::main]
async fn main() {
    eprintln!(
        "[wxc-test-proxy] *** SECURITY WARNING ***: This is a testing-only proxy. \
         Do NOT use in production."
    );

    let cli = Cli::parse();

    let port = proxy::start().await;
    eprintln!("[wxc-test-proxy] Listening on 127.0.0.1:{}", port);

    if let Err(err) = fs::write(&cli.ready_file, port.to_string()) {
        eprintln!(
            "[wxc-test-proxy] Failed to write ready file {}: {}",
            cli.ready_file.display(),
            err
        );
        std::process::exit(1);
    }

    wait_for_shutdown(&cli.cleanup_event, cli.parent_pid);
    eprintln!("[wxc-test-proxy] Shutting down.");
}

/// Block until the cleanup event is signaled or the parent process exits.
fn wait_for_shutdown(event_name: &str, parent_pid: u32) {
    use crate::windows::*;

    let event_name_wide: Vec<u16> = event_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let event_handle = unsafe {
        OpenEventW(
            SYNCHRONIZE as u32,
            false.into(),
            windows_core::PCWSTR(event_name_wide.as_ptr()),
        )
    };

    let event_error = event_handle
        .is_null()
        .then(windows_core::Error::from_thread);
    let parent_handle = unsafe { OpenProcess(SYNCHRONIZE as u32, false.into(), parent_pid) };
    let parent_error = parent_handle
        .is_null()
        .then(windows_core::Error::from_thread);

    let mut handles: Vec<HANDLE> = Vec::new();
    let mut cleanup_event_index: Option<usize> = None;
    let mut parent_process_index: Option<usize> = None;

    if let Some(error) = event_error {
        eprintln!("[wxc-test-proxy] Could not open cleanup event: {}", error);
    } else {
        cleanup_event_index = Some(handles.len());
        handles.push(event_handle);
    }

    if let Some(error) = parent_error {
        eprintln!("[wxc-test-proxy] Could not open parent process: {}", error);
    } else {
        parent_process_index = Some(handles.len());
        handles.push(parent_handle);
    }

    if handles.is_empty() {
        eprintln!(
            "[wxc-test-proxy] Could not open cleanup event or parent process — exiting immediately"
        );
        return;
    }

    let result = unsafe {
        WaitForMultipleObjects(
            handles.len() as u32,
            handles.as_ptr(),
            false.into(),
            u32::MAX,
        )
    };
    let signaled_index = result.wrapping_sub(WAIT_OBJECT_0.0 as u32) as usize;

    if cleanup_event_index == Some(signaled_index) {
        eprintln!("[wxc-test-proxy] Cleanup event signaled.");
    } else if parent_process_index == Some(signaled_index) {
        eprintln!("[wxc-test-proxy] Parent process exited.");
    } else {
        eprintln!(
            "[wxc-test-proxy] WaitForMultipleObjects returned unexpected value: {}",
            result
        );
    }

    for handle in handles {
        let _ = unsafe { crate::windows::CloseHandle(handle) };
    }
}
