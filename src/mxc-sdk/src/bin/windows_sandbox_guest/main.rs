// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Windows Sandbox guest agent.

mod controller;
mod executor;
mod firewall;
mod identity;
mod job;
mod listener;
mod process;

use anyhow::{Context, Result};

/// Path to the rendezvous folder mapped from the host.
use mxc_sdk::windows_sandbox_common::guest_paths::RENDEZVOUS as RENDEZVOUS_DIR;

struct ShutdownGuest;

impl Drop for ShutdownGuest {
    fn drop(&mut self) {
        // Closing the frontend forcibly can leave the compute system alive.
        let shutdown = mxc_sdk::mxc_common::system_dir::system_directory().join("shutdown.exe");
        match std::process::Command::new(shutdown)
            .args(["/s", "/t", "0", "/f"])
            .status()
        {
            Ok(status) if status.success() => {}
            Ok(status) => eprintln!("[guest] shutdown request failed: {status}"),
            Err(error) => eprintln!("[guest] request shutdown: {error}"),
        }
    }
}

fn main() -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE};

    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "--workload") {
        anyhow::ensure!(args.len() == 2, "expected workload launch data path");
        std::process::exit(process::run_workload(std::path::Path::new(&args[1]))?);
    }
    let private = args.len() == 1 && args[0] == "--controller";
    anyhow::ensure!(
        args.is_empty() || private,
        "unexpected guest controller arguments"
    );
    controller::prepare(private)?;
    let _shutdown = if private { Some(ShutdownGuest) } else { None };
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(std::path::Path::new(RENDEZVOUS_DIR).join("bootstrap.log"))
        .context("open guest bootstrap diagnostics")?;
    // SAFETY: log remains owned until run has finished and all diagnostics are written.
    unsafe { SetStdHandle(STD_ERROR_HANDLE, HANDLE(log.as_raw_handle())) }
        .context("redirect guest diagnostics")?;
    let result = if private {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .context("create guest runtime")
            .and_then(|runtime| runtime.block_on(run()))
    } else {
        controller::stage()
    };
    if let Err(error) = &result {
        eprintln!("[guest] startup/execution failed: {error:#}");
        if let Err(write_error) =
            publish_startup_error(std::path::Path::new(RENDEZVOUS_DIR), &format!("{error:#}"))
        {
            eprintln!("[guest] publish startup failure: {write_error}");
        }
        if !private {
            drop(ShutdownGuest);
        }
    }
    result
}

fn publish_startup_error(directory: &std::path::Path, message: &str) -> Result<()> {
    use std::io::Write;
    let path = directory.join(mxc_sdk::windows_sandbox_common::guest_paths::STARTUP_ERROR);
    if path.try_exists()? {
        return Ok(());
    }
    let temporary = directory.join(format!(".startup-error-{}.tmp", uuid::Uuid::new_v4()));
    let mut length = message.len().min(8192);
    while !message.is_char_boundary(length) {
        length -= 1;
    }
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        file.write_all(&message.as_bytes()[..length])?;
        drop(file);
        std::fs::rename(&temporary, path).context("publish complete guest diagnostic")
    })();
    if result.is_err() {
        match std::fs::remove_file(&temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => eprintln!("[guest] remove pending startup diagnostic: {error}"),
        }
    }
    result
}

async fn run() -> Result<()> {
    eprintln!("[guest] starting");
    let identity =
        identity::WorkloadIdentity::initialize().context("initialize workload identity")?;

    // Without the nonce, host connections cannot be authenticated.
    let nonce = mxc_sdk::windows_sandbox_common::auth::read_and_consume_nonce_file(
        std::path::Path::new(RENDEZVOUS_DIR),
        mxc_sdk::windows_sandbox_common::auth::NONCE_READ_TIMEOUT,
    )
    .await
    .context("read per-launch authentication nonce")?;
    eprintln!(
        "[guest] authentication nonce loaded ({} bytes)",
        mxc_sdk::windows_sandbox_common::auth::NONCE_LEN_IN_BYTES
    );

    // Pre-authorise before binding to avoid an interactive firewall prompt.
    firewall::pre_authorize()
        .await
        .context("firewall pre-authorization failed")?;
    eprintln!("[guest] firewall pre-authorized");

    let (tcp_listener, local_addr) = listener::bind_and_advertise(RENDEZVOUS_DIR)
        .await
        .context("failed to start TCP listener")?;
    eprintln!("[guest] listening on {}", local_addr);

    let (control, stdin_stream, stdout_stream, stderr_stream) =
        listener::accept_connections(&tcp_listener, &nonce)
            .await
            .context("failed to accept host connections")?;
    let host_ip = control.peer_addr()?.ip();
    eprintln!("[guest] host connected from {}", host_ip);

    firewall::lockdown(host_ip, local_addr.port())
        .await
        .context("firewall lockdown failed")?;
    eprintln!("[guest] firewall locked down");

    executor::run_command_loop(
        control,
        stdin_stream,
        stdout_stream,
        stderr_stream,
        &tcp_listener,
        &nonce,
        &identity,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_diagnostic_is_complete_bounded_and_preserves_the_original_failure() {
        let directory = tempfile::tempdir().unwrap();
        let message = "x\u{03bb}".repeat(3000);
        publish_startup_error(directory.path(), &message).unwrap();
        let path = directory
            .path()
            .join(mxc_sdk::windows_sandbox_common::guest_paths::STARTUP_ERROR);
        let published = std::fs::read_to_string(&path).unwrap();
        assert_eq!(published.len(), 8191);
        assert!(message.starts_with(&published));
        publish_startup_error(directory.path(), "secondary bootstrap failure").unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), published);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }
}
