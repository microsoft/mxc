//! Windows Sandbox VM lifecycle management.
//!
//! Generates .wsb configuration files and launches/tears down
//! `WindowsSandbox.exe`.

use std::fmt::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tokio::process::Command;

use crate::windows_sandbox_common::guest_paths::{
    BINARY as GUEST_BINARY, PAYLOAD as SANDBOX_GUEST_DIR, RENDEZVOUS as SANDBOX_RENDEZVOUS_DIR,
};

/// A host folder mapped into the sandbox, derived from the request's
/// filesystem policy (`readwrite_paths` / `readonly_paths`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedFolder {
    /// Host-side absolute path (must exist).
    pub host: String,
    /// Path the folder is exposed at inside the guest.
    pub sandbox: String,
    /// Whether the guest gets read-only access.
    pub read_only: bool,
}

const TEARDOWN_POLL_TIMEOUT_SECS: u64 = 30;

const TEARDOWN_COOLDOWN_SECS: u64 = 5;

const TEARDOWN_POLL_INTERVAL_SECS: u64 = 2;

const LAUNCH_PROOF_TIMEOUT_SECS: u64 = 30;

const LAUNCH_PROOF_POLL_INTERVAL_MS: u64 = 500;

/// Directory containing the host executable and its guest payload.
pub(crate) fn current_exe_dir() -> Result<PathBuf, String> {
    std::env::current_exe()
        .map_err(|e| format!("current_exe: {e}"))?
        .parent()
        .map(|p| p.to_path_buf())
        .ok_or_else(|| "current_exe has no parent directory".to_string())
}

/// Generate a .wsb file that starts the read-only guest payload directly.
pub fn generate_wsb(
    guest_dir: &Path,
    rendezvous_dir: &Path,
    output_dir: &Path,
    extra_mapped: &[MappedFolder],
) -> Result<PathBuf> {
    // Recheck persisted mappings against this install, not only provision-time policy.
    super::policy::validate_payload_mappings(guest_dir, extra_mapped)
        .map_err(anyhow::Error::msg)?;
    let mut mapped_xml = String::new();
    for folder in extra_mapped {
        super::policy::validate_guest_mapping(&folder.sandbox).map_err(anyhow::Error::msg)?;
        let _ = write!(
            mapped_xml,
            "\n    <MappedFolder>\n      <HostFolder>{host}</HostFolder>\n      \
             <SandboxFolder>{sandbox}</SandboxFolder>\n      \
             <ReadOnly>{ro}</ReadOnly>\n    </MappedFolder>",
            host = xml_escape(&folder.host),
            sandbox = xml_escape(&folder.sandbox),
            ro = folder.read_only,
        );
    }

    let wsb_content = format!(
        r#"<Configuration>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{host_guest}</HostFolder>
      <SandboxFolder>{sandbox_guest}</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{host_rendezvous}</HostFolder>
      <SandboxFolder>{sandbox_rendezvous}</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>{mapped_xml}
  </MappedFolders>
  <LogonCommand>
    <Command>{sandbox_guest}\{guest_binary}</Command>
  </LogonCommand>
  <vGPU>Disable</vGPU>
  <Networking>Enable</Networking>
</Configuration>"#,
        host_guest = xml_escape(&guest_dir.display().to_string()),
        host_rendezvous = xml_escape(&rendezvous_dir.display().to_string()),
        sandbox_guest = SANDBOX_GUEST_DIR,
        sandbox_rendezvous = SANDBOX_RENDEZVOUS_DIR,
        guest_binary = GUEST_BINARY,
        mapped_xml = mapped_xml,
    );

    let wsb_path = output_dir.join("wxc-windows-sandbox.wsb");
    write_fresh(&wsb_path, &wsb_content)
        .with_context(|| format!("write .wsb file {:?}", wsb_path))?;

    Ok(wsb_path)
}

/// Minimal XML text escaping for Windows paths.
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Write a generated file as a fresh create so inherited DACLs are reapplied.
fn write_fresh(path: &Path, content: &str) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    std::fs::write(path, content)
}

/// Launch Windows Sandbox with the given .wsb file.
pub(crate) async fn launch(wsb_path: &Path) -> Result<()> {
    // Resolve `WindowsSandbox.exe` under the trusted System directory
    // (`GetSystemDirectoryW`, not `%SystemRoot%` or the executable search order),
    // so a binary planted in the app dir or CWD can't be launched in its place.
    let sandbox_exe = crate::mxc_common::system_dir::system_directory().join("WindowsSandbox.exe");
    eprintln!("[daemon] launching {:?} with {:?}", sandbox_exe, wsb_path);

    let status = Command::new(&sandbox_exe)
        .arg(wsb_path)
        .status()
        .await
        .with_context(|| format!("spawn {}", sandbox_exe.display()))?;

    if !status.success() {
        anyhow::bail!(
            "WindowsSandbox.exe exited with {}",
            status.code().unwrap_or(-1)
        );
    }
    Ok(())
}

/// Capture PID+creation-time proof for host processes this launch owns.
pub(crate) async fn capture_launch_proof(
) -> Vec<crate::windows_sandbox_lifecycle::control_plane::VmProcId> {
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(LAUNCH_PROOF_TIMEOUT_SECS);
    loop {
        if let Ok(procs) = enumerate_sandbox_vm_processes().await {
            if !procs.is_empty() {
                return procs;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Vec::new();
        }
        tokio::time::sleep(std::time::Duration::from_millis(
            LAUNCH_PROOF_POLL_INTERVAL_MS,
        ))
        .await;
    }
}

/// Terminate a precomputed kill set and confirm sandbox host processes exit.
pub async fn teardown_via_plan(
    kill_set: &[crate::windows_sandbox_lifecycle::control_plane::VmProcId],
) -> crate::windows_sandbox_lifecycle::control_plane::TeardownOutcome {
    use crate::windows_sandbox_lifecycle::control_plane::TeardownOutcome;

    eprintln!(
        "[wsb-vm] tearing down sandbox ({} target process(es))",
        kill_set.len()
    );
    let graceful_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while is_sandbox_vm_running().await == Some(true)
        && tokio::time::Instant::now() < graceful_deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    crate::windows_sandbox_lifecycle::control_plane::terminate_processes(kill_set);

    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(TEARDOWN_POLL_TIMEOUT_SECS);
    loop {
        match is_sandbox_vm_running().await {
            Some(false) => {
                eprintln!("[wsb-vm] all sandbox host processes confirmed gone");
                // Cooldown for Hyper-V backend / VHDX release.
                tokio::time::sleep(std::time::Duration::from_secs(TEARDOWN_COOLDOWN_SECS)).await;
                return TeardownOutcome::ConfirmedGone;
            }
            Some(true) => {
                if tokio::time::Instant::now() >= deadline {
                    let remaining = enumerate_sandbox_vm_processes().await.unwrap_or_default();
                    eprintln!(
                        "[wsb-vm] WARNING: {} sandbox host process(es) still running after {}s; \
                         preserving record so the next daemon can reclaim",
                        remaining.len(),
                        TEARDOWN_POLL_TIMEOUT_SECS
                    );
                    return TeardownOutcome::StillRunning(remaining);
                }
            }
            None => {
                if tokio::time::Instant::now() >= deadline {
                    eprintln!(
                        "[wsb-vm] WARNING: liveness probe failed during teardown wait; preserving \
                         record"
                    );
                    return TeardownOutcome::ProbeFailed;
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(TEARDOWN_POLL_INTERVAL_SECS)).await;
    }
}

/// Check whether any `WindowsSandbox*` host process is running.
pub async fn is_sandbox_vm_running() -> Option<bool> {
    crate::windows_sandbox_lifecycle::control_plane::enumerate_pids_with_prefix("WindowsSandbox")
        .map(|pids| !pids.is_empty())
        .ok()
}

/// Enumerate running `WindowsSandbox*` host processes with PID-reuse proof.
pub async fn enumerate_sandbox_vm_processes(
) -> Result<Vec<crate::windows_sandbox_lifecycle::control_plane::VmProcId>> {
    crate::windows_sandbox_lifecycle::control_plane::enumerate_processes_with_prefix(
        "WindowsSandbox",
    )
}

// ---------------------------------------------------------------------------
// Shared "launch a managed VM and connect to its guest" sequence
// ---------------------------------------------------------------------------

/// Caller hooks for the shared managed-VM launch sequence.
pub trait LaunchObserver: Send {
    fn set_ownership(
        &mut self,
        state: crate::windows_sandbox_lifecycle::control_plane::VmOwnership,
    );

    /// Persist non-empty VM process proof durably.
    fn persist_proof(
        &mut self,
        proof: &[crate::windows_sandbox_lifecycle::control_plane::VmProcId],
    ) -> anyhow::Result<()>;

    /// Optional warning hook when no launch proof was captured.
    fn note_empty_proof(&self) {
        eprintln!(
            "[wsb-vm] WARNING: no WindowsSandbox* host processes appeared within \
             capture_launch_proof's budget; staying at LaunchSucceededNoProof. Teardown will \
             enumerate-kill any host processes visible at exit, but teardown-on-exit is NOT \
             guaranteed: a launcher hard-kill in this window (TerminateProcess/OOM/power-loss) can \
             orphan the VM with no proof, wedging the machine-wide-singleton backend. Clear it by \
             closing the sandbox window or re-running with --force-reclaim."
        );
    }
}

/// Launch a managed VM and return a guest connection ready for EXEC dispatch.
pub async fn launch_managed_vm(
    wsb_path: &Path,
    rendezvous_dir: &Path,
    nonce: &crate::windows_sandbox_common::auth::Nonce,
    rendezvous_timeout: std::time::Duration,
    rendezvous_poll_interval: std::time::Duration,
    connect_timeout: std::time::Duration,
    observer: &mut dyn LaunchObserver,
) -> Result<(
    crate::windows_sandbox_lifecycle::bridge::GuestConnection,
    std::net::SocketAddr,
)> {
    let startup_error =
        rendezvous_dir.join(crate::windows_sandbox_common::guest_paths::STARTUP_ERROR);
    match tokio::fs::remove_file(startup_error).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("clear guest startup diagnostics"),
    }
    crate::windows_sandbox_common::auth::write_nonce_file(rendezvous_dir, nonce)
        .context("write guest nonce file")?;

    observer.set_ownership(
        crate::windows_sandbox_lifecycle::control_plane::VmOwnership::LaunchInFlight,
    );

    launch(wsb_path).await.context("launch VM")?;

    observer.set_ownership(
        crate::windows_sandbox_lifecycle::control_plane::VmOwnership::LaunchSucceededNoProof,
    );

    // Non-empty proof is durable reclaim state; empty proof stays as
    // LaunchSucceededNoProof so teardown can still enumerate this live run.
    let proof = capture_launch_proof().await;
    if proof.is_empty() {
        observer.note_empty_proof();
    } else {
        observer.set_ownership(
            crate::windows_sandbox_lifecycle::control_plane::VmOwnership::Owned(proof.clone()),
        );
        observer.persist_proof(&proof)?;
    }

    let addr = crate::windows_sandbox_lifecycle::rendezvous::wait_for_rendezvous(
        rendezvous_dir,
        rendezvous_timeout,
        rendezvous_poll_interval,
    )
    .await
    .context("rendezvous failed")?;

    let conn = match crate::windows_sandbox_lifecycle::bridge::connect_to_guest(
        addr,
        connect_timeout,
        nonce,
    )
    .await
    {
        Ok(connection) => connection,
        Err(error) => {
            if let Some(diagnostic) = super::rendezvous::wait_for_startup_error(
                rendezvous_dir,
                std::time::Duration::from_secs(2),
            )
            .await?
            {
                return Err(error).context(format!("guest initialization failed: {diagnostic}"));
            }
            return Err(error).context("connect to guest agent");
        }
    };

    Ok((conn, addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_wsb_creates_file() {
        let dir = tempfile::tempdir().unwrap();
        let guest_dir = dir.path().join("guest");
        let rendezvous_dir = dir.path().join("rendezvous");
        std::fs::create_dir_all(&guest_dir).unwrap();
        std::fs::create_dir_all(&rendezvous_dir).unwrap();

        let wsb_path = generate_wsb(&guest_dir, &rendezvous_dir, dir.path(), &[]).unwrap();
        assert!(wsb_path.exists());

        let content = std::fs::read_to_string(&wsb_path).unwrap();
        assert!(content.contains("<Configuration>"));
        assert!(content.contains(&format!(
            r"<Command>{SANDBOX_GUEST_DIR}\{GUEST_BINARY}</Command>"
        )));
        assert!(!content.contains("bootstrap.cmd"));
        assert!(content.contains(&guest_dir.display().to_string()));
        assert!(content.contains(&rendezvous_dir.display().to_string()));

        let bootstrap = rendezvous_dir.join("bootstrap.cmd");
        assert!(!bootstrap.exists());
    }

    #[test]
    fn generate_wsb_emits_extra_mapped_folders() {
        let dir = tempfile::tempdir().unwrap();
        let guest_dir = dir.path().join("guest");
        let rendezvous_dir = dir.path().join("rendezvous");
        let writable = dir.path().join("work");
        let readonly = dir.path().join("reference");
        std::fs::create_dir_all(&guest_dir).unwrap();
        std::fs::create_dir_all(&rendezvous_dir).unwrap();
        std::fs::create_dir(&writable).unwrap();
        std::fs::create_dir(&readonly).unwrap();

        let mapped = vec![
            MappedFolder {
                host: writable.to_string_lossy().into_owned(),
                sandbox: r"C:\work\proj".to_string(),
                read_only: false,
            },
            MappedFolder {
                host: readonly.to_string_lossy().into_owned(),
                sandbox: r"C:\data\ref".to_string(),
                read_only: true,
            },
        ];
        let wsb_path = generate_wsb(&guest_dir, &rendezvous_dir, dir.path(), &mapped).unwrap();
        let content = std::fs::read_to_string(&wsb_path).unwrap();
        assert!(content.contains(r"C:\work\proj"));
        assert!(content.contains(r"C:\data\ref"));
        // The read-only flag is rendered per folder.
        assert!(content.contains("<ReadOnly>true</ReadOnly>"));
        assert!(content.contains("<ReadOnly>false</ReadOnly>"));
    }

    #[test]
    fn generate_wsb_rejects_writable_payload_overlap() {
        let dir = tempfile::tempdir().unwrap();
        let guest_dir = dir.path().join("payload");
        let nested = guest_dir.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        for host in [guest_dir.as_path(), dir.path(), nested.as_path()] {
            let mapped = [MappedFolder {
                host: host.to_string_lossy().into_owned(),
                sandbox: r"C:\workspace".to_string(),
                read_only: false,
            }];
            let error = generate_wsb(&guest_dir, dir.path(), dir.path(), &mapped).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("overlaps Windows Sandbox payload directory"),
                "{error:#}"
            );
            assert!(!dir.path().join("wxc-windows-sandbox.wsb").exists());
        }
    }

    #[test]
    fn generate_wsb_rejects_writable_payload_junctions() {
        let dir = tempfile::tempdir().unwrap();
        let trusted = dir.path().join("trusted");
        let guest_dir = trusted.join("bin");
        let nested = guest_dir.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        let alias = dir.path().join("alias");
        let output = std::process::Command::new(
            crate::mxc_common::system_dir::system_directory().join("cmd.exe"),
        )
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&alias)
        .arg(&trusted)
        .output()
        .unwrap();
        assert!(
            output.status.success(),
            "create payload junction: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        for (payload, host) in [
            (guest_dir.clone(), alias.clone()),
            (guest_dir.clone(), alias.join("bin")),
            (guest_dir.clone(), alias.join("bin").join("nested")),
            (alias.join("bin"), trusted),
        ] {
            let mapped = [MappedFolder {
                host: host.to_string_lossy().into_owned(),
                sandbox: r"C:\workspace".to_string(),
                read_only: false,
            }];
            let error = generate_wsb(&payload, dir.path(), dir.path(), &mapped).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("overlaps Windows Sandbox payload directory"),
                "{error:#}"
            );
            assert!(!dir.path().join("wxc-windows-sandbox.wsb").exists());
        }
        std::fs::remove_dir(alias).unwrap();
    }

    #[test]
    fn generate_wsb_allows_readonly_payload_and_unrelated_writes() {
        let dir = tempfile::tempdir().unwrap();
        let guest_dir = dir.path().join("payload");
        let writable = dir.path().join("payload-data");
        std::fs::create_dir(&guest_dir).unwrap();
        std::fs::create_dir(&writable).unwrap();
        let mapped = [
            MappedFolder {
                host: guest_dir.to_string_lossy().into_owned(),
                sandbox: r"C:\payload-copy".to_string(),
                read_only: true,
            },
            MappedFolder {
                host: writable.to_string_lossy().into_owned(),
                sandbox: r"C:\workspace".to_string(),
                read_only: false,
            },
        ];
        let path = generate_wsb(&guest_dir, dir.path(), dir.path(), &mapped).unwrap();
        let content = std::fs::read_to_string(path).unwrap();
        assert!(content.contains(r"<SandboxFolder>C:\payload-copy</SandboxFolder>"));
        assert!(content.contains(r"<SandboxFolder>C:\workspace</SandboxFolder>"));
    }

    #[test]
    fn xml_escape_escapes_metacharacters() {
        assert_eq!(xml_escape(r"C:\a&b"), r"C:\a&amp;b");
        assert_eq!(xml_escape("a<b>c"), "a&lt;b&gt;c");
    }
}
