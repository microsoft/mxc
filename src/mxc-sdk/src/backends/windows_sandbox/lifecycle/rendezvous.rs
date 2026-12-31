//! Rendezvous file polling.
//!
//! The guest agent writes `<ip>:<port>` to a file in a MappedFolder.
//! We poll until the file appears and contains a valid address.

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::AsyncReadExt;

pub(crate) async fn startup_error(directory: &Path) -> Result<Option<String>> {
    let path = directory.join(crate::windows_sandbox_common::guest_paths::STARTUP_ERROR);
    let file = match tokio::fs::File::open(&path).await {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("read guest startup diagnostics"),
    };
    let mut bytes = Vec::new();
    file.take(8193).read_to_end(&mut bytes).await?;
    anyhow::ensure!(
        bytes.len() <= 8192,
        "guest startup diagnostic exceeds 8 KiB"
    );
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

pub(crate) async fn wait_for_startup_error(
    directory: &Path,
    budget: Duration,
) -> Result<Option<String>> {
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        if let Some(diagnostic) = startup_error(directory).await? {
            return Ok(Some(diagnostic));
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(None);
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Maximum time to wait for the guest agent's rendezvous file.
pub const RENDEZVOUS_TIMEOUT: Duration = Duration::from_secs(360);

pub const RENDEZVOUS_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Maximum time to wait for TCP connect after rendezvous.
pub const GUEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Poll `rendezvous_dir/rendezvous.txt` until it contains a valid `ip:port`.
pub async fn wait_for_rendezvous(
    rendezvous_dir: &Path,
    timeout: std::time::Duration,
    poll_interval: std::time::Duration,
) -> Result<SocketAddr> {
    let file_path = rendezvous_dir.join("rendezvous.txt");
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        if let Some(error) = startup_error(rendezvous_dir).await? {
            anyhow::bail!("guest initialization failed: {error}");
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!(
                "timed out waiting for rendezvous file {:?} after {:?}",
                file_path,
                timeout
            );
        }

        if file_path.exists() {
            if let Ok(content) = tokio::fs::read_to_string(&file_path).await {
                let trimmed = content.trim();
                if let Ok(addr) = trimmed.parse::<SocketAddr>() {
                    eprintln!("[daemon] rendezvous: guest at {}", addr);
                    return Ok(addr);
                }
            }
        }

        tokio::time::sleep(poll_interval).await;
    }
}

/// Delete the rendezvous file so a fresh sandbox will write a new one.
pub async fn cleanup(rendezvous_dir: &Path) -> Result<()> {
    let file_path = rendezvous_dir.join("rendezvous.txt");
    if file_path.exists() {
        tokio::fs::remove_file(&file_path)
            .await
            .with_context(|| format!("delete rendezvous file {:?}", file_path))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn initialization_failure_is_reported_without_waiting_for_rendezvous() {
        let directory = tempfile::tempdir().unwrap();
        tokio::fs::write(
            directory
                .path()
                .join(crate::windows_sandbox_common::guest_paths::STARTUP_ERROR),
            "initialize workload identity: account creation denied",
        )
        .await
        .unwrap();
        let error = wait_for_rendezvous(
            directory.path(),
            Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("account creation denied"));
    }

    #[tokio::test]
    async fn diagnostic_publication_after_connection_failure_is_observed() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .join(crate::windows_sandbox_common::guest_paths::STARTUP_ERROR);
        let publisher = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            tokio::fs::write(&path, "firewall verification failed")
                .await
                .unwrap();
        });
        assert_eq!(
            wait_for_startup_error(directory.path(), Duration::from_secs(2))
                .await
                .unwrap()
                .as_deref(),
            Some("firewall verification failed")
        );
        publisher.await.unwrap();
    }

    #[tokio::test]
    async fn oversized_startup_diagnostics_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        tokio::fs::write(
            directory
                .path()
                .join(crate::windows_sandbox_common::guest_paths::STARTUP_ERROR),
            vec![b'x'; 8193],
        )
        .await
        .unwrap();
        assert!(startup_error(directory.path())
            .await
            .unwrap_err()
            .to_string()
            .contains("8 KiB"));
    }

    #[tokio::test]
    async fn wait_for_rendezvous_success() {
        let dir = tempfile::tempdir().unwrap();

        // Write a valid address after a short delay.
        let dir_path = dir.path().to_path_buf();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            tokio::fs::write(dir_path.join("rendezvous.txt"), "192.168.1.100:12345")
                .await
                .unwrap();
        });

        let addr = wait_for_rendezvous(
            dir.path(),
            Duration::from_secs(5),
            Duration::from_millis(20),
        )
        .await
        .unwrap();

        assert_eq!(addr, "192.168.1.100:12345".parse().unwrap());
    }

    #[tokio::test]
    async fn wait_for_rendezvous_timeout() {
        let dir = tempfile::tempdir().unwrap();

        let result = wait_for_rendezvous(
            dir.path(),
            Duration::from_millis(100),
            Duration::from_millis(20),
        )
        .await;

        assert!(result.is_err());
    }
}
