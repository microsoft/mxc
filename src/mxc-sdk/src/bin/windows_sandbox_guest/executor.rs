// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Script execution and stdio bridging.
//!
//! Receives EXEC commands on the control channel, spawns child processes,
//! and bridges their stdin/stdout/stderr over TCP to the host daemon.

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use mxc_sdk::windows_sandbox_common::sandbox_protocol::{
    decode_message, encode_message, encode_preamble, ControlMessage, DecodeResult, ExecRequest,
    ExitNotification,
};

use crate::identity::WorkloadIdentity;

/// Backstop budget for stdio bridge drain after child exit.
const BRIDGE_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

struct Bridges([tokio::task::JoinHandle<()>; 3]);

impl Drop for Bridges {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// Main command loop.
pub async fn run_command_loop(
    mut control: TcpStream,
    stdin_stream: TcpStream,
    stdout_stream: TcpStream,
    stderr_stream: TcpStream,
    listener: &TcpListener,
    expected_nonce: &mxc_sdk::windows_sandbox_common::auth::Nonce,
    identity: &WorkloadIdentity,
) -> Result<()> {
    // Announce the protocol magic + version so the host can fail fast on a
    // version/identity mismatch before any framed messages are exchanged.
    control
        .write_all(&encode_preamble())
        .await
        .context("send preamble")?;

    let ready_frame = encode_message(&ControlMessage::Ready).context("encode Ready")?;
    control
        .write_all(&ready_frame)
        .await
        .context("send Ready")?;

    let mut current_stdin = stdin_stream;
    let mut current_stdout = stdout_stream;
    let mut current_stderr = stderr_stream;

    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    loop {
        let bytes_read = control.read(&mut tmp).await.context("read control")?;
        if bytes_read == 0 {
            eprintln!("[guest] control connection closed");
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..bytes_read]);

        loop {
            match decode_message(&buf).context("decode control message")? {
                DecodeResult::Incomplete => break,
                DecodeResult::Message { message, consumed } => {
                    buf.drain(..consumed);
                    match message {
                        ControlMessage::Exec(req) => {
                            // Do not log raw script_code; it may contain secrets.
                            eprintln!(
                                "[guest] exec {} ({} bytes)",
                                req.exec_id,
                                req.script_code.len()
                            );

                            handle_exec(
                                &req,
                                &mut control,
                                current_stdin,
                                current_stdout,
                                current_stderr,
                                identity,
                            )
                            .await?;

                            let (new_stdin, new_stdout, new_stderr) =
                                reconnect_streams(&mut control, listener, expected_nonce, &mut buf)
                                    .await?;
                            current_stdin = new_stdin;
                            current_stdout = new_stdout;
                            current_stderr = new_stderr;
                        }
                        ControlMessage::Ping => {
                            let frame =
                                encode_message(&ControlMessage::Pong).context("encode Pong")?;
                            control.write_all(&frame).await.context("send Pong")?;
                        }
                        other => {
                            eprintln!("[guest] unexpected message: {:?}", other);
                        }
                    }
                }
            }
        }
    }
}

/// Execute a single EXEC request: run the script, send Exit on control.
async fn handle_exec(
    req: &ExecRequest,
    control: &mut TcpStream,
    stdin_stream: TcpStream,
    stdout_stream: TcpStream,
    stderr_stream: TcpStream,
    identity: &WorkloadIdentity,
) -> Result<()> {
    let execution = execute_script(
        &req.script_code,
        &req.working_directory,
        req.timeout_ms,
        stdin_stream,
        stdout_stream,
        stderr_stream,
        identity,
    );
    tokio::pin!(execution);
    let mut byte = [0u8; 1];
    let result = tokio::select! {
        result = &mut execution => result,
        received = control.peek(&mut byte) => {
            match received {
                Ok(0) => anyhow::bail!("controller disconnected during execution"),
                Ok(_) => anyhow::bail!("unexpected control input during execution"),
                Err(error) => return Err(error).context("execution control connection"),
            }
        }
    };

    let (exit_code, error_message) = match result {
        Ok(code) => (code, String::new()),
        Err(err) => (-1, format!("{:#}", err)),
    };

    let exit_msg = ControlMessage::Exit(ExitNotification {
        exec_id: req.exec_id.clone(),
        exit_code,
        error_message,
    });
    let frame = encode_message(&exit_msg).context("encode Exit")?;
    control.write_all(&frame).await.context("send Exit")?;

    eprintln!(
        "[guest] exec {} finished with code {}",
        req.exec_id, exit_code
    );
    Ok(())
}

/// Signal StreamsReady and accept fresh data connections for the next EXEC.
async fn reconnect_streams(
    control: &mut TcpStream,
    listener: &TcpListener,
    expected_nonce: &mxc_sdk::windows_sandbox_common::auth::Nonce,
    pending_control: &mut Vec<u8>,
) -> Result<(TcpStream, TcpStream, TcpStream)> {
    let ready_frame =
        encode_message(&ControlMessage::StreamsReady).context("encode StreamsReady")?;
    control
        .write_all(&ready_frame)
        .await
        .context("send StreamsReady")?;
    eprintln!("[guest] StreamsReady sent, accepting new data connections");

    let accept = crate::listener::accept_data_connections(listener, expected_nonce);
    tokio::pin!(accept);
    let mut bytes = [0u8; 4096];
    let streams = loop {
        tokio::select! {
            streams = &mut accept => {
                break streams.context("re-accept data connections")?;
            }
            received = control.read(&mut bytes) => {
                let count = received.context("data reconnect control connection")?;
                anyhow::ensure!(count != 0, "controller disconnected during data reconnect");
                pending_control.extend_from_slice(&bytes[..count]);
                anyhow::ensure!(pending_control.len() <= 16 * 1024 * 1024 + 4,
                    "pending control data exceeds protocol frame limit");
            }
        }
    };
    eprintln!("[guest] new data connections accepted, ready for next exec");
    Ok(streams)
}

/// Spawn a child process and bridge its stdio over the TCP streams.
async fn execute_script(
    script_code: &str,
    working_directory: &str,
    timeout_ms: u32,
    stdin_stream: TcpStream,
    stdout_stream: TcpStream,
    stderr_stream: TcpStream,
    identity: &WorkloadIdentity,
) -> Result<i32> {
    let mut child = crate::process::Child::spawn(identity, script_code, working_directory)?;

    // Take child stdio handles.
    let child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    // Bridge stdin: TCP → child
    let stdin_task = tokio::spawn(async move {
        if let (mut tcp, Some(mut child_in)) = (stdin_stream, child_stdin) {
            let _ = tcp.set_nodelay(true);
            if let Err(err) = tokio::io::copy(&mut tcp, &mut child_in).await {
                eprintln!("[guest] stdin bridge error: {}", err);
            }
        }
    });

    // Bridge stdout: child → TCP
    let stdout_task = tokio::spawn(async move {
        if let (mut tcp, Some(mut child_out)) = (stdout_stream, child_stdout) {
            let _ = tcp.set_nodelay(true);
            if let Err(err) = tokio::io::copy(&mut child_out, &mut tcp).await {
                eprintln!("[guest] stdout bridge error: {}", err);
            }
            if let Err(err) = tcp.shutdown().await {
                eprintln!("[guest] stdout shutdown error: {}", err);
            }
        }
    });

    // Bridge stderr: child → TCP
    let stderr_task = tokio::spawn(async move {
        if let (mut tcp, Some(mut child_err)) = (stderr_stream, child_stderr) {
            let _ = tcp.set_nodelay(true);
            if let Err(err) = tokio::io::copy(&mut child_err, &mut tcp).await {
                eprintln!("[guest] stderr bridge error: {}", err);
            }
            if let Err(err) = tcp.shutdown().await {
                eprintln!("[guest] stderr shutdown error: {}", err);
            }
        }
    });

    let mut bridges = Bridges([stdin_task, stdout_task, stderr_task]);

    // Wait for the child with an optional timeout.
    let exit_status = if timeout_ms == 0 || timeout_ms == u32::MAX {
        child.wait().await
    } else {
        let duration = std::time::Duration::from_millis(timeout_ms as u64);
        match tokio::time::timeout(duration, child.wait()).await {
            Ok(status) => status,
            Err(_) => Err(anyhow::anyhow!("process timed out after {}ms", timeout_ms)),
        }
    };

    child.terminate()?;
    tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
        .await
        .context("timed out waiting for workload termination")??;
    // stdin may remain open on the host after an early workload exit.
    bridges.0[0].abort();

    // Bound the drain so a pipe-holding descendant cannot wedge the guest.
    let drain = tokio::time::timeout(BRIDGE_DRAIN_GRACE, async {
        let [stdin_task, stdout_task, stderr_task] = &mut bridges.0;
        tokio::join!(stdin_task, stdout_task, stderr_task)
    })
    .await;
    match drain {
        Ok((stdin_result, stdout_result, stderr_result)) => {
            if let Err(err) = stdin_result {
                if !err.is_cancelled() {
                    eprintln!("[guest] stdin bridge task failed: {}", err);
                }
            }
            if let Err(err) = stdout_result {
                eprintln!("[guest] stdout bridge task failed: {}", err);
            }
            if let Err(err) = stderr_result {
                eprintln!("[guest] stderr bridge task failed: {}", err);
            }
        }
        Err(_) => {
            eprintln!(
                "[guest] bridge drain timed out after {:?}; aborting stdio relay (possible leaked descendant holding the pipes)",
                BRIDGE_DRAIN_GRACE
            );
            anyhow::bail!(
                "workload stdio did not close within {:?}",
                BRIDGE_DRAIN_GRACE
            );
        }
    }

    exit_status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn data_reconnect_stops_when_controller_disconnects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut host = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut control, _) = listener.accept().await.unwrap();
        let nonce = mxc_sdk::windows_sandbox_common::auth::generate_nonce().unwrap();
        let reconnect = tokio::spawn(async move {
            reconnect_streams(&mut control, &listener, &nonce, &mut Vec::new()).await
        });
        let mut ready = vec![0; encode_message(&ControlMessage::StreamsReady).unwrap().len()];
        host.read_exact(&mut ready).await.unwrap();
        drop(host);
        let error = tokio::time::timeout(std::time::Duration::from_secs(2), reconnect)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(format!("{error:#}").contains("disconnect"));
    }
}
