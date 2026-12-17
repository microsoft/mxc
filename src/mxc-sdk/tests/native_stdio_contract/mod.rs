// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use mxc_sdk::v1::{MxcProcess, NativeStdio, OwnedPipe, WaitResult};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(unix)]
pub fn assert_unix_pipes(request: mxc_sdk::v1::ContainerRequest) {
    for cancel in [false, true] {
        let process = mxc_sdk::v1::spawn(request.clone(), Default::default()).expect("spawn");
        assert_async_pipes(process, cancel);
    }
}

#[cfg(unix)]
fn reader(pipe: OwnedPipe) -> tokio::net::unix::pipe::Receiver {
    use nix::fcntl::{fcntl, FcntlArg, OFlag};
    use std::os::fd::AsRawFd;

    let flags = fcntl(pipe.as_raw_fd(), FcntlArg::F_GETFL).expect("read pipe flags");
    assert!(OFlag::from_bits_truncate(flags).contains(OFlag::O_NONBLOCK));
    tokio::net::unix::pipe::Receiver::from_owned_fd(pipe).expect("register output")
}

#[cfg(windows)]
fn server(pipe: OwnedPipe) -> tokio::net::windows::named_pipe::NamedPipeServer {
    use std::os::windows::io::IntoRawHandle;
    use tokio::net::windows::named_pipe::NamedPipeServer;

    // SAFETY: OverlappedPipes transfers a connected server to Tokio exactly once.
    unsafe { NamedPipeServer::from_raw_handle(pipe.into_raw_handle()) }.expect("register pipe")
}

pub fn assert_async_pipes(mut process: MxcProcess, cancel: bool) {
    let pipes: NativeStdio = process.take_native_stdio().unwrap().expect("native pipes");
    assert!(process.take_native_stdio().unwrap().is_none());
    assert!(process.take_stdout().is_none() && process.take_stderr().is_none());
    assert!(process.take_stdin().is_none());
    assert!(process.stdout_closer().is_none() && process.stderr_closer().is_none());

    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), async move {
            #[cfg(unix)]
            let (mut stdin, mut stdout, mut stderr) = (
                tokio::net::unix::pipe::Sender::from_owned_fd(pipes.stdin.unwrap()).unwrap(),
                reader(pipes.stdout.unwrap()),
                reader(pipes.stderr.unwrap()),
            );
            #[cfg(windows)]
            let (mut stdin, mut stdout, mut stderr) = (
                server(pipes.stdin.unwrap()),
                server(pipes.stdout.unwrap()),
                server(pipes.stderr.unwrap()),
            );

            // Poll both idle reads before submitting unrelated work to the two-worker pool.
            tokio::select! {
                biased;
                result = stdout.read_u8() => panic!("stdout before input: {result:?}"),
                result = stderr.read_u8() => panic!("stderr before input: {result:?}"),
                result = async { tokio::task::spawn_blocking(|| ()).await } => result.unwrap(),
            }
            assert_eq!(process.try_wait().unwrap(), None);
            if cancel {
                drop((stdout, stderr));
                assert_eq!(process.try_wait().unwrap(), None);
                let exit = tokio::task::spawn_blocking(move || {
                    process.kill().expect("kill with native pipes");
                    process.wait().expect("wait after kill")
                })
                .await
                .unwrap();
                assert_eq!(exit, WaitResult::Exited(-1));
                drop(stdin);
                return;
            }

            stdin.write_all(b"native-input\r\n").await.unwrap();
            stdin.flush().await.unwrap();
            drop(stdin);
            let mut out = String::new();
            let mut err = String::new();
            let (output, error, exit) = tokio::join!(
                stdout.read_to_string(&mut out),
                stderr.read_to_string(&mut err),
                tokio::task::spawn_blocking(move || process.wait()),
            );
            output.unwrap();
            error.unwrap();
            assert_eq!(exit.unwrap().unwrap(), WaitResult::Exited(7));
            assert_eq!(out.trim(), "native-input");
            assert_eq!(err.trim(), "native-error");
        })
        .await
        .expect("native pipe I/O or unrelated blocking work stalled");
    });
}
