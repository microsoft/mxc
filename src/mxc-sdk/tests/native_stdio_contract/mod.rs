// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::v1::{MxcProcess, NativeStdio, OwnedPipe, WaitResult};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

#[cfg(unix)]
pub const COMMAND: &str =
    r#"IFS= read -r line; printf '%s\n' "$line"; printf 'native-error\n' >&2; cat; exit 7"#;
#[cfg(windows)]
pub const COMMAND: &str =
    r#"cmd.exe /d /v:on /c "set /p L=&echo !L!&echo native-error 1>&2&set /p L=&exit /b 7""#;

#[cfg(unix)]
pub fn assert_unix_pipes(request: crate::v1::ContainerRequest) {
    for cancel in [false, true] {
        let process = crate::v1::spawn(request.clone(), Default::default()).expect("spawn");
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
    use std::os::windows::io::{AsRawHandle, IntoRawHandle};
    use tokio::net::windows::named_pipe::NamedPipeServer;
    use windows::Win32::Foundation::{GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT};

    let mut flags = 0;
    // SAFETY: The owned endpoint stays live until registration below.
    unsafe { GetHandleInformation(HANDLE(pipe.as_raw_handle()), &mut flags) }.unwrap();
    assert_eq!(flags & HANDLE_FLAG_INHERIT.0, 0, "host pipe is inheritable");
    // SAFETY: OverlappedPipes transfers a connected server to Tokio exactly once.
    unsafe { NamedPipeServer::from_raw_handle(pipe.into_raw_handle()) }.expect("register pipe")
}

pub fn assert_async_pipes(mut process: MxcProcess, cancel: bool) {
    #[cfg(unix)]
    let saved_closers = [process.stdout_closer(), process.stderr_closer()];
    let pipes: NativeStdio = process.take_native_stdio().unwrap().expect("native pipes");
    #[cfg(unix)]
    for closer in saved_closers {
        closer.expect("output closer before transfer").close();
    }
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

            let mut stdout = BufReader::new(stdout);
            let mut stderr = BufReader::new(stderr);
            let mut out = String::new();
            let mut err = String::new();
            // Poll both response reads before sending the request.
            let (output, error, ()) = tokio::join!(
                biased;
                stdout.read_line(&mut out),
                stderr.read_line(&mut err),
                async {
                    stdin.write_all(b"native-input\r\n").await.unwrap();
                    stdin.flush().await.unwrap();
                },
            );
            output.unwrap();
            error.unwrap();
            assert_eq!(out.trim(), "native-input");
            assert_eq!(err.trim(), "native-error");
            assert_eq!(process.try_wait().unwrap(), None);

            drop(stdin);
            let (output, error, exit) = tokio::join!(
                stdout.read_to_string(&mut out),
                stderr.read_to_string(&mut err),
                tokio::task::spawn_blocking(move || process.wait()),
            );
            assert_eq!(output.unwrap(), 0, "unexpected stdout: {out:?}");
            assert_eq!(error.unwrap(), 0, "unexpected stderr: {err:?}");
            assert_eq!(exit.unwrap().unwrap(), WaitResult::Exited(7));
        })
        .await
        .expect("native pipe I/O or unrelated blocking work stalled");
    });
}
