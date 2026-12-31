// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::{close_nonstandard_fds_on_exec, lxc_tool};
use crate::lxc_common::lxc_bindings::LxcContainer;
use crate::lxc_common::lxc_spawn::{spawn_lxc_tool, LxcSpawnError};
use crate::lxc_common::signal_cleanup::{install, run_startup_tool, with_container_startup};
use crate::mxc_common::test_seccomp::deny_syscall;
use nix::errno::Errno;
use nix::sys::signal::{
    kill, killpg, pthread_sigmask, raise, sigaction, SaFlags, SigAction, SigHandler, SigSet,
    SigmaskHow, Signal,
};
use nix::sys::wait::{waitid, Id, WaitPidFlag, WaitStatus};
use nix::unistd::Pid;
use std::fs;
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const SECCOMP_IOCTL_NOTIF_ID_VALID: libc::c_ulong = libc::_IOW::<u64>(b'!' as u32, 2);
const SECCOMP_IOCTL_NOTIF_RECV: libc::c_ulong = libc::_IOWR::<libc::seccomp_notif>(b'!' as u32, 0);

#[test]
fn lxc_tools_inherit_only_standard_streams_on_older_kernels() -> io::Result<()> {
    const INPUT: &[u8] = b"from stdin\n";

    for error in [Errno::ENOSYS, Errno::EINVAL] {
        let (stdin, mut writer) = io::pipe()?;
        writer.write_all(INPUT)?;
        drop(writer);

        let mut command = Command::new("/bin/sh");

        // List the shell's descriptors to exclude the directory opened by ls.
        command.env_clear().stdin(stdin).args([
            "-ec",
            r#"read -r line; /bin/ls -1 /proc/$$/fd; printf '%s\n' "$line" >&2"#,
        ]);

        // SAFETY: The child uses only stack storage and system calls before exec.
        unsafe {
            command.pre_exec(move || {
                for _ in 0..128 {
                    nix::unistd::dup(libc::STDIN_FILENO)?;
                }
                nix::sys::prctl::set_no_new_privs()?;
                deny_syscall(libc::SYS_close_range, error)?;
                close_nonstandard_fds_on_exec()
            });
        }

        let output = command
            .output()
            .unwrap_or_else(|err| panic!("could not launch with close_range={error:?}: {err}"));
        assert!(
            output.status.success() && output.stdout == b"0\n1\n2\n" && output.stderr == INPUT,
            "close_range={error:?}: expected only descriptors 0, 1, and 2 on stdout \
             and the input line on stderr, got {output:?}"
        );
    }
    Ok(())
}

#[test]
fn lxc_tools_do_not_start_when_descriptor_isolation_fails() -> io::Result<()> {
    for (case, syscall, error) in [
        ("close_range=EIO", libc::SYS_close_range, Errno::EIO),
        (
            "close_range=ENOSYS, getdents64=EIO",
            libc::SYS_getdents64,
            Errno::EIO,
        ),
        ("close_range=ENOSYS, fcntl=EIO", libc::SYS_fcntl, Errno::EIO),
        (
            "close_range=ENOSYS, fcntl=EBADF with an open descriptor",
            libc::SYS_fcntl,
            Errno::EBADF,
        ),
    ] {
        let root = tempfile::tempdir_in(".")?;
        let marker = root.path().join("executed");
        let mut command = Command::new("/bin/sh");

        command
            .env_clear()
            .stdin(Stdio::null())
            .args(["-ec", r#": > "$1""#, "mxc-fd-marker"])
            .arg(&marker);

        // SAFETY: The child uses only stack storage and system calls before exec.
        unsafe {
            command.pre_exec(move || {
                let fd = nix::fcntl::fcntl(libc::STDIN_FILENO, nix::fcntl::FcntlArg::F_DUPFD(3))?;
                nix::sys::prctl::set_no_new_privs()?;
                if syscall != libc::SYS_close_range {
                    deny_syscall(libc::SYS_close_range, Errno::ENOSYS)?;
                }
                deny_syscall(syscall, error)?;
                nix::sys::stat::fstat(fd)?;
                close_nonstandard_fds_on_exec()
            });
        }

        let spawn_error = match command.spawn() {
            Err(spawn_error) => spawn_error,
            Ok(mut child) => {
                let status = child.wait()?;
                panic!(
                    "{case}: command creation succeeded; exit={status}, marker={}",
                    marker.try_exists()?
                );
            }
        };
        assert_eq!(
            spawn_error.raw_os_error(),
            Some(error as i32),
            "{case}: expected command creation to return {error:?}, got {spawn_error:?}"
        );
        assert!(
            !marker.try_exists()?,
            "{case}: the marker executable ran despite descriptor isolation failing"
        );
    }
    Ok(())
}

#[test]
fn caught_application_handlers_cannot_run_after_descriptor_protection() -> io::Result<()> {
    run_isolated_test(|directory| {
        let caught = SigAction::new(
            SigHandler::Handler(write_caught_signal_marker),
            SaFlags::empty(),
            SigSet::empty(),
        );

        // SAFETY: Signal dispositions change only in this isolated test subprocess.
        unsafe {
            sigaction(Signal::SIGUSR1, &caught)?;
        }
        SigSet::empty().thread_set_mask()?;

        let signal_log = directory.join("signal.log");
        let marker = directory.join("executed");
        let mut command = lxc_tool("/bin/sh");
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(&signal_log)?)
            .args(["-ec", r#": > "$1""#, "mxc-signal-marker"])
            .arg(&marker);

        // SAFETY: The child writes a static buffer and raises a thread-directed signal before exec.
        unsafe {
            command.pre_exec(|| {
                let marker = b"signal\n";
                libc::write(libc::STDERR_FILENO, marker.as_ptr().cast(), marker.len());
                raise(Signal::SIGUSR1)?;
                Ok(())
            });
        }

        let refused = match spawn_lxc_tool(
            &mut command,
            Instant::now() + Duration::from_secs(5),
            None,
        ) {
            Ok(mut child) => {
                let status = child.wait()?;
                assert!(
                    status.success() || status.signal() == Some(libc::SIGUSR1),
                    "SIGUSR1 after protection must execute the tool or terminate with its default disposition; got {status}"
                );
                if status.success() {
                    assert!(
                        marker.try_exists()?,
                        "the successful SIGUSR1 launch did not execute its marker"
                    );
                }
                false
            }
            Err(LxcSpawnError::Protection(error) | LxcSpawnError::Spawn(error)) => {
                assert!(
                    !marker.try_exists()?,
                    "SIGUSR1 launch reported refusal {error} after its executable ran"
                );
                true
            }
            Err(LxcSpawnError::TimedOut) => panic!("the SIGUSR1 launch unexpectedly timed out"),
            Err(LxcSpawnError::Cancelled) => {
                panic!("the SIGUSR1 launch was unexpectedly canceled")
            }
        };
        let signal_output = fs::read(&signal_log)?;
        assert!(
            signal_output == b"signal\n" || refused && signal_output.is_empty(),
            "SIGUSR1 must not run the inherited handler; refused={refused}, signal log={signal_output:?}"
        );
        Ok(())
    })
}

#[test]
fn lxc_launch_preserves_ignored_signals_masks_and_parent_handlers() -> io::Result<()> {
    const SIGNAL_PROBE: &str = "MXC_LXC_FD_SIGNAL_PROBE";
    let intended_mask: SigSet = [Signal::SIGUSR1, Signal::SIGTERM].into_iter().collect();
    let ignored = SigAction::new(SigHandler::SigIgn, SaFlags::empty(), SigSet::empty());

    if std::env::var_os(SIGNAL_PROBE).is_some() {
        assert_eq!(
            SigSet::thread_get_mask()?,
            intended_mask,
            "the executed tool must inherit precisely the caller's SIGUSR1/SIGTERM mask"
        );

        // SAFETY: The probe changes only its own disposition and inspects the previous value.
        let inherited = unsafe { sigaction(Signal::SIGUSR2, &ignored)? };
        assert!(
            matches!(inherited.handler(), SigHandler::SigIgn),
            "the executed tool lost the caller's ignored SIGUSR2 disposition"
        );
        return Ok(());
    }

    run_isolated_test(|_| {
        let application_handler: extern "C" fn(libc::c_int) = write_caught_signal_marker;
        let caught = SigAction::new(
            SigHandler::Handler(application_handler),
            SaFlags::SA_RESTART,
            SigSet::empty(),
        );

        // SAFETY: Signal dispositions change only in this isolated test subprocess.
        unsafe {
            sigaction(Signal::SIGUSR1, &caught)?;
            sigaction(Signal::SIGUSR2, &ignored)?;
        }
        intended_mask.thread_set_mask()?;

        let executable = std::env::current_exe()?;
        let thread = std::thread::current();
        let test_name = thread.name().expect("fully qualified libtest name");
        let mut command = lxc_tool(executable.to_str().expect("UTF-8 test executable"));
        command
            .args(["--exact", test_name, "--nocapture", "--test-threads=1"])
            .env(SIGNAL_PROBE, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = spawn_lxc_tool(&mut command, Instant::now() + Duration::from_secs(5), None)
            .map_err(|error| match error {
                LxcSpawnError::Protection(error) | LxcSpawnError::Spawn(error) => error,
                LxcSpawnError::TimedOut => io::ErrorKind::TimedOut.into(),
                LxcSpawnError::Cancelled => io::ErrorKind::Interrupted.into(),
            })?;
        let output = child.wait_with_output()?;

        // SAFETY: Reinstalling the same isolated dispositions returns their post-launch values.
        let (parent_caught, parent_ignored) = unsafe {
            (
                sigaction(Signal::SIGUSR1, &caught)?,
                sigaction(Signal::SIGUSR2, &ignored)?,
            )
        };
        assert_eq!(
            SigSet::thread_get_mask()?,
            intended_mask,
            "launching a tool changed the parent's SIGUSR1/SIGTERM mask"
        );
        assert!(
            matches!(
                parent_caught.handler(),
                SigHandler::Handler(handler)
                    if std::ptr::fn_addr_eq(handler, application_handler)
            ) && parent_caught.flags().contains(SaFlags::SA_RESTART),
            "launching a tool changed the parent's caught SIGUSR1 handler: {parent_caught:?}"
        );
        assert!(
            matches!(parent_ignored.handler(), SigHandler::SigIgn),
            "launching a tool changed the parent's ignored SIGUSR2 disposition"
        );
        assert!(
            output.status.success(),
            "the executed signal-state probe rejected the inherited state: {output:?}"
        );
        Ok(())
    })
}

#[test]
fn deadlines_terminate_and_reap_stalled_descriptor_protection() -> io::Result<()> {
    assert_stalled_launch_honors_limit(None)
}

#[test]
fn cancellation_terminates_and_reaps_stalled_descriptor_protection() -> io::Result<()> {
    assert_stalled_launch_honors_limit(Some(startup_is_canceled))
}

#[test]
fn startup_cancellation_finishes_cleanup_before_exit_when_protection_stalls() -> io::Result<()> {
    run_isolated_test_with_exit_check(
        |directory| {
            let tools = directory.join("bin");
            fs::create_dir(&tools)?;
            fs::create_dir(directory.join("startup-protection"))?;
            fs::write(directory.join("startup-protection").join("config"), "")?;
            fs::write(
                directory.join("executor.pid"),
                format!("{}\n", std::process::id()),
            )?;

            // Record completed cleanup only while the executor is still alive.
            let cleanup_script = r#"#!/bin/sh
/bin/sleep 1 || exit 1
remaining=60
while [ ! -f "$MXC_LXC_FD_TEST_DIRECTORY/protection-reaped" ]; do
    [ "$remaining" -gt 0 ] || exit 1
    /bin/sleep 0.1 || exit 1
    remaining=$((remaining - 1))
done
read -r executor_pid < "$MXC_LXC_FD_TEST_DIRECTORY/executor.pid" || exit 1
read -r _ _ state _ < "/proc/$executor_pid/stat" || exit 1
case "$state" in Z|X|x) exit 1 ;; esac
: > "$MXC_LXC_FD_TEST_DIRECTORY/cleanup-complete"
"#;
            for name in ["lxc-stop", "lxc-destroy"] {
                let path = tools.join(name);
                fs::write(&path, cleanup_script)?;
                fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
            }
            std::env::set_var("PATH", &tools);
            install().map_err(io::Error::other)?;

            let listener = install_close_range_listener()?;
            let supervisor = supervise_stalled_protection(listener, || {
                kill(Pid::from_raw(std::process::id() as i32), Signal::SIGINT)
                    .map_err(io::Error::from)
            });
            let observation = directory.join("protection-reaped");
            let _observer = std::thread::spawn(move || {
                let (child, fallback_used) = supervisor
                    .join()
                    .expect("notification supervisor panicked")
                    .expect("observe the stalled startup child");
                assert!(
                    !fallback_used,
                    "SIGINT during stalled startup protection required test-only termination"
                );
                let deadline = Instant::now() + Duration::from_secs(2);
                let flags = WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT;
                let cleanup = loop {
                    let result = waitid(Id::PIDFd(child.as_fd()), flags);
                    if matches!(&result, Err(Errno::ECHILD)) || Instant::now() >= deadline {
                        break result;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                };
                assert!(
                    matches!(&cleanup, Err(Errno::ECHILD))
                        && wait_for_child_exit(&child, Duration::ZERO)
                            .expect("observe stalled startup child exit"),
                    "SIGINT must terminate and reap the stalled startup child before executor exit; \
                     wait={cleanup:?}"
                );
                fs::write(observation, "").expect("record startup child reaping without fallback");
            });
            let marker = directory.join("executed");
            let mut command = lxc_tool("/bin/sh");
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .args(["-ec", r#": > "$1""#, "mxc-startup-stalled-marker"])
                .arg(&marker)
                .process_group(0);
            let container = LxcContainer::new(
                "startup-protection",
                Some(directory.to_str().expect("UTF-8 fixture directory")),
            );
            with_container_startup(&container, || {
                run_startup_tool(command, Duration::from_secs(30)).map(|_| ())
            })
            .map_err(io::Error::other)
        },
        |directory, status| {
            let log = fs::read_to_string(directory.join("test.log"))?;
            assert_eq!(
                status.code(),
                Some(130),
                "SIGINT during canceled startup must finish cleanup and exit 130:\n{log}"
            );
            assert!(
                directory.join("protection-reaped").try_exists()?,
                "the executor exited before confirming stalled-child reaping without fallback:\n{log}"
            );
            assert!(
                directory.join("cleanup-complete").try_exists()?,
                "startup cancellation exited before stop or destroy completed:\n{log}"
            );
            assert!(
                !directory.join("executed").try_exists()?,
                "the startup tool ran despite unanswered descriptor protection"
            );
            Ok(())
        },
    )
}

#[test]
fn pty_timeout_terminates_and_reaps_stalled_descriptor_protection() -> io::Result<()> {
    run_isolated_test(|directory| {
        let tools = directory.join("bin");
        fs::create_dir(&tools)?;
        let tool = tools.join("lxc-attach");
        fs::write(&tool, "#!/bin/sh\n: > \"$0.executed\"\n")?;
        fs::set_permissions(tool, fs::Permissions::from_mode(0o755))?;
        std::env::set_var("PATH", &tools);

        let listener = install_close_range_listener()?;
        let supervisor = supervise_stalled_protection(listener, || Ok(()));
        let container = LxcContainer::new(
            "pty-protection",
            Some(directory.to_str().expect("UTF-8 fixture directory")),
        );
        let timeout = Duration::from_secs(2);
        let started = Instant::now();
        let result = container.attach_run("true", "/", &[], false, Some(timeout));
        let elapsed = started.elapsed();
        let (child, fallback_used) = supervisor
            .join()
            .expect("notification supervisor panicked")?;
        assert_stalled_child_reaped(&child)?;
        assert!(
            result.is_err()
                && !fallback_used
                && elapsed >= timeout
                && elapsed < timeout + Duration::from_secs(1),
            "PTY launch timeout must cover unanswered descriptor protection; \
             result={result:?}, elapsed={elapsed:?}, test_fallback={fallback_used}"
        );
        assert!(
            !tools.join("lxc-attach.executed").try_exists()?,
            "lxc-attach ran despite unanswered descriptor protection"
        );
        Ok(())
    })
}

static STARTUP_CANCELED: AtomicBool = AtomicBool::new(false);

fn startup_is_canceled() -> bool {
    STARTUP_CANCELED.load(Ordering::Acquire)
}

fn assert_stalled_launch_honors_limit(cancellation: Option<fn() -> bool>) -> io::Result<()> {
    run_isolated_test(|directory| {
        STARTUP_CANCELED.store(false, Ordering::Release);
        let listener = install_close_range_listener()?;
        let canceling = cancellation.is_some();
        let supervisor = supervise_stalled_protection(listener, move || {
            if canceling {
                STARTUP_CANCELED.store(true, Ordering::Release);
            }
            Ok(())
        });

        let marker = directory.join("executed");
        let mut command = lxc_tool("/bin/sh");
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .args(["-ec", r#": > "$1""#, "mxc-stalled-marker"])
            .arg(&marker);
        let deadline = Instant::now()
            + if canceling {
                Duration::from_secs(30)
            } else {
                Duration::from_secs(2)
            };
        let result = spawn_lxc_tool(&mut command, deadline, cancellation);
        let returned = Instant::now();
        let (child, fallback_used) = supervisor
            .join()
            .expect("notification supervisor panicked")?;
        assert_stalled_child_reaped(&child)?;
        let expected = matches!(
            (&result, canceling),
            (Err(LxcSpawnError::Cancelled), true) | (Err(LxcSpawnError::TimedOut), false)
        );
        let observed = match result {
            Ok(mut child) => {
                let _ = child.kill();
                format!("spawned a tool with status {}", child.wait()?)
            }
            Err(LxcSpawnError::Protection(error)) => format!("Protection({error})"),
            Err(LxcSpawnError::Spawn(error)) => format!("Spawn({error})"),
            Err(LxcSpawnError::TimedOut) => "TimedOut".to_owned(),
            Err(LxcSpawnError::Cancelled) => "Cancelled".to_owned(),
        };
        assert!(
            expected,
            "unanswered close_range notification: cancellation={canceling}, result={observed}, test_fallback={fallback_used}"
        );
        assert!(
            !fallback_used,
            "unanswered close_range notification required test-only termination; cancellation={canceling}"
        );
        assert!(
            returned <= deadline + Duration::from_secs(1),
            "stalled close_range protection exceeded its absolute launch deadline"
        );
        assert!(
            !marker.try_exists()?,
            "the tool executable ran despite unanswered close_range protection"
        );
        Ok(())
    })
}

fn supervise_stalled_protection(
    listener: OwnedFd,
    on_stalled: impl FnOnce() -> io::Result<()> + Send + 'static,
) -> std::thread::JoinHandle<io::Result<(OwnedFd, bool)>> {
    std::thread::spawn(move || {
        let notification = receive_close_range_notification(&listener)?;

        // SAFETY: pidfd_open takes the kernel-reported child PID and no pointers.
        let raw_child =
            Errno::result(unsafe { libc::syscall(libc::SYS_pidfd_open, notification.pid, 0u32) })?;

        // SAFETY: A successful pidfd_open returns a new descriptor owned by this thread.
        let child = unsafe { OwnedFd::from_raw_fd(raw_child as i32) };
        let id = notification.id;

        // SAFETY: The cookie remains valid memory while the kernel checks notification liveness.
        Errno::result(unsafe {
            libc::ioctl(listener.as_raw_fd(), SECCOMP_IOCTL_NOTIF_ID_VALID, &id)
        })?;
        on_stalled()?;
        let fallback_used = !wait_for_child_exit(&child, Duration::from_secs(4))?;
        if fallback_used {
            kill_child_with_pidfd(&child)?;
        }
        Ok((child, fallback_used))
    })
}

fn wait_for_child_exit(child: &OwnedFd, timeout: Duration) -> io::Result<bool> {
    let mut descriptor = libc::pollfd {
        fd: child.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };

    // SAFETY: The poll array contains one initialized pidfd and a bounded timeout.
    Errno::result(unsafe { libc::poll(&mut descriptor, 1, timeout.as_millis() as libc::c_int) })?;
    Ok(descriptor.revents & libc::POLLIN != 0)
}

fn assert_stalled_child_reaped(child: &OwnedFd) -> io::Result<()> {
    let cleanup = waitid(
        Id::PIDFd(child.as_fd()),
        WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT,
    );
    let reaped = matches!(&cleanup, Err(Errno::ECHILD));
    let exited = wait_for_child_exit(child, Duration::ZERO)?;
    if !exited || !reaped {
        kill_child_with_pidfd(child)?;
        let _ = waitid(Id::PIDFd(child.as_fd()), WaitPidFlag::WEXITED);
    }
    assert!(
        exited && reaped,
        "unanswered close_range child was not terminated and reaped before launch returned: \
         exited={exited}, wait={cleanup:?}"
    );
    Ok(())
}

fn run_isolated_test(test: impl FnOnce(&Path) -> io::Result<()>) -> io::Result<()> {
    run_isolated_test_with_exit_check(test, |directory, status| {
        assert!(
            status.success(),
            "isolated test failed: status={status}\n{}",
            fs::read_to_string(directory.join("test.log"))?
        );
        Ok(())
    })
}

fn run_isolated_test_with_exit_check(
    test: impl FnOnce(&Path) -> io::Result<()>,
    check_exit: impl FnOnce(&Path, ExitStatus) -> io::Result<()>,
) -> io::Result<()> {
    const DIRECTORY: &str = "MXC_LXC_FD_TEST_DIRECTORY";

    if let Some(directory) = std::env::var_os(DIRECTORY) {
        return test(Path::new(&directory));
    }

    let fixture = tempfile::tempdir_in(".")?;
    let directory = fixture.path().canonicalize()?;
    let log_path = directory.join("test.log");
    let log = fs::File::create(&log_path)?;
    let thread = std::thread::current();
    let test_name = thread.name().expect("fully qualified libtest name");
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["--exact", test_name, "--nocapture", "--test-threads=1"])
        .env(DIRECTORY, &directory)
        .stdout(log.try_clone()?)
        .stderr(log)
        .process_group(0);

    // The child's main thread must inherit the mask before libtest starts its worker.
    let mut original_mask = SigSet::empty();
    pthread_sigmask(
        SigmaskHow::SIG_BLOCK,
        Some(&SigSet::all()),
        Some(&mut original_mask),
    )?;
    let child = command.spawn();
    pthread_sigmask(SigmaskHow::SIG_SETMASK, Some(&original_mask), None)?;
    let mut child = child?;
    let process_group = Pid::from_raw(child.id() as i32);
    let deadline = Instant::now() + Duration::from_secs(15);
    let flags = WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT;
    let observed = loop {
        match waitid(Id::Pid(process_group), flags) {
            Ok(WaitStatus::StillAlive) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => break result,
        }
    };
    let _ = killpg(process_group, Signal::SIGKILL);
    let status = child.wait()?;
    let timed_out = matches!(observed?, WaitStatus::StillAlive);
    assert!(
        !timed_out,
        "isolated {test_name}: status={status}, watchdog_expired={timed_out}\n{}",
        fs::read_to_string(log_path)?
    );
    check_exit(&directory, status)
}

extern "C" fn write_caught_signal_marker(_signal: libc::c_int) {
    let marker = b"caught\n";

    // SAFETY: write is async-signal-safe and the static buffer outlives the call.
    unsafe {
        libc::write(libc::STDERR_FILENO, marker.as_ptr().cast(), marker.len());
    }
}

fn install_close_range_listener() -> io::Result<OwnedFd> {
    let instruction = |code: u32, jf: u8, k: u32| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf,
        k,
    };

    // Leave close_range awaiting a userspace reply and allow every other syscall.
    let program = [
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
        instruction(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            1,
            libc::SYS_close_range as u32,
        ),
        instruction(libc::BPF_RET | libc::BPF_K, 0, libc::SECCOMP_RET_USER_NOTIF),
        instruction(libc::BPF_RET | libc::BPF_K, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let filter = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_ptr().cast_mut(),
    };
    nix::sys::prctl::set_no_new_privs()?;

    // SAFETY: seccomp copies the filter and instructions before this call returns.
    let listener = Errno::result(unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &filter as *const libc::sock_fprog,
        )
    })?;

    // SAFETY: NEW_LISTENER returns a new descriptor owned by this test subprocess.
    Ok(unsafe { OwnedFd::from_raw_fd(listener as i32) })
}

fn receive_close_range_notification(listener: &OwnedFd) -> io::Result<libc::seccomp_notif> {
    let mut descriptor = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };

    // SAFETY: The poll array contains one initialized listener and a bounded timeout.
    Errno::result(unsafe { libc::poll(&mut descriptor, 1, 3_000) })?;
    if descriptor.revents & libc::POLLIN == 0 {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "descriptor protection did not issue a close_range notification",
        ));
    }
    let mut sizes = libc::seccomp_notif_sizes {
        seccomp_notif: 0,
        seccomp_notif_resp: 0,
        seccomp_data: 0,
    };

    // SAFETY: GET_NOTIF_SIZES writes one initialized sizes structure.
    Errno::result(unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_GET_NOTIF_SIZES,
            0u32,
            &mut sizes as *mut libc::seccomp_notif_sizes,
        )
    })?;
    let mut storage =
        vec![0u64; usize::from(sizes.seccomp_notif).div_ceil(std::mem::size_of::<u64>())];
    let notification = storage.as_mut_ptr().cast::<libc::seccomp_notif>();

    // SAFETY: The zeroed buffer has the kernel-requested size and alignment for seccomp_notif.
    Errno::result(unsafe {
        libc::ioctl(listener.as_raw_fd(), SECCOMP_IOCTL_NOTIF_RECV, notification)
    })?;

    // SAFETY: The successful receive initialized the notification prefix of the buffer.
    Ok(unsafe { notification.read() })
}

fn kill_child_with_pidfd(child: &OwnedFd) -> io::Result<()> {
    // SAFETY: The pidfd identifies the owned child; a null siginfo uses ordinary SIGKILL delivery.
    match Errno::result(unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            child.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    }) {
        Ok(_) | Err(Errno::ESRCH) => Ok(()),
        Err(error) => Err(error.into()),
    }
}
