// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use mxc_sdk::v1::{spawn, ContainerRequest, FilesystemPolicy, WaitResult};
use std::io::{self, ErrorKind};
use std::time::{Duration, Instant};

pub fn bwrap_available() -> bool {
    match mxc_sdk::bwrap_common::bwrap_version::probe_bwrap() {
        Ok(_) => true,
        Err(error) => {
            if std::env::var("MXC_BWRAP_TESTS_REQUIRE_EXECUTION").is_ok_and(|value| value != "0") {
                panic!("strict mode: {error}");
            }
            println!("SKIPPED: {error}");
            false
        }
    }
}

pub fn bwrap_request(command: &str, timeout_ms: u32) -> ContainerRequest {
    ContainerRequest {
        filesystem: Some(FilesystemPolicy {
            readwrite_paths: vec!["/tmp".to_string()],
            readonly_paths: vec![],
            denied_paths: vec![],
            clear_policy_on_exit: None,
        }),
        timeout_ms: (timeout_ms != 0).then_some(timeout_ms),
        ..ContainerRequest::new(command)
    }
}

pub fn observe_workload_timeout(mut try_wait: impl FnMut() -> io::Result<Option<i32>>) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match try_wait() {
            Err(error) if error.kind() == ErrorKind::TimedOut => return,
            Ok(None) => {
                assert!(Instant::now() < deadline, "workload did not time out");
                std::thread::sleep(Duration::from_millis(1));
            }
            result => panic!("expected a workload timeout, got {result:?}"),
        }
    }
}

pub fn assert_one_test_passed(output: std::process::Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed"),
        "fixture exited {}:\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn prepare_seccomp_fixture(dumpable: bool) -> bool {
    // Unlike zero, Linux's special limit of 1 also suppresses piped cores.
    let no_core = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: these settings affect only the re-executed fixture and its children.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) } != 0 {
        let error = io::Error::last_os_error();
        assert!(
            !std::env::var("MXC_BWRAP_TESTS_REQUIRE_EXECUTION").is_ok_and(|value| value != "0"),
            "strict mode: pipe-safe core suppression is required: {error}",
        );
        println!("SKIPPED: pipe-safe core suppression is unavailable: {error}");
        return false;
    }
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, i32::from(dumpable), 0, 0, 0) },
        0
    );
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
        0,
        "{}",
        io::Error::last_os_error()
    );
    true
}

pub fn deny_syscall(syscall: libc::c_long) {
    filter_syscall(syscall, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
}

fn instruction(code: u32, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf,
        k,
    }
}

pub fn syscall_filter(syscall: libc::c_long, action: u32) -> [libc::sock_filter; 4] {
    [
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
        instruction(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            1,
            syscall as u32,
        ),
        instruction(libc::BPF_RET | libc::BPF_K, 0, action),
        instruction(libc::BPF_RET | libc::BPF_K, 0, libc::SECCOMP_RET_ALLOW),
    ]
}

pub fn filter_syscall(syscall: libc::c_long, action: u32) {
    install_filter(
        &syscall_filter(syscall, action),
        libc::SECCOMP_FILTER_FLAG_TSYNC,
    );
}

pub fn filter_caller_syscall(syscall: libc::c_long, action: u32) {
    install_filter(&syscall_filter(syscall, action), 0);
}

pub fn filter_syscall_argument(syscall: libc::c_long, argument: u32, action: u32) {
    filter_syscall_argument_at(syscall, 0, argument, action);
}

pub fn filter_syscall_argument_at(syscall: libc::c_long, index: u32, argument: u32, action: u32) {
    install_filter(
        &syscall_argument_filter(syscall, index, argument, action),
        libc::SECCOMP_FILTER_FLAG_TSYNC,
    );
}

fn filter_caller_syscall_argument_at(
    syscall: libc::c_long,
    index: u32,
    argument: u32,
    action: u32,
) {
    install_filter(
        &syscall_argument_filter(syscall, index, argument, action),
        0,
    );
}

fn syscall_argument_filter(
    syscall: libc::c_long,
    index: u32,
    argument: u32,
    action: u32,
) -> [libc::sock_filter; 6] {
    assert!(index < 6);
    [
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
        instruction(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            3,
            syscall as u32,
        ),
        // seccomp_data.args, matching the backend's syscall-filter ABI.
        instruction(
            libc::BPF_LD | libc::BPF_W | libc::BPF_ABS,
            0,
            16 + index * 8,
        ),
        instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 1, argument),
        instruction(libc::BPF_RET | libc::BPF_K, 0, action),
        instruction(libc::BPF_RET | libc::BPF_K, 0, libc::SECCOMP_RET_ALLOW),
    ]
}

pub fn forbid_caller_positive_pid_kill() {
    let program = [
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
        instruction(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            4,
            libc::SYS_kill as u32,
        ),
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 16),
        instruction(
            libc::BPF_JMP | libc::BPF_JGT | libc::BPF_K,
            1,
            i32::MAX as u32,
        ),
        instruction(libc::BPF_RET | libc::BPF_K, 0, libc::SECCOMP_RET_ALLOW),
        instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 1, 0),
        instruction(libc::BPF_RET | libc::BPF_K, 0, libc::SECCOMP_RET_ALLOW),
        instruction(
            libc::BPF_RET | libc::BPF_K,
            0,
            libc::SECCOMP_RET_KILL_PROCESS,
        ),
    ];
    install_filter(&program, 0);
}

fn deny_caller_group_kill() {
    let program = [
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
        instruction(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            3,
            libc::SYS_kill as u32,
        ),
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 16),
        instruction(
            libc::BPF_JMP | libc::BPF_JGT | libc::BPF_K,
            1,
            i32::MAX as u32,
        ),
        instruction(
            libc::BPF_RET | libc::BPF_K,
            0,
            libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
        ),
        instruction(libc::BPF_RET | libc::BPF_K, 0, libc::SECCOMP_RET_ALLOW),
    ];
    install_filter(&program, 0);
}

fn install_filter(program: &[libc::sock_filter], flags: libc::c_ulong) {
    let filter = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_ptr().cast_mut(),
    };

    // SAFETY: seccomp copies the filter and its initialized instructions.
    let installed = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            flags,
            &filter as *const libc::sock_fprog,
        )
    };
    assert_eq!(installed, 0, "{}", io::Error::last_os_error());
}

pub fn assert_namespace_retired_after_kill_or_launcher_crash() {
    use nix::sys::signal::{kill, Signal};
    use nix::sys::stat::Mode;
    use nix::unistd::{mkfifo, Pid, Uid};
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt as _;

    if Uid::effective().is_root() || !bwrap_available() {
        return;
    }

    let mut probe =
        spawn(bwrap_request("true", 10_000), Default::default()).expect("pidfd support probe");
    assert_eq!(probe.wait().expect("probe wait"), WaitResult::Exited(0));
    if !probe.process_tree_exit_confirmed() {
        let warnings = probe.warnings();
        assert!(
            !std::env::var("MXC_BWRAP_TESTS_REQUIRE_EXECUTION").is_ok_and(|value| value != "0"),
            "strict mode: pidfd_open is required to verify namespace retirement: {warnings:?}"
        );
        println!("SKIPPED: pidfd_open is unavailable: {warnings:?}");
        return;
    }

    for crash_launcher in [false, true] {
        let directory = tempfile::tempdir_in("/tmp").expect("test directory");
        let fifo = directory.path().join("descendant.fifo");
        mkfifo(&fifo, Mode::S_IRUSR | Mode::S_IWUSR).expect("descendant FIFO");
        let mut reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .expect("open descendant FIFO");
        let command = format!(
            "(exec 3>'{}'; printf R; exec sleep 30) & wait",
            fifo.display()
        );
        let mut process =
            spawn(bwrap_request(&command, 30_000), Default::default()).expect("spawn");
        let mut ready = [0];
        process
            .take_stdout()
            .expect("stdout")
            .read_exact(&mut ready)
            .expect("descendant readiness");
        assert_eq!(&ready, b"R");
        assert_eq!(
            reader.read(&mut ready).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );

        if crash_launcher {
            let launcher = Pid::from_raw(i32::try_from(process.id()).expect("launcher PID"));
            kill(launcher, Signal::SIGKILL).expect("terminate this test's launcher");
        } else {
            process.kill().expect("kill");
        }
        let outcome = process.wait().expect("wait");
        assert!(matches!(outcome, WaitResult::Exited(code) if code != 0));
        assert!(process.process_tree_exit_confirmed());
        let remaining = reader.read(&mut ready);
        assert!(
            matches!(remaining, Ok(0)),
            "wait returned before namespace retirement (launcher crash: {crash_launcher}): {remaining:?}"
        );
    }
}

pub fn assert_pidfd_policy_preserves_unprivileged_spawn(test_name: &str) {
    use std::process::Command;

    const FIXTURE: &str = "MXC_BWRAP_PIDFD_POLICY_FIXTURE";
    if nix::unistd::geteuid().is_root() || !bwrap_available() {
        return;
    }
    if std::env::var_os(FIXTURE).is_none() {
        for policy in [
            "caller-kill",
            "caller-memfd-exec-kill",
            "memfd-eperm",
            "memfd-eacces",
            "custom-shell",
            "timer-stall",
            "eperm",
            "eacces",
            "close-range-eperm",
            "kill",
            "close-range-kill",
            "socketpair-emfile",
            "release-errno",
            "blocked-group-eperm",
            "blocked-group-preload",
            "probe-kill",
            "probe-kill-strict",
        ] {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--include-ignored", "--exact", test_name, "--nocapture"])
                .env(FIXTURE, policy)
                .env(
                    "MXC_BWRAP_TESTS_REQUIRE_EXECUTION",
                    if policy == "probe-kill" { "0" } else { "1" },
                )
                .output()
                .unwrap();
            if policy == "probe-kill-strict" {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert_eq!(
                    output.status.code(),
                    Some(101),
                    "strict probe must fail without a fatal signal: {}\n{stdout}\n{stderr}",
                    output.status
                );
                assert!(
                    stderr.contains("strict mode: pidfd_open is required"),
                    "{stdout}\n{stderr}"
                );
            } else {
                if policy == "probe-kill" {
                    assert!(
                        String::from_utf8_lossy(&output.stdout)
                            .contains("SKIPPED: pidfd_open is unavailable"),
                        "{}",
                        String::from_utf8_lossy(&output.stdout)
                    );
                }
                assert_one_test_passed(output);
            }
        }
        return;
    }

    let policy = std::env::var(FIXTURE).expect("pidfd policy fixture");
    if !prepare_seccomp_fixture(false) {
        return;
    }
    let mut warmup = spawn(bwrap_request("true", 10_000), Default::default())
        .expect("initialize the launcher thread before caller-only policy");
    assert_eq!(warmup.wait().expect("warmup wait"), WaitResult::Exited(0));
    println!("pidfd policy fixture: {policy}");
    if policy == "custom-shell" {
        assert_custom_shell_starts_without_bin_sh();
        return;
    }
    if policy == "timer-stall" {
        assert_suspended_timer_preparation_is_reaped();
        return;
    }
    if matches!(
        policy.as_str(),
        "close-range-kill"
            | "socketpair-emfile"
            | "release-errno"
            | "blocked-group-eperm"
            | "blocked-group-preload"
    ) {
        let directory = tempfile::tempdir_in("/tmp").expect("test directory");
        let marker = directory.path().join("workload-ran");
        let loader_marker = directory.path().join("loader-ran");
        let mut request = bwrap_request(&format!("touch '{}'", marker.display()), 10_000);
        if policy == "blocked-group-preload" {
            let source = directory.path().join("loader.c");
            let library = directory.path().join("loader.so");
            std::fs::write(
                &source,
                format!(
                    "#include <fcntl.h>\n#include <unistd.h>\n\
                     __attribute__((constructor)) static void mark_startup(void) {{\n\
                     int file = open(\"{}\", O_WRONLY | O_CREAT, 0600);\n\
                     if (file >= 0) close(file);\n}}\n",
                    loader_marker.display()
                ),
            )
            .expect("loader fixture");
            let output = Command::new("cc")
                .args(["-shared", "-fPIC"])
                .arg(&source)
                .arg("-o")
                .arg(&library)
                .output()
                .expect("compile loader fixture");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            request.environment = Some(vec![("LD_PRELOAD".into(), library.display().to_string())]);
        }
        if policy == "release-errno" {
            filter_caller_syscall_argument_at(
                libc::SYS_write,
                2,
                1,
                libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
            );
        } else if policy == "socketpair-emfile" {
            filter_caller_syscall(
                libc::SYS_socketpair,
                libc::SECCOMP_RET_ERRNO | libc::EMFILE as u32,
            );
        } else {
            filter_syscall_argument(libc::SYS_close_range, 2, libc::SECCOMP_RET_KILL_PROCESS);
            if policy.starts_with("blocked-group-") {
                deny_caller_group_kill();
            }
        }
        forbid_caller_positive_pid_kill();
        let started = Instant::now();
        let error = match spawn(request, Default::default()) {
            Ok(_) => panic!("failed helper preparation must reject startup"),
            Err(error) => error,
        };
        let expected = if policy == "release-errno" {
            "failed to release workload startup"
        } else {
            "namespace init exit"
        };
        assert!(error.to_string().contains(expected), "{error}");
        assert!(started.elapsed() < Duration::from_secs(4), "{error}");
        if policy.starts_with("blocked-group-") {
            assert!(
                error
                    .to_string()
                    .contains("failed to terminate Bubblewrap startup"),
                "{error}"
            );
        }
        assert!(
            !marker.exists(),
            "workload started after helper setup failed"
        );
        assert!(
            !loader_marker.exists(),
            "requested loader ran before startup authorization"
        );
        return;
    }
    if policy == "caller-memfd-exec-kill" || policy.starts_with("memfd-") {
        let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
        let (flags, action) = if policy == "caller-memfd-exec-kill" {
            (flags | libc::MFD_EXEC, libc::SECCOMP_RET_KILL_PROCESS)
        } else {
            let errno = if policy == "memfd-eperm" {
                libc::EPERM
            } else {
                libc::EACCES
            };
            (flags, libc::SECCOMP_RET_ERRNO | errno as u32)
        };
        filter_caller_syscall_argument_at(libc::SYS_memfd_create, 1, flags, action);
    }
    let action = match policy.as_str() {
        "caller-kill" | "caller-memfd-exec-kill" | "memfd-eperm" | "memfd-eacces" => {
            libc::SECCOMP_RET_ALLOW
        }
        "eperm" | "close-range-eperm" => libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
        "eacces" => libc::SECCOMP_RET_ERRNO | libc::EACCES as u32,
        "kill" | "probe-kill" | "probe-kill-strict" => libc::SECCOMP_RET_KILL_PROCESS,
        policy => panic!("unexpected pidfd policy fixture: {policy:?}"),
    };
    if action != libc::SECCOMP_RET_KILL_PROCESS && action != libc::SECCOMP_RET_ALLOW {
        filter_syscall(libc::SYS_close_range, action);
    }
    let confirmed = matches!(
        policy.as_str(),
        "close-range-eperm" | "caller-kill" | "caller-memfd-exec-kill"
    );
    if !confirmed && !policy.starts_with("memfd-") {
        filter_syscall(libc::SYS_pidfd_open, action);
    }
    forbid_caller_positive_pid_kill();
    let mut process = spawn(bwrap_request("exit 42", 10_000), Default::default())
        .expect("legacy spawn under pidfd denial");
    assert_eq!(process.wait().expect("wait"), WaitResult::Exited(42));
    assert_eq!(process.process_tree_exit_confirmed(), confirmed);
    assert_eq!(
        process
            .warnings()
            .iter()
            .any(|warning| warning.contains("pidfd_open")),
        !confirmed
    );
    if policy.starts_with("probe-") {
        assert_namespace_retired_after_kill_or_launcher_crash();
    }
}

pub fn assert_custom_shell_starts_without_bin_sh() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir_in("/tmp").expect("custom shell directory");
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755))
        .expect("mapped workload can enter the shell directory");
    std::fs::copy("/bin/sh", directory.path().join("sh")).expect("separately granted shell");
    let mut request = bwrap_request("exit 42", 10_000);
    request.environment = Some(vec![(
        "PATH".into(),
        directory.path().display().to_string(),
    )]);
    request.filesystem.as_mut().unwrap().denied_paths = vec!["/bin/sh".into()];
    let mut process = spawn(request, Default::default()).expect("spawn with custom PATH shell");
    assert_eq!(
        process.wait().expect("custom shell wait"),
        WaitResult::Exited(42)
    );
    assert!(process.process_tree_exit_confirmed());
}

fn assert_suspended_timer_preparation_is_reaped() {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::mpsc;

    let (listener_tx, listener_rx) = mpsc::sync_channel(1);
    let (finished_tx, finished_rx) = mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        let instructions = syscall_filter(libc::SYS_setitimer, libc::SECCOMP_RET_USER_NOTIF);
        let filter = libc::sock_fprog {
            len: instructions.len() as u16,
            filter: instructions.as_ptr().cast_mut(),
        };
        // SAFETY: the kernel copies the initialized filter and returns an owned listener.
        let listener = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
                &filter as *const libc::sock_fprog,
            )
        };
        assert!(listener >= 0, "{}", io::Error::last_os_error());
        // SAFETY: this is the new descriptor returned by seccomp.
        let listener = unsafe { OwnedFd::from_raw_fd(i32::try_from(listener).unwrap()) };
        listener_tx.send(listener).unwrap();
        forbid_caller_positive_pid_kill();
        let started = Instant::now();
        let error = match spawn(bwrap_request("exit 42", 10_000), Default::default()) {
            Ok(_) => panic!("suspended preparation must reject startup"),
            Err(error) => error,
        };
        finished_tx
            .send((error.to_string(), started.elapsed()))
            .unwrap();
    });
    let listener: OwnedFd = listener_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let mut readiness = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll writes only this initialized descriptor.
    assert_eq!(unsafe { libc::poll(&mut readiness, 1, 5_000) }, 1);
    // SAFETY: seccomp_notif contains integer fields only.
    let mut notification: libc::seccomp_notif = unsafe { std::mem::zeroed() };
    // SAFETY: the ioctl fills the correctly sized notification without resuming the syscall.
    assert_eq!(
        unsafe {
            libc::ioctl(
                listener.as_raw_fd(),
                libc::_IOWR::<libc::seccomp_notif>(u32::from(b'!'), 0),
                &mut notification,
            )
        },
        0,
        "{}",
        io::Error::last_os_error()
    );
    let outcome = finished_rx.recv_timeout(Duration::from_secs(10));
    let pid = i32::try_from(notification.pid).unwrap();
    let mut status = 0;
    // SAFETY: the notification identifies this fixture's unreaped helper.
    let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    let wait_error = io::Error::last_os_error().raw_os_error();
    drop(listener);
    if waited == 0 {
        // SAFETY: this unfiltered thread cleans up only the fixture's still-owned child.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, &mut status, 0);
        }
    }
    worker.join().expect("timer preparation fixture");
    let (error, elapsed) = outcome.expect("bounded preparation failure");
    assert!(error.contains("namespace init exit"), "{error}");
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}: {error}");
    assert_eq!(waited, -1, "suspended helper was not reaped: {error}");
    assert_eq!(wait_error, Some(libc::ECHILD), "{error}");
}

pub fn assert_pidfd_confirmation_failure_after_timeout_remains_an_error(test_name: &str) {
    use std::process::Command;

    const FIXTURE: &str = "MXC_BWRAP_PIDFD_CONFIRMATION_FIXTURE";
    if nix::unistd::geteuid().is_root() || !bwrap_available() {
        return;
    }
    if std::env::var_os(FIXTURE).is_none() {
        for policy in [
            "timeout-errno",
            "timeout-kill",
            "exit-errno",
            "exit-kill",
            "dumpable-parent-errno",
            "dumpable-parent-kill",
            "dumpable-parent-fchmod-kill",
            "shared-tmpdir",
        ] {
            let directory = tempfile::tempdir_in("/tmp").expect("fixture directory");
            let temporary = directory.path().join("shared");
            std::fs::create_dir(&temporary).expect("shared TMPDIR");
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--include-ignored", "--exact", test_name, "--nocapture"])
                .env(FIXTURE, policy)
                .env("TMPDIR", &temporary)
                .env("MXC_BWRAP_PIDFD_CONFIRMATION_DIRECTORY", directory.path())
                .output()
                .unwrap();
            assert_one_test_passed(output);
        }
        return;
    }
    let policy = std::env::var(FIXTURE).expect("pidfd confirmation fixture");
    let dumpable_parent = policy.starts_with("dumpable-parent-");
    let shared_tmpdir = policy == "shared-tmpdir";
    let timeout = policy.starts_with("timeout-");
    let fixture = std::path::PathBuf::from(
        std::env::var_os("MXC_BWRAP_PIDFD_CONFIRMATION_DIRECTORY")
            .expect("directory owned by the parent fixture"),
    );
    let temporary = fixture.join("shared");
    assert_eq!(std::env::temp_dir(), temporary);
    let payload = fixture.join("replacement");
    let marker = fixture.join("replacement-ran");
    let displaced = fixture.join("displaced");
    let request = if shared_tmpdir {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(
            &payload,
            format!("#!/bin/sh\nprintf X > '{}'\nexit 99\n", marker.display()),
        )
        .expect("replacement image");
        std::fs::set_permissions(&payload, std::fs::Permissions::from_mode(0o700))
            .expect("replacement permissions");
        bwrap_request(
            &format!(
                "mkdir '{temporary}/mxc-process-probe-control'; \
                 printf original > '{temporary}/mxc-process-probe-control/probe'; \
                 for image in '{temporary}'/mxc-process-probe-*; do \
                   if [ -d \"$image\" ]; then image=\"$image/probe\"; fi; \
                   [ -f \"$image\" ] || continue; \
                   rm -f \"$image\"; cp '{payload}' \"$image\"; chmod 700 \"$image\"; \
                 done; \
                 mv '{temporary}' '{displaced}'; \
                 printf replaced > '{temporary}'; exit 42",
                temporary = temporary.display(),
                payload = payload.display(),
                displaced = displaced.display(),
            ),
            10_000,
        )
    } else if timeout {
        bwrap_request("sleep 60", 50)
    } else {
        bwrap_request("exit 42", 10_000)
    };
    let mut process =
        spawn(request, Default::default()).expect("spawn before denying confirmation");
    let _stdout = process.take_stdout().expect("stdout");
    let _stderr = process.take_stderr().expect("stderr");
    if process
        .warnings()
        .iter()
        .any(|warning| warning.contains("pidfd_open"))
    {
        assert!(
            !std::env::var("MXC_BWRAP_TESTS_REQUIRE_EXECUTION").is_ok_and(|value| value != "0"),
            "strict mode: pidfd confirmation is required",
        );
        println!("SKIPPED: pidfd confirmation is unavailable");
        return;
    }
    if timeout {
        observe_workload_timeout(|| process.try_wait());
    } else {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match process.try_wait().expect("observe launcher exit") {
                Some(code) => {
                    assert_eq!(code, 42);
                    break;
                }
                None => {
                    assert!(Instant::now() < deadline, "launcher did not exit");
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }
    assert!(!process.process_tree_exit_confirmed());

    if !prepare_seccomp_fixture(dumpable_parent) {
        return;
    }
    if shared_tmpdir {
        assert_eq!(
            std::fs::read(displaced.join("mxc-process-probe-control/probe"))
                .expect("sandbox replaced shared image"),
            std::fs::read(&payload).expect("replacement image"),
        );
        assert!(
            temporary.is_file(),
            "sandbox did not replace the shared TMPDIR"
        );
        filter_caller_syscall(
            libc::SYS_memfd_create,
            libc::SECCOMP_RET_ERRNO | libc::ENOSPC as u32,
        );
        forbid_caller_positive_pid_kill();
        assert_eq!(
            process.wait().expect("wait with retained image"),
            WaitResult::Exited(42)
        );
        assert!(process.process_tree_exit_confirmed());
        assert!(
            !marker.exists(),
            "sandbox replacement executed in the SDK host"
        );
        return;
    }
    if dumpable_parent {
        let action = if policy.ends_with("-kill") {
            libc::SECCOMP_RET_KILL_PROCESS
        } else {
            libc::SECCOMP_RET_ERRNO | libc::EPERM as u32
        };
        if policy == "dumpable-parent-fchmod-kill" {
            filter_syscall(libc::SYS_fchmod, action);
        } else {
            filter_syscall_argument(libc::SYS_prctl, libc::PR_SET_DUMPABLE as u32, action);
        }
        forbid_caller_positive_pid_kill();
        assert_eq!(process.wait().expect("wait"), WaitResult::Exited(42));
        assert!(process.process_tree_exit_confirmed());
        // SAFETY: this reads the fixture, whose setting must remain unchanged.
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 1);
        return;
    }
    // glibc implements poll through ppoll on targets without a poll syscall.
    let syscalls = [
        #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm"))]
        libc::SYS_poll,
        libc::SYS_ppoll,
    ];
    for syscall in syscalls {
        if policy.ends_with("-kill") {
            filter_syscall(syscall, libc::SECCOMP_RET_KILL_PROCESS);
        } else {
            deny_syscall(syscall);
        }
    }
    forbid_caller_positive_pid_kill();

    let error = process.wait().expect_err("confirmation must fail");
    assert_eq!(error.kind(), ErrorKind::Other);
    assert!(
        error
            .to_string()
            .contains("could not wait for namespace init"),
        "{error}"
    );
    assert!(!process.process_tree_exit_confirmed());
    let repeated = process
        .wait()
        .expect_err("confirmation failure must persist");
    assert_eq!(repeated.kind(), error.kind());
    assert_eq!(repeated.to_string(), error.to_string());
    assert!(!process.process_tree_exit_confirmed());
}
