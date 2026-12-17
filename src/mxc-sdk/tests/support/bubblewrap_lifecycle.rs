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

pub fn deny_syscall(syscall: libc::c_long) {
    filter_syscall(syscall, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
}

pub fn filter_syscall(syscall: libc::c_long, action: u32) {
    let instruction = |code: u32, jf: u8, k: u32| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf,
        k,
    };
    let program = [
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
        instruction(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            1,
            syscall as u32,
        ),
        instruction(libc::BPF_RET | libc::BPF_K, 0, action),
        instruction(libc::BPF_RET | libc::BPF_K, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let filter = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_ptr().cast_mut(),
    };

    // SAFETY: seccomp copies the filter and its initialized instructions.
    let installed = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_TSYNC,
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
        for policy in ["eperm", "eacces", "kill", "probe-kill", "probe-kill-strict"] {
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

    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: this changes only the fixture process and its future helper.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) }, 0);
    // SAFETY: the isolated fixture installs its own seccomp filter.
    let result = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    assert_eq!(result, 0, "{}", io::Error::last_os_error());
    let policy = std::env::var(FIXTURE).expect("pidfd policy fixture");
    let action = match policy.as_str() {
        "eperm" => libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
        "eacces" => libc::SECCOMP_RET_ERRNO | libc::EACCES as u32,
        "kill" | "probe-kill" | "probe-kill-strict" => libc::SECCOMP_RET_KILL_PROCESS,
        policy => panic!("unexpected pidfd policy fixture: {policy:?}"),
    };
    if action != libc::SECCOMP_RET_KILL_PROCESS {
        filter_syscall(libc::SYS_close_range, action);
    }
    filter_syscall(libc::SYS_pidfd_open, action);
    let mut process = spawn(bwrap_request("exit 42", 10_000), Default::default())
        .expect("legacy spawn under pidfd denial");
    assert_eq!(process.wait().expect("wait"), WaitResult::Exited(42));
    assert!(!process.process_tree_exit_confirmed());
    assert!(process
        .warnings()
        .iter()
        .any(|warning| warning.contains("pidfd_open")));
    if policy.starts_with("probe-") {
        assert_namespace_retired_after_kill_or_launcher_crash();
    }
}

pub fn assert_pidfd_confirmation_failure_after_timeout_remains_an_error(test_name: &str) {
    use std::process::Command;

    const FIXTURE: &str = "MXC_BWRAP_PIDFD_CONFIRMATION_FIXTURE";
    if nix::unistd::geteuid().is_root() || !bwrap_available() {
        return;
    }
    if std::env::var_os(FIXTURE).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--include-ignored", "--exact", test_name, "--nocapture"])
            .env(FIXTURE, "1")
            .output()
            .unwrap();
        assert_one_test_passed(output);
        return;
    }
    let mut process = spawn(bwrap_request("sleep 60", 50), Default::default())
        .expect("spawn before denying confirmation");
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
    observe_workload_timeout(|| process.try_wait());
    assert!(!process.process_tree_exit_confirmed());

    // SAFETY: the isolated fixture installs its own seccomp filter after timeout.
    let result = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    assert_eq!(result, 0, "{}", io::Error::last_os_error());
    // glibc implements poll through ppoll on targets without a poll syscall.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm"))]
    deny_syscall(libc::SYS_poll);
    deny_syscall(libc::SYS_ppoll);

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
