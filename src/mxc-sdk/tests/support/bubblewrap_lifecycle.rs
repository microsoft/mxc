// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use mxc_sdk::v1::{
    spawn, spawn_with_pty, ContainerRequest, FilesystemPolicy, MxcProcess, MxcPtyProcess,
    WaitResult,
};
use std::io::{self, ErrorKind, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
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

fn grant_resolver_input(request: &mut ContainerRequest) {
    match std::fs::canonicalize("/etc/resolv.conf") {
        Ok(path) => request
            .filesystem
            .as_mut()
            .unwrap()
            .readonly_paths
            .push(path.to_str().expect("resolver fixture path").to_owned()),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => panic!("resolve fixture resolver input: {error}"),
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

fn observe_launcher_exit(mut try_wait: impl FnMut() -> io::Result<Option<i32>>) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(code) = try_wait().expect("observe launcher exit") {
            assert_eq!(code, 42);
            return;
        }
        assert!(Instant::now() < deadline, "launcher did not exit");
        std::thread::sleep(Duration::from_millis(1));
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

enum LifecycleProcess {
    Pipes(MxcProcess),
    Pty(MxcPtyProcess),
}

impl LifecycleProcess {
    fn spawn(request: ContainerRequest, pty: bool) -> Self {
        if pty {
            let terminal = spawn_with_pty(request, Default::default()).expect("spawn_with_pty");
            drop(terminal.take_writer().expect("terminal input"));
            Self::Pty(terminal)
        } else {
            Self::Pipes(spawn(request, Default::default()).expect("spawn"))
        }
    }

    fn reader(&mut self) -> Box<dyn Read + Send> {
        match self {
            Self::Pipes(process) => process.take_stdout().expect("stdout"),
            Self::Pty(process) => process.try_clone_reader().expect("terminal output"),
        }
    }

    fn id(&self) -> u32 {
        match self {
            Self::Pipes(process) => process.id(),
            Self::Pty(process) => process.id(),
        }
    }

    fn kill(&mut self) -> io::Result<()> {
        match self {
            Self::Pipes(process) => process.kill(),
            Self::Pty(process) => process.kill(),
        }
    }

    fn try_wait(&mut self) -> io::Result<Option<i32>> {
        match self {
            Self::Pipes(process) => process.try_wait(),
            Self::Pty(process) => process.try_wait(),
        }
    }

    fn wait(&mut self) -> io::Result<WaitResult> {
        match self {
            Self::Pipes(process) => process.wait(),
            Self::Pty(process) => process.wait(),
        }
    }
}

struct SyscallListener(OwnedFd);

impl SyscallListener {
    fn install(syscalls: &[libc::c_long]) -> Self {
        let mut instructions = vec![instruction(
            libc::BPF_LD | libc::BPF_W | libc::BPF_ABS,
            0,
            0,
        )];
        for syscall in syscalls {
            instructions.push(instruction(
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                1,
                *syscall as u32,
            ));
            instructions.push(instruction(
                libc::BPF_RET | libc::BPF_K,
                0,
                libc::SECCOMP_RET_USER_NOTIF,
            ));
        }
        instructions.push(instruction(
            libc::BPF_RET | libc::BPF_K,
            0,
            libc::SECCOMP_RET_ALLOW,
        ));
        let filter = libc::sock_fprog {
            len: instructions.len().try_into().unwrap(),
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
        Self(unsafe { OwnedFd::from_raw_fd(listener.try_into().unwrap()) })
    }

    fn receive(&self) -> Option<libc::seccomp_notif> {
        let mut readiness = libc::pollfd {
            fd: self.0.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll writes only this initialized descriptor.
        let ready = unsafe { libc::poll(&mut readiness, 1, 25) };
        if ready < 0 && io::Error::last_os_error().kind() == ErrorKind::Interrupted {
            return None;
        }
        assert!(ready >= 0, "{}", io::Error::last_os_error());
        assert_eq!(
            readiness.revents & libc::POLLNVAL,
            0,
            "invalid notification listener"
        );
        if ready == 0 || readiness.revents & libc::POLLIN == 0 {
            return None;
        }
        // SAFETY: seccomp_notif contains integer fields only.
        let mut notification: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        // SAFETY: the ioctl fills the correctly sized notification without resuming the syscall.
        let received = unsafe {
            libc::ioctl(
                self.0.as_raw_fd(),
                libc::_IOWR::<libc::seccomp_notif>(u32::from(b'!'), 0),
                &mut notification,
            )
        };
        if received < 0 && io::Error::last_os_error().kind() == ErrorKind::Interrupted {
            return None;
        }
        assert_eq!(received, 0, "{}", io::Error::last_os_error());
        Some(notification)
    }

    fn respond(&self, notification: &libc::seccomp_notif, errno: Option<i32>) {
        self.try_respond(notification, errno)
            .expect("respond to live notification");
    }

    fn try_respond(
        &self,
        notification: &libc::seccomp_notif,
        errno: Option<i32>,
    ) -> io::Result<()> {
        let (error, flags) = match errno {
            Some(errno) => (-errno, 0),
            None => (
                0,
                libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE.try_into().unwrap(),
            ),
        };
        let response = libc::seccomp_notif_resp {
            id: notification.id,
            val: 0,
            error,
            flags,
        };
        // SAFETY: the initialized response identifies the syscall received from this listener.
        let result = unsafe {
            libc::ioctl(
                self.0.as_raw_fd(),
                libc::_IOWR::<libc::seccomp_notif_resp>(u32::from(b'!'), 1),
                &response,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

fn process_parent(pid: u32) -> u32 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .expect("live notification process")
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .expect("process parent")
        .trim()
        .parse()
        .expect("numeric process parent")
}

fn is_process_probe(pid: u32) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .expect("live notification process arguments")
        .starts_with(b"mxc-process-probe\0")
}

fn pin_process(pid: u32) -> OwnedFd {
    // SAFETY: this unfiltered supervisor pins the process identified by its held notification.
    let file = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    assert!(file >= 0, "{}", io::Error::last_os_error());
    // SAFETY: pidfd_open returned a new owned descriptor.
    unsafe { OwnedFd::from_raw_fd(file.try_into().unwrap()) }
}

fn signal_process(file: &OwnedFd, signal: i32) {
    // SAFETY: this supervisor signals only its fixture's pinned process.
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                file.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        },
        0,
        "{}",
        io::Error::last_os_error()
    );
}

fn assert_child_reaped(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        // SAFETY: waitid fills this initialized result and WNOWAIT never steals the owner's wait.
        let mut status: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let waited = unsafe {
            libc::waitid(
                libc::P_PID,
                pid,
                &mut status,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if waited < 0 {
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ECHILD)
            );
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the owner did not reap its direct child"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn other_sdk_child(excluded: u32) -> u32 {
    let mut children = std::collections::BTreeSet::new();
    for task in std::fs::read_dir("/proc/self/task").unwrap() {
        let path = task.unwrap().path().join("children");
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => panic!("read SDK child ownership: {error}"),
        };
        children.extend(
            text.split_whitespace()
                .map(|pid| pid.parse::<u32>().unwrap()),
        );
    }
    children.remove(&excluded);
    assert_eq!(
        children.len(),
        1,
        "one pending workload launcher: {children:?}"
    );
    children.into_iter().next().unwrap()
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

    for (crash_launcher, pty) in [(false, false), (true, false), (false, true), (true, true)] {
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
        let mut process = LifecycleProcess::spawn(bwrap_request(&command, 30_000), pty);
        let mut ready = [0];
        process
            .reader()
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
        if let LifecycleProcess::Pipes(process) = &process {
            assert!(process.process_tree_exit_confirmed());
        }
        let remaining = reader.read(&mut ready);
        assert!(
            matches!(remaining, Ok(0)),
            "wait returned before namespace retirement (launcher crash: {crash_launcher}, PTY: {pty}): {remaining:?}"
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
            "caller-memfd-kill",
            "caller-setfd-kill",
            "caller-sigpending-kill",
            "caller-socketpair-kill",
            "caller-sendto-kill",
            "bootstrap-open-kill",
            "small-file-limit",
            "restrictive-umask",
            "fork-without-exec",
            "native-assets",
            "exec-stall-batch",
            "memfd-kill",
            "memfd-eperm",
            "memfd-eacces",
            "custom-shell",
            "timer-stall",
            "timer-disarm-kill",
            "exec-stall",
            "late-exec-stall",
            "setpgid-unused",
            "exec-eacces",
            "exec-eperm",
            "exec-enoent",
            "exec-enoexec",
            "exec-kill",
            "deferred-launcher",
            "exited-launcher",
            "post-authorization-sigmask",
            "terminal-signals",
            "poll-eintr",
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
            eprintln!("running pidfd policy fixture: {policy}");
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
    if !prepare_seccomp_fixture(policy == "caller-setfd-kill") {
        return;
    }
    let mut warmup = spawn(bwrap_request("true", 10_000), Default::default())
        .expect("initialize the launcher thread before caller-only policy");
    assert_eq!(warmup.wait().expect("warmup wait"), WaitResult::Exited(0));
    println!("pidfd policy fixture: {policy}");
    if policy == "native-assets" {
        assert_native_probe_assets(test_name);
        return;
    }
    if policy == "exec-stall-batch" {
        assert_pending_preparations_bounded();
        return;
    }
    if policy == "custom-shell" {
        assert_custom_shell_starts_without_bin_sh();
        return;
    }
    if policy == "post-authorization-sigmask" {
        assert_startup_has_no_post_authorization_signal_calls();
        return;
    }
    if policy == "terminal-signals" {
        assert_observer_survives_host_terminal_signals();
        return;
    }
    if matches!(
        policy.as_str(),
        "bootstrap-open-kill" | "small-file-limit" | "restrictive-umask"
    ) {
        let mut request = bwrap_request("exit 42", 10_000);
        grant_resolver_input(&mut request);
        match policy.as_str() {
            "bootstrap-open-kill" => filter_caller_syscall_argument_at(
                libc::SYS_openat,
                3,
                0o700,
                libc::SECCOMP_RET_KILL_PROCESS,
            ),
            "small-file-limit" => {
                let limit = libc::rlimit {
                    rlim_cur: 4096,
                    rlim_max: 4096,
                };
                // SAFETY: limits and signal disposition affect only this isolated fixture.
                unsafe {
                    assert_ne!(libc::signal(libc::SIGXFSZ, libc::SIG_DFL), libc::SIG_ERR);
                    assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
                }
            }
            "restrictive-umask" => {
                // SAFETY: this fixture is a separate process, not the test runner.
                unsafe { libc::umask(0o777) };
            }
            _ => unreachable!(),
        }
        let mut process = spawn(request, Default::default()).expect("compatible V1 startup");
        assert_eq!(process.wait().expect("wait"), WaitResult::Exited(42));
        assert!(process.process_tree_exit_confirmed());
        return;
    }
    if matches!(
        policy.as_str(),
        "timer-stall"
            | "timer-disarm-kill"
            | "caller-setfd-kill"
            | "poll-eintr"
            | "exec-stall"
            | "late-exec-stall"
            | "setpgid-unused"
            | "exec-eacces"
            | "exec-eperm"
            | "exec-enoent"
            | "exec-enoexec"
            | "exec-kill"
            | "deferred-launcher"
            | "exited-launcher"
            | "fork-without-exec"
    ) {
        assert_probe_notification_policy(&policy);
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
            let library = directory.path().join("loader.so");
            std::fs::write(&library, include_bytes!(env!("MXC_BWRAP_PRELOAD_FIXTURE")))
                .expect("embedded loader fixture");
            request.environment = Some(vec![
                ("LD_PRELOAD".into(), library.display().to_string()),
                (
                    "MXC_BWRAP_PRELOAD_MARKER".into(),
                    loader_marker.display().to_string(),
                ),
            ]);
            let mut control = bwrap_request("exit 0", 10_000);
            control.environment.clone_from(&request.environment);
            let mut control = spawn(control, Default::default()).expect("preload fixture control");
            assert_eq!(
                control.wait().expect("preload control wait"),
                WaitResult::Exited(0)
            );
            assert!(
                loader_marker.exists(),
                "the loader fixture must actually execute"
            );
            std::fs::remove_file(&loader_marker).expect("reset loader control marker");
        }
        if policy == "release-errno" {
            filter_caller_syscall_argument_at(
                libc::SYS_write,
                2,
                1,
                libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
            );
        } else if policy == "socketpair-emfile" {
            filter_syscall(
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
        } else if policy == "socketpair-emfile" {
            "failed to spawn bwrap"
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
    if policy == "caller-kill" {
        filter_caller_syscall(libc::SYS_pidfd_open, libc::SECCOMP_RET_KILL_PROCESS);
    } else if policy == "caller-sigpending-kill" {
        filter_caller_syscall(libc::SYS_rt_sigpending, libc::SECCOMP_RET_KILL_PROCESS);
    } else if policy == "caller-socketpair-kill" {
        filter_caller_syscall(libc::SYS_socketpair, libc::SECCOMP_RET_KILL_PROCESS);
    } else if policy == "caller-sendto-kill" {
        filter_caller_syscall(libc::SYS_sendto, libc::SECCOMP_RET_KILL_PROCESS);
    }
    if policy.contains("memfd-") {
        let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
        let (flags, action) = if policy == "caller-memfd-exec-kill" {
            (flags | libc::MFD_EXEC, libc::SECCOMP_RET_KILL_PROCESS)
        } else if policy.ends_with("-kill") {
            (flags, libc::SECCOMP_RET_KILL_PROCESS)
        } else {
            let errno = if policy == "memfd-eperm" {
                libc::EPERM
            } else {
                libc::EACCES
            };
            (flags, libc::SECCOMP_RET_ERRNO | errno as u32)
        };
        if policy.starts_with("caller-") {
            filter_caller_syscall_argument_at(libc::SYS_memfd_create, 1, flags, action);
        } else {
            filter_syscall_argument_at(libc::SYS_memfd_create, 1, flags, action);
        }
    }
    let action = match policy.as_str() {
        "caller-kill"
        | "caller-memfd-exec-kill"
        | "caller-memfd-kill"
        | "caller-sigpending-kill"
        | "caller-socketpair-kill"
        | "caller-sendto-kill"
        | "memfd-kill"
        | "memfd-eperm"
        | "memfd-eacces" => libc::SECCOMP_RET_ALLOW,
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
        "close-range-eperm"
            | "caller-memfd-exec-kill"
            | "caller-memfd-kill"
            | "memfd-kill"
            | "memfd-eperm"
            | "memfd-eacces"
            | "caller-sigpending-kill"
            | "caller-socketpair-kill"
            | "caller-sendto-kill"
    );
    if !confirmed && !policy.contains("memfd-") && policy != "caller-kill" {
        filter_syscall(libc::SYS_pidfd_open, action);
    }
    forbid_caller_positive_pid_kill();
    let mut request = bwrap_request("exit 42", 10_000);
    if policy.contains("memfd-") {
        // Supply the resolver directly; its pre-existing snapshot memfd is not under test.
        grant_resolver_input(&mut request);
    }
    let mut process = spawn(request, Default::default()).expect("legacy spawn under pidfd denial");
    assert_eq!(process.wait().expect("wait"), WaitResult::Exited(42));
    assert_eq!(process.process_tree_exit_confirmed(), confirmed);
    assert_eq!(
        process
            .warnings()
            .iter()
            .any(|message| message.contains("pidfd_open")),
        !confirmed
    );
    if policy.starts_with("probe-") {
        assert_namespace_retired_after_kill_or_launcher_crash();
    }
}

fn assert_native_probe_assets(test_name: &str) {
    use std::process::Command;

    const ASSET: &str = "MXC_BWRAP_NATIVE_ASSET_CASE";
    if let Ok(case) = std::env::var(ASSET) {
        let mut process =
            spawn(bwrap_request("exit 42", 10_000), Default::default()).expect("relocated SDK");
        assert_eq!(
            process.wait().expect("relocated wait"),
            WaitResult::Exited(42)
        );
        assert_eq!(process.process_tree_exit_confirmed(), case == "present");
        assert_eq!(
            process
                .warnings()
                .iter()
                .any(|message| message.contains("namespace init exit helper")),
            case != "present",
        );
        return;
    }
    let executable = std::env::current_exe().unwrap();
    let directory = tempfile::tempdir_in(executable.parent().unwrap()).unwrap();
    for case in ["present", "missing", "not-executable"] {
        let root = directory.path().join(case);
        std::fs::create_dir(&root).unwrap();
        let relocated = root.join("sdk-tests");
        std::fs::hard_link(&executable, &relocated).unwrap();
        if case != "missing" {
            let helper = root.join("mxc-process-probe");
            std::fs::copy(executable.with_file_name("mxc-process-probe"), &helper).unwrap();
            std::fs::set_permissions(
                &helper,
                std::os::unix::fs::PermissionsExt::from_mode(if case == "present" {
                    0o755
                } else {
                    0o644
                }),
            )
            .unwrap();
        }
        let output = Command::new(relocated)
            .args(["--include-ignored", "--exact", test_name, "--nocapture"])
            .env(ASSET, case)
            .output()
            .unwrap();
        assert_one_test_passed(output);
    }
}

fn assert_pending_preparations_bounded() {
    use std::sync::mpsc;

    const REQUESTS: usize = 32;
    let (listener_tx, listener_rx) = mpsc::sync_channel(1);
    let (finished_tx, finished_rx) = mpsc::channel();
    let (next_tx, next_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        listener_tx
            .send(SyscallListener::install(&[libc::SYS_execve]))
            .unwrap();
        std::thread::scope(|scope| {
            for _ in 0..REQUESTS {
                if next_rx.recv().is_err() {
                    break;
                }
                let finished = finished_tx.clone();
                scope.spawn(move || {
                    let result = spawn(bwrap_request("exit 42", 10_000), Default::default())
                        .map_err(|error| error.to_string())
                        .and_then(|mut process| process.wait().map_err(|error| error.to_string()));
                    finished.send(result).unwrap();
                });
            }
        });
    });
    let listener = listener_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let mut remaining = REQUESTS;
    let mut start_next = || {
        if remaining > 0 {
            next_tx.send(()).unwrap();
            remaining -= 1;
        }
    };
    start_next();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut held = Vec::new();
    let mut outcomes = Vec::new();
    while outcomes.len() < REQUESTS && Instant::now() < deadline {
        for result in finished_rx.try_iter() {
            outcomes.push(result);
            start_next();
        }
        if outcomes.len() == REQUESTS {
            break;
        }
        let Some(notification) = listener.receive() else {
            continue;
        };
        let name = std::fs::read_to_string(format!("/proc/{}/comm", notification.pid)).unwrap();
        if name.trim() == "mxc-pidfd-owner" {
            assert_eq!(process_parent(notification.pid), std::process::id());
            held.push(notification);
            // Serialize capability probes, not the suspended observer preparations.
            start_next();
        } else {
            listener.respond(&notification, None);
        }
    }
    let returned_while_suspended = outcomes.len();
    drop(next_tx);
    for notification in &held {
        listener.respond(notification, Some(libc::EPERM));
    }
    let cleanup_deadline = Instant::now() + Duration::from_secs(5);
    while !worker.is_finished() {
        assert!(
            Instant::now() < cleanup_deadline,
            "preparation callers did not settle"
        );
        if let Some(notification) = listener.receive() {
            listener.respond(&notification, Some(libc::EPERM));
        }
    }
    worker.join().expect("bounded preparation callers");
    for notification in &held {
        assert_child_reaped(notification.pid);
    }
    assert_eq!(
        returned_while_suspended,
        REQUESTS,
        "every public spawn must return before releasing {} held helpers: {outcomes:?}",
        held.len(),
    );
    assert!(outcomes.iter().all(Result::is_err), "{outcomes:?}");
    assert_eq!(
        held.len(),
        16,
        "stalled preparations must fill, but not exceed, the shared capacity",
    );
    assert!(
        outcomes.iter().any(|result| result
            .as_ref()
            .is_err_and(|error| { error.contains("startup cleanup slots are still occupied") })),
        "excess requests must report startup capacity exhaustion: {outcomes:?}",
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let owners = std::fs::read_dir("/proc/self/task")
            .unwrap()
            .filter(|task| {
                std::fs::read_to_string(task.as_ref().unwrap().path().join("comm"))
                    .is_ok_and(|name| name.trim() == "mxc-pidfd-owner")
            })
            .count();
        if owners == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{owners} probe owners did not exit"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut recovered =
        spawn(bwrap_request("exit 42", 10_000), Default::default()).expect("capacity recovers");
    assert_eq!(recovered.wait().unwrap(), WaitResult::Exited(42));
    assert!(recovered.process_tree_exit_confirmed());
}

fn assert_startup_has_no_post_authorization_signal_calls() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};

    let mut request = bwrap_request("exit 42", 10_000);
    grant_resolver_input(&mut request);
    let returned = Arc::new(AtomicBool::new(false));
    let worker_returned = Arc::clone(&returned);
    let (listener_tx, listener_rx) = mpsc::sync_channel(1);
    let (finished_tx, finished_rx) = mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        // SAFETY: gettid has no pointer arguments.
        let caller = u32::try_from(unsafe { libc::syscall(libc::SYS_gettid) }).unwrap();
        listener_tx
            .send((
                SyscallListener::install(&[
                    libc::SYS_write,
                    libc::SYS_sendto,
                    libc::SYS_rt_sigprocmask,
                ]),
                caller,
            ))
            .unwrap();
        deny_caller_group_kill();
        forbid_caller_positive_pid_kill();
        let process = spawn(request, Default::default());
        worker_returned.store(true, Ordering::Release);
        let outcome = process
            .map_err(|error| error.to_string())
            .and_then(|mut process| {
                process
                    .wait()
                    .map_err(|error| error.to_string())
                    .map(|result| (result, process.process_tree_exit_confirmed()))
            });
        finished_tx.send(outcome).unwrap();
    });
    let (listener, caller) = listener_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut authorized = false;
    let mut late_signal_call = false;
    let caller_task = std::path::PathBuf::from(format!("/proc/self/task/{caller}"));
    let mut outcome = None;
    loop {
        if outcome.is_none() {
            match finished_rx.try_recv() {
                Ok(result) => outcome = Some(result),
                Err(mpsc::TryRecvError::Disconnected) => panic!("startup policy worker exited"),
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        // pthread teardown also changes the signal mask after sending the result.
        if outcome.is_some() && !caller_task.try_exists().expect("observe worker exit") {
            break;
        }
        assert!(Instant::now() < deadline, "startup signal-policy deadline");
        let Some(notification) = listener.receive() else {
            continue;
        };
        let syscall = libc::c_long::from(notification.data.nr);
        if notification.pid == caller {
            if matches!(syscall, libc::SYS_write | libc::SYS_sendto)
                && notification.data.args[0] > 2
                && notification.data.args[2] == 1
            {
                let target =
                    std::fs::read_link(format!("/proc/self/fd/{}", notification.data.args[0]))
                        .expect("live startup channel");
                let target = target.to_string_lossy();
                if target.starts_with("pipe:[") || target.starts_with("socket:[") {
                    authorized = true;
                }
            } else if syscall == libc::SYS_rt_sigprocmask
                && notification.data.args[0] == libc::SIG_SETMASK as u64
                && authorized
                && !returned.load(Ordering::Acquire)
            {
                late_signal_call = true;
                listener.respond(&notification, Some(libc::EPERM));
                continue;
            }
        }
        listener.respond(&notification, None);
    }
    worker.join().expect("startup policy worker");
    assert!(authorized, "the authorization write was not observed");
    let (result, confirmed) = outcome
        .expect("startup policy worker result")
        .expect("authorization must not report a later signal error");
    assert_eq!(result, WaitResult::Exited(42));
    assert!(confirmed);
    assert!(
        !late_signal_call,
        "fallible signal work followed authorization"
    );
}

fn assert_observer_survives_host_terminal_signals() {
    use nix::sys::signal::{killpg, sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};
    use nix::unistd::{setpgid, Pid};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static HANDLED: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn handled(_: libc::c_int) {
        HANDLED.fetch_add(1, Ordering::Relaxed);
    }
    let group = Pid::from_raw(i32::try_from(std::process::id()).unwrap());
    setpgid(Pid::from_raw(0), group).expect("isolate this fixture's process group");
    let signals = [
        Signal::SIGHUP,
        Signal::SIGINT,
        Signal::SIGQUIT,
        Signal::SIGTERM,
    ];
    let action = SigAction::new(
        SigHandler::Handler(handled),
        SaFlags::empty(),
        SigSet::empty(),
    );
    for signal in signals {
        // SAFETY: the fixture handler only updates a lock-free atomic.
        unsafe { sigaction(signal, &action) }.expect("install fixture signal handler");
    }
    let mut process = spawn(bwrap_request("sleep 30", 30_000), Default::default()).unwrap();
    for signal in signals {
        killpg(group, signal).expect("signal only this fixture's process group");
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while HANDLED.load(Ordering::Relaxed) < signals.len() {
        assert!(
            Instant::now() < deadline,
            "fixture did not handle its signals"
        );
        std::thread::yield_now();
    }
    process.kill().expect("cancel the fixture workload");
    assert!(
        matches!(process.wait().expect("wait after terminal signals"), WaitResult::Exited(code) if code != 0)
    );
    assert!(process.process_tree_exit_confirmed());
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

const POLL_SYSCALLS: &[libc::c_long] = &[
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm"))]
    libc::SYS_poll,
    libc::SYS_ppoll,
];

fn assert_probe_notification_policy(policy: &str) {
    use std::sync::mpsc;

    let directory = tempfile::tempdir_in("/tmp").expect("notification fixture directory");
    let marker = directory.path().join("workload-ran");
    let worker_marker = marker.clone();
    let (listener_tx, listener_rx) = mpsc::sync_channel(1);
    let (finished_tx, finished_rx) = mpsc::sync_channel(1);
    let worker_policy = policy.to_owned();
    let worker = std::thread::spawn(move || {
        let late = worker_policy == "late-exec-stall";
        let mut existing = late.then(|| {
            let mut process = spawn(bwrap_request("exit 42", 10_000), Default::default()).unwrap();
            observe_launcher_exit(|| process.try_wait());
            process
        });
        let _streams = existing.as_mut().map(|process| {
            (
                process.take_stdout().expect("stdout"),
                process.take_stderr().expect("stderr"),
            )
        });
        let syscall = match worker_policy.as_str() {
            "timer-stall" | "timer-disarm-kill" => libc::SYS_setitimer,
            "caller-setfd-kill" => libc::SYS_fcntl,
            "poll-eintr" => libc::SYS_ppoll,
            "setpgid-unused" => libc::SYS_setpgid,
            "deferred-launcher" | "exited-launcher" => libc::SYS_close_range,
            "fork-without-exec" => libc::SYS_pidfd_open,
            _ => libc::SYS_execve,
        };
        let syscalls = if worker_policy == "poll-eintr" {
            POLL_SYSCALLS
        } else {
            std::slice::from_ref(&syscall)
        };
        listener_tx
            .send(SyscallListener::install(syscalls))
            .unwrap();
        if matches!(
            worker_policy.as_str(),
            "deferred-launcher" | "exited-launcher"
        ) {
            deny_caller_group_kill();
        }
        if worker_policy != "fork-without-exec" {
            forbid_caller_positive_pid_kill();
        }
        let started = Instant::now();
        let command = if worker_policy == "exited-launcher" {
            format!("touch '{}'; sleep 60", worker_marker.display())
        } else if matches!(
            worker_policy.as_str(),
            "timer-disarm-kill" | "deferred-launcher"
        ) {
            format!("touch '{}'; exit 42", worker_marker.display())
        } else {
            "exit 42".to_owned()
        };
        let process = existing.map(Ok).unwrap_or_else(|| {
            spawn(
                bwrap_request(
                    &command,
                    if worker_policy == "fork-without-exec" {
                        2000
                    } else {
                        10_000
                    },
                ),
                Default::default(),
            )
        });
        let outcome = process
            .map_err(|error| error.to_string())
            .and_then(|mut process| {
                process
                    .wait()
                    .map_err(|error| error.to_string())
                    .map(|result| {
                        (
                            result,
                            process.process_tree_exit_confirmed(),
                            process.warnings(),
                        )
                    })
            });
        finished_tx.send((outcome, started.elapsed())).unwrap();
    });
    let listener = listener_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut outcome = None;
    let mut held = None;
    let mut stopped = None;
    let mut blocked_namespace = None;
    let mut denied = 0;
    let mut timer_calls = 0;
    struct InheritedDescriptors {
        pid: libc::pid_t,
        release: OwnedFd,
    }
    impl Drop for InheritedDescriptors {
        fn drop(&mut self) {
            nix::unistd::write(&self.release, &[1]).expect("release forked fixture");
            let mut status = 0;
            // SAFETY: this is the fixture's own direct child.
            assert_eq!(unsafe { libc::waitpid(self.pid, &mut status, 0) }, self.pid);
            assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
        }
    }
    let mut inherited = None;
    while Instant::now() < deadline {
        match finished_rx.try_recv() {
            Ok(result) => {
                outcome = Some(result);
                break;
            }
            Err(mpsc::TryRecvError::Disconnected) => panic!("probe policy worker exited"),
            Err(mpsc::TryRecvError::Empty) => {}
        }
        let Some(notification) = listener.receive() else {
            continue;
        };
        let name = std::fs::read_to_string(format!("/proc/{}/comm", notification.pid)).unwrap();
        let target = match policy {
            "late-exec-stall" => true,
            "caller-setfd-kill" => {
                name.trim() == "mxc-pidfd-owner"
                    && notification.data.args[1] == libc::F_SETFD as u64
            }
            "exec-stall" | "exec-eacces" | "exec-eperm" | "exec-enoent" | "exec-enoexec"
            | "exec-kill" => name.trim() == "mxc-pidfd-owner",
            "deferred-launcher" | "exited-launcher" => {
                notification.data.args[0] == 2 && is_process_probe(notification.pid)
            }
            _ => is_process_probe(notification.pid),
        };
        if !target {
            listener.respond(&notification, None);
            continue;
        }
        if policy == "fork-without-exec" {
            assert!(inherited.is_none(), "one held fork");
            let (read, write) =
                nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).expect("fork fixture pipe");
            // SAFETY: the child performs only async-signal-safe operations before _exit.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                unsafe {
                    libc::close(write.as_raw_fd());
                    let mut byte = 0_u8;
                    let count = loop {
                        let count = libc::read(read.as_raw_fd(), (&raw mut byte).cast(), 1);
                        if count >= 0 || *libc::__errno_location() != libc::EINTR {
                            break count;
                        }
                    };
                    libc::_exit(if count == 1 { 0 } else { 1 });
                }
            }
            assert!(pid > 0, "{}", io::Error::last_os_error());
            drop(read);
            inherited = Some(InheritedDescriptors {
                pid,
                release: write,
            });
            listener.respond(&notification, None);
            continue;
        }
        if policy == "timer-disarm-kill" {
            timer_calls += 1;
            if timer_calls == 1 {
                listener.respond(&notification, None);
            } else {
                assert_eq!(timer_calls, 2, "one timer installation and one disarm");
                denied += 1;
                signal_process(&pin_process(notification.pid), libc::SIGSYS);
            }
            continue;
        }
        if matches!(policy, "exec-kill" | "caller-setfd-kill") {
            denied += 1;
            signal_process(&pin_process(notification.pid), libc::SIGSYS);
            continue;
        }
        if policy == "poll-eintr" {
            let error = if denied == 0 {
                denied += 1;
                Some(libc::EINTR)
            } else {
                None
            };
            listener.respond(&notification, error);
            continue;
        }
        if matches!(policy, "deferred-launcher" | "exited-launcher") {
            assert!(stopped.is_none(), "one failed launcher");
            let launcher = other_sdk_child(notification.pid);
            assert_eq!(process_parent(launcher), std::process::id());
            let children =
                std::fs::read_to_string(format!("/proc/{launcher}/task/{launcher}/children"))
                    .expect("blocked namespace init");
            let children: Vec<u32> = children
                .split_whitespace()
                .map(|pid| pid.parse().unwrap())
                .collect();
            assert_eq!(children.len(), 1, "one blocked namespace init");
            let child = if policy == "exited-launcher" {
                children[0]
            } else {
                blocked_namespace = Some(pin_process(children[0]));
                launcher
            };
            let file = pin_process(child);
            signal_process(&file, libc::SIGSTOP);
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let status = std::fs::read_to_string(format!("/proc/{child}/status"))
                    .expect("stopped startup process");
                if status.lines().any(|line| {
                    line.strip_prefix("State:")
                        .is_some_and(|state| state.trim_start().starts_with('T'))
                }) {
                    break;
                }
                assert!(Instant::now() < deadline, "launcher did not stop");
                std::thread::sleep(Duration::from_millis(1));
            }
            if policy == "exited-launcher" {
                signal_process(&pin_process(launcher), libc::SIGKILL);
            }
            stopped = Some((child, file));
            signal_process(&pin_process(notification.pid), libc::SIGSYS);
            continue;
        }
        let errno = match policy {
            "exec-eacces" => Some(libc::EACCES),
            "exec-eperm" => Some(libc::EPERM),
            "exec-enoent" => Some(libc::ENOENT),
            "exec-enoexec" => Some(libc::ENOEXEC),
            _ => None,
        };
        if let Some(errno) = errno {
            denied += 1;
            listener.respond(&notification, Some(errno));
        } else {
            assert!(held.is_none(), "multiple suspended native calls");
            let parent = process_parent(notification.pid);
            let child = if parent == std::process::id() {
                notification.pid
            } else {
                parent
            };
            assert_eq!(
                process_parent(child),
                std::process::id(),
                "watch a direct SDK child"
            );
            held = Some((notification, child));
        }
    }
    let bounded = outcome.is_some();
    if let Some((notification, _)) = &held {
        if let Err(error) = listener.try_respond(notification, Some(libc::EPERM)) {
            assert_eq!(error.raw_os_error(), Some(libc::ENOENT), "{error}");
        }
    }
    if let Some((_, file)) = &stopped {
        signal_process(file, libc::SIGCONT);
        std::thread::sleep(Duration::from_millis(50));
        let ran = marker.exists();
        signal_process(file, libc::SIGKILL);
        if let Some(namespace) = &blocked_namespace {
            signal_process(namespace, libc::SIGKILL);
        }
        assert!(
            !ran,
            "deferred cleanup must keep the resumed launcher unauthorized",
        );
    }
    let (result, elapsed) = outcome.unwrap_or_else(|| {
        finished_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("released policy worker")
    });
    worker.join().expect("probe policy worker");
    if let Some(inherited) = inherited {
        // SAFETY: WNOHANG observes only this fixture's direct child.
        assert_eq!(
            unsafe { libc::waitpid(inherited.pid, std::ptr::null_mut(), libc::WNOHANG) },
            0,
            "startup must finish while the unrelated fork still holds its descriptors"
        );
        drop(inherited);
    }
    if let Some((_, child)) = &held {
        assert_child_reaped(*child);
    }
    if let Some((child, _)) = &stopped {
        assert_child_reaped(*child);
    }
    assert!(
        bounded,
        "SDK call did not return while {policy} remained suspended"
    );
    if matches!(policy, "deferred-launcher" | "exited-launcher") {
        assert!(
            stopped.is_some(),
            "the pending workload launcher was not stopped"
        );
        let error = result.expect_err("failed preparation must reject startup");
        if policy == "deferred-launcher" {
            assert!(
                error.contains("Bubblewrap startup did not exit within 2 seconds"),
                "{error}"
            );
        }
        assert!(
            error.contains("failed to terminate Bubblewrap startup"),
            "{error}"
        );
    } else if policy == "timer-disarm-kill" {
        assert_eq!(timer_calls, 2);
        assert_eq!(denied, 1);
        let error = result.expect_err("failed timer disarm must reject startup");
        assert!(error.contains("SIGSYS"), "{error}");
        assert!(
            !marker.exists(),
            "mandatory preparation admitted the workload"
        );
    } else if matches!(policy, "timer-stall" | "exec-stall") {
        assert!(held.is_some(), "the native syscall was never suspended");
        let error = result.expect_err("suspended preparation must reject startup");
        assert!(
            error.contains("namespace init exit") || error.contains("process probe startup"),
            "{error}"
        );
        assert!(elapsed < Duration::from_secs(9), "{elapsed:?}: {error}");
    } else {
        let (result, confirmed, warnings) = result.expect("compatible spawn and terminal wait");
        assert_eq!(result, WaitResult::Exited(42));
        if policy.starts_with("exec-") {
            assert!(
                denied > 0,
                "native payload execution must actually be denied"
            );
            assert!(!confirmed);
            assert!(
                warnings
                    .iter()
                    .any(|warning| warning.contains("namespace init exit helper")),
                "{warnings:?}"
            );
        } else {
            assert!(held.is_none(), "unexpected native syscall in {policy}");
            assert!(confirmed);
            if policy == "caller-setfd-kill" {
                // SAFETY: this reads the fixture's unchanged dumpability.
                assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 1);
            } else if policy == "poll-eintr" {
                assert_eq!(denied, 1, "interrupt the observer's poll once");
            }
        }
    }
}

fn assert_observer_confirmation_failure(policy: &str) {
    use std::sync::mpsc;

    let timeout = policy.contains("timeout-");
    let fatal = policy.ends_with("-kill");
    let pty = policy.starts_with("pty-");
    let (listener_tx, listener_rx) = mpsc::sync_channel(1);
    let (terminal_tx, terminal_rx) = mpsc::sync_channel(1);
    let (finished_tx, finished_rx) = mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        listener_tx
            .send(SyscallListener::install(POLL_SYSCALLS))
            .unwrap();
        let request = if timeout {
            bwrap_request("sleep 60", 50)
        } else {
            bwrap_request("exit 42", 10_000)
        };
        let mut process = LifecycleProcess::spawn(request, pty);
        if timeout {
            observe_workload_timeout(|| process.try_wait());
        } else {
            observe_launcher_exit(|| process.try_wait());
        }
        terminal_tx.send(()).unwrap();
        let error = process.wait().expect_err("confirmation must fail");
        assert_eq!(error.kind(), ErrorKind::Other);
        assert!(
            error
                .to_string()
                .contains("could not wait for namespace init"),
            "{error}"
        );
        assert!(
            error.to_string().contains(if fatal {
                "SIGSYS"
            } else {
                "Operation not permitted"
            }),
            "{error}",
        );
        if let LifecycleProcess::Pipes(process) = &process {
            assert!(!process.process_tree_exit_confirmed());
        }
        let repeated = process
            .wait()
            .expect_err("confirmation failure must persist");
        assert_eq!(repeated.kind(), error.kind());
        assert_eq!(repeated.to_string(), error.to_string());
        finished_tx.send(()).unwrap();
    });
    let listener = listener_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut held: Option<libc::seccomp_notif> = None;
    let mut terminal = false;
    let mut injected = false;
    loop {
        assert!(
            Instant::now() < deadline,
            "confirmation fixture did not finish"
        );
        match finished_rx.try_recv() {
            Ok(()) => break,
            Err(mpsc::TryRecvError::Disconnected) => panic!("confirmation fixture worker exited"),
            Err(mpsc::TryRecvError::Empty) => {}
        }
        if !terminal && terminal_rx.try_recv().is_ok() {
            terminal = true;
        }
        if terminal {
            if let Some(notification) = held.take() {
                if fatal {
                    let process = pin_process(notification.pid);
                    signal_process(&process, libc::SIGSYS);
                } else {
                    listener.respond(&notification, Some(libc::EPERM));
                }
                injected = true;
            }
        }
        let Some(notification) = listener.receive() else {
            continue;
        };
        if is_process_probe(notification.pid) {
            assert!(held.is_none() && !injected, "one native confirmation poll");
            held = Some(notification);
        } else {
            listener.respond(&notification, None);
        }
    }
    worker.join().expect("confirmation fixture worker");
    assert!(injected, "the native confirmation syscall was not faulted");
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
            "pty-timeout-errno",
            "pty-timeout-kill",
            "pty-exit-errno",
            "pty-exit-kill",
            "late-socketpair-errno",
            "late-socketpair-kill",
            "late-emfile",
            "late-poll-kill",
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
    if policy.starts_with("timeout-") || policy.starts_with("exit-") || policy.starts_with("pty-") {
        if !prepare_seccomp_fixture(false) {
            return;
        }
        let mut warmup = spawn(bwrap_request("true", 10_000), Default::default()).unwrap();
        assert_eq!(warmup.wait().unwrap(), WaitResult::Exited(0));
        if !warmup.process_tree_exit_confirmed() {
            assert!(
                !std::env::var("MXC_BWRAP_TESTS_REQUIRE_EXECUTION").is_ok_and(|value| value != "0"),
                "strict mode: pidfd confirmation is required: {:?}",
                warmup.warnings(),
            );
            println!("SKIPPED: pidfd confirmation is unavailable");
            return;
        }
        assert_observer_confirmation_failure(&policy);
        return;
    }
    let dumpable_parent = policy.starts_with("dumpable-parent-");
    let shared_tmpdir = policy == "shared-tmpdir";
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
    } else {
        bwrap_request("exit 42", 10_000)
    };
    let bootstrap_watch = shared_tmpdir.then(|| {
        use std::os::unix::ffi::OsStrExt;

        // SAFETY: this creates a new, nonblocking descriptor owned by the fixture.
        let descriptor = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        assert!(descriptor >= 0, "{}", io::Error::last_os_error());
        // SAFETY: this takes ownership of the validated new descriptor.
        let watcher = unsafe { std::fs::File::from_raw_fd(descriptor) };
        let path = std::ffi::CString::new(temporary.as_os_str().as_bytes()).unwrap();
        assert!(
            // SAFETY: the live descriptor and NUL-terminated path remain valid.
            unsafe {
                libc::inotify_add_watch(
                    watcher.as_raw_fd(),
                    path.as_ptr(),
                    libc::IN_CREATE | libc::IN_MOVED_TO,
                )
            } >= 0,
            "{}",
            io::Error::last_os_error()
        );
        watcher
    });
    let mut process =
        spawn(request, Default::default()).expect("spawn before denying confirmation");
    if let Some(mut watcher) = bootstrap_watch {
        let mut events = [0; 4096];
        loop {
            let count = match watcher.read(&mut events) {
                Ok(count) => count,
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => panic!("read bootstrap filesystem events: {error}"),
            };
            assert_ne!(count, 0, "bootstrap watcher closed unexpectedly");
            let mut cursor = 0;
            while cursor < count {
                let header_size = std::mem::size_of::<libc::inotify_event>();
                assert!(count - cursor >= header_size);
                // SAFETY: the initialized record header fits, but need not be aligned.
                let event = unsafe {
                    std::ptr::read_unaligned(
                        events[cursor..].as_ptr().cast::<libc::inotify_event>(),
                    )
                };
                assert_eq!(
                    event.mask & libc::IN_Q_OVERFLOW,
                    0,
                    "filesystem events lost"
                );
                assert!(
                    event.mask & libc::IN_ISDIR != 0
                        || event.mask & (libc::IN_CREATE | libc::IN_MOVED_TO) == 0,
                    "observer bootstrap published a temporary filename"
                );
                cursor += header_size + usize::try_from(event.len).unwrap();
                assert!(cursor <= count);
            }
        }
    }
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
    observe_launcher_exit(|| process.try_wait());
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
    let mut full = Vec::new();
    match policy.as_str() {
        "late-socketpair-errno" => filter_caller_syscall(
            libc::SYS_socketpair,
            libc::SECCOMP_RET_ERRNO | libc::EMFILE as u32,
        ),
        "late-socketpair-kill" => {
            filter_caller_syscall(libc::SYS_socketpair, libc::SECCOMP_RET_KILL_PROCESS)
        }
        "late-poll-kill" => {
            for syscall in [
                #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm"))]
                libc::SYS_poll,
                libc::SYS_ppoll,
            ] {
                filter_syscall(syscall, libc::SECCOMP_RET_KILL_PROCESS);
            }
        }
        "late-emfile" => {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: the initialized limit belongs only to this re-executed fixture.
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
                0
            );
            limit.rlim_cur = limit.rlim_cur.min(256);
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
            loop {
                match std::fs::File::open("/dev/null") {
                    Ok(file) => full.push(file),
                    Err(error) if error.raw_os_error() == Some(libc::EMFILE) => break,
                    Err(error) => panic!("fill descriptor table: {error}"),
                }
            }
        }
        policy => panic!("unexpected late confirmation policy: {policy}"),
    }
    forbid_caller_positive_pid_kill();
    let result = process.wait();
    drop(full);
    assert_eq!(
        result.expect("confirmation uses preallocated resources"),
        WaitResult::Exited(42)
    );
    assert!(process.process_tree_exit_confirmed());
}
