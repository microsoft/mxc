// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use mxc_sdk::v1::{
    spawn, spawn_with_pty, ContainerRequest, FilesystemPolicy, MxcProcess, MxcPtyProcess,
    WaitResult,
};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub fn bwrap_available() -> bool {
    match mxc_sdk::bwrap_common::bwrap_version::probe_bwrap() {
        Ok(_) => true,
        Err(error) => {
            assert!(!strict(), "strict mode: {error}");
            println!("SKIPPED: {error}");
            false
        }
    }
}

fn strict() -> bool {
    std::env::var("MXC_BWRAP_TESTS_REQUIRE_EXECUTION").is_ok_and(|value| value != "0")
}

pub(crate) fn unprivileged_bwrap_available() -> bool {
    if nix::unistd::geteuid().is_root() {
        assert!(!strict(), "strict mode: an unprivileged caller is required");
        println!("SKIPPED: an unprivileged caller is required");
        return false;
    }
    bwrap_available()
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

enum Process {
    Pipes(MxcProcess),
    Pty(Arc<MxcPtyProcess>),
}

impl Process {
    fn spawn(request: ContainerRequest, pty: bool) -> (Self, Box<dyn Write + Send>) {
        if pty {
            let process = spawn_with_pty(request, Default::default()).expect("PTY spawn");
            let writer = process.take_writer().expect("PTY input");
            (Self::Pty(Arc::new(process)), writer)
        } else {
            let mut process = spawn(request, Default::default()).expect("pipe spawn");
            let writer = process.take_stdin().expect("pipe input");
            (Self::Pipes(process), writer)
        }
    }

    fn reader(&mut self) -> Box<dyn Read + Send> {
        match self {
            Self::Pipes(process) => process.take_stdout().expect("stdout"),
            Self::Pty(process) => process.try_clone_reader().expect("PTY output"),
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

    fn wait(&mut self) -> io::Result<WaitResult> {
        match self {
            Self::Pipes(process) => process.wait(),
            Self::Pty(process) => process.wait(),
        }
    }

    fn try_wait(&mut self) -> io::Result<Option<i32>> {
        match self {
            Self::Pipes(process) => process.try_wait(),
            Self::Pty(process) => process.try_wait(),
        }
    }
}

pub(crate) fn open_fifo_reader(fifo: &Path) -> std::fs::File {
    use nix::sys::stat::Mode;
    use std::os::unix::fs::OpenOptionsExt;

    nix::unistd::mkfifo(fifo, Mode::S_IRUSR | Mode::S_IWUSR).expect("FIFO");
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(fifo)
        .expect("FIFO reader")
}

pub(crate) fn descendant_with_fifo(pid: u32, fifo: &Path) -> u32 {
    if std::fs::read_link(format!("/proc/{pid}/fd/3")).is_ok_and(|path| path == fifo) {
        return pid;
    }
    let children = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .expect("live fixture's children");
    for child in children.split_whitespace() {
        let found = descendant_with_fifo(child.parse().expect("child PID"), fifo);
        if found != 0 {
            return found;
        }
    }
    0
}

pub(crate) struct TracedExit {
    pid: libc::pid_t,
    released: bool,
}

impl TracedExit {
    pub(crate) fn attach(pid: u32) -> Option<Self> {
        let pid: libc::pid_t = pid.try_into().expect("tracee PID");
        // SAFETY: this is the fixture's descendant; EXITKILL also protects failed assertions.
        let attached = unsafe {
            libc::ptrace(
                libc::PTRACE_SEIZE,
                pid,
                0,
                libc::PTRACE_O_TRACEEXIT | libc::PTRACE_O_EXITKILL,
            )
        };
        if attached == 0 {
            Some(Self {
                pid,
                released: false,
            })
        } else {
            let error = io::Error::last_os_error();
            assert_eq!(error.raw_os_error(), Some(libc::EPERM), "{error}");
            assert!(!strict(), "strict mode: ptrace is required: {error}");
            println!("SKIPPED: cannot trace this fixture's descendant: {error}");
            None
        }
    }

    pub(crate) fn await_exit_stop(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut status = 0;
            // SAFETY: observe only the descendant attached by this thread.
            let waited =
                unsafe { libc::waitpid(self.pid, &mut status, libc::__WALL | libc::WNOHANG) };
            if waited == self.pid {
                assert!(libc::WIFSTOPPED(status), "tracee status: {status:#x}");
                if status >> 16 == libc::PTRACE_EVENT_EXIT {
                    return;
                }
                // SAFETY: this thread owns the tracee; resume incidental stops before its exit event.
                assert_eq!(
                    unsafe { libc::ptrace(libc::PTRACE_CONT, self.pid, 0, 0) },
                    0,
                    "{}",
                    io::Error::last_os_error()
                );
            }
            assert!(waited >= 0, "{}", io::Error::last_os_error());
            assert!(
                Instant::now() < deadline,
                "descendant did not reach exit stop"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    pub(crate) fn release(mut self) {
        // SAFETY: this thread owns the tracee, stopped at its exit event.
        assert_eq!(
            unsafe { libc::ptrace(libc::PTRACE_CONT, self.pid, 0, 0) },
            0,
            "{}",
            io::Error::last_os_error()
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut status = 0;
            // SAFETY: collect this thread's final ptrace notification so init can reap its child.
            let waited =
                unsafe { libc::waitpid(self.pid, &mut status, libc::__WALL | libc::WNOHANG) };
            if waited == self.pid {
                self.released = true;
                assert!(libc::WIFSIGNALED(status), "tracee status: {status:#x}");
                return;
            }
            assert!(waited >= 0, "{}", io::Error::last_os_error());
            assert!(Instant::now() < deadline, "tracee did not finish exiting");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Drop for TracedExit {
    fn drop(&mut self) {
        if !self.released {
            // SAFETY: release a still-attached fixture if an assertion fails.
            unsafe {
                libc::ptrace(libc::PTRACE_DETACH, self.pid, 0, libc::SIGKILL);
            }
        }
    }
}

pub fn assert_namespace_retired_after_kill_or_launcher_crash(test_name: &str) {
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;
    use std::sync::mpsc;

    if !unprivileged_bwrap_available() {
        return;
    }
    let Some(mode) = isolated_cases(
        test_name,
        "MXC_BWRAP_NAMESPACE_WAIT_FIXTURE",
        &["wait", "poll", "drop", "deadline"],
    ) else {
        return;
    };
    let actions: &[&str] = match mode.as_str() {
        "drop" => &["drop"],
        "deadline" => &["exit", "kill", "timeout"],
        _ => &["kill", "crash", "timeout"],
    };
    for pty in [false, true] {
        for &action in actions {
            let directory = tempfile::tempdir_in("/tmp").expect("fixture directory");
            let fifo = directory.path().join("descendant.fifo");
            let mut fifo_reader = open_fifo_reader(&fifo);
            let finish = if action == "exit" {
                "read -r ready; exit 0"
            } else {
                "wait"
            };
            let command = format!(
                "(exec 3>'{}'; printf R; exec sleep 30) & {finish}",
                fifo.display()
            );
            let (mut process, mut input) = Process::spawn(
                bwrap_request(&command, if action == "timeout" { 500 } else { 10_000 }),
                pty,
            );
            let mut ready = [0];
            process.reader().read_exact(&mut ready).expect("readiness");
            if let Process::Pipes(process) = &mut process {
                drop(process.take_stderr());
            }
            assert_eq!(&ready, b"R");
            let descendant = descendant_with_fifo(process.id(), &fifo);
            assert_ne!(descendant, 0, "find the descendant holding the FIFO");
            let Some(trace) = TracedExit::attach(descendant) else {
                process.kill().expect("kill unsupported fixture");
                process.wait().expect("wait for unsupported fixture");
                return;
            };
            if action == "exit" {
                input.write_all(b"go\n").expect("release command to exit");
            }
            drop(input);
            match action {
                "kill" => process.kill().expect("public kill"),
                "crash" => kill(
                    Pid::from_raw(process.id().try_into().expect("launcher PID")),
                    Signal::SIGKILL,
                )
                .expect("kill this fixture's launcher"),
                "exit" | "timeout" => {}
                "drop" => {
                    // Dropping a live handle kills the sandbox and must wait for its namespace.
                    let (dropped, finished) = mpsc::channel();
                    let worker = std::thread::spawn(move || {
                        drop(process);
                        dropped.send(()).expect("report drop");
                    });
                    trace.await_exit_stop();
                    assert_eq!(
                        fifo_reader.read(&mut ready).unwrap_err().kind(),
                        ErrorKind::WouldBlock,
                        "the exit-stopped descendant must still hold the FIFO"
                    );
                    let returned_early = finished.recv_timeout(Duration::from_millis(100)).is_ok();
                    trace.release();
                    if !returned_early {
                        finished
                            .recv_timeout(Duration::from_secs(5))
                            .expect("drop bound");
                    }
                    worker.join().expect("dropping worker");
                    assert!(
                        !returned_early,
                        "dropping the handle returned before namespace exit (PTY: {pty})"
                    );
                    assert_eq!(fifo_reader.read(&mut ready).expect("FIFO after drop"), 0);
                    continue;
                }
                _ => unreachable!(),
            }
            let (polled, reported) = mpsc::channel();
            let (finished, result) = mpsc::channel();
            let poll = mode == "poll";
            let terminal = match &process {
                Process::Pty(terminal) => Some(Arc::clone(terminal)),
                Process::Pipes(_) => None,
            };
            let worker = std::thread::spawn(move || {
                if poll {
                    // Exit polling reports the launcher's status without waiting for cleanup.
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let status = loop {
                        match process.try_wait() {
                            Ok(None) if Instant::now() < deadline => {
                                std::thread::sleep(Duration::from_millis(1))
                            }
                            Ok(None) => break Err(io::Error::other("exit polling did not report")),
                            Ok(Some(code)) => break Ok(WaitResult::Exited(code)),
                            Err(error) if error.kind() == ErrorKind::TimedOut => {
                                break Ok(WaitResult::TimedOut)
                            }
                            Err(error) => break Err(error),
                        }
                    };
                    polled.send(status).expect("report polled status");
                }
                let started = Instant::now();
                let outcome = process.wait();
                finished
                    .send((outcome, started.elapsed()))
                    .expect("report terminal result");
                process
            });
            trace.await_exit_stop();
            assert_eq!(
                fifo_reader.read(&mut ready).unwrap_err().kind(),
                ErrorKind::WouldBlock,
                "the exit-stopped descendant must still hold the FIFO"
            );
            if mode == "deadline" {
                let (outcome, elapsed) = result
                    .recv_timeout(Duration::from_secs(10))
                    .expect("cleanup deadline");
                assert!(
                    elapsed >= Duration::from_secs(5),
                    "early cleanup deadline: {elapsed:?}"
                );
                let mut process = worker.join().expect("waiting worker");
                let error = assert_persistent_cleanup_error(
                    &mut process,
                    outcome,
                    "namespace init did not exit within",
                );
                if action == "exit" {
                    assert!(error.contains("exit code 0"), "{error}");
                }
                trace.release();
                assert_eq!(fifo_reader.read(&mut ready).expect("FIFO after release"), 0);
                continue;
            }
            let polled = poll.then(|| {
                reported
                    .recv_timeout(Duration::from_secs(5))
                    .expect("polling bound")
                    .expect("status while namespace cleanup is pending")
            });
            let early = result.recv_timeout(Duration::from_millis(100));
            let returned_early = early.is_ok();
            // Polling the PTY from another thread must not wait for its cleanup.
            let concurrent = terminal.map(|terminal| {
                let started = Instant::now();
                let status = terminal.try_wait();
                assert!(
                    started.elapsed() < Duration::from_secs(1),
                    "PTY polling waited for namespace cleanup (action: {action})"
                );
                status
            });
            trace.release();
            let (outcome, _) = early.unwrap_or_else(|_| {
                result
                    .recv_timeout(Duration::from_secs(5))
                    .expect("wait bound")
            });
            let outcome = outcome.expect("terminal wait");
            let mut process = worker.join().expect("worker");
            assert!(
                !returned_early,
                "terminal wait returned before namespace exit (PTY: {pty}, action: {action})"
            );
            if action == "timeout" {
                assert_eq!(outcome, WaitResult::TimedOut);
            } else {
                assert!(matches!(outcome, WaitResult::Exited(code) if code != 0));
            }
            assert!(polled.is_none_or(|polled| polled == outcome));
            match concurrent {
                None => {}
                Some(Ok(Some(code))) => assert_eq!(WaitResult::Exited(code), outcome),
                Some(Err(error)) if error.kind() == ErrorKind::TimedOut => {
                    assert_eq!(WaitResult::TimedOut, outcome)
                }
                Some(status) => panic!("PTY polling while wait finishes: {status:?}"),
            }
            assert_eq!(fifo_reader.read(&mut ready).expect("FIFO after wait"), 0);
            assert_eq!(process.wait().expect("repeated wait"), outcome);
        }
    }
}

fn isolated_cases(test_name: &str, variable: &str, cases: &[&str]) -> Option<String> {
    if let Ok(case) = std::env::var(variable) {
        // A nonzero limit of one also suppresses piped core collection.
        let no_core = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: only this re-executed fixture and its children are affected.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) }, 0);
        return Some(case);
    }
    for case in cases {
        let output = Command::new(std::env::current_exe().expect("test executable"))
            .args(["--include-ignored", "--exact", test_name, "--nocapture"])
            .env(variable, case)
            .output()
            .expect("isolated fixture");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed"),
            "{case}: {}\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    None
}

fn filter_syscall(syscall: libc::c_long, fd: Option<RawFd>, action: u32, flags: libc::c_ulong) {
    let instruction = |code: u32, jf: u8, k: u32| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf,
        k,
    };
    let mut program = vec![
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
        instruction(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            if fd.is_some() { 3 } else { 1 },
            syscall as u32,
        ),
    ];
    if let Some(fd) = fd {
        program.extend([
            instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 16),
            instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 1, fd as u32),
        ]);
    }
    program.extend([
        instruction(libc::BPF_RET | libc::BPF_K, 0, action),
        instruction(libc::BPF_RET | libc::BPF_K, 0, libc::SECCOMP_RET_ALLOW),
    ]);
    let filter = libc::sock_fprog {
        len: program.len().try_into().expect("filter length"),
        filter: program.as_mut_ptr(),
    };
    // SAFETY: only this isolated fixture installs the initialized filter.
    unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        assert_eq!(
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                flags,
                &filter as *const libc::sock_fprog,
            ),
            0,
            "{}",
            io::Error::last_os_error()
        );
    }
}

pub fn assert_host_policy_preserves_spawn(test_name: &str) {
    if !unprivileged_bwrap_available() {
        return;
    }
    let Some(policy) = isolated_cases(
        test_name,
        "MXC_BWRAP_HOST_POLICY_FIXTURE",
        &["fchmod", "pidfd", "late-resources", "closed-stdin"],
    ) else {
        return;
    };
    let mut warm = spawn(bwrap_request("true", 10_000), Default::default()).expect("warmup");
    assert_eq!(warm.wait().expect("warmup wait"), WaitResult::Exited(0));
    // This fixture also consumes the non-exhaustive options from outside the SDK.
    #[allow(clippy::field_reassign_with_default)]
    if policy == "closed-stdin" {
        use mxc_sdk::v1::{spawn_with_extended_options, SpawnExtendedOptions, SpawnStdio};

        // SAFETY: the isolated caller deliberately starts with closed stdin.
        assert_eq!(unsafe { libc::close(libc::STDIN_FILENO) }, 0);
        let mut options = SpawnExtendedOptions::default();
        options.stdio = SpawnStdio::Inherit;
        let mut first = spawn_with_extended_options(bwrap_request("sleep 30", 10_000), options)
            .expect("first inherited launch");
        let mut second = spawn_with_extended_options(
            bwrap_request("test ! -e /proc/self/fd/0", 10_000),
            options,
        )
        .expect("second inherited launch");
        let second_outcome = second.wait();
        let replacement = std::fs::File::open("/dev/null").expect("replacement stdin");
        // SAFETY: this caller restores only its own stdin while the first sandbox is alive.
        assert_eq!(
            unsafe { libc::dup2(replacement.as_raw_fd(), libc::STDIN_FILENO) },
            libc::STDIN_FILENO
        );
        first.kill().expect("kill first inherited launch");
        let first_outcome = first.wait();
        assert_eq!(
            second_outcome.expect("inherited closed stdin"),
            WaitResult::Exited(0)
        );
        first_outcome.expect("wait must not read replacement stdin");
        // SAFETY: query this fixture's restored stdin without transferring ownership.
        assert_ne!(
            unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_GETFD) },
            -1
        );
        return;
    }
    if policy != "late-resources" {
        filter_syscall(
            if policy == "fchmod" {
                libc::SYS_fchmod
            } else {
                libc::SYS_pidfd_open
            },
            None,
            libc::SECCOMP_RET_KILL_PROCESS,
            0,
        );
    }
    let mut process = spawn(bwrap_request("exit 42", 10_000), Default::default())
        .expect("public spawn under caller policy");
    drop(process.take_stdin());
    drop(process.take_stdout());
    drop(process.take_stderr());
    let deadline = Instant::now() + Duration::from_secs(5);
    while process.try_wait().expect("poll launcher") != Some(42) {
        assert!(Instant::now() < deadline, "launcher did not exit");
        std::thread::sleep(Duration::from_millis(1));
    }
    let mut limits = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if policy == "late-resources" {
        filter_syscall(
            libc::SYS_socketpair,
            None,
            libc::SECCOMP_RET_KILL_PROCESS,
            0,
        );
        // SAFETY: save and temporarily lower only this fixture's descriptor limit.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits), 0);
            let exhausted = libc::rlimit {
                rlim_cur: 0,
                rlim_max: limits.rlim_max,
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &exhausted), 0);
        }
    }
    let outcome = process.wait();
    if policy == "late-resources" {
        // SAFETY: restore the soft limit before reporting test failures.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limits) }, 0);
    }
    assert_eq!(outcome.expect("terminal wait"), WaitResult::Exited(42));
    assert_eq!(
        process.wait().expect("repeated wait"),
        WaitResult::Exited(42)
    );
}

pub fn assert_confirmation_failure_remains_an_error(test_name: &str) {
    if !unprivileged_bwrap_available() {
        return;
    }
    let Some(case) = isolated_cases(
        test_name,
        "MXC_BWRAP_CONFIRMATION_ERROR_FIXTURE",
        &["exit", "timeout", "pty-exit", "pty-timeout"],
    ) else {
        return;
    };
    let timeout = case.ends_with("timeout");
    let _unrelated = std::fs::File::open("/proc/self/status").expect("unrelated status descriptor");
    let (mut process, mut input) = Process::spawn(
        bwrap_request(
            if timeout {
                "sleep 30"
            } else {
                "read -r ready; exit 42"
            },
            if timeout { 100 } else { 10_000 },
        ),
        case.starts_with("pty-"),
    );
    let launcher = process.id();
    let children = std::fs::read_to_string(format!("/proc/{launcher}/task/{launcher}/children"))
        .expect("live launcher's namespace init");
    let init: u32 = children.trim().parse().expect("one namespace init child");
    let status_path = std::path::PathBuf::from(format!("/proc/{init}/status"));
    let descriptors: Vec<RawFd> = std::fs::read_dir("/proc/self/fd")
        .expect("descriptor directory")
        .map(|entry| entry.expect("descriptor entry").path())
        .filter(|path| std::fs::read_link(path).is_ok_and(|target| target == status_path))
        .map(|path| {
            path.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .parse()
                .expect("descriptor number")
        })
        .collect();
    let [status_fd] = descriptors.as_slice() else {
        panic!("expected one retained descriptor for {status_path:?}, found {descriptors:?}")
    };
    filter_syscall(
        libc::SYS_read,
        Some(*status_fd),
        libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
        libc::SECCOMP_FILTER_FLAG_TSYNC,
    );
    if !timeout {
        input.write_all(b"go\n").expect("release fixture workload");
    }
    drop(input);
    let outcome = process.wait();
    let error = assert_persistent_cleanup_error(
        &mut process,
        outcome,
        "could not confirm namespace init exit",
    );
    let context = if timeout {
        "script timed out"
    } else {
        "exit code 42"
    };
    assert!(error.contains(context), "{error}");
}

fn assert_persistent_cleanup_error(
    process: &mut Process,
    outcome: io::Result<WaitResult>,
    expected: &str,
) -> String {
    let error = outcome.expect_err("confirmation must fail");
    assert_eq!(error.kind(), ErrorKind::Other);
    let message = error.to_string();
    assert!(message.contains(expected), "{message}");
    let repeated = process
        .wait()
        .expect_err("confirmation failure must persist");
    assert_eq!(repeated.kind(), ErrorKind::Other);
    assert_eq!(repeated.to_string(), message);
    let polled = process
        .try_wait()
        .expect_err("exit polling must report the failure");
    assert_eq!(polled.kind(), ErrorKind::Other);
    assert_eq!(polled.to_string(), message);
    message
}
