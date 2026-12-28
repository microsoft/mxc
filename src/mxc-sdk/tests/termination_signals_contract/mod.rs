// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Checks that SIGHUP, SIGINT and SIGTERM reach a streaming workload even when
//! the host process has them blocked, as `lxc-exec`'s cleanup watchdog does.
//! A blocked signal survives `fork` and `execve`, so unless the backend unblocks
//! them at spawn, Ctrl-C, `kill` and `timeout(1)` cannot stop the workload and
//! its `trap`s for them never run. A signal the host ignores must stay ignored,
//! as `nohup` relies on.

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::Command;

use mxc_sdk::v1::{spawn, spawn_with_pty, ContainerRequest, WaitResult};
use nix::sys::signal::{SigHandler, SigSet, SigmaskHow, Signal};

/// The shell signals itself, so delivery happens before `kill` returns and
/// nothing races. A trap rather than the default action, because the shell may
/// be PID 1 in its namespace, where unhandled signals are discarded.
pub const COMMAND: &str = "for sig in HUP INT TERM; do \
                               trap \"echo CAUGHT_$sig\" \"$sig\"; \
                               kill -s \"$sig\" $$; \
                           done";

/// Sends the three signals to the shell itself, which survives only if they
/// are ignored. Ignored on entry, they cannot be trapped or reset.
#[allow(dead_code)] // Only the Seatbelt suite uses this.
pub const IGNORED_COMMAND: &str = "for sig in HUP INT TERM; do \
                                       kill -s \"$sig\" $$; \
                                   done; \
                                   echo SURVIVED";

const SIGNALS: [Signal; 3] = [Signal::SIGHUP, Signal::SIGINT, Signal::SIGTERM];
const FIXTURE_ENV: &str = "MXC_TERMINATION_SIGNALS_FIXTURE";
const FIXTURE_DONE: &str = "TERMINATION_SIGNALS_FIXTURE_DONE";

/// Runs [`COMMAND`] through `spawn` and `spawn_with_pty` in a process whose
/// every thread blocks the three signals, and asserts each trap ran.
///
/// Backends may spawn from a long-lived thread rather than the caller's, so
/// blocking only the test thread would not reliably reach the spawn. Instead
/// `test_name` re-runs as a child process started with the signals blocked,
/// which every thread it creates inherits, as with `lxc-exec`'s watchdog.
///
/// Returns `true` in the child, which ran the workloads, so the caller can
/// check their cleanup there; a failure in the child fails the parent too. The
/// parent gets `false`.
pub fn assert_delivered_despite_host_mask(
    test_name: &str,
    request: impl Fn() -> ContainerRequest,
) -> bool {
    in_fixture(test_name, HostSignals::Blocked, || {
        assert_delivered(request)
    })
}

/// Runs [`IGNORED_COMMAND`] through `spawn` and `spawn_with_pty` in a process
/// that ignores the three signals, and asserts the workload survived them.
/// Re-runs `test_name` as a child process, like
/// [`assert_delivered_despite_host_mask`].
#[allow(dead_code)] // Only the Seatbelt suite calls this.
pub fn assert_ignored_signals_stay_ignored(
    test_name: &str,
    request: impl Fn() -> ContainerRequest,
) -> bool {
    in_fixture(test_name, HostSignals::Ignored, || {
        assert_run(&request, |mode, output| {
            assert!(
                output
                    .lines()
                    .any(|line| line.trim_end().ends_with("SURVIVED")),
                "{mode}: an ignored signal stopped the workload. Output:\n{output}"
            );
        });
    })
}

#[derive(Clone, Copy)]
enum HostSignals {
    Blocked,
    Ignored,
}

fn in_fixture(test_name: &str, host: HostSignals, run: impl FnOnce()) -> bool {
    if std::env::var_os(FIXTURE_ENV).is_some() {
        let current = SigSet::thread_get_mask().expect("read signal mask");
        for signal in SIGNALS {
            match host {
                HostSignals::Blocked => assert!(
                    current.contains(signal),
                    "fixture must start with {signal} blocked"
                ),
                HostSignals::Ignored => assert!(
                    is_ignored(signal),
                    "fixture must start with {signal} ignored"
                ),
            }
        }
        run();
        println!("{FIXTURE_DONE}");
        return true;
    }

    let mut command = Command::new(std::env::current_exe().expect("test executable"));
    command
        .args(["--exact", test_name, "--nocapture"])
        .env(FIXTURE_ENV, "1");
    // SAFETY: `pthread_sigmask` and `sigaction` are async-signal-safe, and the
    // closure builds its values on the stack and allocates nothing.
    unsafe {
        command.pre_exec(move || {
            match host {
                HostSignals::Blocked => {
                    let mut mask = SigSet::empty();
                    for signal in SIGNALS {
                        mask.add(signal);
                    }
                    nix::sys::signal::pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&mask), None)?;
                }
                HostSignals::Ignored => {
                    for signal in SIGNALS {
                        nix::sys::signal::signal(signal, SigHandler::SigIgn)?;
                    }
                }
            }
            Ok(())
        });
    }
    let output = command.output().expect("run signal fixture");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(FIXTURE_DONE),
        "signal fixture failed ({}):\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

fn is_ignored(signal: Signal) -> bool {
    // SAFETY: a zeroed `sigaction` is a valid output buffer, and a null new
    // action only reads the current one.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::sigaction(signal as libc::c_int, std::ptr::null(), &mut current) };
    assert_eq!(rc, 0, "read the {signal} action");
    current.sa_sigaction == libc::SIG_IGN
}

fn assert_delivered(request: impl Fn() -> ContainerRequest) {
    assert_run(&request, assert_caught);
}

/// Runs the workload with pipes and then with a PTY, checks each exited with
/// 0, and passes its output to `check`.
fn assert_run(request: &impl Fn() -> ContainerRequest, check: impl Fn(&str, &str)) {
    let output = spawn(request(), Default::default())
        .expect("spawn")
        .wait_with_output()
        .expect("wait_with_output");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.outcome,
        WaitResult::Exited(0),
        "pipes: stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    check("pipes", &stdout);

    let terminal = spawn_with_pty(request(), Default::default()).expect("spawn_with_pty");
    let mut reader = terminal.try_clone_reader().expect("PTY reader");
    let reader_thread = std::thread::spawn(move || {
        let mut output = String::new();
        reader.read_to_string(&mut output).expect("read PTY output");
        output
    });
    let outcome = terminal.wait().expect("wait");
    let output = reader_thread.join().expect("PTY reader thread");
    assert_eq!(outcome, WaitResult::Exited(0), "pty: output: {output}");
    check("pty", &output);
}

fn assert_caught(mode: &str, output: &str) {
    // A macOS terminal echoes the end-of-input byte sent when stdin closes as
    // "^D", which can share a line with the first trap's output.
    for sig in ["HUP", "INT", "TERM"] {
        assert!(
            output
                .lines()
                .any(|line| line.trim_end().ends_with(&format!("CAUGHT_{sig}"))),
            "{mode}: SIG{sig} sent to the workload never reached its trap. Output:\n{output}"
        );
    }
}
