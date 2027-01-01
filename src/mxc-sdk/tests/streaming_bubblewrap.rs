// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Bubblewrap streaming API tests: live stdio, exit-status fidelity,
//! kill/reap, and output metadata.
//!
//! Linux-gated file: the sibling `streaming.rs` is `#![cfg(macos)]` and
//! `streaming_processcontainer.rs` is `#![cfg(windows)]`, so the Linux cases
//! need a third file rather than a `#[cfg]` inside either.
//!
//! Tests skip when `bwrap` is missing or too old.

#![cfg(target_os = "linux")]

mod inherited_stdio_contract;
mod termination_signals_contract;
mod unix_pty_contract;

use mxc_sdk::v1::WaitResult;
use mxc_sdk::v1::{spawn, ContainerRequest, FilesystemPolicy};
use std::io;

/// Whether `bwrap` is usable. Reuses the backend's own probe so this gate
/// cannot drift from the real version check.
fn bwrap_available() -> bool {
    match mxc_sdk::bwrap_common::bwrap_version::probe_bwrap() {
        Ok(_) => true,
        Err(err) => {
            if std::env::var("MXC_BWRAP_TESTS_REQUIRE_EXECUTION").is_ok_and(|value| value != "0") {
                panic!("strict mode: {err}");
            }
            println!("SKIPPED: {err}");
            false
        }
    }
}

fn bwrap_network_available() -> bool {
    if !bwrap_available() {
        return false;
    }
    match mxc_sdk::bwrap_common::proxy_network::probe_proxy_enforcement() {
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

/// A Bubblewrap streaming request (`/tmp` read-write) with the given command
/// and timeout (ms; `0` == run until exit).
fn bwrap_request(command: &str, timeout_ms: u32) -> ContainerRequest {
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

/// Whether `pid` still has a `/proc` entry. An exited child stays a zombie --
/// with a live `/proc` entry -- until its parent `wait()`s and the kernel
/// releases its pid and exit status; that is "reaped". So this distinguishes a
/// child the SDK actually collected from one it merely stopped running.
fn proc_entry_exists(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

fn run_terminal_fixture(mut command: std::process::Command) -> String {
    use std::process::Stdio;
    use std::time::Duration;

    use mxc_sdk::mxc_common::sandbox_process::{group_kill, wait_with_timeout, WaitError};
    use mxc_sdk::mxc_pty::{LivePty, PtySize};

    let log = tempfile::NamedTempFile::new().expect("fixture log");
    let _terminal = LivePty::attach(&mut command, PtySize::default(), &[]).expect("fixture PTY");
    command
        .stdout(Stdio::from(
            log.as_file().try_clone().expect("fixture stdout"),
        ))
        .stderr(Stdio::from(
            log.as_file().try_clone().expect("fixture stderr"),
        ));
    let mut child = command.spawn().expect("spawn terminal fixture");
    drop(command);

    let outcome =
        wait_with_timeout(&mut child, Some(Duration::from_secs(90))).map_err(|error| match error {
            WaitError::Timeout => "terminal fixture timed out".to_string(),
            WaitError::Io(error) => format!("waiting for terminal fixture failed: {error}"),
        });
    if outcome.is_err() {
        group_kill(&mut child).expect("terminate terminal fixture");
        child.wait().expect("reap terminal fixture");
    }
    let output = std::fs::read_to_string(log.path()).expect("read fixture log");
    assert!(
        matches!(&outcome, Ok(status) if status.success()),
        "terminal fixture failed: {outcome:?}\n{output}"
    );
    output
}

#[test]
fn bubblewrap_inherited_stdio_uses_caller_stdio() {
    if !bwrap_available() {
        return;
    }
    inherited_stdio_contract::assert_uses_caller_stdio(
        "bubblewrap_inherited_stdio_uses_caller_stdio",
        |command| bwrap_request(&command, 30_000),
        |marker, exit_code| {
            format!(
                "IFS= read -r line; printf '{marker}_OUT:%s\\n' \"$line\"; printf '{marker}_ERR\\n' >&2; exit {exit_code}"
            )
        },
    );
}

#[test]
fn streaming_bubblewrap_bidirectional_stdio() {
    if !bwrap_available() {
        return;
    }
    use std::io::{Read, Write};

    let mut proc = spawn(bwrap_request("cat", 0), Default::default()).expect("spawn");

    let mut stdin = proc.take_stdin().expect("stdin available");
    let mut stdout = proc.take_stdout().expect("stdout available");

    stdin.write_all(b"ping-pong\n").expect("write stdin");
    drop(stdin); // close -> cat sees EOF and exits

    let mut out = String::new();
    stdout.read_to_string(&mut out).expect("read stdout");
    assert!(out.contains("ping-pong"), "got: {out:?}");

    assert_eq!(proc.wait().expect("wait"), WaitResult::Exited(0));
}

#[test]
fn streaming_bubblewrap_reports_network_namespace_startup_failure() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use mxc_sdk::v1::{spawn_with_pty, NetworkAction, NetworkEgressPolicy, NetworkPolicy};

    const FIXTURE_ENV: &str = "MXC_BWRAP_NAMESPACE_FAILURE_FIXTURE";
    if std::env::var_os(FIXTURE_ENV).is_some() {
        let mut request = bwrap_request("echo WORKLOAD_STARTED", 0);
        request.network = Some(NetworkPolicy {
            egress: Some(NetworkEgressPolicy {
                default: Some(NetworkAction::Allow),
                ..Default::default()
            }),
            ..Default::default()
        });
        for pty in [false, true] {
            let result = if pty {
                spawn_with_pty(request.clone(), Default::default()).map(|_| ())
            } else {
                spawn(request.clone(), Default::default()).map(|_| ())
            };
            let error = result.expect_err("a failed network namespace must not start the workload");
            assert!(
                error.message.contains("test: bwrap namespace refused")
                    && error.message.contains("user.max_net_namespaces"),
                "startup error lost the diagnostic or remedy (pty={pty}): {error:?}"
            );
        }
        return;
    }

    if !bwrap_network_available() {
        return;
    }

    let dir = tempfile::tempdir().expect("shim directory");
    let shim = dir.path().join("bwrap");
    std::fs::write(
        &shim,
        "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'bubblewrap 0.11.0'; exit 0; fi\n\
         echo 'test: bwrap namespace refused' >&2\nexit 1\n",
    )
    .expect("write bwrap shim");
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755))
        .expect("make bwrap shim executable");
    let path = std::env::join_paths(std::iter::once(dir.path().to_path_buf()).chain(
        std::env::split_paths(&std::env::var_os("PATH").expect("PATH")),
    ))
    .expect("shim PATH");
    let output = Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            "streaming_bubblewrap_reports_network_namespace_startup_failure",
            "--nocapture",
        ])
        .env(FIXTURE_ENV, "1")
        .env("PATH", path)
        .output()
        .expect("run startup failure fixture");
    assert!(
        output.status.success(),
        "startup failure fixture exited {}:\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn streaming_bubblewrap_launches_with_closed_caller_stdio() {
    use std::io::{Read, Write};
    use std::process::Command;

    use mxc_sdk::v1::{NetworkAction, NetworkEgressPolicy, NetworkPolicy};

    const FIXTURE_ENV: &str = "MXC_BWRAP_CLOSED_STDIO_FIXTURE";
    const RESULT_ENV: &str = "MXC_BWRAP_CLOSED_STDIO_RESULT";
    const FIXTURE_DONE: &str = "BUBBLEWRAP_CLOSED_STDIO_FIXTURE_DONE";
    if let Some(mode) = std::env::var_os(FIXTURE_ENV) {
        let mode = mode.into_string().expect("fixture mode");
        let (network, closed) = mode.split_once(':').expect("network:descriptors");
        let mut result = std::fs::File::create(std::env::var_os(RESULT_ENV).expect("result path"))
            .expect("result file");
        let panics = result.try_clone().expect("result file");
        std::panic::set_hook(Box::new(move |info| {
            let _ = writeln!(&panics, "{info}");
        }));
        for name in closed.split(',') {
            let descriptor = match name {
                "stdin" => libc::STDIN_FILENO,
                "stdout" => libc::STDOUT_FILENO,
                _ => libc::STDERR_FILENO,
            };

            // SAFETY: this fixture process never uses the closed descriptor again.
            unsafe { libc::close(descriptor) };
        }
        let mut request = bwrap_request("echo WORKLOAD_STDOUT; echo WORKLOAD_STDERR >&2", 30_000);
        if network == "firewall" {
            request.network = Some(NetworkPolicy {
                egress: Some(NetworkEgressPolicy {
                    default: Some(NetworkAction::Allow),
                    ..Default::default()
                }),
                ..Default::default()
            });
        }
        let mut process = spawn(request, Default::default())
            .unwrap_or_else(|error| panic!("{mode} launch failed: {error:?}"));
        let mut stdout = String::new();
        process
            .take_stdout()
            .expect("stdout available")
            .read_to_string(&mut stdout)
            .expect("read stdout");
        let mut stderr = String::new();
        process
            .take_stderr()
            .expect("stderr available")
            .read_to_string(&mut stderr)
            .expect("read stderr");
        assert_eq!(stdout, "WORKLOAD_STDOUT\n", "{mode}");
        assert_eq!(stderr, "WORKLOAD_STDERR\n", "{mode}");
        assert_eq!(
            process.wait().expect("wait"),
            WaitResult::Exited(0),
            "{mode}"
        );
        result.write_all(FIXTURE_DONE.as_bytes()).expect("report");
        std::process::exit(0);
    }

    if !bwrap_network_available() {
        return;
    }
    for network in ["isolated", "firewall"] {
        for closed in ["stdin,stdout", "stderr", "stdin,stdout,stderr"] {
            let mode = format!("{network}:{closed}");
            let result = tempfile::NamedTempFile::new().expect("result file");
            let output = Command::new(std::env::current_exe().expect("test executable"))
                .args([
                    "--exact",
                    "streaming_bubblewrap_launches_with_closed_caller_stdio",
                    "--nocapture",
                ])
                .env(FIXTURE_ENV, &mode)
                .env(RESULT_ENV, result.path())
                .output()
                .expect("run closed-stdio fixture");
            let report = std::fs::read_to_string(result.path()).unwrap_or_default();
            assert!(
                output.status.success() && report == FIXTURE_DONE,
                "{mode} closed-stdio fixture exited {}: {report}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

#[test]
fn streaming_bubblewrap_rule_failure_never_runs_workload() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use mxc_sdk::v1::{
        run, spawn_with_pty, NetworkAction, NetworkEgressPolicy, NetworkPolicy,
        NetworkRuntimeConfig,
    };
    use nix::errno::Errno;
    use nix::sys::prctl::set_child_subreaper;
    use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
    use nix::unistd::Pid;

    const FIXTURE_ENV: &str = "MXC_BWRAP_RULE_FAILURE_FIXTURE";
    const FIXTURE_DONE: &str = "BUBBLEWRAP_RULE_FAILURE_FIXTURE_DONE";
    if std::env::var_os(FIXTURE_ENV).is_some() {
        set_child_subreaper(true).expect("adopt sandbox children after startup failure");
        let dir = tempfile::tempdir_in("/tmp").expect("workload marker directory");
        let marker = dir.path().join("workload.started");
        let mut started = Vec::new();
        for mode in ["proxy", "firewall"] {
            for api in ["run", "spawn", "pty"] {
                let execute = |request| match api {
                    "run" => run(request, Default::default()).map(|result| result.outcome),
                    "spawn" => spawn(request, Default::default())
                        .map(|mut process| process.wait().expect("wait for workload")),
                    "pty" => spawn_with_pty(request, Default::default())
                        .map(|process| process.wait().expect("wait for PTY workload")),
                    _ => unreachable!(),
                };
                let mut request = bwrap_request(
                    &format!("printf WORKLOAD_STARTED > '{}'", marker.display()),
                    30_000,
                );
                assert_eq!(
                    execute(request.clone()).expect("isolated control must run"),
                    WaitResult::Exited(0),
                    "{mode}/{api}"
                );
                assert_eq!(
                    std::fs::read_to_string(&marker).expect("control must write its marker"),
                    "WORKLOAD_STARTED",
                    "{mode}/{api}"
                );
                std::fs::remove_file(&marker).expect("remove control marker");

                request.network = Some(NetworkPolicy {
                    egress: Some(NetworkEgressPolicy {
                        default: Some(if mode == "proxy" {
                            NetworkAction::Deny
                        } else {
                            NetworkAction::Allow
                        }),
                        ..Default::default()
                    }),
                    runtime_config: (mode == "proxy").then(|| NetworkRuntimeConfig {
                        network_proxy: Some("http://127.0.0.1:3128".to_string()),
                    }),
                    ..Default::default()
                });
                let error =
                    execute(request).expect_err("rule installation failure must reject execution");
                assert!(
                    error.message.contains("test: rule installation refused"),
                    "{mode}/{api} lost the rule failure diagnostic: {error:?}"
                );
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    match waitpid(Pid::from_raw(-1), Some(WaitPidFlag::WNOHANG)) {
                        Err(Errno::ECHILD) => break,
                        Ok(WaitStatus::Exited(..) | WaitStatus::Signaled(..)) => {}
                        Ok(WaitStatus::StillAlive) if Instant::now() < deadline => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        status => panic!("{mode}/{api} left a sandbox child: {status:?}"),
                    }
                }
                if marker.exists() {
                    started.push(format!("{mode}/{api}"));
                    std::fs::remove_file(&marker).expect("remove unexpected workload marker");
                }
            }
        }
        assert!(
            started.is_empty(),
            "workloads ran after rule installation failed: {started:?}"
        );
        println!("{FIXTURE_DONE}");
        return;
    }

    if !bwrap_network_available() {
        return;
    }

    let dir = tempfile::tempdir().expect("shim directory");
    let shim = dir.path().join("iptables-restore");
    std::fs::write(
        &shim,
        "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'iptables v1.8.9 (nf_tables)'; exit 0; fi\n\
         echo 'test: rule installation refused' >&2\nexit 1\n",
    )
    .expect("write restore shim");
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755))
        .expect("make restore shim executable");
    let path = std::env::join_paths(std::iter::once(dir.path().to_path_buf()).chain(
        std::env::split_paths(&std::env::var_os("PATH").expect("PATH")),
    ))
    .expect("shim PATH");
    let mut command = Command::new(std::env::current_exe().expect("test executable"));
    command
        .args([
            "--exact",
            "streaming_bubblewrap_rule_failure_never_runs_workload",
            "--nocapture",
        ])
        .env(FIXTURE_ENV, "1")
        .env("PATH", path);
    let output = run_terminal_fixture(command);
    assert!(
        output.contains(FIXTURE_DONE),
        "rule-failure fixture did not complete its assertions:\n{output}"
    );
}

#[test]
fn streaming_bubblewrap_isolates_controlling_terminal() {
    if !bwrap_available() {
        return;
    }
    use std::process::Command;

    const FIXTURE_ENV: &str = "MXC_BWRAP_CONTROLLING_TERMINAL_FIXTURE";
    if std::env::var_os(FIXTURE_ENV).is_some() {
        let _host_terminal =
            std::fs::File::open("/dev/tty").expect("fixture must have a controlling terminal");
        let output = spawn(
            bwrap_request(
                r#"test -c /dev/tty || exit 1
read -r pid comm state ppid pgrp session tty rest < /proc/self/stat
test "$tty" = 0 || { echo "sandbox retained controlling terminal $tty" >&2; exit 1; }
if (exec 3<>/dev/tty) 2>/dev/null; then
    echo "sandbox can open the host controlling terminal" >&2
    exit 1
fi
echo NO_CONTROLLING_TERMINAL"#,
                30_000,
            ),
            Default::default(),
        )
        .expect("spawn with piped stdio")
        .wait_with_output()
        .expect("wait with piped stdio");
        assert_eq!(
            output.outcome,
            WaitResult::Exited(0),
            "stdout: {}, stderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("NO_CONTROLLING_TERMINAL"),
            "terminal isolation probe did not complete"
        );

        unix_pty_contract::assert_round_trip(bwrap_request(
            &format!(
                "stty size < /dev/tty || exit 1; {}",
                unix_pty_contract::ROUND_TRIP_COMMAND
            ),
            30_000,
        ));
        return;
    }

    let mut command = Command::new(std::env::current_exe().expect("test executable"));
    command
        .args([
            "--exact",
            "streaming_bubblewrap_isolates_controlling_terminal",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(FIXTURE_ENV, "1");
    run_terminal_fixture(command);
}

#[test]
fn streaming_bubblewrap_cancels_without_parent_death_signal() {
    if !bwrap_available() {
        return;
    }
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use nix::sys::prctl::set_child_subreaper;
    use nix::sys::signal::{kill, Signal};
    use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
    use nix::unistd::Pid;

    const FIXTURE_ENV: &str = "MXC_BWRAP_CANCELLATION_FIXTURE";
    if std::env::var_os(FIXTURE_ENV).is_some() {
        set_child_subreaper(true).expect("adopt namespace init after its monitor exits");

        struct NamespaceInit(Option<Pid>);

        impl NamespaceInit {
            fn wait_for_exit(&mut self) -> bool {
                let pid = self.0.expect("namespace init");
                let deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    match waitpid(pid, Some(WaitPidFlag::WNOHANG)).expect("wait for namespace init")
                    {
                        WaitStatus::StillAlive if Instant::now() < deadline => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        WaitStatus::StillAlive => return false,
                        WaitStatus::Exited(..) | WaitStatus::Signaled(..) => {
                            self.0 = None;
                            return true;
                        }
                        status => panic!("unexpected namespace init status: {status:?}"),
                    }
                }
            }
        }

        impl Drop for NamespaceInit {
            fn drop(&mut self) {
                if let Some(pid) = self.0 {
                    if let Err(error) = kill(pid, Signal::SIGKILL) {
                        eprintln!("namespace init cleanup signal failed: {error}");
                    }
                    if let Err(error) = waitpid(pid, None) {
                        eprintln!("namespace init cleanup wait failed: {error}");
                    }
                }
            }
        }

        for termination in ["kill", "timeout", "drop"] {
            let mut init = NamespaceInit(None);
            let timeout = if termination == "timeout" {
                1_000
            } else {
                30_000
            };
            let mut proc = spawn(
                bwrap_request("sleep 30 & echo CANCELLATION_READY; wait", timeout),
                Default::default(),
            )
            .expect("spawn cancellation fixture");
            let mut line = String::new();
            BufReader::new(proc.take_stdout().expect("fixture stdout"))
                .read_line(&mut line)
                .expect("read workload readiness");
            assert_eq!(line.trim(), "CANCELLATION_READY");

            let pid = proc.id();
            let children = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
                .expect("read monitor children");
            let children: Vec<_> = children
                .split_whitespace()
                .map(|pid| Pid::from_raw(pid.parse().expect("namespace init pid")))
                .collect();
            assert_eq!(
                children.len(),
                1,
                "expected one namespace init: {children:?}"
            );
            init.0 = Some(children[0]);

            match termination {
                "kill" => {
                    proc.kill().expect("cancel sandbox");
                    assert_ne!(proc.wait().expect("wait after kill"), WaitResult::Exited(0));
                }
                "timeout" => assert_eq!(proc.wait().expect("wait"), WaitResult::TimedOut),
                "drop" => drop(proc),
                _ => unreachable!(),
            }
            assert!(
                init.wait_for_exit(),
                "{termination}: namespace init survived without a parent-death signal"
            );
        }
        return;
    }

    let resolved = Command::new("/bin/sh")
        .args(["-c", "command -v bwrap"])
        .output()
        .expect("resolve bwrap");
    assert!(
        resolved.status.success(),
        "could not resolve the real bwrap"
    );
    let real_bwrap = std::fs::canonicalize(
        String::from_utf8(resolved.stdout)
            .expect("bwrap path is UTF-8")
            .trim(),
    )
    .expect("absolute bwrap path");
    let directory = tempfile::tempdir().expect("wrapper directory");
    let wrapper = directory.path().join("bwrap");

    // Omit parent-death cleanup to hold the startup condition without a timing race.
    // MXC starts bwrap with an empty environment, so the real path is written into
    // the wrapper instead of being passed through a variable.
    let real_bwrap = format!("'{}'", real_bwrap.to_string_lossy().replace('\'', r"'\''"));
    std::fs::write(
        &wrapper,
        format!(
            r#"#!/bin/sh
for arg in "$@"; do
    shift
    if [ "$arg" != "--die-with-parent" ]; then
        set -- "$@" "$arg"
    fi
done
exec {real_bwrap} "$@"
"#
        ),
    )
    .expect("write bwrap wrapper");
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700))
        .expect("make wrapper executable");
    let path = std::env::var_os("PATH").expect("PATH");
    let path = std::env::join_paths(
        std::iter::once(directory.path().to_path_buf()).chain(std::env::split_paths(&path)),
    )
    .expect("fixture PATH");
    let mut command = Command::new(std::env::current_exe().expect("test executable"));
    command
        .args([
            "--exact",
            "streaming_bubblewrap_cancels_without_parent_death_signal",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(FIXTURE_ENV, "1")
        .env("PATH", path);
    run_terminal_fixture(command);
}

#[test]
fn bubblewrap_pty_supports_io_resize_and_merged_output() {
    if !bwrap_available() {
        return;
    }
    unix_pty_contract::assert_round_trip(bwrap_request(
        unix_pty_contract::ROUND_TRIP_COMMAND,
        30_000,
    ));
}

#[test]
fn bubblewrap_pty_enforces_script_timeout() {
    if !bwrap_available() {
        return;
    }
    unix_pty_contract::assert_timeout(
        bwrap_request(unix_pty_contract::TIMEOUT_COMMAND, 1_000),
        std::time::Duration::from_secs(15),
    );
}

#[test]
fn bubblewrap_pty_preserves_explicit_timeout_kill() {
    if !bwrap_available() {
        return;
    }
    unix_pty_contract::assert_explicit_timeout_kill(bwrap_request(
        unix_pty_contract::TIMEOUT_COMMAND,
        30_000,
    ));
}

#[test]
fn bubblewrap_pty_transfers_native_stdio() {
    if !bwrap_available() {
        return;
    }
    unix_pty_contract::assert_native_stdio(bwrap_request(
        unix_pty_contract::NATIVE_STDIO_COMMAND,
        30_000,
    ));
}

#[test]
fn streaming_bubblewrap_delivers_termination_signals_despite_host_mask() {
    if !bwrap_available() {
        return;
    }
    termination_signals_contract::assert_delivered_despite_host_mask(
        "streaming_bubblewrap_delivers_termination_signals_despite_host_mask",
        || bwrap_request(termination_signals_contract::COMMAND, 30_000),
    );
}

#[test]
fn streaming_bubblewrap_wait_with_output_captures_both_streams() {
    // Each stream exceeds the 64 KiB pipe buffer, so a sequential drain would
    // deadlock. Bounded here rather than by the sandbox timeout, which does not
    // interrupt a blocked reader.
    if !bwrap_available() {
        return;
    }
    const BYTES: usize = 256 * 1024;
    let script = format!("yes a | head -c {BYTES}; yes b | head -c {BYTES} 1>&2");

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let proc = spawn(bwrap_request(&script, 30_000), Default::default()).expect("spawn");
        let _ = tx.send(proc.wait_with_output());
    });

    let output = rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("deadlocked: streams are not drained concurrently")
        .expect("wait_with_output");

    assert_eq!(output.outcome, WaitResult::Exited(0));
    assert_eq!(output.stdout.len(), BYTES, "stdout fully drained");
    assert_eq!(output.stderr.len(), BYTES, "stderr fully drained");
    assert!(
        output.stdout.iter().all(|b| *b == b'a' || *b == b'\n'),
        "stdout carries its own stream"
    );
    assert!(
        output.stderr.iter().all(|b| *b == b'b' || *b == b'\n'),
        "stderr carries its own stream"
    );
}

#[test]
fn streaming_bubblewrap_stderr_is_readable_live() {
    // Pins `take_stderr` itself, which `wait_with_output` bypasses.
    if !bwrap_available() {
        return;
    }
    use std::io::Read;

    let mut proc =
        spawn(bwrap_request("echo diagnostic 1>&2", 0), Default::default()).expect("spawn");

    let mut stderr = proc.take_stderr().expect("stderr available");
    let mut err = String::new();
    stderr.read_to_string(&mut err).expect("read stderr");
    assert!(err.contains("diagnostic"), "got: {err:?}");

    assert_eq!(proc.wait().expect("wait"), WaitResult::Exited(0));
}

#[test]
fn streaming_bubblewrap_wait_reports_the_workloads_exit_code() {
    // `bwrap` sits between the SDK and the workload: pins that the workload's
    // status propagates, not bwrap's own.
    if !bwrap_available() {
        return;
    }
    for code in [0, 1, 42] {
        let mut proc = spawn(
            bwrap_request(&format!("exit {code}"), 0),
            Default::default(),
        )
        .expect("spawn");
        assert_eq!(
            proc.wait().expect("wait"),
            WaitResult::Exited(code),
            "workload exited {code}"
        );
    }
}

#[test]
fn streaming_bubblewrap_id_exposes_a_real_pid() {
    // Contrast WSLC, which documents `id() == 0` because its SDK exposes no pid.
    if !bwrap_available() {
        return;
    }
    let mut proc = spawn(bwrap_request("sleep 30", 0), Default::default()).expect("spawn");

    let pid = proc.id();
    assert!(pid > 0, "id() should expose a real pid, got {pid}");
    assert!(
        proc_entry_exists(pid),
        "pid {pid} should be live while the sandbox runs"
    );

    proc.kill().expect("kill");
    let _ = proc.wait();
}

#[test]
fn streaming_bubblewrap_kill_reaps_the_child() {
    if !bwrap_available() {
        return;
    }
    let mut proc = spawn(bwrap_request("sleep 30", 0), Default::default()).expect("spawn");
    let pid = proc.id();

    assert!(
        proc.try_wait().expect("try_wait").is_none(),
        "child should still be running shortly after spawn"
    );

    proc.kill().expect("kill");
    assert_ne!(
        proc.wait().expect("wait after kill"),
        WaitResult::Exited(0),
        "killed process should not report success"
    );

    let mut reaped = false;
    for _ in 0..60 {
        if !proc_entry_exists(pid) {
            reaped = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(reaped, "pid {pid} should be reaped, not left as a zombie");
}

#[test]
fn streaming_bubblewrap_timeout_reports_timed_out() {
    if !bwrap_available() {
        return;
    }
    let mut proc = spawn(bwrap_request("sleep 30", 1000), Default::default()).expect("spawn");

    let start = std::time::Instant::now();
    assert_eq!(
        proc.wait().expect("wait yields an outcome"),
        WaitResult::TimedOut,
        "a workload outliving its timeout should report a timeout"
    );
    assert!(
        start.elapsed() < std::time::Duration::from_secs(15),
        "timeout should fire near 1s, not wait out the 30s sleep (elapsed: {:?})",
        start.elapsed()
    );
}

#[test]
fn streaming_bubblewrap_reports_no_output_metadata() {
    // Pins the current contract: Bubblewrap produces no structured outputs
    // (`captureDenials` is a Windows BaseContainer feature), so the accessor is
    // callable after terminal teardown and empty. A backend that starts
    // emitting metadata should update this rather than surprise callers.
    if !bwrap_available() {
        return;
    }
    let mut proc = spawn(bwrap_request("true", 0), Default::default()).expect("spawn");
    assert_eq!(proc.wait().expect("wait"), WaitResult::Exited(0));
    assert!(
        proc.output_metadata().is_none(),
        "Bubblewrap should report no structured output metadata"
    );
}

#[test]
fn streaming_bubblewrap_outlives_the_thread_that_spawned_it() {
    if !bwrap_available() {
        return;
    }
    use std::io::{BufRead, BufReader, Read};

    let (mut proc, stdout) = std::thread::spawn(|| {
        let mut proc = spawn(
            bwrap_request("echo ready; sleep 1; echo survived", 30_000),
            Default::default(),
        )
        .expect("spawn");
        let stdout = proc.take_stdout().expect("stdout available");
        let (line, stdout) = read_within(
            move || {
                let mut stdout = BufReader::new(stdout);
                let mut line = String::new();
                stdout.read_line(&mut line).map(|_| (line, stdout))
            },
            std::time::Duration::from_secs(10),
        )
        .unwrap_or_else(|error| fail_stdout_read(&mut proc, "read first line", error));
        assert_eq!(line.trim(), "ready");
        (proc, stdout)
    })
    .join()
    .expect("spawning thread");

    let rest = read_within(
        move || {
            let mut stdout = stdout;
            let mut rest = String::new();
            stdout.read_to_string(&mut rest).map(|_| rest)
        },
        std::time::Duration::from_secs(10),
    )
    .unwrap_or_else(|error| fail_stdout_read(&mut proc, "read remaining stdout", error));
    assert_eq!(
        rest.trim(),
        "survived",
        "sandbox died with its spawning thread"
    );
    assert_eq!(proc.wait().expect("wait"), WaitResult::Exited(0));
}

fn read_within<T: Send + 'static>(
    operation: impl FnOnce() -> io::Result<T> + Send + 'static,
    deadline: std::time::Duration,
) -> io::Result<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(operation());
    });
    rx.recv_timeout(deadline).map_err(|error| match error {
        std::sync::mpsc::RecvTimeoutError::Timeout => io::Error::new(
            io::ErrorKind::TimedOut,
            format!("stdout read did not finish within {deadline:?}"),
        ),
        std::sync::mpsc::RecvTimeoutError::Disconnected => {
            io::Error::other("stdout reader exited without reporting its result")
        }
    })?
}

fn fail_stdout_read(proc: &mut mxc_sdk::v1::MxcProcess, context: &str, error: io::Error) -> ! {
    if let Some(closer) = proc.stdout_closer() {
        closer.close();
    }
    proc.kill()
        .expect("kill workload after stdout read failure");
    let _ = proc
        .wait()
        .expect("reap workload after stdout read failure");
    panic!("{context}: {error}");
}

/// Verifies from host-side `/proc` that a live descendant of `root_pid` runs
/// in a PID namespace different from the caller's. Unlike comparing PID
/// numbers or checking `/proc/<host_pid>` inside the sandbox, this holds even
/// when `/proc` is omitted inside the sandbox.
fn assert_descendant_in_new_pid_namespace(root_pid: u32) {
    let host_pid_ns = std::fs::read_link("/proc/self/ns/pid").expect("read host pid namespace");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let mut stack = vec![root_pid];
        let mut visited = std::collections::HashSet::new();
        while let Some(pid) = stack.pop() {
            if !visited.insert(pid) {
                continue;
            }
            if let Ok(ns) = std::fs::read_link(format!("/proc/{pid}/ns/pid")) {
                if ns != host_pid_ns {
                    return;
                }
            }
            if let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/task")) {
                for entry in entries.flatten() {
                    if let Ok(children) = std::fs::read_to_string(entry.path().join("children")) {
                        for child in children
                            .split_whitespace()
                            .filter_map(|value| value.parse::<u32>().ok())
                        {
                            stack.push(child);
                        }
                    }
                }
            }
        }
        if std::time::Instant::now() >= deadline {
            panic!(
                "expected a live descendant of pid {root_pid} in a PID namespace different from {host_pid_ns:?}"
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[test]
fn bubblewrap_procfs_policy_run_and_spawn_control_proc_and_pid_isolation() {
    use mxc_sdk::v1::{
        run, run_with_procfs_policy, spawn_with_procfs_policy, Containment, ProcfsPolicy,
        RunOptions, SpawnOptions,
    };
    use std::io::{BufRead, BufReader, Read};

    if !bwrap_available() {
        return;
    }

    let host_pid = std::process::id();
    let probe_cmd = format!(
        "if [ -e /proc ]; then echo proc=present; else echo proc=absent; fi; \
         if [ -r /proc/self/stat ]; then echo self=readable; else echo self=absent; fi; \
         if [ -e /proc/{host_pid} ]; then echo host=visible; else echo host=hidden; fi; \
         echo env=${{MXC_INTERNAL_MOUNT_PROCFS:-unset}}"
    );
    let gated_probe_cmd = format!("echo READY; read _ || true; {probe_cmd}");

    let make_req = |command: &str| {
        let mut req = bwrap_request(command, 30_000);
        req.containment = Containment::Bubblewrap;
        req.environment = Some(vec![("MXC_INTERNAL_MOUNT_PROCFS".into(), "on".into())]);
        req
    };

    // Omit via run_with_procfs_policy: /proc absent, caller env preserved.
    let omit = run_with_procfs_policy(
        make_req(&probe_cmd),
        ProcfsPolicy::Omit,
        RunOptions::default(),
    )
    .expect("run_with_procfs_policy(Omit)");
    let omit_stdout = String::from_utf8_lossy(&omit.stdout);
    let omit_stderr = String::from_utf8_lossy(&omit.stderr);
    assert_eq!(omit.outcome, WaitResult::Exited(0), "stderr: {omit_stderr}");
    assert!(omit_stdout.contains("proc=absent"), "{omit_stdout}");
    assert!(omit_stdout.contains("self=absent"), "{omit_stdout}");
    assert!(omit_stdout.contains("host=hidden"), "{omit_stdout}");
    assert!(omit_stdout.contains("env=on"), "{omit_stdout}");

    // Omit via spawn_with_procfs_policy (pipe API): also assert distinct PID namespace.
    let mut spawned = spawn_with_procfs_policy(
        make_req(&gated_probe_cmd),
        ProcfsPolicy::Omit,
        SpawnOptions::default(),
    )
    .expect("spawn_with_procfs_policy(Omit)");
    let stdin = spawned.take_stdin().expect("stdin");
    let mut stdout = BufReader::new(spawned.take_stdout().expect("stdout"));
    let mut ready = String::new();
    stdout.read_line(&mut ready).expect("read READY");
    assert_eq!(ready.trim(), "READY");
    assert_descendant_in_new_pid_namespace(spawned.id());
    drop(stdin);
    let mut spawned_stdout = String::new();
    stdout
        .read_to_string(&mut spawned_stdout)
        .expect("read probe stdout");
    assert_eq!(spawned.wait().expect("wait"), WaitResult::Exited(0));
    assert!(spawned_stdout.contains("proc=absent"), "{spawned_stdout}");
    assert!(spawned_stdout.contains("env=on"), "{spawned_stdout}");

    // Mount and LegacyBackendDefault both expose a private /proc with host PID hidden.
    for (label, result) in [
        (
            "Mount",
            run_with_procfs_policy(
                make_req(&probe_cmd),
                ProcfsPolicy::Mount,
                RunOptions::default(),
            )
            .expect("run_with_procfs_policy(Mount)"),
        ),
        (
            "LegacyBackendDefault",
            run_with_procfs_policy(
                make_req(&probe_cmd),
                ProcfsPolicy::LegacyBackendDefault,
                RunOptions::default(),
            )
            .expect("run_with_procfs_policy(LegacyBackendDefault)"),
        ),
        (
            "legacy run()",
            run(make_req(&probe_cmd), RunOptions::default()).expect("legacy run()"),
        ),
    ] {
        let stdout = String::from_utf8_lossy(&result.stdout);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(
            result.outcome,
            WaitResult::Exited(0),
            "{label} stderr: {stderr}"
        );
        assert!(stdout.contains("proc=present"), "{label}: {stdout}");
        assert!(stdout.contains("self=readable"), "{label}: {stdout}");
        assert!(stdout.contains("host=hidden"), "{label}: {stdout}");
        assert!(stdout.contains("env=on"), "{label}: {stdout}");
    }
}

#[test]
fn bubblewrap_procfs_policy_pty_controls_proc_and_pid_isolation() {
    use mxc_sdk::v1::{
        spawn_with_pty_and_procfs_policy, Containment, ProcfsPolicy, SpawnWithPtyOptions,
    };
    use std::io::{Read, Write};

    if !bwrap_available() {
        return;
    }

    let host_pid = std::process::id();
    let probe_cmd = format!(
        "echo READY; read _ || true; \
         if [ -e /proc ]; then echo PROC=PRESENT; else echo PROC=ABSENT; fi; \
         if [ -r /proc/self/stat ]; then echo SELF=READABLE; else echo SELF=ABSENT; fi; \
         if [ -e /proc/{host_pid} ]; then echo HOST=VISIBLE; else echo HOST=HIDDEN; fi"
    );

    for (policy, expected_proc, expected_self) in [
        (ProcfsPolicy::Omit, "PROC=ABSENT", "SELF=ABSENT"),
        (ProcfsPolicy::Mount, "PROC=PRESENT", "SELF=READABLE"),
        (
            ProcfsPolicy::LegacyBackendDefault,
            "PROC=PRESENT",
            "SELF=READABLE",
        ),
    ] {
        let mut req = bwrap_request(&probe_cmd, 30_000);
        req.containment = Containment::Bubblewrap;
        let proc = spawn_with_pty_and_procfs_policy(req, policy, SpawnWithPtyOptions::default())
            .expect("spawn_with_pty_and_procfs_policy");
        let mut writer = proc.take_writer().expect("PTY writer");
        let mut output = proc.try_clone_reader().expect("PTY reader");
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut text = String::new();
            let mut buf = [0u8; 256];
            let mut signaled = false;
            loop {
                match output.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        text.push_str(&String::from_utf8_lossy(&buf[..n]));
                        if !signaled && text.contains("READY") {
                            signaled = true;
                            let _ = ready_tx.send(());
                        }
                    }
                    Err(_) => break,
                }
            }
            text
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("PTY workload should print READY");
        assert_descendant_in_new_pid_namespace(proc.id());
        let _ = writer.write_all(b"\n");
        let _ = writer.flush();
        drop(writer);
        let outcome = proc.wait().expect("PTY wait");
        let transcript = reader.join().expect("PTY reader join");
        assert_eq!(outcome, WaitResult::Exited(0), "{policy:?}: {transcript:?}");
        assert!(
            transcript.contains(expected_proc),
            "{policy:?}: {transcript:?}"
        );
        assert!(
            transcript.contains(expected_self),
            "{policy:?}: {transcript:?}"
        );
        assert!(
            transcript.contains("HOST=HIDDEN"),
            "{policy:?}: {transcript:?}"
        );
    }
}

/// Exercises issue #1507's motivating failure: inside a procfs-restricted
/// container (such as rootless Podman) where `bwrap --proc /proc` fails with
/// `EPERM`, the procfs-mounting control (`Mount` and legacy `run()`) must fail
/// while `ProcfsPolicy::Omit` succeeds across `run`, `spawn`, and PTY APIs
/// with `/proc` absent, a distinct PID namespace verified from host `/proc`,
/// and caller env preserved.
#[test]
#[ignore = "requires a procfs-restricted container (e.g. rootless Podman) where bwrap --proc /proc fails with EPERM"]
fn bubblewrap_procfs_omit_succeeds_when_proc_mount_is_denied() {
    use mxc_sdk::v1::{
        run, run_with_procfs_policy, spawn_with_procfs_policy, spawn_with_pty_and_procfs_policy,
        Containment, ProcfsPolicy, RunOptions, SpawnOptions, SpawnWithPtyOptions,
    };
    use std::io::{BufRead, BufReader, Read, Write};

    if !bwrap_available() {
        return;
    }

    let host_pid = std::process::id();
    let probe_cmd = format!(
        "if [ -e /proc ]; then echo proc=present; else echo proc=absent; fi; \
         if [ -r /proc/self/stat ]; then echo self=readable; else echo self=absent; fi; \
         if [ -e /proc/{host_pid} ]; then echo host=visible; else echo host=hidden; fi; \
         echo env=${{MXC_INTERNAL_MOUNT_PROCFS:-unset}}"
    );
    let gated_probe_cmd = format!("echo READY; read _ || true; {probe_cmd}");
    let make_req = |command: &str| {
        let mut req = bwrap_request(command, 30_000);
        req.containment = Containment::Bubblewrap;
        req.environment = Some(vec![("MXC_INTERNAL_MOUNT_PROCFS".into(), "on".into())]);
        req
    };

    // Control: mounting /proc must fail in this restricted environment.
    for (label, err) in [
        (
            "Mount",
            run_with_procfs_policy(
                make_req(&probe_cmd),
                ProcfsPolicy::Mount,
                RunOptions::default(),
            )
            .expect_err("expected procfs mount to fail when /proc mount is denied"),
        ),
        (
            "legacy run()",
            run(make_req(&probe_cmd), RunOptions::default())
                .expect_err("expected legacy run() to fail when /proc mount is denied"),
        ),
    ] {
        assert!(
            err.message.contains("proc") && err.message.contains("Operation not permitted"),
            "{label} failed with unexpected error: {err:?}"
        );
    }

    // Omit via run_with_procfs_policy.
    let omit = run_with_procfs_policy(
        make_req(&probe_cmd),
        ProcfsPolicy::Omit,
        RunOptions::default(),
    )
    .expect("run_with_procfs_policy(Omit) should succeed without /proc mount");
    let omit_stdout = String::from_utf8_lossy(&omit.stdout);
    let omit_stderr = String::from_utf8_lossy(&omit.stderr);
    assert_eq!(omit.outcome, WaitResult::Exited(0), "stderr: {omit_stderr}");
    assert!(omit_stdout.contains("proc=absent"), "{omit_stdout}");
    assert!(omit_stdout.contains("self=absent"), "{omit_stdout}");
    assert!(omit_stdout.contains("host=hidden"), "{omit_stdout}");
    assert!(omit_stdout.contains("env=on"), "{omit_stdout}");

    // Omit via spawn_with_procfs_policy (pipe API) with host-side PID namespace check.
    let mut spawned = spawn_with_procfs_policy(
        make_req(&gated_probe_cmd),
        ProcfsPolicy::Omit,
        SpawnOptions::default(),
    )
    .expect("spawn_with_procfs_policy(Omit) should succeed without /proc mount");
    let stdin = spawned.take_stdin().expect("stdin");
    let mut stdout = BufReader::new(spawned.take_stdout().expect("stdout"));
    let mut ready = String::new();
    stdout.read_line(&mut ready).expect("read READY");
    assert_eq!(ready.trim(), "READY");
    assert_descendant_in_new_pid_namespace(spawned.id());
    drop(stdin);
    let mut spawned_stdout = String::new();
    stdout
        .read_to_string(&mut spawned_stdout)
        .expect("read probe stdout");
    assert_eq!(spawned.wait().expect("wait"), WaitResult::Exited(0));
    assert!(spawned_stdout.contains("proc=absent"), "{spawned_stdout}");
    assert!(spawned_stdout.contains("self=absent"), "{spawned_stdout}");
    assert!(spawned_stdout.contains("host=hidden"), "{spawned_stdout}");
    assert!(spawned_stdout.contains("env=on"), "{spawned_stdout}");

    // Omit via spawn_with_pty_and_procfs_policy (PTY API) with host-side PID namespace check.
    let pty = spawn_with_pty_and_procfs_policy(
        make_req(&gated_probe_cmd),
        ProcfsPolicy::Omit,
        SpawnWithPtyOptions::default(),
    )
    .expect("spawn_with_pty_and_procfs_policy(Omit) should succeed without /proc mount");
    let mut writer = pty.take_writer().expect("PTY writer");
    let mut reader = pty.try_clone_reader().expect("PTY reader");
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let mut text = String::new();
        let mut buf = [0u8; 256];
        let mut signaled = false;
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    text.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if !signaled && text.contains("READY") {
                        signaled = true;
                        let _ = ready_tx.send(());
                    }
                }
                Err(_) => break,
            }
        }
        text
    });
    ready_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("PTY workload should print READY");
    assert_descendant_in_new_pid_namespace(pty.id());
    let _ = writer.write_all(b"\n");
    let _ = writer.flush();
    drop(writer);
    let outcome = pty.wait().expect("PTY wait");
    let transcript = handle.join().expect("PTY reader join");
    assert_eq!(outcome, WaitResult::Exited(0), "{transcript:?}");
    assert!(transcript.contains("proc=absent"), "{transcript:?}");
    assert!(transcript.contains("self=absent"), "{transcript:?}");
    assert!(transcript.contains("host=hidden"), "{transcript:?}");
    assert!(transcript.contains("env=on"), "{transcript:?}");
}
