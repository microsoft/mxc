// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! IsolationSession reachability from the Rust SDK.
//!
//! Host-dependent tests skip when the backend is unavailable, so this file is
//! safe to run on any host.
//! They share a serial_test lock to avoid overlapping independent session
//! lifecycles. Policy-refusal tests do not create sessions and remain parallel.

#![cfg(all(target_os = "windows", feature = "isolation_session"))]

use mxc_sdk::v1::ErrorCode;
use mxc_sdk::v1::{
    ContainerRequest, Containment, FilesystemPolicy, NetworkAction, NetworkEgressPolicy,
    NetworkIngressPolicy, NetworkPolicy,
};

/// The public one-shot API reaches IsolationSession with its required
/// directional all-allow network posture.
fn iso_request(command: &str, timeout_ms: Option<u32>) -> ContainerRequest {
    let network = NetworkPolicy {
        egress: Some(NetworkEgressPolicy {
            default: Some(NetworkAction::Allow),
            ..Default::default()
        }),
        ingress: Some(NetworkIngressPolicy {
            default: Some(NetworkAction::Allow),
            host_loopback: Some(NetworkAction::Allow),
        }),
        ..Default::default()
    };

    ContainerRequest {
        network: Some(network),
        containment: Containment::IsolationSession,
        timeout_ms,
        ..ContainerRequest::new(command)
    }
}

fn host_supports_isolation_session() -> bool {
    mxc_sdk::v1::available_backends()
        .iter()
        .any(|b| b.backend == "isolation_session")
}

/// A skipped test reports as a pass, so a fully-skipped suite looks like one
/// that ran. `MXC_ISO_TESTS_REQUIRED=1` turns every skip into a failure.
fn skips_are_failures() -> bool {
    matches!(
        std::env::var("MXC_ISO_TESTS_REQUIRED").as_deref(),
        Ok("1") | Ok("true")
    )
}

/// Enters a single-threaded apartment.
///
/// libtest runs every test on its own thread and apartment membership is
/// per-thread, so a test that wants an STA enters one itself.
fn enter_sta() {
    // Declared here rather than taking a `windows` dev-dependency for one call.
    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(reserved: *mut core::ffi::c_void, co_init: u32) -> i32;
    }
    const COINIT_APARTMENTTHREADED: u32 = 0x2;

    // SAFETY: standard COM init. Deliberately unbalanced — the test thread ends
    // with the test.
    let hr = unsafe { CoInitializeEx(core::ptr::null_mut(), COINIT_APARTMENTTHREADED) };
    assert!(hr >= 0, "CoInitializeEx failed: 0x{hr:08x}");
}

fn impersonate_at_identification_level() {
    #[link(name = "advapi32")]
    extern "system" {
        fn ImpersonateSelf(impersonation_level: i32) -> i32;
    }
    const SECURITY_IDENTIFICATION: i32 = 1;

    // SAFETY: impersonates on this thread only. Deliberately not reverted — the
    // thread ends with the test.
    let impersonating = unsafe { ImpersonateSelf(SECURITY_IDENTIFICATION) };
    assert!(
        impersonating != 0,
        "ImpersonateSelf failed: {}",
        std::io::Error::last_os_error()
    );
}

macro_rules! skip_unless_supported {
    () => {
        if !host_supports_isolation_session() {
            assert!(
                !skips_are_failures(),
                "MXC_ISO_TESTS_REQUIRED is set, but IsolationSession is not available on this host."
            );
            eprintln!(
                "skipping: IsolationSession is not available on this host \
                 (set MXC_ISO_TESTS_REQUIRED=1 to make skips fail)"
            );
            return;
        }
    };
}

macro_rules! skip_unless_stdin_eof_supported {
    () => {
        skip_unless_supported!();
        enter_sta();
        let version = mxc_sdk::isolation_session_bindings::bindings::IsoSessionOps::new()
            .and_then(|ops| ops.BehaviorVersion())
            .expect("query IsolationSession BehaviorVersion");
        if version < 2 {
            eprintln!("SKIPPED: stdin EOF requires BehaviorVersion >= 2; host reports {version}");
            return;
        }
    };
}

#[test]
#[serial_test::serial(isolation_session)]
fn a_single_threaded_apartment_drives_the_full_lifecycle() {
    skip_unless_supported!();

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        enter_sta();
        let started = provision_and_start();
        let captured =
            exec_capture_stdout(&started.sandbox_id, "cmd.exe /c echo sta-lifecycle-marker");

        let stop = format!(
            r#"{{"version":"0.9.0-alpha","phase":"stop","sandboxId":"{}"}}"#,
            started.sandbox_id
        );
        mxc_sdk::__ffi::run_lifecycle_json(&stop, false, true).expect("stop must succeed");
        let deprovision = format!(
            r#"{{"version":"0.9.0-alpha","phase":"deprovision","sandboxId":"{}"}}"#,
            started.sandbox_id
        );
        mxc_sdk::__ffi::run_lifecycle_json(&deprovision, false, true)
            .expect("deprovision must succeed");
        started.teardown.defuse();
        let _ = tx.send(captured);
    });

    let captured = rx
        .recv_timeout(std::time::Duration::from_secs(180))
        .expect("the lifecycle must finish on the STA thread");
    assert!(
        captured.contains("sta-lifecycle-marker"),
        "exec stdout did not carry the marker, got: {captured:?}"
    );
}

/// The one-shot surface reaches the backend and returns the workload's output.
/// A policy this backend cannot honor is reported as a policy rejection rather
/// than a generic backend failure.
///
/// The refusal is raised before any OS call, so this runs on any host — and the
/// classification is the point: the library boundary must not flatten a
/// caller-fixable refusal into an opaque backend error.
#[test]
fn one_shot_refuses_an_unhonorable_policy_as_policy_validation() {
    let request = ContainerRequest {
        filesystem: Some(FilesystemPolicy {
            readwrite_paths: vec!["C:\\Windows\\Temp".to_string()],
            readonly_paths: vec![],
            denied_paths: vec![],
            clear_policy_on_exit: None,
        }),
        ..iso_request("echo unreachable", None)
    };

    let err = match mxc_sdk::v1::spawn(request, Default::default()) {
        Ok(_) => panic!("the policy must be refused"),
        Err(e) => e,
    };
    assert_eq!(
        err.code,
        ErrorCode::PolicyValidation,
        "a refusal raised before any OS call must keep its own code: {err:?}"
    );
}

#[test]
fn one_shot_refuses_an_environment_it_cannot_launch_as_policy_validation() {
    let request = ContainerRequest {
        environment: Some(vec![("FOO".to_string(), "bar".to_string())]),
        ..iso_request("echo unreachable", None)
    };

    let err = match mxc_sdk::v1::spawn(request, Default::default()) {
        Ok(_) => panic!("the environment must be refused"),
        Err(e) => e,
    };
    assert_eq!(err.code, ErrorCode::PolicyValidation, "{err:?}");
    assert!(
        err.message
            .contains("process.env without process.inheritDefaultEnv=true is not supported"),
        "{err:?}"
    );
}

#[test]
#[serial_test::serial(isolation_session)]
fn one_shot_run_captures_output() {
    skip_unless_supported!();
    let request = iso_request("echo marker-oneshot", None);

    let output =
        mxc_sdk::v1::run(request, Default::default()).expect("one-shot run must reach the backend");
    assert_eq!(output.outcome, mxc_sdk::v1::WaitResult::Exited(0));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("marker-oneshot"),
        "the workload's stdout must reach the caller, got: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// A one-shot exec's exit code reaches the caller unchanged. Paired with the
/// test above so a backend that always reported success could not satisfy both.
#[test]
#[serial_test::serial(isolation_session)]
fn one_shot_run_propagates_a_nonzero_exit() {
    skip_unless_supported!();
    let request = iso_request("exit 7", None);

    let output =
        mxc_sdk::v1::run(request, Default::default()).expect("one-shot run must reach the backend");
    assert_eq!(output.outcome, mxc_sdk::v1::WaitResult::Exited(7));
}

#[test]
#[serial_test::serial(isolation_session)]
fn dev_json_one_shot_pty_supports_interactive_input() {
    use mxc_sdk::v1::dev::{self, PtyJsonOptions};
    use mxc_sdk::v1::{MxcPtySize, WaitResult};
    use std::io::{Read, Write};

    skip_unless_supported!();
    let request = r#"{
        "version":"1.1.0-alpha",
        "containment":"isolation_session",
        "network":{
            "egress":{"default":"allow"},
            "ingress":{"default":"allow","hostLoopback":"allow"}
        },
        "process":{"commandLine":"cmd.exe /q","timeout":30000}
    }"#;
    let terminal = dev::spawn_with_pty_json(
        request,
        PtyJsonOptions {
            experimental: true,
            size: MxcPtySize {
                rows: 30,
                cols: 90,
                ..Default::default()
            },
        },
    )
    .expect("exact-JSON PTY");
    let mut reader = terminal.try_clone_reader().expect("PTY output");
    let output = std::thread::spawn(move || {
        let mut text = String::new();
        reader.read_to_string(&mut text).expect("read PTY");
        text
    });
    terminal
        .resize(MxcPtySize {
            rows: 40,
            cols: 100,
            ..Default::default()
        })
        .expect("resize PTY");
    let mut writer = terminal.take_writer().expect("PTY input");
    writer
        .write_all(b"set MXC_DEV_MARK=OK\r\necho DEV_PTY_%MXC_DEV_MARK%\r\nexit /b 13\r\n")
        .expect("write PTY");
    let result = terminal.wait().expect("wait for PTY");
    drop(writer);
    drop(terminal);
    assert_eq!(result, WaitResult::Exited(13));
    assert!(output.join().expect("PTY reader").contains("DEV_PTY_OK"));
}

/// What a held sibling established. Kept apart so a failure names which one
/// broke.
struct Held {
    quiet: bool,
    released: bool,
    answered: bool,
    stream_ended: bool,
}

impl Held {
    /// Run 0 is never held, so it has nothing to establish.
    fn not_held() -> Self {
        Self {
            quiet: true,
            released: true,
            answered: true,
            stream_ended: false,
        }
    }
}

/// The cross-talk this guards is one run's teardown reaching a sibling that is
/// still executing, which one-shot invites because teardown is automatic rather
/// than caller-driven.
///
/// `whoami` makes the isolation claim checkable: identical accounts would mean a
/// shared identity that comparing markers could never reveal.
///
/// The overlap is ordered rather than assumed. Each sibling blocks *in its own
/// workload* on a line from stdin. Run 0 does not tear down until every sibling
/// is running, and no sibling is released until that teardown has returned — so
/// each was alive across it, not merely near it. A released sibling must then
/// answer, and nothing may have arrived while it was held, so the answer cannot
/// be a line produced earlier. A sibling whose session had been reached would
/// fall silent, lose its marker, or exit non-zero.
#[test]
#[serial_test::serial(isolation_session)]
fn concurrent_one_shot_runs_stay_isolated() {
    use std::sync::{mpsc, Mutex};

    skip_unless_supported!();
    const RUNS: usize = 3;
    const BEAT: std::time::Duration = std::time::Duration::from_secs(90);
    /// Written to a held sibling to release it, and echoed back to prove the
    /// line arrived. Distinct from the variable's name on purpose.
    const RELEASE_TOKEN: &str = "PROCEED";
    /// Backstop for the workloads themselves. A sibling waits on the harness,
    /// so a handshake that never lands would otherwise leave it running and the
    /// wait for it unbounded. Far above any healthy run.
    const WORKLOAD_DEADLINE_MS: u32 = 300_000;

    fn wait_for_permission(gate: &Mutex<mpsc::Receiver<()>>, worker: usize, permission: &str) {
        // Release the lock before reporting an error so other workers can read the channel.
        let result = gate.lock().expect("permission channel").recv_timeout(BEAT);
        match result {
            Ok(()) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("worker {worker}: coordinator stopped before granting {permission}");
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("worker {worker} timed out waiting for {permission}");
            }
        }
    }

    let runs = std::thread::scope(|scope| {
        // Keep the gate senders here so a coordinator panic disconnects waiting
        // workers before the scope joins them.
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (tear_down_tx, tear_down_rx) = std::sync::mpsc::channel::<()>();
        let tear_down_rx = std::sync::Arc::new(std::sync::Mutex::new(tear_down_rx));
        let (torn_down_tx, torn_down_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = std::sync::Arc::new(std::sync::Mutex::new(release_rx));

        let mut threads = Vec::new();
        for i in 0..RUNS {
            let started_tx = started_tx.clone();
            let torn_down_tx = torn_down_tx.clone();
            let tear_down_rx = std::sync::Arc::clone(&tear_down_rx);
            let release_rx = std::sync::Arc::clone(&release_rx);
            threads.push(scope.spawn(move || {
                let marker = format!("marker-concurrent-{i}");
                // Run 0 finishes immediately so its teardown is what the others
                // are held across. A sibling announces, blocks on stdin, and
                // only identifies itself once released. `call echo` forces a
                // run-time expansion pass, so the echoed value is the one read
                // rather than the empty string cmd substitutes at parse time.
                let script = if i == 0 {
                    format!("echo started-{i} & whoami & echo {marker}")
                } else {
                    format!(
                        "echo started-{i} & set /p GO= & call echo released-%%GO%% \
                         & whoami & echo {marker}"
                    )
                };
                let request = iso_request(&script, Some(WORKLOAD_DEADLINE_MS));

                let mut sandbox = mxc_sdk::v1::spawn(request, Default::default())
                    .expect("spawn must reach the backend");
                let mut stdin = sandbox.take_stdin();
                let stdout = sandbox.take_stdout().expect("stdout");

                // Read on its own thread so the hold can be shown to be silent:
                // an unread pipe cannot be distinguished from a quiet one.
                let (line_tx, line_rx) = std::sync::mpsc::channel::<String>();
                let pump = std::thread::spawn(move || {
                    use std::io::BufRead;
                    let mut reader = std::io::BufReader::new(stdout);
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {
                                if line_tx.send(line).is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });

                let mut collected = String::new();
                let first = line_rx.recv_timeout(BEAT).expect("started marker");
                collected.push_str(&first);
                started_tx.send(i).expect("the harness must be listening");

                if i == 0 {
                    while let Ok(line) = line_rx.recv_timeout(BEAT) {
                        collected.push_str(&line);
                    }
                    // Held until every sibling has announced, so the teardown
                    // below lands while they are running rather than possibly
                    // before they exist.
                    wait_for_permission(&tear_down_rx, i, "permission to tear down");
                    let outcome = sandbox.wait().expect("wait");
                    drop(sandbox);
                    for _ in 1..RUNS {
                        let _ = torn_down_tx.send(());
                    }
                    let _ = pump.join();
                    return (marker, outcome, collected, Held::not_held());
                }

                // Held in its own workload until run 0's teardown has returned.
                wait_for_permission(&release_rx, i, "permission to continue");

                // Silence proof: nothing may have arrived while held. Without
                // it, a sibling that ignored its gate would have produced its
                // answer early, and the read below would return that buffered
                // line rather than a live one.
                //
                // A disconnect is neither silence nor speech: the sibling's
                // stdout has closed, which is what a session reached by run 0's
                // teardown looks like. Recorded on its own so the report does
                // not accuse a dead sibling of speaking.
                use std::sync::mpsc::{RecvTimeoutError, TryRecvError};
                let (quiet, mut stream_ended) = match line_rx.try_recv() {
                    Err(TryRecvError::Empty) => (true, false),
                    Err(TryRecvError::Disconnected) => (true, true),
                    Ok(_) => (false, false),
                };

                use std::io::Write as _;
                let stdin = stdin.as_mut().expect("this backend forwards stdin");
                // A sibling whose session was reached has no reader left, so
                // this can fail. Recorded rather than raised: a panic here would
                // take the thread down and lose every diagnostic below.
                let released = writeln!(stdin, "{RELEASE_TOKEN}")
                    .and_then(|()| stdin.flush())
                    .is_ok();

                // The answer arrives only after the release, and the token
                // differs from the variable's name on purpose: an unset variable
                // echoes the name back, which would otherwise read as an answer.
                //
                // A timeout means the sibling is still blocked in its read and
                // will not exit on its own. End it before draining, so the drain
                // completes at EOF rather than waiting out its own timeout. A
                // disconnect means it is already gone and a reply means it is
                // past that read, so neither needs ending.
                let answered = match line_rx.recv_timeout(BEAT) {
                    Ok(line) => {
                        let ok = line.contains(RELEASE_TOKEN);
                        collected.push_str(&line);
                        ok
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        let _ = sandbox.kill();
                        false
                    }
                    Err(RecvTimeoutError::Disconnected) => {
                        stream_ended = true;
                        false
                    }
                };
                while let Ok(line) = line_rx.recv_timeout(BEAT) {
                    collected.push_str(&line);
                }
                let outcome = sandbox.wait().expect("wait");
                let _ = pump.join();
                (
                    marker,
                    outcome,
                    collected,
                    Held {
                        quiet,
                        released,
                        answered,
                        stream_ended,
                    },
                )
            }));
        }

        // Every run is executing, not merely spawned. Only then is run 0 allowed to
        // tear down, so its teardown lands while the siblings are running.
        for _ in 0..RUNS {
            started_rx
                .recv_timeout(BEAT)
                .expect("every run must report that it started");
        }
        tear_down_tx
            .send(())
            .expect("run 0 must still be waiting to tear down");
        drop(tear_down_tx);
        // Release only once run 0's teardown has returned, so every sibling was
        // held across it rather than merely near it.
        torn_down_rx
            .recv_timeout(BEAT)
            .expect("run 0 must tear its session down");
        for _ in 1..RUNS {
            release_tx
                .send(())
                .expect("every sibling must still be waiting");
        }
        drop(release_tx);

        threads.into_iter().map(|t| t.join()).collect::<Vec<_>>()
    });

    let mut failures = Vec::new();
    let mut accounts = Vec::new();
    for (i, run) in runs.into_iter().enumerate() {
        let (marker, outcome, stdout, held) = match run {
            Ok(result) => result,
            Err(panic) => {
                let message = panic
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| panic.downcast_ref::<&str>().copied())
                    .unwrap_or("non-string panic");
                failures.push(format!("worker {i} panicked: {message}"));
                continue;
            }
        };
        if outcome != mxc_sdk::v1::WaitResult::Exited(0) {
            failures.push(format!("{marker}: outcome was {outcome:?}"));
        }
        if !stdout.contains(&marker) {
            failures.push(format!("{marker}: got back {stdout:?}"));
        }
        if !held.quiet {
            failures.push(format!(
                "{marker}: produced output while it was supposed to be held, so its later \
                 answer proves nothing"
            ));
        }
        if held.stream_ended {
            failures.push(format!("{marker}: its output ended before it answered"));
        }
        if !held.released {
            failures.push(format!("{marker}: could not be sent its release"));
        }
        if !held.answered {
            failures.push(format!(
                "{marker}: did not answer after run 0 tore its session down, got back {stdout:?}"
            ));
        }
        match stdout.lines().find(|l| l.contains('\\')) {
            Some(line) => accounts.push(account_of(line)),
            None => failures.push(format!("{marker}: no whoami line in {stdout:?}")),
        }
    }

    assert!(
        failures.is_empty(),
        "every concurrent run must return its own output: {failures:?}"
    );
    accounts.sort();
    accounts.dedup();
    assert_eq!(
        accounts.len(),
        RUNS,
        "each concurrent run must get its own agent account"
    );
}

/// A handle finished on a single-threaded apartment still tears its session
/// down.
///
/// The handle is `Send`, so a caller may hand it to a thread that has an
/// apartment — a UI thread is the obvious case. Teardown runs wherever the
/// handle is finished, and the platform refuses those calls from the wrong
/// apartment with `RPC_E_WRONG_THREAD` (`0x8001010e`), so it must not run
/// there. `kill` reports whether the session stopped, which is what that
/// refusal breaks.
#[test]
#[serial_test::serial(isolation_session)]
fn one_shot_finished_on_an_sta_thread_still_tears_down() {
    skip_unless_supported!();
    let request = iso_request("ping -n 300 127.0.0.1", None);

    let mut sandbox =
        mxc_sdk::v1::spawn(request, Default::default()).expect("spawn must reach the backend");

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        enter_sta();
        let _ = tx.send(sandbox.kill().map_err(|e| e.to_string()));
    });

    rx.recv_timeout(std::time::Duration::from_secs(120))
        .expect("kill on an STA thread must return rather than block")
        .expect("kill on an STA thread must still stop the session");
}

/// Fails if teardown is made under the finishing thread's impersonation, whose
/// token cannot be duplicated at `SecurityImpersonation` level.
#[test]
#[serial_test::serial(isolation_session)]
fn one_shot_killed_on_an_sta_thread_impersonating_at_identification_level_stops_its_session() {
    skip_unless_supported!();
    let request = iso_request("ping -n 300 127.0.0.1", None);

    let mut sandbox =
        mxc_sdk::v1::spawn(request, Default::default()).expect("spawn must reach the backend");

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        enter_sta();
        impersonate_at_identification_level();
        let _ = tx.send(sandbox.kill().map_err(|e| e.to_string()));
    });

    rx.recv_timeout(std::time::Duration::from_secs(120))
        .expect("kill must return rather than block")
        .expect("kill must stop the session");
}

/// An abandoned handle's teardown completes without blocking.
///
/// A caller that drops the handle without waiting has still provisioned a real
/// OS account and left a workload running, and nothing else will reach either.
/// Teardown runs inside the drop, so a bounded return is the assertion. Whether
/// it *succeeded* is not observable here — the surface returns no identity to
/// attribute an account to.
#[test]
#[serial_test::serial(isolation_session)]
fn an_abandoned_one_shot_handle_completes_teardown() {
    skip_unless_supported!();
    let request = iso_request("ping -n 300 127.0.0.1", None);

    let sandbox =
        mxc_sdk::v1::spawn(request, Default::default()).expect("spawn must reach the backend");

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(sandbox);
        let _ = tx.send(());
    });
    rx.recv_timeout(std::time::Duration::from_secs(120))
        .expect("dropping an abandoned handle must return rather than park");
}
/// `kill` ends the workload, and the workload is really gone afterwards.
///
/// A kill the platform *accepts* is not a kill that took effect, so the exit
/// code the handle reports cannot answer "did anything actually stop?". The
/// workload answers instead: it heartbeats to its own stdout, so a line proves
/// it was running and **EOF proves it stopped**. The handle is held across that
/// assertion, because dropping it would tear the session down and produce the
/// same EOF without `kill` having done anything.
#[test]
#[serial_test::serial(isolation_session)]
fn one_shot_kill_stops_the_workload() {
    skip_unless_supported!();
    // Long enough that a prompt EOF proves the kill worked, rather than racing
    // a workload that was about to exit anyway.
    let request = iso_request(
        "for /l %i in (1,1,300) do (echo beat & ping -n 2 127.0.0.1 >nul)",
        None,
    );

    let mut sandbox =
        mxc_sdk::v1::spawn(request, Default::default()).expect("spawn must reach the backend");
    let stdout = sandbox.take_stdout().expect("stdout must be available");

    let (tx, rx) = std::sync::mpsc::channel();
    let drain = std::thread::spawn(move || {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(stdout);
        let mut first = String::new();
        let beat = reader
            .read_line(&mut first)
            .ok()
            .filter(|n| *n > 0)
            .is_some();
        let _ = tx.send(beat);
        // Runs to EOF, which only arrives once nothing holds the stream. A read
        // error is reported rather than collapsed to 0, which would end the
        // loop and read exactly like the EOF this test is waiting for.
        let mut rest = Vec::new();
        loop {
            match reader.read_until(b'\n', &mut rest) {
                Ok(0) => return Ok(()),
                Ok(_) => rest.clear(),
                Err(e) => return Err(e.to_string()),
            }
        }
    });

    assert!(
        rx.recv_timeout(std::time::Duration::from_secs(60))
            .expect("the workload must produce a heartbeat before the kill"),
        "the workload must be running before the kill, or this test cannot fail"
    );

    // Bounded so a kill that never returns fails this test rather than hanging
    // the suite. The handle comes back so this test, not the worker, decides
    // when it drops.
    let (killed_tx, killed_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let outcome = sandbox.kill().map_err(|e| e.to_string());
        let _ = killed_tx.send((outcome, sandbox));
    });
    let (killed, sandbox) = killed_rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("kill must return rather than block");
    killed.expect("kill must be accepted and take effect");

    // A surviving workload keeps its stdout open, so this join is what would
    // never return; the bound turns that into a failure.
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done_tx.send(drain.join());
    });
    done_rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("the workload's stdout must reach EOF after the kill, proving it stopped")
        .expect("the drain thread must not panic")
        .expect("the workload's stdout must end in EOF, not a read error");

    drop(sandbox);
}

/// Provision mints a real OS account; a failure before deprovision leaks it onto
/// the host. `Drop` covers the unwind path a failed assertion skips.
struct Teardown(String);

#[test]
#[serial_test::serial(isolation_session)]
fn dev_json_lifecycle_preserves_execution_and_caller_ownership() {
    use mxc_sdk::v1::dev::{self, JsonOptions, PtyJsonOptions};
    use mxc_sdk::v1::{MxcPtySize, WaitResult};
    use std::io::{Read, Write};

    skip_unless_supported!();
    let assert_empty = |reply: Result<String, mxc_sdk::v1::Error>| {
        let response: serde_json::Value =
            serde_json::from_str(&reply.expect("lifecycle response")).expect("response JSON");
        assert_eq!(response["result"], serde_json::json!({}));
    };
    let options = JsonOptions::default();
    let provision = r#"{
        "version":"1.1.0-alpha","phase":"provision","containment":"isolation_session",
        "network":{
            "egress":{"default":"allow"},
            "ingress":{"default":"allow","hostLoopback":"allow"}
        }
    }"#;
    assert_empty(dev::validate_provision_json(provision, options));
    let provisioned: serde_json::Value = serde_json::from_str(
        &dev::provision_container_json(provision, options).expect("exact-JSON provision"),
    )
    .expect("provision JSON");
    let id = provisioned["result"]["sandboxId"]
        .as_str()
        .expect("provisioned identifier");
    let teardown = Teardown(id.to_string());
    let metadata = &provisioned["result"]["metadata"];
    assert!(!metadata["agentUserName"]
        .as_str()
        .expect("agent name")
        .is_empty());
    assert!(!metadata["agentUserSid"]
        .as_str()
        .expect("agent SID")
        .is_empty());
    let workspace = std::path::Path::new(
        metadata["ephemeralWorkspacePath"]
            .as_str()
            .expect("shared workspace"),
    );
    assert!(workspace.is_dir());
    let phase =
        |name| serde_json::json!({"version":"1.0.0","phase":name,"sandboxId":id}).to_string();
    let exec = |command: &str, timeout: u32| {
        serde_json::json!({
            "version":"1.1.0-alpha","phase":"exec","sandboxId":id,
            "process":{"commandLine":command,"timeout":timeout},
        })
        .to_string()
    };
    assert_empty(dev::validate_start_json(&phase("start"), options));
    assert_empty(dev::start_container_json(
        &phase("start"),
        JsonOptions { experimental: true },
    ));
    let validation_file = workspace.join("dev-must-not-run.txt");
    assert_empty(dev::validate_process_json(
        &exec(
            &format!("echo MUST_NOT_RUN> \"{}\"", validation_file.display()),
            30000,
        ),
        options,
    ));
    assert!(!validation_file.exists());
    let captured = dev::run_in_container_json(
        &exec(
            "echo DEV_EXEC_OUT & echo DEV_EXEC_ERR 1>&2 & exit /b 7",
            30000,
        ),
        options,
    )
    .expect("captured exec");
    assert_eq!(captured.outcome, WaitResult::Exited(7));
    assert!(String::from_utf8_lossy(&captured.stdout).contains("DEV_EXEC_OUT"));
    assert!(String::from_utf8_lossy(&captured.stderr).contains("DEV_EXEC_ERR"));

    let mut pipe = dev::spawn_in_container_json(
        &exec(
            "cmd.exe /v:on /c \"set /p L= & echo DEV_PIPE:!L! & exit /b 9\"",
            30000,
        ),
        options,
    )
    .expect("piped exec");
    let mut stdin = pipe.take_stdin().expect("exec stdin");
    stdin.write_all(b"ping-pong\r\n").expect("write exec input");
    drop(stdin);
    let output = pipe.wait_with_output().expect("piped output");
    assert_eq!(output.outcome, WaitResult::Exited(9));
    assert!(String::from_utf8_lossy(&output.stdout).contains("DEV_PIPE:ping-pong"));

    let terminal = dev::spawn_in_container_with_pty_json(
        &exec("cmd.exe /q", 30000),
        PtyJsonOptions {
            size: MxcPtySize {
                rows: 30,
                cols: 90,
                ..Default::default()
            },
            experimental: true,
        },
    )
    .expect("PTY exec");
    let mut reader = terminal.try_clone_reader().expect("PTY output");
    let output = std::thread::spawn(move || {
        let mut text = String::new();
        reader.read_to_string(&mut text).expect("read PTY");
        text
    });
    let mut writer = terminal.take_writer().expect("PTY input");
    writer
        .write_all(b"set MXC_DEV_MARK=OK\r\necho DEV_PTY_%MXC_DEV_MARK%\r\nexit /b 13\r\n")
        .expect("write PTY");
    let outcome = terminal.wait().expect("wait for PTY");
    drop(writer);
    drop(terminal);
    assert_eq!(outcome, WaitResult::Exited(13));
    assert!(output.join().expect("PTY reader").contains("DEV_PTY_OK"));

    let began = std::time::Instant::now();
    let timed_out = dev::run_in_container_json(
        &exec(
            "echo DEV_TIMEOUT_PARTIAL & start /b cmd.exe /c ping -n 60 127.0.0.1 >nul & ping -n 60 127.0.0.1 >nul",
            750,
        ),
        options,
    )
    .expect("captured timeout");
    assert_eq!(timed_out.outcome, WaitResult::TimedOut);
    assert!(String::from_utf8_lossy(&timed_out.stdout).contains("DEV_TIMEOUT_PARTIAL"));
    assert!(began.elapsed() < std::time::Duration::from_secs(10));

    assert_empty(dev::validate_stop_json(&phase("stop"), options));
    let retained =
        dev::run_in_container_json(&exec("echo DEV_CALLER_OWNS_CONTAINER", 30000), options)
            .expect("caller retains its container");
    assert_eq!(retained.outcome, WaitResult::Exited(0));
    assert!(String::from_utf8_lossy(&retained.stdout).contains("DEV_CALLER_OWNS_CONTAINER"));
    assert_empty(dev::stop_container_json(&phase("stop"), options));
    assert_empty(dev::validate_deprovision_json(
        &phase("deprovision"),
        options,
    ));
    assert_empty(dev::deprovision_container_json(
        &phase("deprovision"),
        options,
    ));
    teardown.defuse();
    assert!(!workspace.exists());
    let stale =
        dev::start_container_json(&phase("start"), options).expect_err("retired identifier");
    assert_eq!(stale.code, ErrorCode::StaleId);
}

#[test]
#[serial_test::serial(isolation_session)]
fn typed_lifecycle_returns_metadata_and_warnings() {
    use mxc_sdk::v1::{
        container, ExecutionRequest, ProvisionMetadata, ProvisionRequest, WaitResult,
    };

    skip_unless_supported!();
    let provisioned = container::provision_container(
        ProvisionRequest::isolation_session(None),
        Default::default(),
    )
    .expect("typed provision");
    let teardown = Teardown(provisioned.container_id.to_string());
    assert!(
        provisioned.warnings.is_empty(),
        "{:?}",
        provisioned.warnings
    );
    let Some(ProvisionMetadata::IsolationSessionProvision(metadata)) = provisioned.metadata else {
        panic!("typed provision must return IsolationSession metadata");
    };
    assert!(!metadata.agent_user_name.is_empty());
    assert!(!metadata.agent_user_sid.is_empty());
    assert!(std::path::Path::new(&metadata.ephemeral_workspace_path).is_dir());

    let started = container::start_container(&provisioned.container_id, Default::default())
        .expect("typed start");
    assert!(started.warnings.is_empty(), "{:?}", started.warnings);
    let process = container::spawn_in_container(
        &provisioned.container_id,
        ExecutionRequest::new("echo typed-lifecycle-ok"),
        Default::default(),
    )
    .expect("typed exec");
    let captured = process.wait_with_output().expect("typed exec output");
    assert_eq!(captured.outcome, WaitResult::Exited(0));
    assert!(String::from_utf8_lossy(&captured.stdout).contains("typed-lifecycle-ok"));

    let stopped = container::stop_container(&provisioned.container_id, Default::default())
        .expect("typed stop");
    assert!(stopped.warnings.is_empty(), "{:?}", stopped.warnings);
    let deprovisioned =
        container::deprovision_container(&provisioned.container_id, Default::default())
            .expect("typed deprovision");
    teardown.defuse();
    assert!(
        deprovisioned.warnings.is_empty(),
        "{:?}",
        deprovisioned.warnings
    );
    assert!(!std::path::Path::new(&metadata.ephemeral_workspace_path).exists());
}

impl Teardown {
    /// Gives up ownership after the test has deprovisioned itself. Deprovision
    /// is not idempotent — a second call fails `stale_id` — so without this the
    /// drop below would report a leak that did not happen.
    fn defuse(mut self) {
        self.0.clear();
    }
}

impl Drop for Teardown {
    fn drop(&mut self) {
        let id = &self.0;
        if id.is_empty() {
            return;
        }
        let stop = format!(r#"{{"version":"0.9.0-alpha","phase":"stop","sandboxId":"{id}"}}"#);
        let _ = mxc_sdk::__ffi::run_lifecycle_json(&stop, false, true);
        let deprovision =
            format!(r#"{{"version":"0.9.0-alpha","phase":"deprovision","sandboxId":"{id}"}}"#);
        if let Err(e) = mxc_sdk::__ffi::run_lifecycle_json(&deprovision, false, true) {
            eprintln!("WARNING: deprovision of {id} failed, the agent account may leak: {e:?}");
        }
    }
}

#[test]
#[serial_test::serial(isolation_session)]
fn state_aware_lifecycle_runs_end_to_end() {
    skip_unless_supported!();

    let provision = r#"{"version":"0.9.0-alpha","phase":"provision","containment":"isolation_session",
        "network":{"egress":{"default":"allow"},"ingress":{"default":"allow","hostLoopback":"allow"}}}"#;
    let response = mxc_sdk::__ffi::run_lifecycle_json(provision, false, true)
        .expect("provision must succeed on a supported host");
    let parsed: serde_json::Value =
        serde_json::from_str(&response).expect("provision response must be JSON");

    // Print the raw response if the id is missing: without it the sandbox
    // cannot be deprovisioned and the account must be recovered by hand.
    let sandbox_id = match parsed["result"]["sandboxId"].as_str() {
        Some(id) => id.to_string(),
        None => panic!("provision returned no result.sandboxId; raw response: {response}"),
    };
    // No assertion on the id's shape: it is contractually opaque. The phases
    // below accepting it is the proof.
    assert!(
        !sandbox_id.is_empty(),
        "provision returned an empty sandboxId"
    );
    let _teardown = Teardown(sandbox_id.clone());

    let start =
        format!(r#"{{"version":"0.9.0-alpha","phase":"start","sandboxId":"{sandbox_id}"}}"#);
    mxc_sdk::__ffi::run_lifecycle_json(&start, false, true).expect("start must succeed");

    let captured = exec_capture_stdout(&sandbox_id, "cmd.exe /c echo state-aware-marker");

    assert!(
        captured.contains("state-aware-marker"),
        "exec stdout did not carry the marker, got: {captured:?}"
    );
}

/// A provisioned, started sandbox, plus the provision metadata the tests assert
/// on. Holding it keeps the teardown armed.
struct Started {
    sandbox_id: String,
    agent_user_name: String,
    workspace: String,
    teardown: Teardown,
}

fn provision_and_start() -> Started {
    let provision = r#"{"version":"0.9.0-alpha","phase":"provision","containment":"isolation_session",
        "network":{"egress":{"default":"allow"},"ingress":{"default":"allow","hostLoopback":"allow"}}}"#;
    let response =
        mxc_sdk::__ffi::run_lifecycle_json(provision, false, true).expect("provision must succeed");
    let parsed: serde_json::Value =
        serde_json::from_str(&response).expect("provision response must be JSON");
    let sandbox_id = match parsed["result"]["sandboxId"].as_str() {
        Some(id) => id.to_string(),
        None => panic!("provision returned no result.sandboxId; raw response: {response}"),
    };
    let teardown = Teardown(sandbox_id.clone());

    let metadata = &parsed["result"]["metadata"];
    let agent_user_name = metadata["agentUserName"]
        .as_str()
        .unwrap_or_else(|| panic!("provision returned no agentUserName; raw response: {response}"))
        .to_string();
    let workspace = metadata["ephemeralWorkspacePath"]
        .as_str()
        .unwrap_or_else(|| {
            panic!("provision returned no ephemeralWorkspacePath; raw response: {response}")
        })
        .to_string();

    let start =
        format!(r#"{{"version":"0.9.0-alpha","phase":"start","sandboxId":"{sandbox_id}"}}"#);
    mxc_sdk::__ffi::run_lifecycle_json(&start, false, true).expect("start must succeed");
    Started {
        sandbox_id,
        agent_user_name,
        workspace,
        teardown,
    }
}

fn exec_capture_stdout(sandbox_id: &str, command: &str) -> String {
    let request = serde_json::json!({
        "version": "0.9.0-alpha",
        "phase": "exec",
        "sandboxId": sandbox_id,
        "process": { "commandLine": command, "timeout": 30000 }
    })
    .to_string();

    let mut sandbox =
        mxc_sdk::__ffi::execute_lifecycle_json(&request, true).expect("exec must return a handle");
    let stdout = sandbox.take_stdout().expect("exec must expose stdout");
    let reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let mut stdout = stdout;
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    sandbox.wait().expect("waiting on the exec must succeed");
    String::from_utf8_lossy(&reader.join().expect("reader thread")).to_string()
}

/// The account segment of a `whoami` line, which prints `machine\user`.
/// Compared alone so the machine name cannot satisfy an assertion.
fn account_of(whoami_output: &str) -> String {
    whoami_output
        .trim()
        .rsplit('\\')
        .next()
        .unwrap_or_default()
        .to_lowercase()
}

/// The workload must run as the isolated agent user. Every other host-gated test
/// here would also pass against an unsandboxed `cmd.exe`; this one would not.
#[test]
#[serial_test::serial(isolation_session)]
fn exec_runs_as_the_isolated_agent_user() {
    skip_unless_supported!();
    let started = provision_and_start();

    let captured = exec_capture_stdout(&started.sandbox_id, "cmd.exe /c whoami");

    assert!(
        account_of(&captured) == started.agent_user_name.to_lowercase(),
        "the workload did not run as the provisioned agent user"
    );
}

/// The ephemeral workspace is readable and writable from both sides, and
/// deprovision removes it synchronously.
#[test]
#[serial_test::serial(isolation_session)]
fn the_workspace_is_shared_with_the_agent_and_removed_on_deprovision() {
    skip_unless_supported!();
    let started = provision_and_start();
    let workspace = std::path::PathBuf::from(&started.workspace);

    assert!(
        workspace.is_dir(),
        "provision reported a workspace that is not a directory: {workspace:?}"
    );

    let nonce = format!("nonce-{}", std::process::id());
    std::fs::write(workspace.join("from-caller.txt"), format!("{nonce}\r\n"))
        .expect("the caller must be able to write into the workspace");

    // Copying the caller's file proves the agent read it; appending `whoami`
    // proves the agent wrote, and names who did.
    let command = format!(
        r#"cmd.exe /c type "{ws}\from-caller.txt" > "{ws}\from-agent.txt" & whoami >> "{ws}\from-agent.txt""#,
        ws = started.workspace
    );
    exec_capture_stdout(&started.sandbox_id, &command);

    let produced = std::fs::read_to_string(workspace.join("from-agent.txt"))
        .expect("the agent must be able to write into the workspace");
    assert!(
        produced.contains(&nonce),
        "the agent could not read the caller's file, got: {produced:?}"
    );
    assert_eq!(
        account_of(produced.lines().last().unwrap_or_default()),
        started.agent_user_name.to_lowercase(),
        "the workspace was written by an unexpected account, got: {produced:?}"
    );

    let stop = format!(
        r#"{{"version":"0.9.0-alpha","phase":"stop","sandboxId":"{}"}}"#,
        started.sandbox_id
    );
    mxc_sdk::__ffi::run_lifecycle_json(&stop, false, true).expect("stop must succeed");
    let deprovision = format!(
        r#"{{"version":"0.9.0-alpha","phase":"deprovision","sandboxId":"{}"}}"#,
        started.sandbox_id
    );
    mxc_sdk::__ffi::run_lifecycle_json(&deprovision, false, true)
        .expect("deprovision must succeed");
    started.teardown.defuse();

    assert!(
        !workspace.exists(),
        "deprovision returned but the workspace is still present: {workspace:?}"
    );
}

#[test]
#[serial_test::serial(isolation_session)]
fn state_aware_exec_propagates_a_non_zero_exit_code() {
    skip_unless_supported!();
    let started = provision_and_start();

    let exec = format!(
        r#"{{"version":"0.9.0-alpha","phase":"exec","sandboxId":"{}",
            "process":{{"commandLine":"cmd.exe /c exit 42","timeout":30000}}}}"#,
        started.sandbox_id
    );
    let mut sandbox =
        mxc_sdk::__ffi::execute_lifecycle_json(&exec, true).expect("exec must return a handle");
    let outcome = sandbox.wait().expect("waiting on the exec must succeed");

    assert_eq!(
        outcome,
        mxc_sdk::v1::WaitResult::Exited(42),
        "the sandboxed process's exit code must reach the caller unchanged"
    );
}

#[test]
#[serial_test::serial(isolation_session)]
fn state_aware_exec_can_be_killed() {
    skip_unless_supported!();
    let started = provision_and_start();

    // Long enough that a prompt `wait` proves the kill worked rather than
    // racing a process that was about to exit.
    let exec = format!(
        r#"{{"version":"0.9.0-alpha","phase":"exec","sandboxId":"{}",
            "process":{{"commandLine":"cmd.exe /c ping -n 300 127.0.0.1","timeout":600000}}}}"#,
        started.sandbox_id
    );
    let mut sandbox =
        mxc_sdk::__ffi::execute_lifecycle_json(&exec, true).expect("exec must return a handle");

    // Killing a process that has not started yet would prove nothing.
    std::thread::sleep(std::time::Duration::from_millis(500));
    sandbox
        .kill()
        .expect("kill must be accepted by the backend");

    let started = std::time::Instant::now();
    let outcome = sandbox.wait().expect("waiting after a kill must succeed");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(60),
        "wait after kill took {:?} — the workload would have run for ~300s, so this did not die",
        started.elapsed()
    );
    // The exit code of a killed process is the platform's business; that it
    // terminated at all is the contract under test.
    let _ = outcome;
}

#[test]
#[serial_test::serial(isolation_session)]
fn state_aware_exec_killed_for_a_caller_timeout_reports_a_timeout() {
    use mxc_sdk::mxc_common::config_parser::load_mxc_request_from_json;
    use mxc_sdk::mxc_common::exec_stream::ExecSandboxProcess;
    use mxc_sdk::mxc_common::logger::{Logger, Mode};
    use mxc_sdk::mxc_common::sandbox_process::SandboxProcess;
    use mxc_sdk::mxc_common::state_aware_request::MxcRequest;

    skip_unless_supported!();
    let started = provision_and_start();

    // The backend's own timeout is far off, so only the caller's kill ends this.
    let exec = format!(
        r#"{{"version":"0.9.0-alpha","phase":"exec","sandboxId":"{}",
            "process":{{"commandLine":"cmd.exe /c ping -n 300 127.0.0.1","timeout":600000}}}}"#,
        started.sandbox_id
    );
    let mut logger = Logger::new(Mode::Buffer);
    let request = load_mxc_request_from_json(&exec, &mut logger).expect("parse the exec request");
    let MxcRequest::StateAware(parsed) = request else {
        panic!("an exec request is a lifecycle request");
    };
    // Built as the engine builds it, minus the engine's telemetry wrapper, which
    // reports the timeout itself whenever telemetry is active.
    let bound = mxc_sdk::mxc_common::state_aware_binding::bind_isolation_session(parsed)
        .expect("bind the exec request");
    let mut runner = mxc_sdk::isolation_session_common::IsolationSessionRunner::new();
    let handle =
        mxc_sdk::mxc_common::state_aware_dispatch::dispatch_state_aware_exec(&mut runner, bound)
            .expect("exec must return a handle");
    let mut sandbox = ExecSandboxProcess::from_exec_handle(handle).expect("wrap the exec handle");

    // The caller's deadline elapses while the workload runs.
    std::thread::sleep(std::time::Duration::from_millis(500));
    sandbox
        .kill_for_timeout()
        .expect("the timeout kill must be accepted by the backend");

    let error = sandbox
        .wait()
        .expect_err("an exit after the timeout kill must be reported as a timeout");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
}

fn run_relayed_stdin_eof_child(json: &str) {
    use mxc_sdk::mxc_common::config_parser::load_mxc_request_from_json;
    use mxc_sdk::mxc_common::logger::{Logger, Mode};
    use mxc_sdk::mxc_common::state_aware_dispatch::DispatchOutcome;
    use mxc_sdk::mxc_common::state_aware_request::MxcRequest;
    use std::io::Write;

    let mut logger = Logger::new(Mode::Buffer);
    let request = load_mxc_request_from_json(json, &mut logger).expect("parse EOF request");
    println!("\nMXC_EOF_BEGIN");
    std::io::stdout().flush().unwrap();
    match request {
        MxcRequest::OneShot(request) => {
            let result = mxc_sdk::mxc_engine::run(&request, &mut logger)
                .expect("run create-and-run EOF workload");
            assert_eq!(result.exit_code, 0, "{result:?}");
        }
        MxcRequest::StateAware(request) => {
            let result = mxc_sdk::mxc_engine::run_state_aware(request, false)
                .expect("run lifecycle Relayed EOF workload");
            assert!(
                matches!(result, DispatchOutcome::ExecCompleted { exit_code: 0 }),
                "{result:?}"
            );
        }
    }
    println!("MXC_EOF_END");
}

/// `sort.exe` must finish when pipe/file input ends and stdout is a file.
/// Child processes give the engine real standard handles. Hosts below
/// BehaviorVersion 2 skip the test.
#[test]
#[serial_test::serial(isolation_session)]
fn relayed_pipe_and_file_stdin_reach_eof_with_redirected_stdout() {
    use std::fs::{self, File};
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    skip_unless_stdin_eof_supported!();

    const CHILD_REQUEST: &str = "MXC_ISO_STDIN_EOF_CHILD_REQUEST";
    if let Ok(json) = std::env::var(CHILD_REQUEST) {
        run_relayed_stdin_eof_child(&json);
        return;
    }

    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("input.txt");
    const INPUT: &[u8] = b"pear\r\napple\r\nbanana\r\napple\r\n";
    fs::write(&input, INPUT).unwrap();
    for existing_container in [false, true] {
        let started = existing_container.then(provision_and_start);
        let mut request = serde_json::json!({
            "version": "0.9.0-alpha",
            "process": { "commandLine": "sort.exe", "timeout": 15000 }
        });
        if let Some(started) = &started {
            request["phase"] = "exec".into();
            request["sandboxId"] = started.sandbox_id.clone().into();
        } else {
            request["containment"] = "isolation_session".into();
            request["network"] = serde_json::json!({
                "egress": { "default": "allow" },
                "ingress": { "default": "allow", "hostLoopback": "allow" }
            });
        }
        for piped_input in [true, false] {
            let case =
                format!("existing_container={existing_container}, piped_input={piped_input}");
            let stdout_path = directory.path().join("stdout.txt");
            let stderr_path = directory.path().join("stderr.txt");
            let stdin = if piped_input {
                Stdio::piped()
            } else {
                File::open(&input).unwrap().into()
            };
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "relayed_pipe_and_file_stdin_reach_eof_with_redirected_stdout",
                    "--nocapture",
                ])
                .env(CHILD_REQUEST, request.to_string())
                .stdin(stdin)
                .stdout(File::create(&stdout_path).unwrap())
                .stderr(File::create(&stderr_path).unwrap())
                .spawn()
                .unwrap();
            let written = if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(INPUT)
            } else {
                Ok(())
            };
            let deadline = Instant::now() + Duration::from_secs(120);
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                if Instant::now() >= deadline {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!(
                        "{case}: EOF subprocess exceeded 120 seconds\n{}",
                        fs::read_to_string(&stderr_path).unwrap()
                    );
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            let stdout = fs::read_to_string(&stdout_path)
                .unwrap()
                .replace("\r\n", "\n");
            let stderr = fs::read_to_string(&stderr_path).unwrap();
            assert!(status.success(), "{case}: {status}\n{stdout}\n{stderr}");
            written.expect("write all finite input");
            let output = stdout
                .split_once("MXC_EOF_BEGIN\n")
                .and_then(|(_, rest)| rest.split_once("MXC_EOF_END"))
                .map(|(output, _)| output)
                .unwrap_or_else(|| panic!("{case}: missing execution markers\n{stdout}\n{stderr}"));
            assert_eq!(output, "apple\napple\nbanana\npear\n", "{case}");
        }
    }
}

/// A workload that reads stdin to EOF must terminate once the caller drops its
/// writer. The caller holds a duplicate, so this only works if dropping it also
/// closes the end the session process itself holds.
#[test]
#[serial_test::serial(isolation_session)]
fn a_workload_reading_stdin_to_eof_terminates_when_the_writer_drops() {
    skip_unless_stdin_eof_supported!();
    let started = provision_and_start();

    // `more` reads stdin to EOF and exits. Without EOF it runs until the
    // deadline, so the timeout below is the failure signal, not the pass.
    let exec = format!(
        r#"{{"version":"0.9.0-alpha","phase":"exec","sandboxId":"{}",
            "process":{{"commandLine":"cmd.exe /c more","timeout":60000}}}}"#,
        started.sandbox_id
    );
    let mut sandbox =
        mxc_sdk::__ffi::execute_lifecycle_json(&exec, true).expect("exec must return a handle");

    {
        use std::io::Write;
        let mut stdin = sandbox.take_stdin().expect("stdin must be exposed");
        stdin
            .write_all(b"line one\r\n")
            .expect("write must succeed");
        stdin.flush().expect("flush must succeed");
    } // dropped here — this is what must deliver EOF

    let began = std::time::Instant::now();
    let outcome = sandbox.wait().expect("waiting on the exec must succeed");
    assert!(
        began.elapsed() < std::time::Duration::from_secs(45),
        "wait took {:?} — the workload never saw EOF and ran to its deadline",
        began.elapsed()
    );
    assert_eq!(
        outcome,
        mxc_sdk::v1::WaitResult::Exited(0),
        "the workload should exit cleanly once stdin reaches EOF"
    );
}

/// A workload that backgrounds a descendant must not hold the exec open for
/// that descendant's lifetime. The descendant inherits the agent's write ends,
/// so the output relays reach no EOF and must be ended by cancellation.
#[test]
#[serial_test::serial(isolation_session)]
fn a_backgrounded_descendant_does_not_hold_the_exec_open() {
    skip_unless_supported!();
    let started = provision_and_start();

    // The foreground command exits at once; the spawned child outlives it by
    // ~30s while holding the inherited stdout/stderr write ends.
    let exec = format!(
        r#"{{"version":"0.9.0-alpha","phase":"exec","sandboxId":"{}",
            "process":{{"commandLine":"cmd.exe /c start /b ping -n 31 127.0.0.1 > nul & echo done","timeout":120000}}}}"#,
        started.sandbox_id
    );
    let mut sandbox =
        mxc_sdk::__ffi::execute_lifecycle_json(&exec, true).expect("exec must return a handle");

    let began = std::time::Instant::now();
    let outcome = sandbox.wait().expect("waiting on the exec must succeed");
    assert!(
        began.elapsed() < std::time::Duration::from_secs(20),
        "wait took {:?} — the exec tracked the descendant's lifetime, not the workload's",
        began.elapsed()
    );
    let _ = outcome;
}

/// How long a PTY test waits for something that should already have happened,
/// so a regression fails the test instead of hanging it.
const PTY_BOUND: std::time::Duration = std::time::Duration::from_secs(120);

/// `/d` skips the host's AutoRun commands, and a fixed prompt keeps the
/// working directory, which could name the agent account, out of the output.
const PTY_SHELL: &str = "cmd.exe /d /k prompt $G";

/// Prints the console's size as `MXC_<rows>x<columns>`.
const CONSOLE_SIZE: &str = "powershell -NoProfile -Command \"Write-Host ('{0}_{1}x{2}' -f \
    $env:MXC_MARK, [Console]::WindowHeight, [Console]::WindowWidth)\"";

/// What the PTY has printed so far, and why its output stopped, once it has.
#[derive(Default)]
struct Received {
    bytes: Vec<u8>,
    end: Option<String>,
}

/// PTY output, collected on its own thread so a test can wait for it with a
/// bound.
struct PtyOutput(std::sync::Arc<(std::sync::Mutex<Received>, std::sync::Condvar)>);

impl PtyOutput {
    fn collect(terminal: &mxc_sdk::v1::MxcPtyProcess) -> Self {
        use std::io::Read;

        let mut reader = terminal.try_clone_reader().expect("clone the PTY output");
        let output = Self(Default::default());
        let shared = std::sync::Arc::clone(&output.0);
        std::thread::spawn(move || {
            let (received, arrived) = &*shared;
            let mut chunk = [0; 4096];
            loop {
                let read = reader.read(&mut chunk);
                let Ok(mut received) = received.lock() else {
                    break;
                };
                match read {
                    Ok(read @ 1..) => received.bytes.extend_from_slice(&chunk[..read]),
                    Ok(_) => received.end = Some("the PTY output ended".into()),
                    Err(error) => {
                        received.end = Some(format!("reading the PTY output failed: {error}"));
                    }
                }
                arrived.notify_all();
                if received.end.is_some() {
                    break;
                }
            }
        });
        output
    }

    fn received(&self) -> String {
        String::from_utf8_lossy(&self.0 .0.lock().unwrap().bytes).into_owned()
    }

    /// Waits until `find` matches the output received so far, and returns its
    /// result.
    fn wait_for<T>(&self, what: &str, mut find: impl FnMut(&str) -> Option<T>) -> T {
        let deadline = std::time::Instant::now() + PTY_BOUND;
        let (received, arrived) = &*self.0;
        let mut received = received.lock().unwrap();
        loop {
            let text = String::from_utf8_lossy(&received.bytes).into_owned();
            if let Some(found) = find(&text) {
                return found;
            }
            if let Some(end) = &received.end {
                panic!("{what} did not arrive before {end}; PTY output: {text:?}");
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(
                !left.is_zero(),
                "{what} did not arrive within {PTY_BOUND:?}; PTY output: {text:?}"
            );
            received = arrived.wait_timeout(received, left).unwrap().0;
        }
    }
}

/// An interactive `cmd.exe` behind a PTY, driven one command line at a time.
///
/// Every marker is typed as `%MXC_MARK%_...`, so the shell's output contains it
/// and the console's echo of the typed line does not.
struct PtyShell {
    terminal: std::sync::Arc<mxc_sdk::v1::MxcPtyProcess>,
    input: Box<dyn std::io::Write + Send>,
    output: PtyOutput,
    runs: u32,
}

impl PtyShell {
    fn new(terminal: mxc_sdk::v1::MxcPtyProcess) -> Self {
        let output = PtyOutput::collect(&terminal);
        let input = terminal.take_writer().expect("take the PTY input");
        let mut shell = Self {
            terminal: std::sync::Arc::new(terminal),
            input,
            output,
            runs: 0,
        };
        shell.type_text("set MXC_MARK=MXC\r");
        shell
    }

    fn type_text(&mut self, text: &str) {
        use std::io::Write;

        self.input
            .write_all(text.as_bytes())
            .expect("write the PTY input");
        self.input.flush().expect("flush the PTY input");
    }

    /// Runs `command` and returns what it printed, without escape sequences.
    fn run(&mut self, command: &str) -> String {
        self.runs += 1;
        let run = self.runs;
        self.type_text(&format!(
            "echo %MXC_MARK%_{run}_BEGIN& {command} & echo %MXC_MARK%_{run}_END\r"
        ));
        let (begin, end) = (format!("MXC_{run}_BEGIN"), format!("MXC_{run}_END"));
        self.output.wait_for(&end, |output| {
            let text = strip_escapes(output);
            let (_, rest) = text.split_once(&begin)?;
            rest.split_once(&end)
                .map(|(printed, _)| printed.to_string())
        })
    }

    /// Ends the shell with `code`, keeping its input open until it exits:
    /// closing PTY input can end the console.
    fn exit(mut self, code: i32) -> mxc_sdk::v1::WaitResult {
        self.type_text(&format!("exit /b {code}\r"));
        let Self {
            terminal, input, ..
        } = self;
        let result = wait_bounded(&terminal);
        drop(input);
        result
    }
}

/// `output` without its ANSI escape sequences.
fn strip_escapes(output: &str) -> String {
    let mut text = String::with_capacity(output.len());
    let mut chars = output.chars();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            text.push(c);
            continue;
        }
        match chars.next() {
            // A control sequence ends at its final byte.
            Some('[') => {
                let _ = chars.by_ref().find(|c| ('@'..='~').contains(c));
            }
            // An operating system command ends at BEL or at ESC \.
            Some(']') => {
                while let Some(c) = chars.next() {
                    if c == '\x07' {
                        break;
                    }
                    if c == '\x1b' {
                        chars.next();
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    text
}

/// Runs `operation` on another thread and returns its result, or `None` if it
/// does not return within the bound. If `operation` panics, so does this.
fn within_bound<T: Send + 'static>(operation: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (sender, receiver) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let _ = sender.send(operation());
    });
    match receiver.recv_timeout(PTY_BOUND) {
        Ok(result) => Some(result),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
        // Only a panic in `operation` drops the sender unsent.
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            std::panic::resume_unwind(worker.join().expect_err("the operation sent no result"))
        }
    }
}

/// Waits for `terminal` with a bound, and tries to kill it if the wait does not
/// return.
fn wait_bounded(terminal: &std::sync::Arc<mxc_sdk::v1::MxcPtyProcess>) -> mxc_sdk::v1::WaitResult {
    let waited = std::sync::Arc::clone(terminal);
    let Some(result) = within_bound(move || waited.wait()) else {
        let killed = std::sync::Arc::clone(terminal);
        std::thread::spawn(move || killed.kill());
        panic!("waiting for the PTY process did not return within {PTY_BOUND:?}");
    };
    result.expect("wait for the PTY process")
}

/// The foreground colour in force where `text` first appears in `output`, as
/// an indexed colour. `None` is the default colour, or `text` is missing.
fn foreground_at(output: &str, text: &str) -> Option<u16> {
    let (before, _) = output.split_once(text)?;
    let mut foreground = None;
    for sequence in before.split("\x1b[").skip(1) {
        let Some(end) = sequence.find(|c: char| ('@'..='~').contains(&c)) else {
            continue;
        };
        if !sequence[end..].starts_with('m') {
            continue;
        }
        // An empty parameter is 0, which resets every attribute.
        let mut codes = sequence[..end]
            .split(';')
            .map(|code| code.parse::<u16>().unwrap_or(0));
        while let Some(code) = codes.next() {
            match code {
                0 | 39 => foreground = None,
                30..=37 => foreground = Some(code - 30),
                90..=97 => foreground = Some(code - 90 + 8),
                // An extended colour is 5;<index>, or 2;<red>;<green>;<blue>,
                // which has no index.
                38 | 48 => {
                    let colour = match codes.next() {
                        Some(5) => codes.next(),
                        Some(2) => codes.nth(2).map(|_| u16::MAX),
                        _ => None,
                    };
                    if code == 38 {
                        foreground = colour;
                    }
                }
                _ => {}
            }
        }
    }
    foreground
}

/// Typed input reaches the shell: a variable it sets shows in later output.
fn assert_typed_input_arrives(shell: &mut PtyShell) {
    shell.type_text("set MXC_TYPED=reached\r");
    let printed = shell.run("echo %MXC_MARK%_%MXC_TYPED%");
    assert!(
        printed.contains("MXC_reached"),
        "typed input did not reach the shell: {printed:?}"
    );
}

/// A PTY process past its deadline reports a timeout, and keeps reporting it.
/// Returns when the timeout was first observed.
fn assert_reports_a_timeout(
    terminal: &std::sync::Arc<mxc_sdk::v1::MxcPtyProcess>,
) -> std::time::Instant {
    let deadline = std::time::Instant::now() + PTY_BOUND;
    let (ended, observed) = loop {
        match terminal.try_wait() {
            Ok(None) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the PTY process reported neither an exit nor a timeout within {PTY_BOUND:?}"
                );
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            ended => break (ended, std::time::Instant::now()),
        }
    };
    fn is_timeout(result: &std::io::Result<Option<i32>>) -> bool {
        matches!(result, Err(error) if error.kind() == std::io::ErrorKind::TimedOut)
    }
    assert!(
        is_timeout(&ended),
        "the PTY process did not report a timeout: {ended:?}"
    );
    let again = terminal.try_wait();
    assert!(
        is_timeout(&again),
        "the timeout must stay reported: {again:?}"
    );
    assert_eq!(wait_bounded(terminal), mxc_sdk::v1::WaitResult::TimedOut);
    observed
}

/// A terminal in an existing container passes typed input, sizes, output,
/// Ctrl+C, non-ASCII text, colour and the exit code.
#[test]
#[serial_test::serial(isolation_session)]
fn typed_pty_in_an_existing_container_behaves_as_a_terminal() {
    use mxc_sdk::v1::{
        container, ContainerId, ExecutionRequest, MxcPtySize, SpawnInContainerWithPtyOptions,
        WaitResult,
    };

    skip_unless_supported!();
    let started = provision_and_start();
    let container_id = ContainerId::parse(started.sandbox_id.clone()).expect("container ID");
    let size = |rows, cols| MxcPtySize {
        rows,
        cols,
        ..Default::default()
    };
    let terminal = container::spawn_in_container_with_pty(
        &container_id,
        ExecutionRequest::new(PTY_SHELL),
        SpawnInContainerWithPtyOptions {
            size: size(30, 90),
            ..Default::default()
        },
    )
    .expect("spawn a PTY in the container");
    let mut shell = PtyShell::new(terminal);

    assert_typed_input_arrives(&mut shell);
    assert_eq!(
        shell.terminal.try_wait().expect("query the PTY process"),
        None,
        "the output must arrive while the shell waits for input"
    );

    let printed = shell.run(CONSOLE_SIZE);
    assert!(
        printed.split_whitespace().any(|word| word == "MXC_30x90"),
        "the console did not have the spawn size: {printed:?}"
    );

    let terminal = std::sync::Arc::clone(&shell.terminal);
    within_bound(move || terminal.resize(size(40, 120)))
        .unwrap_or_else(|| panic!("the resize did not return within {PTY_BOUND:?}"))
        .expect("resize the PTY");
    // Ask until the new size shows, rather than assuming the resize lands
    // before the next command runs.
    let deadline = std::time::Instant::now() + PTY_BOUND;
    loop {
        let printed = shell.run(CONSOLE_SIZE);
        if printed.split_whitespace().any(|word| word == "MXC_40x120") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the resize did not reach the shell: {printed:?}"
        );
    }

    let printed = shell.run("echo %MXC_MARK%_stderr 1>&2");
    assert!(
        printed.contains("MXC_stderr"),
        "standard error did not reach the PTY: {printed:?}"
    );

    // The shell reports the code points it received, and prints text built from
    // code points, so a conversion and its inverse cannot hide each other.
    shell.type_text("set MXC_TEXT=été Ω ж\r");
    let printed = shell.run(
        "powershell -NoProfile -Command \
         \"Write-Host ('MXC_' + (([int[]][char[]]$env:MXC_TEXT) -join '_'))\"",
    );
    assert!(
        printed
            .split_whitespace()
            .any(|word| word == "MXC_233_116_233_32_937_32_1078"),
        "non-ASCII input did not reach the shell intact: {printed:?}"
    );
    let printed = shell.run(
        "powershell -NoProfile -Command \"Write-Host ('MXC_' + [char]0xE9 + 't' + \
         [char]0xE9 + ' ' + [char]0x3A9 + ' ' + [char]0x436)\"",
    );
    assert!(
        printed.contains("MXC_été Ω ж"),
        "non-ASCII output did not reach the PTY intact: {printed:?}"
    );

    shell.run(
        "powershell -NoProfile -Command \
         \"Write-Host ($env:MXC_MARK + '_colour') -ForegroundColor Red\"",
    );
    let foreground = foreground_at(&shell.output.received(), "MXC_colour");
    // `-ForegroundColor Red` asks for bright red, colour 9. How the console
    // sends brightness is not under test, so red, colour 1, also passes.
    assert!(
        matches!(foreground, Some(1 | 9)),
        "the colour did not reach the PTY: {foreground:?}"
    );

    shell.type_text("echo %MXC_MARK%_ping& ping -t 127.0.0.1\r");
    shell.output.wait_for("ping's output", |output| {
        let text = strip_escapes(output);
        let (_, rest) = text.split_once("MXC_ping")?;
        rest.contains("127.0.0.1").then_some(())
    });
    shell.type_text("\x03");
    // `ping -t` runs until it is interrupted, so the shell running the next
    // command shows that Ctrl+C stopped `ping` and not the shell.
    shell.run("echo %MXC_MARK%_continued");

    assert_eq!(shell.exit(23), WaitResult::Exited(23));
}

#[test]
#[serial_test::serial(isolation_session)]
fn typed_one_shot_pty_supports_interactive_input() {
    skip_unless_supported!();
    let terminal = mxc_sdk::v1::spawn_with_pty(iso_request(PTY_SHELL, None), Default::default())
        .expect("spawn a one-shot PTY");
    let mut shell = PtyShell::new(terminal);

    assert_typed_input_arrives(&mut shell);
    assert_eq!(shell.exit(7), mxc_sdk::v1::WaitResult::Exited(7));
}

#[test]
#[serial_test::serial(isolation_session)]
fn typed_one_shot_pty_reports_a_timeout() {
    const TIMEOUT_MS: u32 = 5_000;

    skip_unless_supported!();
    let request = iso_request("ping -t 127.0.0.1", Some(TIMEOUT_MS));
    let spawned = std::time::Instant::now();
    let terminal = std::sync::Arc::new(
        mxc_sdk::v1::spawn_with_pty(request, Default::default()).expect("spawn a one-shot PTY"),
    );

    let observed = assert_reports_a_timeout(&terminal);
    // The deadline starts after spawn begins, so an earlier report is not the
    // timeout.
    assert!(
        observed - spawned >= std::time::Duration::from_millis(TIMEOUT_MS.into()),
        "the timeout was reported {:?} after spawn, before its deadline",
        observed - spawned
    );
}

#[test]
#[serial_test::serial(isolation_session)]
fn typed_one_shot_pty_killed_for_timeout_reports_a_timeout() {
    skip_unless_supported!();
    // The backend's own timeout is far off, so only the caller's kill ends this.
    let request = iso_request("ping -t 127.0.0.1", Some(600_000));
    let terminal = std::sync::Arc::new(
        mxc_sdk::v1::spawn_with_pty(request, Default::default()).expect("spawn a one-shot PTY"),
    );
    // Killing a process that has already exited would prove nothing.
    PtyOutput::collect(&terminal).wait_for("ping's output", |output| {
        strip_escapes(output).contains("127.0.0.1").then_some(())
    });

    let killed = std::sync::Arc::clone(&terminal);
    within_bound(move || killed.kill_for_timeout())
        .unwrap_or_else(|| panic!("the timeout kill did not return within {PTY_BOUND:?}"))
        .expect("the timeout kill must be accepted");
    assert_reports_a_timeout(&terminal);
}
