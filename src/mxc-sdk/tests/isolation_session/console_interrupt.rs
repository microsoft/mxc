// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::fs::{self, File};
use std::os::windows::{io::AsRawHandle, process::CommandExt};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Console::{
    GenerateConsoleCtrlEvent, GetConsoleMode, GetConsoleProcessList, ReadConsoleOutputCharacterW,
    SetConsoleCtrlHandler, WriteConsoleInputW, CONSOLE_MODE, COORD, CTRL_BREAK_EVENT, CTRL_C_EVENT,
    ENABLE_PROCESSED_INPUT, INPUT_RECORD, INPUT_RECORD_0, KEY_EVENT, KEY_EVENT_RECORD,
    KEY_EVENT_RECORD_0, LEFT_CTRL_PRESSED,
};
use windows::Win32::System::Threading::CREATE_NEW_CONSOLE;

const TEST: &str = "console_interrupt::executor_cleans_up_after_interrupt";
const CASE: &str = "MXC_ISO_INTERRUPT_CHILD";
const LIMIT: Duration = Duration::from_secs(90);

struct TestExecutor(Child);

impl Drop for TestExecutor {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

unsafe extern "system" fn keep_helper_running(event: u32) -> windows::core::BOOL {
    (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT).into()
}

fn input_is_processed(input: &File) -> bool {
    let mut mode = CONSOLE_MODE::default();
    // SAFETY: input owns the open console handle and mode is writable.
    unsafe { GetConsoleMode(HANDLE(input.as_raw_handle()), &mut mode) }.unwrap();
    mode.0 & ENABLE_PROCESSED_INPUT.0 != 0
}

fn console_contains(console: &File, marker: &str) -> bool {
    let mut buffer = [0; 4096];
    let mut n = 0;
    // SAFETY: console owns the screen buffer handle; both output buffers are live.
    unsafe {
        ReadConsoleOutputCharacterW(
            HANDLE(console.as_raw_handle()),
            &mut buffer,
            COORD::default(),
            &mut n,
        )
    }
    .unwrap();
    String::from_utf16_lossy(&buffer[..n as usize]).contains(marker)
}

fn type_ctrl_c(input: &File) {
    let record = INPUT_RECORD {
        EventType: KEY_EVENT as u16,
        Event: INPUT_RECORD_0 {
            KeyEvent: KEY_EVENT_RECORD {
                bKeyDown: true.into(),
                wRepeatCount: 1,
                wVirtualKeyCode: b'C'.into(),
                uChar: KEY_EVENT_RECORD_0 { UnicodeChar: 3 },
                dwControlKeyState: LEFT_CTRL_PRESSED,
                ..Default::default()
            },
        },
    };
    let mut written = 0;
    // SAFETY: input owns the console handle, and the record lives through the call.
    unsafe { WriteConsoleInputW(HANDLE(input.as_raw_handle()), &[record], &mut written) }.unwrap();
    assert_eq!(written, 1);
}

#[test]
#[ignore = "requires an interactive IsolationSession host and MXC_ISO_INTERRUPT_EXECUTOR"]
fn executor_cleans_up_after_interrupt() {
    let Ok(case) = std::env::var(CASE) else {
        for case in [
            "startup",
            "running",
            "redirected-stdin",
            "exited",
            "exited-success",
            "timed-out",
            "interactive-break",
            "keyboard",
        ] {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", TEST, "--nocapture"])
                .env(CASE, case)
                .creation_flags(CREATE_NEW_CONSOLE.0)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{case}: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        return;
    };

    // A broadcast must never reach the test driver or a developer's terminal.
    let mut clients = [0; 2];
    // SAFETY: clients is writable for the supplied slice length.
    assert_eq!(unsafe { GetConsoleProcessList(&mut clients) }, 1);
    assert_eq!(clients[0], std::process::id());
    // SAFETY: the handler has static lifetime and touches no shared state.
    unsafe {
        SetConsoleCtrlHandler(None, false).unwrap();
        SetConsoleCtrlHandler(Some(keep_helper_running), true).unwrap();
    }

    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("request.json");
    let log = dir.path().join("executor.log");
    let stdout = dir.path().join("stdout");
    let stderr = dir.path().join("stderr");
    let workload = match case.as_str() {
        // The child holds the output pipe briefly after cmd exits. This leaves
        // time to interrupt after the runner has collected the parent's result.
        "exited" => r#"cmd.exe /d /c start "" /b ping.exe -n 6 127.0.0.1 & exit /b 3"#,
        "exited-success" => r#"cmd.exe /d /c start "" /b ping.exe -n 6 127.0.0.1 & exit /b 0"#,
        "timed-out" => "ping.exe -n 6 127.0.0.1 >nul",
        "keyboard" => {
            r#"powershell.exe -NoProfile -Command "[Console]::TreatControlCAsInput = $true; [Console]::WriteLine('ISO_READ_KEY'); if ([int][Console]::ReadKey($true).KeyChar -eq 3) { exit 17 } else { exit 18 }""#
        }
        _ => "cmd.exe /d /c echo ISO_WORKLOAD_READY & ping.exe -n 40 127.0.0.1",
    };
    let timeout_ms = match case.as_str() {
        "running" => 0,
        "timed-out" => 200,
        _ => 60_000,
    };
    let request = serde_json::json!({
        "version": "1.0.0", "containment": "isolation_session",
        "network": {"egress":{"default":"allow"}, "ingress":{"default":"allow","hostLoopback":"allow"}},
        "process": {"commandLine": workload, "timeout": timeout_ms}
    });
    fs::write(&config, request.to_string()).unwrap();

    let interactive = case == "interactive-break" || case == "keyboard";
    let input = File::options()
        .read(true)
        .write(true)
        .open("CONIN$")
        .unwrap();
    let mut command =
        Command::new(std::env::var_os("MXC_ISO_INTERRUPT_EXECUTOR").expect("executor path"));
    if std::env::var("MXC_ISO_INTERRUPT_NEW").as_deref() == Ok("1") {
        command.args(["--experimental", "--use-new-isosession"]);
    }
    let console = File::options()
        .read(true)
        .write(true)
        .open("CONOUT$")
        .unwrap();
    if interactive {
        assert!(input_is_processed(&input), "expected a fresh console");
        command
            .stdin(input.try_clone().unwrap())
            .stdout(console.try_clone().unwrap());
    } else if case == "redirected-stdin" {
        command
            .stdin(Stdio::piped())
            .stdout(console.try_clone().unwrap());
    } else {
        command
            .stdin(Stdio::null())
            .stdout(File::create(&stdout).unwrap());
    }
    let mut exe = TestExecutor(
        command
            .arg("--log-file")
            .arg(&log)
            .arg(config)
            .stderr(File::create(&stderr).unwrap())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    loop {
        let trace = fs::read_to_string(&log).unwrap_or_default();
        let ready = match case.as_str() {
            "startup" => trace.contains("Isolation Session: agent user provisioned"),
            "running" => fs::read_to_string(&stdout)
                .unwrap_or_default()
                .contains("ISO_WORKLOAD_READY"),
            "redirected-stdin" => console_contains(&console, "ISO_WORKLOAD_READY"),
            "exited" | "exited-success" => {
                trace.contains("mxc.ProcessExited") && !trace.contains("mxc.SandboxTornDown")
            }
            "timed-out" => {
                trace.contains("mxc.ProcessTimedOut") && !trace.contains("mxc.SandboxTornDown")
            }
            // After launch, the executor disables console key processing to forward input.
            "interactive-break" => !input_is_processed(&input),
            "keyboard" => !input_is_processed(&input) && console_contains(&console, "ISO_READ_KEY"),
            _ => panic!("unexpected case: {case}"),
        };
        if ready {
            break;
        }
        assert!(
            start.elapsed() < LIMIT && exe.0.try_wait().unwrap().is_none(),
            "missed {case} milestone: {trace}\n{}",
            fs::read_to_string(&stderr).unwrap()
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    if case == "keyboard" {
        type_ctrl_c(&input);
    } else {
        let event = if interactive {
            CTRL_BREAK_EVENT
        } else {
            CTRL_C_EVENT
        };
        // SAFETY: the helper and its executor share a private console.
        unsafe { GenerateConsoleCtrlEvent(event, 0) }.unwrap();
    }
    let interrupted = Instant::now();
    let exit = loop {
        if let Some(exit) = exe.0.try_wait().unwrap() {
            break exit;
        }
        assert!(
            interrupted.elapsed() < LIMIT,
            "{case} cleanup did not finish"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let trace = fs::read_to_string(log).unwrap();
    let errors = fs::read_to_string(stderr).unwrap();
    let teardown: Vec<_> = trace
        .lines()
        .filter(|l| l.contains("\"event\":\"mxc.SandboxTornDown\""))
        .collect();
    assert_eq!(teardown.len(), 1, "{trace}\n{errors}");
    assert!(
        teardown[0].contains("\"agent_user_deprovisioned\":true")
            && teardown[0].contains("\"status\":\"success\""),
        "{trace}"
    );
    let expected = match case.as_str() {
        "exited" => 3,
        "exited-success" => 0,
        "timed-out" => -1,
        "keyboard" => 17,
        _ => 130,
    };
    assert_eq!(exit.code(), Some(expected), "{trace}\n{errors}");
    if expected == 130 {
        assert!(errors.contains("execution cancelled"), "{errors}");
    } else if case == "timed-out" {
        assert!(
            errors.contains(&format!("script timed out after {timeout_ms}ms")),
            "{errors}"
        );
    }
}
