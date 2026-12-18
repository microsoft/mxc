// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! IsolationSession workloads at a console.
//!
//! Each test relaunches its own binary through `conhost.exe`, so the console
//! it drives is a classic console on every host. The relaunched copy runs a
//! route in that console, types into it and reads its screen, and reports to a
//! file: a process started through `conhost.exe` has no pipe to the test.

#![cfg(all(target_os = "windows", feature = "isolation_session"))]

#[path = "support/console_input.rs"]
mod console_input;
#[path = "support/wxc_e2e_tests.rs"]
mod wxc_e2e_tests;

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Console::{
    GetConsoleMode, GetConsoleScreenBufferInfo, ReadConsoleOutputAttribute,
    ReadConsoleOutputCharacterW, SetConsoleMode, SetConsoleOutputCP, SetConsoleScreenBufferSize,
    SetConsoleWindowInfo, SetStdHandle, CONSOLE_MODE, CONSOLE_SCREEN_BUFFER_INFO, COORD,
    ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, ENABLE_PROCESSED_OUTPUT,
    ENABLE_VIRTUAL_TERMINAL_PROCESSING, ENABLE_WRAP_AT_EOL_OUTPUT, SMALL_RECT, STD_ERROR_HANDLE,
    STD_OUTPUT_HANDLE,
};
use windows::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, TerminateProcess, WaitForSingleObject,
    CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTF_USESHOWWINDOW, STARTUPINFOW,
};
use wxc_e2e_tests::{
    find_binary, has_isolation_session_host, isolation_session_tests_required,
    run_wxc_state_aware_within_duration,
};

/// How long a step waits for something that should already have happened, so
/// a regression fails the test instead of hanging it.
const BOUND: Duration = Duration::from_secs(120);

/// The process timeout of every shell the tests start.
const PROCESS_TIMEOUT_MS: u64 = 600_000;

/// How long a program can take to run its shell: the shell's timeout, and
/// [`BOUND`] for each of provision, start, stop and deprovision.
const PROGRAM_BOUND: Duration =
    Duration::from_millis(PROCESS_TIMEOUT_MS + 4 * BOUND.as_millis() as u64);

/// How long the test waits for its relaunched copy, which can wait
/// [`PROGRAM_BOUND`] for its program.
const RELAUNCH_BOUND: Duration = Duration::from_secs(1200);

/// Where a relaunched copy writes its outcome.
const REPORT_VARIABLE: &str = "MXC_CONSOLE_TEST_REPORT";
/// The program a relaunched copy starts in its console.
const PROGRAM_VARIABLE: &str = "MXC_CONSOLE_TEST_PROGRAM";
/// The container a relaunched copy executes its shell in.
const CONTAINER_VARIABLE: &str = "MXC_CONSOLE_TEST_CONTAINER";
const PASSED: &str = "passed";

/// `/d` skips the host's AutoRun commands, and a fixed prompt keeps the
/// working directory, which could name the agent account, off the screen.
const SHELL: &str = "cmd.exe /d /k prompt $G";

/// The input modes that turn keys into edited lines and Ctrl+C into a signal.
const COOKED_INPUT: u32 = ENABLE_PROCESSED_INPUT.0 | ENABLE_LINE_INPUT.0 | ENABLE_ECHO_INPUT.0;

/// A classic console's default output modes, which a host setting can change
/// for new consoles.
const DEFAULT_OUTPUT: u32 = ENABLE_PROCESSED_OUTPUT.0 | ENABLE_WRAP_AT_EOL_OUTPUT.0;

/// Prints the console's size as `MXC_<rows>x<columns>`.
const CONSOLE_SIZE: &str = "powershell -NoProfile -Command \"Write-Host ('{0}_{1}x{2}' -f \
    $env:MXC_MARK, [Console]::WindowHeight, [Console]::WindowWidth)\"";

/// `wxc-exec` runs a create-and-run request at a console as a terminal would,
/// and restores the console's modes.
#[test]
#[serial_test::serial(isolation_session)]
fn wxc_exec_create_and_run_behaves_as_a_terminal() {
    if relaunched(create_and_run) {
        return;
    }
    let Some(wxc) = console_program("wxc-exec.exe") else {
        return;
    };
    relaunch_in_a_console(
        "wxc_exec_create_and_run_behaves_as_a_terminal",
        &[(PROGRAM_VARIABLE, wxc.as_os_str())],
    );
}

/// `wxc-exec` runs an interactive shell in an existing container at a console,
/// and restores the console's modes.
#[test]
#[serial_test::serial(isolation_session)]
fn wxc_exec_in_a_container_runs_an_interactive_shell() {
    if relaunched(exec_in_a_container) {
        return;
    }
    let Some(wxc) = console_program("wxc-exec.exe") else {
        return;
    };
    let container = Container::provision_and_start();
    relaunch_in_a_console(
        "wxc_exec_in_a_container_runs_an_interactive_shell",
        &[
            (PROGRAM_VARIABLE, wxc.as_os_str()),
            (CONTAINER_VARIABLE, OsStr::new(&container.id)),
        ],
    );
    container.remove();
}

/// The C ABI's attached execution, driven by the `attached_console_ffi`
/// example, runs an interactive shell at a console and restores the console's
/// modes.
#[test]
#[serial_test::serial(isolation_session)]
fn attached_console_ffi_runs_an_interactive_shell() {
    if relaunched(attached_console_ffi) {
        return;
    }
    let Some(example) = console_program("attached_console_ffi.exe") else {
        return;
    };
    relaunch_in_a_console(
        "attached_console_ffi_runs_an_interactive_shell",
        &[(PROGRAM_VARIABLE, example.as_os_str())],
    );
}

/// In a copy relaunched into a console, runs `route`, reports its outcome and
/// returns `true`; otherwise returns `false`.
fn relaunched(route: fn()) -> bool {
    let Some(report) = std::env::var_os(REPORT_VARIABLE) else {
        return false;
    };
    // Anything this process prints would land on the console under test.
    let nul = HANDLE(File::create("NUL").expect("open NUL").into_raw_handle());
    // SAFETY: `nul` stays open for the rest of the process.
    unsafe {
        SetStdHandle(STD_OUTPUT_HANDLE, nul).expect("redirect standard output");
        SetStdHandle(STD_ERROR_HANDLE, nul).expect("redirect standard error");
    }
    let report = PathBuf::from(report);
    let failure = report.clone();
    std::panic::set_hook(Box::new(move |info| {
        let _ = std::fs::write(&failure, info.to_string());
    }));
    route();
    std::fs::write(&report, PASSED).expect("write the report");
    true
}

/// Finds `name` beside the test binary or in Cargo's output. Returns `None` on
/// a host without isolation sessions, and when `name` is missing, which fails
/// the test in strict mode.
fn console_program(name: &str) -> Option<PathBuf> {
    if !has_isolation_session_host() {
        return None;
    }
    let example = std::env::current_exe()
        .expect("find the test binary")
        .parent()
        .and_then(Path::parent)
        .map(|output| output.join("examples").join(name));
    let program = find_binary(name).or(example.filter(|example| example.is_file()));
    if program.is_none() {
        assert!(
            !isolation_session_tests_required(),
            "strict mode: {name} not found"
        );
        println!("SKIPPED: {name} not found — build first");
    }
    program
}

/// Runs `test` in a copy of this binary started through `conhost.exe` with
/// `variables`, and fails with the copy's failure.
fn relaunch_in_a_console(test: &str, variables: &[(&str, &OsStr)]) {
    let report = tempfile::NamedTempFile::new().expect("create the report file");
    let mut variables = variables.to_vec();
    variables.push((REPORT_VARIABLE, report.path().as_os_str()));
    let conhost = start_in_a_classic_console(
        &std::env::current_exe().expect("find the test binary"),
        &["--exact", test],
        &variables,
    );
    let process = HANDLE(conhost.as_raw_handle());
    // SAFETY: `conhost` keeps `process` open for the calls.
    unsafe {
        if WaitForSingleObject(process, RELAUNCH_BOUND.as_millis() as u32) != WAIT_OBJECT_0 {
            let _ = TerminateProcess(process, 1);
            panic!("the relaunched test did not finish within {RELAUNCH_BOUND:?}");
        }
    }
    let outcome = std::fs::read_to_string(report.path()).expect("read the report");
    if outcome.is_empty() {
        let mut code = 0;
        // SAFETY: `conhost` keeps `process` open for the call.
        let _ = unsafe { GetExitCodeProcess(process, &mut code) };
        panic!("the relaunched test stopped without reporting; conhost.exe exited with {code:#x}");
    }
    assert_eq!(outcome, PASSED, "the relaunched test failed: {outcome}");
}

/// Starts `program` through `conhost.exe`, with `variables` added to the
/// environment, in a classic console that is minimized and does not take the
/// focus, so keys typed elsewhere cannot reach it.
///
/// `conhost.exe` gets no standard handles: given them, it acts as a pseudo
/// console that reads its input from them.
fn start_in_a_classic_console(
    program: &Path,
    arguments: &[&str],
    variables: &[(&str, &OsStr)],
) -> OwnedHandle {
    const SW_SHOWMINNOACTIVE: u16 = 7;

    let mut command_line: Vec<u16> = OsStr::new("conhost.exe").encode_wide().collect();
    for argument in std::iter::once(program.as_os_str()).chain(arguments.iter().map(OsStr::new)) {
        command_line.extend(OsStr::new(" \"").encode_wide());
        command_line.extend(argument.encode_wide());
        command_line.push(u16::from(b'"'));
    }
    command_line.push(0);

    let mut environment: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(name, _)| {
            !variables
                .iter()
                .any(|(added, _)| name.eq_ignore_ascii_case(added))
        })
        .chain(
            variables
                .iter()
                .map(|(name, value)| (OsString::from(name), value.to_os_string())),
        )
        .collect();
    environment.sort_by_key(|(name, _)| name.to_ascii_uppercase());
    let mut block: Vec<u16> = Vec::new();
    for (name, value) in &environment {
        block.extend(name.encode_wide());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
        block.push(0);
    }
    block.push(0);

    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        dwFlags: STARTF_USESHOWWINDOW,
        wShowWindow: SW_SHOWMINNOACTIVE,
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: the command line and environment block are NUL-terminated, and
    // they and the structures outlive the call.
    unsafe {
        CreateProcessW(
            PCWSTR::null(),
            Some(PWSTR(command_line.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_UNICODE_ENVIRONMENT,
            Some(block.as_ptr().cast()),
            PCWSTR::null(),
            &startup,
            &mut process,
        )
    }
    .expect("start conhost.exe");
    // SAFETY: `CreateProcessW` returned both handles, and nothing else owns them.
    unsafe {
        let _ = CloseHandle(process.hThread);
        OwnedHandle::from_raw_handle(process.hProcess.0)
    }
}

fn create_and_run() {
    // VT processing starts off, so the checks see the program turn it on and
    // back off.
    let console = Console::open(DEFAULT_OUTPUT);
    // Non-ASCII output needs the UTF-8 code page (#1983).
    console.set_output_code_page(65001);
    let modes = console.modes();
    let (rows, cols) = console.window_size();
    // After the shrink, a row must still hold the longest word a check reads.
    assert!(
        rows > 10 && cols >= 60,
        "the console is too small to shrink: {rows}x{cols}"
    );
    let request = serde_json::json!({
        "version": "1.0.0",
        "containment": "isolation_session",
        "network": {
            "egress": { "default": "allow" },
            "ingress": { "default": "allow", "hostLoopback": "allow" },
        },
        "process": { "commandLine": SHELL, "timeout": PROCESS_TIMEOUT_MS },
    });
    let mut shell = ConsoleShell::start(&console, wxc_exec(&[], &request));

    assert_typed_input_reaches_the_shell(&mut shell);
    shell.assert_input_is_raw();
    assert!(
        shell.running(),
        "the output must arrive while the shell waits for input"
    );

    let printed = shell.run(CONSOLE_SIZE);
    assert!(
        has_word(&printed, &format!("MXC_{rows}x{cols}")),
        "the shell did not start at the console's size, {rows}x{cols}: {printed:?}"
    );

    let (rows, cols) = (rows - 5, cols - 20);
    console.shrink(rows, cols);
    // Ask until the new size shows, rather than assuming the resize lands
    // before the next command runs.
    let deadline = Instant::now() + BOUND;
    loop {
        let printed = shell.run(CONSOLE_SIZE);
        if has_word(&printed, &format!("MXC_{rows}x{cols}")) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the resize to {rows}x{cols} did not reach the shell: {printed:?}"
        );
    }

    let printed = shell.run("echo %MXC_MARK%_stderr 1>&2");
    assert!(
        printed.contains("MXC_stderr"),
        "standard error did not reach the console: {printed:?}"
    );

    // The shell reports the code points it received, and prints text built from
    // code points, so a conversion and its inverse cannot hide each other.
    shell.type_text("set MXC_TEXT=été Ω ж\r");
    let printed = shell.run(
        "powershell -NoProfile -Command \
         \"Write-Host ('MXC_' + (([int[]][char[]]$env:MXC_TEXT) -join '_'))\"",
    );
    assert!(
        has_word(&printed, "MXC_233_116_233_32_937_32_1078"),
        "non-ASCII input did not reach the shell intact: {printed:?}"
    );
    let printed = shell.run(
        "powershell -NoProfile -Command \"Write-Host ('MXC_' + [char]0xE9 + 't' + \
         [char]0xE9 + ' ' + [char]0x3A9 + ' ' + [char]0x436)\"",
    );
    assert!(
        printed.contains("MXC_été Ω ж"),
        "non-ASCII output did not reach the console intact: {printed:?}"
    );

    shell.run(
        "powershell -NoProfile -Command \
         \"Write-Host ($env:MXC_MARK + '_colour') -ForegroundColor Red\"",
    );
    // A literal escape sequence would share the row with the text.
    let screen = console.text();
    let lines: Vec<&str> = screen.lines().collect();
    let row = lines
        .iter()
        .rposition(|line| *line == "MXC_colour")
        .unwrap_or_else(|| panic!("the coloured text is not alone on its row:\n{screen}"));
    let foreground: Vec<u16> = console
        .attributes(row, "MXC_colour".len())
        .iter()
        .map(|attribute| attribute & 0xF)
        .collect();
    // `-ForegroundColor Red` asks for bright red, 0xC. How the console sends
    // brightness is not under test, so red, 0x4, also passes.
    assert!(
        foreground.iter().all(|colour| matches!(colour, 0x4 | 0xC)),
        "the colour did not reach the console: {foreground:x?}"
    );

    shell.type_text("echo %MXC_MARK%_ping& ping -t 127.0.0.1\r");
    shell.wait_for("ping's output", |screen| {
        let (_, rest) = screen.split_once("MXC_ping")?;
        rest.contains("127.0.0.1").then_some(())
    });
    shell.type_text("\u{3}");
    // `ping -t` runs until it is interrupted, so the shell running the next
    // command shows that Ctrl+C stopped `ping` and not the shell.
    shell.run("echo %MXC_MARK%_continued");
    assert!(shell.running(), "Ctrl+C ended wxc-exec");

    assert_exit_code_and_console_modes(shell, &console, modes);
}

fn exec_in_a_container() {
    let console = Console::open(DEFAULT_OUTPUT);
    let modes = console.modes();
    let container = std::env::var(CONTAINER_VARIABLE).expect("the test names the container");
    let request = serde_json::json!({
        "version": "1.0.0",
        "process": { "commandLine": SHELL, "timeout": PROCESS_TIMEOUT_MS },
    });
    let mut shell = ConsoleShell::start(
        &console,
        wxc_exec(
            &["--operation", "exec", "--container-id", &container],
            &request,
        ),
    );
    assert_typed_input_reaches_the_shell(&mut shell);
    shell.assert_input_is_raw();
    assert_exit_code_and_console_modes(shell, &console, modes);
}

fn attached_console_ffi() {
    // VT processing starts on, as in Windows Terminal, so the restore check
    // sees the program keep it on.
    let console = Console::open(DEFAULT_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING.0);
    let modes = console.modes();
    let mut command = Command::new(program());
    command.args([SHELL, &PROCESS_TIMEOUT_MS.to_string()]);
    // The example has no implementation switch; the library follows this
    // variable, whatever this process inherited.
    if new_implementation_expected() {
        command.env("MXC_TEST_USE_NEW_ISOSESSION", "1");
    } else {
        command.env_remove("MXC_TEST_USE_NEW_ISOSESSION");
    }
    let mut shell = ConsoleShell::start(&console, command);
    assert_typed_input_reaches_the_shell(&mut shell);
    shell.assert_input_is_raw();
    assert_exit_code_and_console_modes(shell, &console, modes);
}

fn assert_typed_input_reaches_the_shell(shell: &mut ConsoleShell) {
    shell.type_text("set MXC_TYPED=reached\r");
    let printed = shell.run("echo %MXC_MARK%_%MXC_TYPED%");
    assert!(
        printed.contains("MXC_reached"),
        "typed input did not reach the shell: {printed:?}"
    );
}

fn assert_exit_code_and_console_modes(shell: ConsoleShell, console: &Console, modes: (u32, u32)) {
    let name = shell.name.clone();
    assert_eq!(
        shell.exit(7),
        Some(7),
        "{name} did not return the shell's exit code"
    );
    assert_eq!(
        console.modes(),
        modes,
        "{name} did not restore the console's modes"
    );
}

/// The program the test named for this copy's console.
fn program() -> PathBuf {
    PathBuf::from(std::env::var_os(PROGRAM_VARIABLE).expect("the test names the program"))
}

fn new_implementation_expected() -> bool {
    std::env::var("MXC_TEST_EXPECT_ISOLATION_SESSION_IMPL").as_deref() == Ok("new")
}

/// The `wxc-exec` arguments that select the implementation the test expects.
fn implementation_arguments() -> &'static [&'static str] {
    if new_implementation_expected() {
        &["--experimental", "--use-new-isosession"]
    } else {
        &[]
    }
}

/// `wxc-exec` with `arguments` and `request`.
fn wxc_exec(arguments: &[&str], request: &serde_json::Value) -> Command {
    let mut command = Command::new(program());
    command
        .args(implementation_arguments())
        .args(arguments)
        .args(["--config-base64", &STANDARD.encode(request.to_string())]);
    command
}

/// A container that `wxc-exec` provisioned and started. Dropping it before
/// [`Container::remove`] stops and deprovisions it as far as it can.
struct Container {
    id: String,
    removed: bool,
}

impl Container {
    fn provision_and_start() -> Self {
        let provisioned = run_wxc_state_aware_within_duration(
            "provision",
            &serde_json::json!({
                "version": "1.0.0",
                "phase": "provision",
                "containment": "isolation_session",
                "network": {
                    "egress": { "default": "allow" },
                    "ingress": { "default": "allow", "hostLoopback": "allow" },
                },
            }),
            implementation_arguments(),
            BOUND,
        )
        .unwrap_or_else(|| panic!("provision did not finish within {BOUND:?}"));
        assert_eq!(
            provisioned.code,
            Some(0),
            "provision failed: {}",
            provisioned.combined_output()
        );
        let response: serde_json::Value =
            serde_json::from_str(&provisioned.stdout).expect("provision prints its response");
        let container = Self {
            id: response["result"]["sandboxId"]
                .as_str()
                .expect("provision returns the container's id")
                .to_owned(),
            removed: false,
        };
        if let Some(failure) = container.failure("start") {
            panic!("{failure}");
        }
        container
    }

    /// Stops and deprovisions the container, and fails unless both succeed.
    fn remove(mut self) {
        self.removed = true;
        let failures = self.stop_and_deprovision();
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    fn stop_and_deprovision(&self) -> Vec<String> {
        // A panic in `stop` must not skip the deprovision that removes the
        // container's account.
        ["stop", "deprovision"]
            .into_iter()
            .filter_map(|phase| {
                std::panic::catch_unwind(|| self.failure(phase))
                    .unwrap_or_else(|_| Some(format!("{phase} panicked")))
            })
            .collect()
    }

    /// Runs `phase` on the container, and describes how it failed, if it did.
    fn failure(&self, phase: &str) -> Option<String> {
        let result = run_wxc_state_aware_within_duration(
            phase,
            &serde_json::json!({ "version": "1.0.0", "phase": phase, "sandboxId": self.id }),
            implementation_arguments(),
            BOUND,
        );
        match result {
            Some(result) if result.code == Some(0) => None,
            Some(result) => Some(format!("{phase} failed: {}", result.combined_output())),
            None => Some(format!("{phase} did not finish within {BOUND:?}")),
        }
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        if !self.removed {
            for failure in self.stop_and_deprovision() {
                eprintln!("{failure}");
            }
        }
    }
}

/// Whether `text` has `word` as a whole, whitespace-separated word.
fn has_word(text: &str, word: &str) -> bool {
    text.split_whitespace().any(|candidate| candidate == word)
}

/// The console this process is attached to.
struct Console {
    input: File,
    output: File,
}

impl Console {
    /// Opens the console and sets its output modes to `output`.
    fn open(output: u32) -> Self {
        let open = |name| {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(name)
                .unwrap_or_else(|error| panic!("open {name}: {error}"))
        };
        let console = Self {
            input: open("CONIN$"),
            output: open("CONOUT$"),
        };
        // SAFETY: a plain call on this process's console.
        unsafe { SetConsoleMode(console.output_handle(), CONSOLE_MODE(output)) }
            .expect("set the output modes");
        console
    }

    fn output_handle(&self) -> HANDLE {
        HANDLE(self.output.as_raw_handle())
    }

    fn set_output_code_page(&self, code_page: u32) {
        // SAFETY: a plain call on this process's console.
        unsafe { SetConsoleOutputCP(code_page) }.expect("set the output code page");
    }

    /// The input and output modes.
    fn modes(&self) -> (u32, u32) {
        let mode = |file: &File| {
            let mut mode = CONSOLE_MODE::default();
            // SAFETY: `file` and `mode` outlive the call.
            unsafe { GetConsoleMode(HANDLE(file.as_raw_handle()), &mut mode) }
                .expect("read a console mode");
            mode.0
        };
        (mode(&self.input), mode(&self.output))
    }

    fn info(&self) -> CONSOLE_SCREEN_BUFFER_INFO {
        let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
        // SAFETY: `info` and the handle outlive the call.
        unsafe { GetConsoleScreenBufferInfo(self.output_handle(), &mut info) }
            .expect("read the screen buffer");
        info
    }

    /// The window's size, as rows and columns.
    fn window_size(&self) -> (i16, i16) {
        let window = self.info().srWindow;
        (
            window.Bottom - window.Top + 1,
            window.Right - window.Left + 1,
        )
    }

    /// Shrinks the window to `rows` by `cols`, and the buffer to its width,
    /// which tells a reader of the console's input that the size changed.
    fn shrink(&self, rows: i16, cols: i16) {
        let info = self.info();
        let top = info.srWindow.Top;
        let window = SMALL_RECT {
            Left: 0,
            Top: top,
            Right: cols - 1,
            Bottom: top + rows - 1,
        };
        // SAFETY: `window` and the handle outlive the calls.
        unsafe {
            SetConsoleWindowInfo(self.output_handle(), true, &window).expect("shrink the window");
            SetConsoleScreenBufferSize(
                self.output_handle(),
                COORD {
                    X: cols,
                    Y: info.dwSize.Y,
                },
            )
            .expect("shrink the buffer");
        }
    }

    /// The screen's text up to the cursor's row, one line per row.
    fn text(&self) -> String {
        let info = self.info();
        let width = info.dwSize.X as usize;
        let mut characters = vec![0; width * (info.dwCursorPosition.Y as usize + 1)];
        let mut read = 0;
        // SAFETY: `characters`, `read` and the handle outlive the call.
        unsafe {
            ReadConsoleOutputCharacterW(
                self.output_handle(),
                &mut characters,
                COORD { X: 0, Y: 0 },
                &mut read,
            )
        }
        .expect("read the screen");
        characters.truncate(read as usize);
        characters
            .chunks(width)
            .map(|row| String::from_utf16_lossy(row).trim_end().to_string())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The attributes of the first `cells` cells of `row`.
    fn attributes(&self, row: usize, cells: usize) -> Vec<u16> {
        let mut attributes = vec![0; cells];
        let mut read = 0;
        // SAFETY: `attributes`, `read` and the handle outlive the call.
        unsafe {
            ReadConsoleOutputAttribute(
                self.output_handle(),
                &mut attributes,
                COORD {
                    X: 0,
                    Y: row as i16,
                },
                &mut read,
            )
        }
        .expect("read the screen's attributes");
        attributes.truncate(read as usize);
        attributes
    }
}

/// A program running an interactive `cmd.exe` in the console, driven one
/// command line at a time.
///
/// Every marker is typed as `%MXC_MARK%_...`, so the shell's output contains
/// it and the console's echo of the typed line does not.
struct ConsoleShell<'a> {
    console: &'a Console,
    name: String,
    process: Option<Child>,
    started: Instant,
    runs: u32,
}

impl<'a> ConsoleShell<'a> {
    /// Starts `command`, which runs the shell, in `console`.
    fn start(console: &'a Console, mut command: Command) -> Self {
        let name = Path::new(command.get_program())
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        // Otherwise a program that leaves the input modes alone would pass
        // `assert_input_is_raw`.
        assert_eq!(
            console.modes().0 & COOKED_INPUT,
            COOKED_INPUT,
            "the console's input must start cooked"
        );
        let duplicate = |file: &File| file.try_clone().expect("duplicate a console handle");
        let process = command
            .stdin(duplicate(&console.input))
            .stdout(duplicate(&console.output))
            .stderr(duplicate(&console.output))
            .spawn()
            .unwrap_or_else(|error| panic!("start {name}: {error}"));
        let mut shell = Self {
            console,
            name,
            process: Some(process),
            started: Instant::now(),
            runs: 0,
        };
        shell.type_text("set MXC_MARK=MXC\r");
        shell
    }

    fn type_text(&mut self, text: &str) {
        console_input::type_text(text);
    }

    /// Fails unless the program turned off the console's cooked input modes,
    /// as it must for keys, Ctrl+C included, to reach the session as input.
    fn assert_input_is_raw(&self) {
        let (input, _) = self.console.modes();
        assert_eq!(
            input & COOKED_INPUT,
            0,
            "{} left cooked input modes on: {input:#x}",
            self.name
        );
    }

    fn process(&mut self) -> &mut Child {
        self.process
            .as_mut()
            .expect("the program has not been waited for")
    }

    fn running(&mut self) -> bool {
        self.process()
            .try_wait()
            .expect("query the program")
            .is_none()
    }

    /// Waits until `find` matches the screen, and returns its result.
    fn wait_for<T>(&mut self, what: &str, mut find: impl FnMut(&str) -> Option<T>) -> T {
        let deadline = Instant::now() + BOUND;
        loop {
            let screen = self.console.text();
            if let Some(found) = find(&screen) {
                return found;
            }
            if let Some(status) = self.process().try_wait().expect("query the program") {
                panic!(
                    "{what} did not appear before {} exited with {status}:\n{screen}",
                    self.name
                );
            }
            assert!(
                Instant::now() < deadline,
                "{what} did not appear within {BOUND:?}:\n{screen}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Runs `command` and returns what it printed.
    fn run(&mut self, command: &str) -> String {
        self.runs += 1;
        let run = self.runs;
        self.type_text(&format!(
            "echo %MXC_MARK%_{run}_BEGIN& {command} & echo %MXC_MARK%_{run}_END\r"
        ));
        let (begin, end) = (format!("MXC_{run}_BEGIN"), format!("MXC_{run}_END"));
        self.wait_for(&end, |screen| {
            let (_, rest) = screen.split_once(&begin)?;
            rest.split_once(&end)
                .map(|(printed, _)| printed.to_string())
        })
    }

    /// Ends the shell with `code`, and returns the program's exit code.
    fn exit(mut self, code: i32) -> Option<i32> {
        self.type_text(&format!("exit /b {code}\r"));
        let mut process = self
            .process
            .take()
            .expect("the program has not been waited for");
        let deadline = Instant::now() + BOUND;
        loop {
            if let Some(status) = process.try_wait().expect("query the program") {
                return status.code();
            }
            if Instant::now() >= deadline {
                self.process = Some(process);
                panic!("{} did not exit within {BOUND:?}", self.name);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Ends a shell a failed check left running. It kills the program only once
/// [`PROGRAM_BOUND`] has passed from its launch, as a kill skips the program's
/// cleanup.
impl Drop for ConsoleShell<'_> {
    fn drop(&mut self) {
        let Some(mut process) = self.process.take() else {
            return;
        };
        if !matches!(process.try_wait(), Ok(None)) {
            return;
        }
        console_input::type_text("\u{3}exit /b 1\r");
        let deadline = self.started + PROGRAM_BOUND;
        while matches!(process.try_wait(), Ok(None)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = process.kill();
    }
}
