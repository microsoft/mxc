// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Windows ProcessContainer streaming integration test, in its own
//! Windows-gated file. The sibling `streaming.rs` is `#![cfg(macos)]`, which
//! would otherwise make a `#[cfg(windows)]` test there impossible to compile.
//! Requires a PSEC-capable Windows host, so
//! it is `#[ignore]`d.

#![cfg(target_os = "windows")]

mod inherited_stdio_contract;

use mxc_sdk::v1::configs::ProcessContainerConfig;
use mxc_sdk::v1::WaitResult;
use mxc_sdk::v1::{spawn, ContainerRequest, Containment, FilesystemPolicy};

#[test]
fn processcontainer_relative_denied_path_rejected_before_run_and_spawn() {
    let workspace = tempfile::tempdir().expect("workspace");
    let secret = workspace.path().join("secret.txt");
    std::fs::write(&secret, "DENIED_FILE_CONTROL").expect("write fixture");
    assert_eq!(
        std::fs::read_to_string(&secret).expect("host read control"),
        "DENIED_FILE_CONTROL"
    );
    for path in [
        "secret.txt",
        r".\secret.txt",
        r"C:secret.txt",
        r"\secret.txt",
    ] {
        let executed = workspace.path().join("executed.txt");
        let request = ContainerRequest {
            working_directory: Some(workspace.path().to_string_lossy().into_owned()),
            filesystem: Some(FilesystemPolicy {
                readwrite_paths: vec![workspace.path().to_string_lossy().into_owned()],
                readonly_paths: vec![],
                denied_paths: vec![path.into()],
                clear_policy_on_exit: None,
            }),
            containment: Containment::ProcessContainer(ProcessContainerConfig::default()),
            ..ContainerRequest::new(
                "cmd.exe /d /c \"echo executed>executed.txt & type secret.txt\"",
            )
        };
        let run_error = mxc_sdk::v1::run(request.clone(), Default::default())
            .expect_err("relative deny must reject run");
        let spawn_error = spawn(request, Default::default())
            .err()
            .expect("relative deny must reject spawn");
        for error in [run_error, spawn_error] {
            assert_eq!(error.code, mxc_sdk::v1::ErrorCode::PolicyValidation);
            assert!(
                error.message.contains(&format!(
                    "filesystem.deniedPaths contains an invalid path \"{path}\""
                )) && error.message.contains("fully qualified"),
                "{error}"
            );
        }
        assert!(!executed.exists(), "rejected request launched its workload");
    }
}

#[test]
fn processcontainer_overlapping_lists_report_invalid_path() {
    use mxc_sdk::v1::dev::{self, JsonOptions};

    let workspace = tempfile::tempdir().expect("workspace");
    let executed = workspace.path().join("executed.txt");
    let request = serde_json::json!({
        "version": "1.0.0",
        "containment": "processcontainer",
        "filesystem": {
            "readonlyPaths": [workspace.path(), "secret.txt"],
            "deniedPaths": [workspace.path()],
        },
        "process": {
            "commandLine": "cmd.exe /d /c echo executed>executed.txt",
            "cwd": workspace.path(),
        },
    })
    .to_string();

    let run_error =
        dev::run_json(&request, JsonOptions::default()).expect_err("relative path must reject run");
    let spawn_error = dev::spawn_json(&request, JsonOptions::default())
        .err()
        .expect("relative path must reject spawn");
    for error in [run_error, spawn_error] {
        assert_eq!(error.code, mxc_sdk::v1::ErrorCode::PolicyValidation);
        assert!(
            error.message.contains(
                "filesystem.readonlyPaths contains an invalid path \"secret.txt\": \
                 expected a fully qualified Windows filesystem path"
            ),
            "{error}"
        );
        assert!(!error.message.contains("readonlyPaths["), "{error}");
    }
    assert!(!executed.exists(), "rejected request launched its workload");
}

#[test]
#[ignore = "requires a PSEC-capable Windows host"]
fn inherited_stdio_processcontainer_uses_caller_stdio() {
    inherited_stdio_contract::assert_uses_caller_stdio(
        "inherited_stdio_processcontainer_uses_caller_stdio",
        |command| ContainerRequest {
            containment: Containment::ProcessContainer(ProcessContainerConfig::default()),
            timeout_ms: Some(30_000),
            ..ContainerRequest::new(command)
        },
        |marker, exit_code| {
            format!(
                "cmd.exe /v:on /c \"set /p L= & echo {marker}_OUT:!L! & echo {marker}_ERR 1>&2 & exit /b {exit_code}\""
            )
        },
    );
}

#[test]
fn merged_pipes_rejects_unsupported_backends_before_launch() {
    use mxc_sdk::v1::dev::{self, SpawnExtendedJsonOptions};
    use mxc_sdk::v1::{ErrorCode, SpawnStdio};

    let workspace = tempfile::tempdir().expect("workspace");
    let executed = workspace.path().join("executed.txt");
    for backend in ["bubblewrap", "seatbelt", "lxc", "wslc", "isolation_session"] {
        let request = serde_json::json!({
            "version": "1.0.0",
            "containment": backend,
            "process": {
                "commandLine": format!("cmd.exe /d /c echo executed>\"{}\"", executed.display()),
            },
            "network": {
                "egress": { "default": "allow" },
                "ingress": { "default": "allow", "hostLoopback": "allow" },
            },
        })
        .to_string();
        let mut options = SpawnExtendedJsonOptions::default();
        options.stdio = SpawnStdio::MergedPipes;
        let error = dev::spawn_with_extended_options_json(&request, options)
            .err()
            .expect("unsupported backend must reject merged pipes");
        assert_eq!(
            error.code,
            ErrorCode::UnsupportedContainment,
            "{backend}: {error}"
        );
        assert!(error.message.contains("merged-stdio"), "{error}");
        assert!(!executed.exists(), "rejected request launched its workload");
    }
}

#[test]
#[ignore = "requires a PSEC-capable Windows host"]
fn merged_pipes_processcontainer_preserves_order_and_stdin_eof() {
    use mxc_sdk::v1::dev::{self, SpawnExtendedJsonOptions};
    use mxc_sdk::v1::{spawn_with_extended_options, SpawnExtendedOptions, SpawnStdio};
    use std::io::{Read, Write};

    let workspace = tempfile::tempdir().expect("workspace");
    let windows = std::env::var("SystemRoot").expect("Windows directory");
    let writes = (1..=64)
        .map(|i| format!("echo out-{i}& echo err-{i} 1>&2"))
        .collect::<Vec<_>>()
        .join("& ");
    let command = format!("cmd.exe /d /c \"more & {writes}& exit /b 7\"");
    for api in ["typed", "json", "native"] {
        let mut process = if api == "typed" {
            let request = ContainerRequest {
                containment: Containment::ProcessContainer(ProcessContainerConfig::default()),
                working_directory: Some(workspace.path().to_string_lossy().into_owned()),
                filesystem: Some(FilesystemPolicy {
                    readwrite_paths: vec![workspace.path().to_string_lossy().into_owned()],
                    readonly_paths: vec![windows.clone()],
                    ..Default::default()
                }),
                timeout_ms: Some(30_000),
                ..ContainerRequest::new(&command)
            };
            let mut options = SpawnExtendedOptions::default();
            options.stdio = SpawnStdio::MergedPipes;
            spawn_with_extended_options(request, options).expect("spawn merged typed request")
        } else {
            let request = serde_json::json!({
                "version": "1.0.0",
                "containment": "processcontainer",
                "process": { "commandLine": command, "timeout": 30000, "cwd": workspace.path() },
                "filesystem": { "readwritePaths": [workspace.path()], "readonlyPaths": [windows] },
            })
            .to_string();
            let mut options = SpawnExtendedJsonOptions::default();
            options.stdio = SpawnStdio::MergedPipes;
            dev::spawn_with_extended_options_json(&request, options)
                .expect("spawn merged JSON request")
        };
        assert!(process.stderr_closer().is_none());
        let (mut stdin, mut stdout): (Box<dyn Write + Send>, Box<dyn Read + Send>) =
            if api == "native" {
                let stdio = process
                    .take_native_stdio()
                    .expect("native stdio")
                    .expect("pipes");
                assert!(stdio.stderr.is_none());
                assert!(process.take_native_stdio().unwrap().is_none());
                assert!(process.take_stdin().is_none());
                assert!(process.take_stdout().is_none());
                (
                    Box::new(std::fs::File::from(stdio.stdin.expect("native stdin"))),
                    Box::new(std::fs::File::from(stdio.stdout.expect("native stdout"))),
                )
            } else {
                let stdin = process.take_stdin().expect("stdin");
                let stdout = process.take_stdout().expect("merged stdout");
                assert!(process.take_stdin().is_none());
                assert!(process.take_stdout().is_none());
                (stdin, stdout)
            };
        assert!(process.take_stderr().is_none());
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut output = String::new();
            let result = stdout.read_to_string(&mut output).map(|_| output);
            let _ = sender.send(result);
        });
        stdin.write_all(b"ping-pong\r\n").expect("write input");
        drop(stdin);
        let output = receiver
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("merged output must reach EOF without waiting or dropping the process")
            .expect("read merged output");
        let mut expected = vec!["ping-pong".to_string()];
        for i in 1..=64 {
            expected.extend([format!("out-{i}"), format!("err-{i}")]);
        }
        assert_eq!(
            output
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .collect::<Vec<_>>(),
            expected,
            "{api}"
        );
        assert_eq!(
            process.wait().expect("wait"),
            WaitResult::Exited(7),
            "{api}"
        );
        assert_eq!(process.try_wait().expect("poll exited process"), Some(7));
    }
}

#[test]
#[ignore = "requires a PSEC-capable Windows host"]
fn merged_pipes_processcontainer_keeps_other_output_handle_open() {
    use mxc_sdk::v1::{spawn_with_extended_options, SpawnExtendedOptions, SpawnStdio};
    use std::io::Read;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::WriteFile;
    use windows::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};

    const CHILD: &str = "MXC_MERGED_PIPES_CLOSE_CHILD";
    const MARKER: &[u8] = b"SURVIVING_OUTPUT_HANDLE\r\n";
    if let Ok(closed) = std::env::var(CHILD) {
        let (close, keep) = if closed == "stdout" {
            (STD_OUTPUT_HANDLE, STD_ERROR_HANDLE)
        } else {
            assert_eq!(closed, "stderr");
            (STD_ERROR_HANDLE, STD_OUTPUT_HANDLE)
        };
        // SAFETY: These are this fixture process's inherited standard handles.
        // It exits immediately after closing one and writing through the other.
        unsafe {
            let close = GetStdHandle(close).expect("handle to close");
            let keep = GetStdHandle(keep).expect("surviving handle");
            assert_ne!(close, keep, "output handles must be independently owned");
            CloseHandle(close).expect("close output handle");
            let mut written = 0;
            WriteFile(keep, Some(MARKER), Some(&mut written), None)
                .expect("other output handle must remain writable");
            assert_eq!(written as usize, MARKER.len());
        }
        std::process::exit(7);
    }

    let executable = std::env::current_exe().expect("test executable");
    let workspace = tempfile::tempdir().expect("workspace");
    for closed in ["stdout", "stderr"] {
        let request = ContainerRequest {
            containment: Containment::ProcessContainer(ProcessContainerConfig::default()),
            working_directory: Some(workspace.path().to_string_lossy().into_owned()),
            filesystem: Some(FilesystemPolicy {
                readwrite_paths: vec![workspace.path().to_string_lossy().into_owned()],
                readonly_paths: vec![
                    std::env::var("SystemRoot").expect("Windows directory"),
                    executable
                        .parent()
                        .expect("test directory")
                        .to_string_lossy()
                        .into_owned(),
                ],
                ..Default::default()
            }),
            environment: Some(vec![(CHILD.into(), closed.into())]),
            inherit_default_environment: Some(true),
            // The test executable imports shell32, which needs UI initialization.
            ui: Some(mxc_sdk::v1::policy::UiPolicy {
                disable: false,
                ..Default::default()
            }),
            timeout_ms: Some(30_000),
            ..ContainerRequest::new(format!(
                "\"{}\" --exact merged_pipes_processcontainer_keeps_other_output_handle_open \
                 --ignored --nocapture --test-threads=1",
                executable.display()
            ))
        };
        let mut options = SpawnExtendedOptions::default();
        options.stdio = SpawnStdio::MergedPipes;
        let mut process = spawn_with_extended_options(request, options).expect("spawn fixture");
        drop(process.take_stdin());
        assert!(process.take_stderr().is_none());
        let mut stdout = process.take_stdout().expect("merged stdout");
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut output = String::new();
            let result = stdout.read_to_string(&mut output).map(|_| output);
            let _ = sender.send(result);
        });
        let output = receiver
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("output EOF before waiting for or dropping the sandbox")
            .expect("read combined output");
        assert_eq!(
            process.wait().expect("wait"),
            WaitResult::Exited(7),
            "{closed}: {output}"
        );
        assert!(
            output.contains("SURVIVING_OUTPUT_HANDLE"),
            "{closed}: {output}"
        );
    }
}

#[test]
#[ignore = "requires a PSEC-capable Windows host"]
fn dev_json_processcontainer_capture_and_pipes() {
    use mxc_sdk::v1::dev::{self, JsonOptions};
    use std::io::{Read, Write};

    for version in ["1.0.0", "1.1.0-alpha"] {
        let captured = serde_json::json!({
            "version": version,
            "containment": "process",
            "process": {
                "commandLine": "cmd.exe /c \"echo DEV_CAPTURE_OK & echo DEV_CAPTURE_ERR 1>&2 & exit /b 7\"",
                "timeout": 30000,
            },
        })
        .to_string();
        let output = dev::run_json(&captured, JsonOptions::default()).expect("capture exact JSON");
        assert_eq!(output.outcome, WaitResult::Exited(7));
        assert!(String::from_utf8_lossy(&output.stdout).contains("DEV_CAPTURE_OK"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("DEV_CAPTURE_ERR"));

        let request = serde_json::json!({
            "version": version,
            "containment": "process",
            "process": {
                "commandLine": "cmd.exe /v:on /c \"set /p L= & echo DEV_PIPE:!L! & exit /b 9\"",
                "timeout": 30000,
            },
        })
        .to_string();
        let mut process = dev::spawn_json(&request, JsonOptions { experimental: true })
            .expect("spawn exact JSON");
        let mut stdin = process.take_stdin().expect("stdin");
        let mut stdout = process.take_stdout().expect("stdout");
        stdin.write_all(b"ping-pong\r\n").expect("write input");
        drop(stdin);
        let mut text = String::new();
        stdout.read_to_string(&mut text).expect("read output");
        assert!(text.contains("DEV_PIPE:ping-pong"), "{text}");
        assert_eq!(process.wait().expect("wait"), WaitResult::Exited(9));
    }
    let fixtures = drive_query_requests();
    for (setting, request) in fixtures.as_object().expect("drive query requests") {
        let output = dev::run_json(&request.to_string(), JsonOptions { experimental: true })
            .unwrap_or_else(|error| panic!("drive query capture {setting}: {error}"));
        assert_eq!(output.outcome, WaitResult::Exited(0));
        assert_drive_query_output(&output.stdout, &output.stderr);
    }
    println!("MXC_DRIVE_QUERY_OK:rust:capture");
    for (setting, request) in fixtures.as_object().unwrap() {
        let mut request = request.clone();
        request["process"]["commandLine"] = format!(
            "{} -DriveQueryInput",
            request["process"]["commandLine"].as_str().unwrap(),
        )
        .into();
        let mut child = dev::spawn_json(&request.to_string(), JsonOptions { experimental: true })
            .unwrap_or_else(|error| panic!("drive query pipes {setting}: {error}"));
        let mut stdin = child.take_stdin().unwrap();
        stdin.write_all(b"ping-pong\r\n").unwrap();
        drop(stdin);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        child
            .take_stdout()
            .unwrap()
            .read_to_end(&mut stdout)
            .unwrap();
        child
            .take_stderr()
            .unwrap()
            .read_to_end(&mut stderr)
            .unwrap();
        assert_eq!(child.wait().unwrap(), WaitResult::Exited(0));
        assert_drive_query_output(&stdout, &stderr);
        assert!(String::from_utf8_lossy(&stdout).contains("DRIVE_MAPPING_PIPE:ping-pong"));
    }
    println!("MXC_DRIVE_QUERY_OK:rust:pipes");
}

fn drive_query_requests() -> serde_json::Value {
    let path = std::env::var("MXC_DRIVE_MAPPINGS_FIXTURE")
        .expect("required drive-query fixture; run the scheduled ProcessContainer suite");
    serde_json::from_slice(&std::fs::read(path).expect("shared drive-query fixture")).unwrap()
}

fn assert_drive_query_output(stdout: &[u8], stderr: &[u8]) {
    let stdout = String::from_utf8_lossy(stdout);
    let stderr = String::from_utf8_lossy(stderr);
    assert!(stdout.contains("NATIVE_POLICY_OK"), "{stdout}\n{stderr}");
    assert!(
        stderr
            .contains("DRIVE_MAPPING_QUERY_CHECKED:fixed,subst,network;file-denied;network-denied"),
        "{stdout}\n{stderr}"
    );
}

fn drive_query_preparation_removes_permission() {
    use mxc_sdk::v1::dev::{
        self, JsonOptions, PolicyFailureDetail as D, PolicyFailureResult as R, PolicyFailures,
    };
    let mut request = drive_query_requests()["false"].clone();
    request["processContainer"]["driveMappings"]["allowQuery"] = true.into();
    let sentinel = std::path::PathBuf::from(request["process"]["cwd"].as_str().unwrap())
        .join("rust-drive-query-preparation.executed");
    assert!(!sentinel.exists());
    request["process"]["commandLine"] = format!(
        "{} -DriveQuerySentinel \"{}\"",
        request["process"]["commandLine"].as_str().unwrap(),
        sentinel.display(),
    )
    .into();
    let mut detail = D::default();
    detail.failure_class = D::CLASS_ENFORCEMENT_MODE;
    detail.failure_reason = D::REASON_CAPABILITY_NOT_ALLOWED;
    detail.required_action = D::ACTION_REMOVE_CAPABILITY;
    detail.resource_kind = D::RESOURCE_KIND_CAPABILITY;
    detail.flags = D::FLAG_HAS_ACTIONABLE_DETAILS | D::FLAG_RESOURCE_COMPLETE;
    detail.resource = Some("driveMappingsQuery".into());
    let mut report = R::default();
    report.outcome = R::OUTCOME_BLOCKED;
    report.details.push(detail);
    let mut failures = PolicyFailures::default();
    failures.results.push(report);
    let prepared =
        dev::prepare_policy_json(&request.to_string(), &failures, Default::default()).unwrap();
    assert!(!sentinel.exists(), "preparation launched the workload");
    let candidate: serde_json::Value = serde_json::from_str(&prepared.request_json).unwrap();
    assert_eq!(
        candidate["processContainer"]["driveMappings"]["allowQuery"],
        false
    );
    assert_eq!(prepared.changes.len(), 1);
    let output = dev::run_json(&prepared.request_json, JsonOptions { experimental: true }).unwrap();
    assert_eq!(output.outcome, WaitResult::Exited(0));
    assert_drive_query_output(&output.stdout, &output.stderr);
    assert!(sentinel.exists());
    std::fs::remove_file(sentinel).unwrap();
    request["processContainer"]["capabilities"] = serde_json::json!([" DRIVEMAPPINGSQUERY "]);
    let error =
        dev::prepare_policy_json(&request.to_string(), &failures, Default::default()).unwrap_err();
    assert!(error
        .message
        .contains("processContainer.driveMappings.allowQuery"));
    println!("MXC_DRIVE_QUERY_OK:rust:prepared");
}

#[test]
#[ignore = "requires a PSEC-capable Windows host"]
fn dev_json_processcontainer_policy_feedback_restricts_current_request() {
    use mxc_sdk::v1::dev::{
        self, JsonOptions, PolicyChangeOperation, PolicyFailureDetail as D,
        PolicyFailureResult as R, PolicyFailures, PreparedPolicyRequest,
    };

    drive_query_preparation_removes_permission();
    let directory = tempfile::tempdir().expect("policy preparation workspace");
    // An inherited temp-directory grant to app packages would bypass the reduced policy.
    mxc_sdk::mxc_common::filesystem_security::set_owner_only_dacl(directory.path(), true)
        .expect("protect policy preparation workspace");
    let temporary_root = directory.path().to_str().expect("UTF-8 temporary path");
    let canonical_root =
        match mxc_sdk::mxc_common::filesystem_canonical::canonicalize_path(temporary_root) {
            mxc_sdk::mxc_common::filesystem_canonical::PathCanonical::Canonical(path) => {
                std::path::PathBuf::from(path)
            }
            result => panic!("temporary workspace path was not canonical: {result:?}"),
        };
    let restricted = canonical_root.join("restricted");
    let unrelated = canonical_root.join("unrelated");
    std::fs::create_dir(&restricted).unwrap();
    std::fs::create_dir(&unrelated).unwrap();
    let target = restricted.join("target.txt");
    let control = unrelated.join("control.txt");
    std::fs::write(&target, b"seed").unwrap();
    std::fs::write(&control, b"seed").unwrap();
    std::fs::write(restricted.join("relative.txt"), b"ORIGINAL_CWD").unwrap();
    std::fs::write(unrelated.join("relative.txt"), b"WRONG_CWD").unwrap();
    let resource = restricted.to_string_lossy().into_owned();
    let failures = PolicyFailures::from_json(
        &serde_json::json!({
            "formatVersion": PolicyFailures::FORMAT_VERSION,
            "results": [{
                "version": R::VERSION,
                "minimumReaderVersion": R::MINIMUM_READER_VERSION,
                "outcome": R::OUTCOME_BLOCKED,
                "details": [{
                    "failureClass": D::CLASS_FILESYSTEM,
                    "failureReason": D::REASON_ACCESS_EXCEEDS_CEILING,
                    "requiredAction": D::ACTION_RESTRICT_FILESYSTEM_ACCESS,
                    "resourceKind": D::RESOURCE_KIND_PATH, "valueKind": D::VALUE_KIND_ACCESS,
                    "flags": D::FLAG_HAS_ACTIONABLE_DETAILS | D::FLAG_RESOURCE_COMPLETE,
                    "requestedValue": D::ACCESS_READ_WRITE.to_string(),
                    "requiredValue": D::ACCESS_READ_ONLY.to_string(), "resource": resource,
                }],
            }],
        })
        .to_string(),
    )
    .unwrap();
    let failures = PolicyFailures::default().merged_with(&failures).unwrap();
    let failures = PolicyFailures::from_json(&failures.to_json().unwrap()).unwrap();
    assert_eq!(failures.merged_with(&failures).unwrap(), failures);
    let accepts = |prepared: &PreparedPolicyRequest| {
        prepared.changes.len() == 3
            && prepared
                .changes
                .iter()
                .all(|change| match change.path.as_str() {
                    "/filesystem/readwritePaths" => {
                        change.operation == PolicyChangeOperation::Replace
                            && change.before == serde_json::json!([restricted, unrelated])
                            && change.after == serde_json::json!([unrelated])
                    }
                    "/filesystem/readonlyPaths" => {
                        change.operation == PolicyChangeOperation::Add
                            && change.before.is_null()
                            && change.after == serde_json::json!([restricted])
                    }
                    "/process/cwd" => {
                        change.operation == PolicyChangeOperation::Add
                            && change.before.is_null()
                            && change.after == serde_json::json!(restricted)
                    }
                    _ => false,
                })
    };
    for version in ["0.9.0-alpha", "1.0.0", "1.1.0-alpha"] {
        std::fs::write(&target, b"seed").unwrap();
        std::fs::write(&control, b"seed").unwrap();
        let request = serde_json::json!({
            "version": version, "containerId": "policy-preparation-public-test",
            "containment": "processcontainer",
            "process": {
                "commandLine": format!(
                    "cmd.exe /d /c echo CHANGED>>\"{}\" & echo CONTROL>>\"{}\"",
                    target.display(), control.display(),
                ),
                "timeout": 30000,
            },
            "filesystem": { "readwritePaths": [restricted, unrelated] },
        })
        .to_string();
        let options = JsonOptions {
            experimental: false,
        };
        let baseline = dev::run_json(&request, options).expect("strict writable control");
        assert_eq!(baseline.outcome, WaitResult::Exited(0));
        assert!(std::fs::read_to_string(&target)
            .unwrap()
            .contains("CHANGED"));
        std::fs::write(&target, b"seed").unwrap();
        std::fs::write(&control, b"seed").unwrap();

        // Observations are supplied, so the result does not depend on host policy.
        let prepared = dev::prepare_policy_json(&request, &failures, Default::default())
            .expect("prepare a candidate without executing");
        assert_eq!(std::fs::read(&target).unwrap(), b"seed");
        assert_eq!(std::fs::read(&control).unwrap(), b"seed");
        let prepared = PreparedPolicyRequest::from_json(&prepared.to_json().unwrap()).unwrap();
        assert!(
            accepts(&prepared),
            "caller rejects changes outside this explicit policy"
        );
        let candidate: serde_json::Value = serde_json::from_str(&prepared.request_json).unwrap();
        assert_eq!(candidate["version"], version);
        assert_eq!(candidate["containerId"], "policy-preparation-public-test");
        let output =
            dev::run_json(&prepared.request_json, options).expect("strict accepted creation");
        assert_eq!(output.outcome, WaitResult::Exited(0));
        assert_eq!(std::fs::read(&target).unwrap(), b"seed");
        assert!(std::fs::read_to_string(&control)
            .unwrap()
            .contains("CONTROL"));
        assert!(output
            .warnings
            .iter()
            .all(|warning| { !warning.contains("configuration updated due to IT policy") }));

        let mut changed_request: serde_json::Value = serde_json::from_str(&request).unwrap();
        changed_request["process"]["commandLine"] = format!(
            "cmd.exe /d /c type relative.txt & echo FRESH>>\"{}\"",
            control.display(),
        )
        .into();
        let before_control = std::fs::read(&control).unwrap();
        let prepared =
            dev::prepare_policy_json(&changed_request.to_string(), &failures, Default::default())
                .expect("prepare retained observations against the fresh request");
        assert_eq!(std::fs::read(&control).unwrap(), before_control);
        assert!(
            accepts(&prepared),
            "caller checks the fresh report before accepting"
        );
        let changed =
            dev::run_json(&prepared.request_json, options).expect("strict fresh candidate");
        assert_eq!(changed.outcome, WaitResult::Exited(0));
        let stdout = String::from_utf8_lossy(&changed.stdout);
        assert!(stdout.contains("ORIGINAL_CWD"), "{stdout}");
        assert!(!stdout.contains("WRONG_CWD"), "{stdout}");
        assert!(std::fs::read_to_string(&control).unwrap().contains("FRESH"));
        assert_eq!(std::fs::read(&target).unwrap(), b"seed");
        println!("MXC_POLICY_PREPARATION_STRICT_CREATE_OK:{version}");
    }
    let denied_directory = restricted.join("denied");
    std::fs::create_dir(&denied_directory).unwrap();
    let denied_target = denied_directory.join("target.txt");
    let enumerated = canonical_root.join("enumerated");
    std::fs::create_dir(&enumerated).unwrap();
    let capabilities = mxc_sdk::v1::probe(None)
        .expect("native filesystem capabilities")
        .probes;
    for (scenario, writable, readonly, enumeration, ceiling_path, maximum, write_target) in [
        (
            "equivalent-case",
            resource.clone(),
            Some(resource.to_ascii_uppercase()),
            None,
            resource.clone(),
            D::ACCESS_READ_ONLY,
            target.clone(),
        ),
        (
            "suppressed-trailing-grant",
            format!("{resource}\\"),
            Some(format!("{resource}\\")),
            None,
            resource.clone(),
            D::ACCESS_NONE,
            target.clone(),
        ),
        (
            "enumeration-deny",
            resource.clone(),
            None,
            Some(denied_directory.clone()),
            denied_directory.to_string_lossy().into_owned(),
            D::ACCESS_NONE,
            denied_target.clone(),
        ),
    ] {
        let supported = (maximum != D::ACCESS_NONE
            || capabilities.base_container_supports_deny_paths)
            && (enumeration.is_none() || capabilities.base_container_supports_enumerate_paths);
        std::fs::write(&write_target, b"seed").unwrap();
        std::fs::write(&control, b"seed").unwrap();
        let mut request = serde_json::json!({
            "version": "1.1.0-alpha", "containment": "processcontainer",
            "process": {
                "commandLine": format!(
                    "cmd.exe /d /c echo CHANGED>>\"{}\" & echo CONTROL>>\"{}\" & exit /b 0",
                    write_target.display(), control.display(),
                ),
                "cwd": unrelated, "timeout": 30000,
            },
            "filesystem": { "readwritePaths": [writable, unrelated] },
        });
        if let Some(readonly) = readonly {
            request["filesystem"]["readonlyPaths"] = serde_json::json!([readonly]);
        }
        if let Some(enumeration) = enumeration {
            request["processContainer"] = serde_json::json!({
                "filesystem": { "enumeratePaths": [enumeration, enumerated] },
            });
        }
        let mut observations: serde_json::Value =
            serde_json::from_str(&failures.to_json().unwrap()).unwrap();
        observations["results"][0]["details"][0]["resource"] = ceiling_path.into();
        observations["results"][0]["details"][0]["requiredValue"] = maximum.to_string().into();
        let observations = PolicyFailures::from_json(&observations.to_string()).unwrap();
        let prepared =
            dev::prepare_policy_json(&request.to_string(), &observations, Default::default());
        assert_eq!(std::fs::read(&write_target).unwrap(), b"seed");
        assert_eq!(std::fs::read(&control).unwrap(), b"seed");
        if !supported {
            assert_eq!(
                prepared.unwrap_err().code,
                mxc_sdk::v1::ErrorCode::BackendUnavailable
            );
            println!("MXC_POLICY_PREPARATION_FILESYSTEM_UNSUPPORTED_OK:{scenario}");
            continue;
        }
        let prepared = prepared.unwrap_or_else(|error| panic!("{scenario}: {error}"));
        assert!(!prepared.changes.is_empty());
        let output = dev::run_json(&prepared.request_json, JsonOptions::default())
            .unwrap_or_else(|error| panic!("{scenario}: strict creation failed: {error}"));
        assert_eq!(std::fs::read(&write_target).unwrap(), b"seed", "{scenario}");
        assert!(std::fs::read_to_string(&control)
            .unwrap()
            .contains("CONTROL"));
        assert_eq!(
            output.outcome,
            WaitResult::Exited(0),
            "{scenario}: stdout={:?}, stderr={:?}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        println!("MXC_POLICY_PREPARATION_FILESYSTEM_OK:{scenario}");
    }
}

#[test]
#[ignore = "requires a PSEC-capable Windows host"]
fn streaming_processcontainer_bidirectional_stdio() {
    use std::io::{Read, Write};

    let request = ContainerRequest {
        filesystem: Some(FilesystemPolicy {
            readwrite_paths: vec!["C:\\Windows\\Temp".to_string()],
            readonly_paths: vec![],
            denied_paths: vec![],
            clear_policy_on_exit: None,
        }),
        containment: Containment::ProcessContainer(ProcessContainerConfig::default()),
        ..ContainerRequest::new("cmd /c more")
    };
    // `cmd /c more` echoes stdin to stdout until EOF, then exits.
    let mut proc = spawn(request, Default::default()).expect("spawn");

    let mut stdin = proc.take_stdin().expect("stdin available");
    let mut stdout = proc.take_stdout().expect("stdout available");

    stdin.write_all(b"ping-pong\r\n").expect("write stdin");
    drop(stdin);

    let mut out = String::new();
    stdout.read_to_string(&mut out).expect("read stdout");
    assert!(out.contains("ping-pong"), "got: {:?}", out);

    assert_eq!(proc.wait().expect("wait"), WaitResult::Exited(0));
}

#[test]
#[ignore = "requires a ProcessContainer proxy host and MXC_TEST_PROXY_* fixture variables"]
fn processcontainer_unpackaged_proxy_reaches_origin() {
    use mxc_sdk::v1::policy::{
        NetworkAction, NetworkEgressPolicy, NetworkIngressPolicy, NetworkPolicy,
        NetworkRuntimeConfig, UiPolicy,
    };

    let proxy_url = std::env::var("MXC_TEST_PROXY_URL").expect("running unpackaged proxy URL");
    let origin_url = std::env::var("MXC_TEST_PROXY_ORIGIN_URL").expect("proxy test origin URL");
    let expected_body =
        std::env::var("MXC_TEST_PROXY_EXPECTED_BODY").expect("expected proxy origin response");
    assert!(!expected_body.is_empty());
    let command = format!(
        "powershell.exe -NoProfile -Command \"\
        $ErrorActionPreference = 'Stop'; \
        $h = New-Object -ComObject WinHttp.WinHttpRequest.5.1; \
        $h.SetTimeouts(5000,5000,5000,5000); \
        $h.Open('GET','{origin_url}',$false); $h.Send(); \
        if ($h.Status -ne 200) {{ throw ('HTTP status ' + $h.Status) }}; \
        Write-Output ('PROXY_RESPONSE: ' + $h.ResponseText)\""
    );
    let request = ContainerRequest {
        containment: Containment::ProcessContainer(ProcessContainerConfig::default()),
        ui: Some(UiPolicy {
            disable: false,
            ..Default::default()
        }),
        timeout_ms: Some(30000),
        network: Some(NetworkPolicy {
            egress: Some(NetworkEgressPolicy {
                default: Some(NetworkAction::Deny),
                ..Default::default()
            }),
            ingress: Some(NetworkIngressPolicy {
                default: Some(NetworkAction::Allow),
                host_loopback: Some(NetworkAction::Allow),
            }),
            runtime_config: Some(NetworkRuntimeConfig {
                network_proxy: Some(proxy_url),
            }),
        }),
        ..ContainerRequest::new(command)
    };

    let result = mxc_sdk::v1::run(request, Default::default()).expect("proxy container run");
    assert_eq!(
        result.outcome,
        WaitResult::Exited(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(stdout.contains("PROXY_RESPONSE: "), "{}", stdout);
    assert!(stdout.contains(&expected_body), "{}", stdout);
}
