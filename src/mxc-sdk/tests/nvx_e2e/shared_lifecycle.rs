// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use mxc_sdk::v1::{dev, Error, WaitResult};
use serde_json::{json, Value};
use windows::Win32::System::Performance::QueryPerformanceCounter;

use super::windows_x64::{
    executor, guest_memory_kib, lifecycle_phase, lifecycle_provision, lifecycle_sandbox_directory,
    LifecycleContainer,
};

const CHILD_ENV: &str = "MXC_NVX_SHARED_LIFECYCLE_CHILD";
const TEST_NAME: &str = "windows_shared_lifecycle::signed_bundle_shared_lifecycle_processes";
const TIMEOUT: Duration = Duration::from_secs(300);

fn wait_for_file(path: &Path) {
    let deadline = Instant::now() + TIMEOUT;
    while !path.is_file() {
        assert!(Instant::now() < deadline, "timed out waiting for {path:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn publish_file(directory: &Path, name: &str, contents: &[u8]) {
    let pending = directory.join(format!("{name}.pending"));
    std::fs::write(&pending, contents).expect("write pending worker result");
    std::fs::rename(pending, directory.join(name)).expect("publish worker result");
}

fn publish_id(directory: &Path, index: usize, id: &str) {
    publish_file(directory, &format!("worker-{index}.id"), id.as_bytes());
}

fn provision_identity(
    result: Result<String, Error>,
    directory: &Path,
    index: usize,
) -> Result<String, Error> {
    match result {
        Ok(response) => {
            let result: Value = serde_json::from_str(&response).expect("provision result");
            Ok(result["result"]["sandboxId"]
                .as_str()
                .expect("sandbox identity")
                .to_owned())
        }
        Err(error) => {
            if let Some(id) = error
                .details
                .as_deref()
                .and_then(|details| details.pointer("/nvxRecovery/sandboxId"))
                .and_then(Value::as_str)
            {
                publish_id(directory, index, id);
            }
            Err(error)
        }
    }
}

fn counter() -> windows::core::Result<i64> {
    let mut value = 0;
    // The performance counter is shared across the worker processes.
    // SAFETY: value is a valid, writable performance-counter output.
    unsafe { QueryPerformanceCounter(&mut value)? };
    Ok(value)
}

fn overlapping(first: [i64; 2], second: [i64; 2]) -> bool {
    // Cross-process counter values one tick apart have ambiguous ordering.
    first[0] < first[1]
        && second[0] < second[1]
        && first[0]
            .checked_add(1)
            .is_some_and(|start| start < second[1])
        && second[0]
            .checked_add(1)
            .is_some_and(|start| start < first[1])
}

fn memory_sizes_match(small: u64, large: u64) -> bool {
    large
        .checked_sub(small)
        .is_some_and(|increase| increase.abs_diff(256 * 1024) <= 16 * 1024)
}

fn shared_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("mxc-nvx-shared-lifecycle-")
        .tempdir()
        .expect("isolated shared lifecycle LOCALAPPDATA")
}

fn worker(index: usize, directory: &Path) {
    let other = 1 - index;
    std::fs::write(directory.join(format!("ready-{index}")), b"ready").unwrap();
    wait_for_file(&directory.join("start"));

    let options = dev::JsonOptions { experimental: true };
    let memory_mib = [256_u64, 512][index];
    let mut provision = lifecycle_provision();
    provision["microvm"]["provision"] = json!({"memoryMib": memory_mib});
    let request = provision.to_string();
    let started = counter().expect("provision start timestamp");
    let result = dev::provision_container_json(&request, options);
    let finished = counter();
    let mut container = LifecycleContainer {
        id: provision_identity(result, directory, index).expect("provision shared-root container"),
        local_app_data: None,
        cleaned: false,
    };
    publish_id(directory, index, &container.id);
    let interval = [started, finished.expect("provision finish timestamp")];
    publish_file(
        directory,
        &format!("worker-{index}.interval"),
        &serde_json::to_vec(&interval).unwrap(),
    );
    let other_id_path = directory.join(format!("worker-{other}.id"));
    wait_for_file(&other_id_path);
    let other_id = std::fs::read_to_string(other_id_path).unwrap();
    assert_ne!(
        container.id, other_id,
        "concurrent provisions returned the same identity"
    );
    let other_interval_path = directory.join(format!("worker-{other}.interval"));
    wait_for_file(&other_interval_path);
    let other_interval: [i64; 2] =
        serde_json::from_slice(&std::fs::read(other_interval_path).unwrap()).unwrap();
    assert!(
        overlapping(interval, other_interval),
        "provision calls did not overlap: {interval:?}, {other_interval:?}"
    );

    let root = directory.join(r"Microsoft\MXC\nvx");
    assert!(lifecycle_sandbox_directory(&root, &container.id).is_dir());
    assert!(lifecycle_sandbox_directory(&root, &other_id).is_dir());
    dev::start_container_json(
        &lifecycle_phase(&container.id, "start").to_string(),
        options,
    )
    .expect("start shared-root container");
    let marker = format!("worker-{index}");
    let mut exec = lifecycle_phase(&container.id, "exec");
    exec["process"] = json!({
        "commandLine": format!("printf '{marker}' > /tmp/mxc-shared-state; printf written"),
        "timeout": 30000
    });
    let output =
        dev::run_in_container_json(&exec.to_string(), options).expect("write guest marker");
    assert_eq!(output.outcome, WaitResult::Exited(0));
    assert_eq!(output.stdout, b"written");
    std::fs::write(directory.join(format!("written-{index}")), b"written").unwrap();
    wait_for_file(&directory.join(format!("written-{other}")));

    exec["process"] = json!({
        "commandLine": "cat /tmp/mxc-shared-state; printf '\\n'; cat /proc/meminfo",
        "timeout": 30000
    });
    let output = dev::run_in_container_json(&exec.to_string(), options).expect("read guest marker");
    assert_eq!(output.outcome, WaitResult::Exited(0));
    assert!(output.stdout.starts_with(format!("{marker}\n").as_bytes()));
    let memory = guest_memory_kib(&output.stdout);
    assert!(memory > 0 && memory <= memory_mib * 1024, "{output:?}");
    publish_file(
        directory,
        &format!("worker-{index}.memory"),
        memory.to_string().as_bytes(),
    );
    let other_memory_path = directory.join(format!("worker-{other}.memory"));
    wait_for_file(&other_memory_path);
    let other_memory: u64 = std::fs::read_to_string(other_memory_path)
        .unwrap()
        .parse()
        .expect("other guest memory");
    let (small, large) = if index == 0 {
        (memory, other_memory)
    } else {
        (other_memory, memory)
    };
    assert!(
        memory_sizes_match(small, large),
        "guest memory values do not match the provisioned sizes: {small}, {large}"
    );
    std::fs::write(directory.join(format!("read-{index}")), b"read").unwrap();
    wait_for_file(&directory.join(format!("read-{other}")));
    dev::stop_container_json(&lifecycle_phase(&container.id, "stop").to_string(), options)
        .expect("stop shared-root container");
    dev::deprovision_container_json(
        &lifecycle_phase(&container.id, "deprovision").to_string(),
        options,
    )
    .expect("deprovision shared-root container");
    assert!(!lifecycle_sandbox_directory(&root, &container.id).exists());
    container.cleaned = true;
}

struct SharedRun {
    directory: Option<tempfile::TempDir>,
    children: Vec<Child>,
    executor: PathBuf,
    complete: bool,
}

fn terminate_child(child: &mut Child) -> bool {
    if let Err(error) = child.kill() {
        eprintln!("failed to terminate process {}: {error}", child.id());
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(error) => {
                eprintln!("failed to wait for process {}: {error}", child.id());
                return false;
            }
        }
    }
    eprintln!("process {} did not exit", child.id());
    false
}

impl Drop for SharedRun {
    fn drop(&mut self) {
        if self.complete {
            return;
        }
        let mut all_exited = true;
        for child in &mut self.children {
            match child.try_wait() {
                Ok(Some(_)) => continue,
                Ok(None) => {}
                Err(error) => {
                    eprintln!("failed to inspect worker {}: {error}", child.id());
                }
            }
            if !terminate_child(child) {
                all_exited = false;
            }
        }
        if let Some(directory) = self.directory.take() {
            let directory = directory.keep();
            if all_exited {
                cleanup_known_containers(&directory, &self.executor);
            } else {
                eprintln!("cleanup skipped because a worker may still be running");
            }
            eprintln!("shared lifecycle test failed; preserved state at {directory:?}");
        }
    }
}

fn cleanup_known_containers(directory: &Path, executor: &Path) {
    let config = directory.join("cleanup.json");
    if let Err(error) = std::fs::write(&config, r#"{"version":"1.1.0-alpha"}"#) {
        eprintln!("could not write cleanup request: {error}");
        return;
    }
    'containers: for index in 0..2 {
        let id_path = directory.join(format!("worker-{index}.id"));
        let id = match std::fs::read_to_string(&id_path) {
            Ok(id) => id,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("worker {index} did not publish an identity; its outcome is unknown");
                continue;
            }
            Err(error) => {
                eprintln!("could not read {id_path:?}: {error}");
                continue;
            }
        };
        for phase in ["stop", "deprovision"] {
            let mut child = match Command::new(executor)
                .args([
                    "--experimental",
                    "--operation",
                    phase,
                    "--container-id",
                    &id,
                ])
                .arg(&config)
                .env("LOCALAPPDATA", directory)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
            {
                Ok(child) => child,
                Err(error) => {
                    eprintln!("could not {phase} {id}: {error}");
                    continue 'containers;
                }
            };
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        if !status.success() {
                            eprintln!("{phase} {id} failed: {status}");
                        }
                        break;
                    }
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Ok(None) => {
                        eprintln!("{phase} {id} timed out");
                        if !terminate_child(&mut child) {
                            eprintln!("cleanup stopped because a process may still be running");
                            return;
                        }
                        eprintln!("remaining cleanup for {id} skipped; outcome is unknown");
                        continue 'containers;
                    }
                    Err(error) => {
                        eprintln!("could not wait for {phase} {id}: {error}");
                        if !terminate_child(&mut child) {
                            eprintln!("cleanup stopped because a process may still be running");
                            return;
                        }
                        eprintln!("remaining cleanup for {id} skipped; outcome is unknown");
                        continue 'containers;
                    }
                }
            }
        }
    }
}

#[test]
#[ignore = "VM: requires separately built wxc-exec.exe, WHP and exact signed official bundle"]
fn signed_bundle_shared_lifecycle_processes() {
    if let Some(index) = std::env::var_os(CHILD_ENV) {
        let index: usize = index.to_str().unwrap().parse().unwrap();
        assert!(index < 2);
        worker(index, Path::new(&std::env::var_os("LOCALAPPDATA").unwrap()));
        return;
    }

    let mut run = SharedRun {
        directory: Some(shared_tempdir()),
        children: Vec::new(),
        executor: executor(),
        complete: false,
    };
    let directory = run.directory.as_ref().unwrap().path().to_owned();
    for index in 0..2 {
        let stdout =
            std::fs::File::create(directory.join(format!("worker-{index}.stdout"))).unwrap();
        let stderr =
            std::fs::File::create(directory.join(format!("worker-{index}.stderr"))).unwrap();
        run.children.push(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST_NAME, "--ignored", "--nocapture"])
                .env(CHILD_ENV, index.to_string())
                .env("LOCALAPPDATA", &directory)
                .stdin(Stdio::null())
                .stdout(stdout)
                .stderr(stderr)
                .spawn()
                .expect("spawn shared lifecycle worker"),
        );
    }
    let deadline = Instant::now() + TIMEOUT;
    while !(0..2).all(|index| directory.join(format!("ready-{index}")).is_file()) {
        for child in &mut run.children {
            assert!(
                child.try_wait().unwrap().is_none(),
                "worker exited before ready"
            );
        }
        assert!(Instant::now() < deadline, "workers did not become ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    std::fs::write(directory.join("start"), b"start").unwrap();
    let mut finished = [false; 2];
    while !finished.iter().all(|finished| *finished) {
        for (index, child) in run.children.iter_mut().enumerate() {
            if finished[index] {
                continue;
            }
            if let Some(status) = child.try_wait().unwrap() {
                assert!(
                    status.success(),
                    "worker {index} failed: {status}\nstdout: {}\nstderr: {}",
                    std::fs::read_to_string(directory.join(format!("worker-{index}.stdout")))
                        .unwrap(),
                    std::fs::read_to_string(directory.join(format!("worker-{index}.stderr")))
                        .unwrap()
                );
                finished[index] = true;
            }
        }
        assert!(
            Instant::now() < deadline,
            "shared lifecycle workers timed out"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    run.complete = true;
    println!("VM_EXECUTED shared lifecycle concurrent provision isolated guest state and cleanup");
}

#[test]
fn provision_intervals_require_strict_overlap() {
    assert!(overlapping([1, 5], [2, 6]));
    assert!(overlapping([2, 6], [1, 5]));
    assert!(!overlapping([1, 2], [2, 3]));
    assert!(!overlapping([1, 2], [3, 4]));
    assert!(!overlapping([1, 4], [3, 5]));
    assert!(!overlapping([2, 1], [1, 3]));
    assert!(!overlapping([2, 2], [1, 3]));
}

#[test]
fn memory_check_rejects_identical_and_swapped_settings() {
    let small = 240 * 1024;
    let large = 496 * 1024;
    assert!(memory_sizes_match(small, large));
    assert!(!memory_sizes_match(small, small));
    assert!(!memory_sizes_match(large, small));
    assert!(!memory_sizes_match(small, large + 17 * 1024));
}

#[test]
fn failed_provision_publishes_only_a_supplied_recovery_identity() {
    use mxc_sdk::v1::ErrorCode;

    let directory = shared_tempdir();
    let mut error = Error::new(ErrorCode::BackendError, "close failed");
    error.details = Some(Box::new(json!({
        "nvxRecovery": {
            "sandboxId": "microvm:0123456789abcdef0123456789abcdef",
            "state": "provisioned"
        }
    })));
    assert!(provision_identity(Err(error), directory.path(), 0).is_err());
    assert_eq!(
        std::fs::read_to_string(directory.path().join("worker-0.id")).unwrap(),
        "microvm:0123456789abcdef0123456789abcdef"
    );
    let error = Error::new(ErrorCode::BackendError, "provision failed");
    assert!(provision_identity(Err(error), directory.path(), 1).is_err());
    assert!(!directory.path().join("worker-1.id").exists());
}

#[test]
fn retained_shared_lifecycle_directory_is_not_hidden() {
    let directory = shared_tempdir();
    assert!(!directory
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with('.'));
}
