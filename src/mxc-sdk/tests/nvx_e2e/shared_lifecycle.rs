// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use mxc_sdk::v1::{dev, WaitResult};
use serde_json::{json, Value};

use super::windows_x64::{
    executor, lifecycle_phase, lifecycle_provision, lifecycle_sandbox_directory, LifecycleContainer,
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

fn publish_id(directory: &Path, index: usize, id: &str) {
    let pending = directory.join(format!("worker-{index}.pending"));
    std::fs::write(&pending, id).expect("write pending sandbox identity");
    std::fs::rename(pending, directory.join(format!("worker-{index}.id")))
        .expect("publish sandbox identity");
}

fn worker(index: usize, directory: &Path) {
    let other = 1 - index;
    std::fs::write(directory.join(format!("ready-{index}")), b"ready").unwrap();
    wait_for_file(&directory.join("start"));

    let options = dev::JsonOptions { experimental: true };
    let result: Value = serde_json::from_str(
        &dev::provision_container_json(&lifecycle_provision().to_string(), options)
            .expect("provision shared-root container"),
    )
    .expect("provision result");
    let mut container = LifecycleContainer {
        id: result["result"]["sandboxId"]
            .as_str()
            .expect("sandbox identity")
            .to_owned(),
        local_app_data: None,
        cleaned: false,
    };
    publish_id(directory, index, &container.id);
    let other_id_path = directory.join(format!("worker-{other}.id"));
    wait_for_file(&other_id_path);
    let other_id = std::fs::read_to_string(other_id_path).unwrap();
    assert_ne!(
        container.id, other_id,
        "concurrent provisions returned the same identity"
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
        "commandLine": "cat /tmp/mxc-shared-state",
        "timeout": 30000
    });
    let output = dev::run_in_container_json(&exec.to_string(), options).expect("read guest marker");
    assert_eq!(output.outcome, WaitResult::Exited(0));
    assert_eq!(output.stdout, marker.as_bytes());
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
        directory: Some(tempfile::tempdir().expect("isolated shared lifecycle LOCALAPPDATA")),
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
