// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(all(windows, feature = "wslc"))]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use mxc_sdk::v1::configs::WslcConfig;
use mxc_sdk::v1::container::{
    deprovision_container, provision_container, run_in_container, spawn_in_container,
    start_container, stop_container,
};
use mxc_sdk::v1::dev::{run_json, JsonOptions};
use mxc_sdk::v1::{
    run, spawn, ContainerId, ContainerRequest, Containment, ExecutionRequest, MxcProcess,
    ProvisionRequest, WaitResult,
};

const SPAWN_COMMAND: &str = "sh -c 'readlink /proc/self/fd/0; cat'";
const RUN_COMMAND: &str = "sh -c 'readlink /proc/self/fd/0; cat; echo RUN_SAW_EOF'";

#[test]
#[ignore = "requires WSL2 with the WSLC runtime and alpine:latest in the create-and-run image store"]
#[serial_test::serial(wslc)]
fn streaming_wslc_spawn_forwards_stdin() {
    place_wslc_runtime_beside_test_binary();
    let process = spawn(wslc_request(SPAWN_COMMAND), Default::default()).expect("spawn");
    let output = write_stdin_and_read_to_end(process, b"SPAWN_INPUT\n");
    assert_read_a_stdin_pipe(&output, "SPAWN_INPUT");
}

#[test]
#[ignore = "requires WSL2 with the WSLC runtime and alpine:latest in the create-and-run image store"]
#[serial_test::serial(wslc)]
fn streaming_wslc_run_reads_end_of_file() {
    place_wslc_runtime_beside_test_binary();
    let output = run(wslc_request(RUN_COMMAND), Default::default()).expect("run");
    assert_eq!(output.outcome, WaitResult::Exited(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim_end(),
        "/dev/null\nRUN_SAW_EOF",
        "run must start the command with stdin at end-of-file"
    );
}

#[test]
#[ignore = "requires WSL2 with the WSLC runtime and alpine:latest in the daemon image store"]
#[serial_test::serial(wslc)]
fn streaming_wslc_lifecycle_stdin() {
    place_wslc_runtime_beside_test_binary();
    let container = StartedContainer::new();

    let process = spawn_in_container(&container.id, execution(SPAWN_COMMAND), Default::default())
        .expect("spawn in container");
    let output = write_stdin_and_read_to_end(process, b"LIFECYCLE_INPUT\n");
    assert_read_a_stdin_pipe(&output, "LIFECYCLE_INPUT");

    let output = run_in_container(&container.id, execution(RUN_COMMAND), Default::default())
        .expect("run in container");
    assert_eq!(output.outcome, WaitResult::Exited(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim_end(),
        "/dev/null\nRUN_SAW_EOF",
        "run_in_container must start the command with stdin at end-of-file"
    );
}

#[test]
#[ignore = "requires WSL2 with the WSLC runtime and network access to pull alpine:latest"]
#[serial_test::serial(wslc)]
fn wslc_named_volume_persists_across_runs() {
    place_wslc_runtime_beside_test_binary();

    let error = run_json(&named_volume_request(None, "true"), JsonOptions::default())
        .expect_err("named volumes without a storage path must be rejected");
    assert!(
        error.to_string().contains("wslc.storagePath"),
        "unexpected rejection: {error}"
    );

    let nul_store = r#"{"version":"1.1.0-alpha","containment":"wslc","process":{"commandLine":"true"},"wslc":{"image":"alpine:latest","storagePath":"C:\\mxc\u0000suffix","namedVolumes":[{"name":"data","containerPath":"/data"}]}}"#;
    let error = run_json(nul_store, JsonOptions::default())
        .expect_err("a storagePath with an embedded NUL must be rejected");
    assert!(error.to_string().contains("NUL"), "unexpected: {error}");

    // A request rejected for an unmappable (UNC) mount must not leave its
    // volume behind: the corrected retry then gets its own owner.
    let retry_store = TestStore::new();
    let mut rejected: serde_json::Value =
        serde_json::from_str(&named_volume_request(Some(&retry_store.0), "true")).unwrap();
    rejected["filesystem"] = serde_json::json!({"readonlyPaths": [r"\\localhost\C$\Windows"]});
    assert!(run_json(&rejected.to_string(), JsonOptions::default()).is_err());
    let mut retry: serde_json::Value = serde_json::from_str(&named_volume_request(
        Some(&retry_store.0),
        "stat -c %u:%g /etc/apk",
    ))
    .unwrap();
    retry["wslc"]["namedVolumes"][0]["owner"] = serde_json::json!({"uid": 3000, "gid": 3000});
    let output = run_json(&retry.to_string(), JsonOptions::default()).expect("retry");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim_end(),
        "3000:3000"
    );

    let store = TestStore::new();
    let other_store = TestStore::new();
    // /etc/apk holds image files, which a new volume must start with.
    let first = run_named_volume_command(
        &store,
        "sh -c 'test -f /etc/apk/repositories || echo NO_IMAGE_SEED; \
         echo persisted > /etc/apk/value; stat -c %u:%g /etc/apk /seed; \
         grep \" /etc/apk \" /proc/self/mountinfo | grep -q \" rw[ ,]\" || echo DATA_NOT_RW; \
         grep \" /seed \" /proc/self/mountinfo | grep -q \" ro[ ,]\" || echo SEED_NOT_RO; \
         if touch /seed/denied 2>/dev/null; then echo SEED_WRITABLE; else echo SEED_READ_ONLY; fi'",
    );
    assert_eq!(first, "1000:1000\n0:0\nSEED_READ_ONLY");

    // The same name in another store is a separate volume.
    run_named_volume_command(&other_store, "sh -c 'echo other > /etc/apk/value'");
    assert_eq!(
        run_named_volume_command(&other_store, "cat /etc/apk/value"),
        "other"
    );

    // With `data` now in the store, `Data` would name the same host disk on the
    // case-insensitive file system; Docker refuses one-character names.
    for name in ["Data", "d"] {
        let mut request: serde_json::Value =
            serde_json::from_str(&named_volume_request(Some(&store.0), "true")).unwrap();
        request["wslc"]["namedVolumes"][0]["name"] = name.into();
        let error = run_json(&request.to_string(), JsonOptions::default())
            .expect_err("an invalid volume name must be rejected");
        assert!(
            error.to_string().contains("not a valid name"),
            "{name}: unexpected rejection: {error}"
        );
    }

    // Reuse keeps the original owner and ignores a different requested one.
    let mut request: serde_json::Value =
        serde_json::from_str(&named_volume_request(Some(&store.0), "true")).unwrap();
    request["wslc"]["namedVolumes"][0]["owner"] = serde_json::json!({"uid": 2000, "gid": 2000});
    request["process"]["commandLine"] =
        "sh -c 'cat /etc/apk/value; test -f /etc/apk/repositories && echo SEED_KEPT; stat -c %u:%g /etc/apk'"
            .into();
    let output = run_json(&request.to_string(), JsonOptions::default()).expect("reuse volume");
    assert_eq!(output.outcome, WaitResult::Exited(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim_end(),
        "persisted\nSEED_KEPT\n1000:1000"
    );
    assert_eq!(
        run_named_volume_command(&store, "cat /etc/apk/value"),
        "persisted"
    );
}

fn run_named_volume_command(store: &TestStore, command: &str) -> String {
    let request = named_volume_request(Some(&store.0), command);
    let output = run_json(&request, JsonOptions::default()).expect("run named-volume request");
    assert_eq!(
        output.outcome,
        WaitResult::Exited(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .trim_end()
        .to_string()
}

fn named_volume_request(storage_path: Option<&Path>, command: &str) -> String {
    let mut wslc = serde_json::json!({
        "image": "alpine:latest",
        "namedVolumes": [
            {"name": "data", "containerPath": "/etc/apk", "owner": {"uid": 1000, "gid": 1000}},
            {"name": "seed", "containerPath": "/seed", "readOnly": true}
        ]
    });
    if let Some(path) = storage_path {
        wslc["storagePath"] = path.to_string_lossy().into();
    }
    // The test's store starts empty, so the image is pulled into it.
    serde_json::json!({
        "version": "1.1.0-alpha",
        "containment": "wslc",
        "process": {"commandLine": command, "timeout": 300_000},
        "network": {"egress": {"default": "allow"}},
        "wslc": wslc
    })
    .to_string()
}

/// A session store of the test's own, removed afterwards with its volumes.
struct TestStore(PathBuf);

impl TestStore {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        Self(std::env::temp_dir().join(format!(
            "mxc-wslc-named-volumes-{}-{nanos}",
            std::process::id()
        )))
    }
}

impl Drop for TestStore {
    fn drop(&mut self) {
        // The ended session can hold its disks briefly.
        for _ in 0..10 {
            if !self.0.exists() || std::fs::remove_dir_all(&self.0).is_ok() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        eprintln!(
            "WARNING: could not remove WSLC test store {}",
            self.0.display()
        );
    }
}

fn wslc_request(command: &str) -> ContainerRequest {
    ContainerRequest {
        containment: Containment::Wslc(WslcConfig::default()),
        timeout_ms: Some(60_000),
        ..ContainerRequest::new(command)
    }
}

fn execution(command: &str) -> ExecutionRequest {
    ExecutionRequest {
        timeout_ms: Some(60_000),
        ..ExecutionRequest::new(command)
    }
}

fn write_stdin_and_read_to_end(mut process: MxcProcess, input: &[u8]) -> String {
    let mut stdin = process
        .take_stdin()
        .expect("spawn must give a WSLC command a writable stdin");
    let mut stdout = process.take_stdout().expect("stdout");
    stdin.write_all(input).expect("write stdin");
    drop(stdin);
    let mut output = String::new();
    stdout.read_to_string(&mut output).expect("read stdout");
    assert_eq!(process.wait().expect("wait"), WaitResult::Exited(0));
    output
}

fn assert_read_a_stdin_pipe(output: &str, echoed: &str) {
    let (stdin, rest) = output
        .trim_end()
        .split_once('\n')
        .expect("the stdin readlink line, then the echoed input");
    assert!(
        stdin.starts_with("pipe:["),
        "spawn must give the command a stdin pipe, got {stdin}"
    );
    assert_eq!(rest, echoed);
}

fn place_wslc_runtime_beside_test_binary() {
    let built = Path::new(env!("CARGO_BIN_EXE_wxc-wslc-daemon"))
        .parent()
        .expect("Cargo's output directory");
    let test_binary = std::env::current_exe().expect("locate the test binary");
    let modified = |path: &Path| std::fs::metadata(path).and_then(|m| m.modified()).ok();

    // The SDK loads wslcsdk.dll, starts its daemon, and finds the egress
    // gateway image beside the running binary; Cargo builds them one
    // directory up from a test binary.
    for name in ["wxc-wslc-daemon.exe", "wslcsdk.dll", "mxc-wslc-gateway.tar"] {
        let (source, target) = (built.join(name), test_binary.with_file_name(name));

        // A bundled copy of this test runs where Cargo's output no longer exists.
        if source.exists() && modified(&target) < modified(&source) {
            std::fs::copy(&source, &target)
                .unwrap_or_else(|error| panic!("copy {name} beside the test binary: {error}"));
        }
    }
}

struct StartedContainer {
    id: ContainerId,
}

impl StartedContainer {
    fn new() -> Self {
        let id = provision_container(
            ProvisionRequest::wslc(Some("alpine:latest".to_string()), None),
            Default::default(),
        )
        .expect("provision")
        .container_id;
        let container = Self { id };
        start_container(&container.id, Default::default()).expect("start");
        container
    }
}

impl Drop for StartedContainer {
    fn drop(&mut self) {
        let _ = stop_container(&self.id, Default::default());
        if let Err(error) = deprovision_container(&self.id, Default::default()) {
            eprintln!("WARNING: WSLC deprovision failed: {error}");
        }
    }
}
