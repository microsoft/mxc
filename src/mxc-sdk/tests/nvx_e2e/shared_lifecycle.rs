// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::io::Read;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use mxc_sdk::mxc_common::process_util::OwnedHandle;
use mxc_sdk::v1::{dev, Error, WaitResult};
use serde_json::{json, Value};
use windows::Win32::Foundation::{ERROR_NO_MORE_FILES, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
    JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::Performance::QueryPerformanceCounter;
use windows::Win32::System::Threading::{
    OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};

use super::windows_x64::{
    executor, guest_memory_kib, lifecycle_phase, lifecycle_provision, lifecycle_sandbox_directory,
};

const CHILD_ENV: &str = "MXC_NVX_SHARED_LIFECYCLE_CHILD";
const CLEANUP_ENV: &str = "MXC_NVX_SHARED_LIFECYCLE_CLEANUP";
const FAILURE_TEST_ENV: &str = "MXC_NVX_SHARED_LIFECYCLE_TEST_FAILURE";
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
    let id = provision_identity(result, directory, index).expect("provision shared-root container");
    publish_id(directory, index, &id);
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
        id, other_id,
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
    assert!(lifecycle_sandbox_directory(&root, &id).is_dir());
    assert!(lifecycle_sandbox_directory(&root, &other_id).is_dir());
    dev::start_container_json(&lifecycle_phase(&id, "start").to_string(), options)
        .expect("start shared-root container");
    let marker = format!("worker-{index}");
    let mut exec = lifecycle_phase(&id, "exec");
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
    wait_for_file(&directory.join("verified-ownership"));
    dev::stop_container_json(&lifecycle_phase(&id, "stop").to_string(), options)
        .expect("stop shared-root container");
    dev::deprovision_container_json(&lifecycle_phase(&id, "deprovision").to_string(), options)
        .expect("deprovision shared-root container");
    assert!(!lifecycle_sandbox_directory(&root, &id).exists());
}

struct TestJob(OwnedHandle);

impl TestJob {
    fn new() -> windows::core::Result<Self> {
        // SAFETY: null attributes and name create an unnamed, non-inheritable job.
        let job = OwnedHandle::new(unsafe { CreateJobObjectW(None, None)? });
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the live job and the correctly sized limits remain valid for the call.
        unsafe {
            SetInformationJobObject(
                job.get(),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&limits) as u32,
            )?
        };
        Ok(Self(job))
    }

    fn assign(&self, child: &Child) -> windows::core::Result<()> {
        // SAFETY: both owned handles remain live for the duration of the call.
        unsafe { AssignProcessToJobObject(self.0.get(), HANDLE(child.as_raw_handle())) }
    }

    fn active(&self) -> windows::core::Result<u32> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: info is writable and its size matches the requested information class.
        unsafe {
            QueryInformationJobObject(
                Some(self.0.get()),
                JobObjectBasicAccountingInformation,
                (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                std::mem::size_of_val(&info) as u32,
                None,
            )?
        };
        Ok(info.ActiveProcesses)
    }

    fn terminate_and_wait(&self) -> Result<(), String> {
        // SAFETY: the handle is an owned, live job handle.
        unsafe { TerminateJobObject(self.0.get(), 1) }
            .map_err(|error| format!("terminate test job: {error}"))?;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let active = self
                .active()
                .map_err(|error| format!("query test job: {error}"))?;
            if active == 0 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!("{active} test-owned processes remain in the job"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn observe_vmm_members(
        &self,
        children: &[Child],
        require_all: bool,
    ) -> Result<Vec<OwnedHandle>, String> {
        // SAFETY: the snapshot handle is owned until enumeration finishes.
        let snapshot = OwnedHandle::new(
            unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
                .map_err(|error| format!("process snapshot: {error}"))?,
        );
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        // SAFETY: entry is initialized with its size and remains writable.
        let mut next = unsafe { Process32FirstW(snapshot.get(), &mut entry) };
        let mut vmms: Vec<(u32, OwnedHandle)> = Vec::new();
        loop {
            match next {
                Ok(()) => {}
                Err(error) if error.code() == ERROR_NO_MORE_FILES.to_hresult() => break,
                Err(error) => return Err(format!("enumerate processes: {error}")),
            }
            let end = entry
                .szExeFile
                .iter()
                .position(|&value| value == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
            if name.eq_ignore_ascii_case("openvmm.exe")
                && children
                    .iter()
                    .any(|child| child.id() == entry.th32ParentProcessID)
            {
                // SAFETY: the PID comes from the process snapshot; the handle is owned immediately.
                let process = OwnedHandle::new(
                    unsafe {
                        OpenProcess(
                            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                            false,
                            entry.th32ProcessID,
                        )
                    }
                    .map_err(|error| format!("open test VMM {}: {error}", entry.th32ProcessID))?,
                );
                let mut member = windows::core::BOOL::default();
                // SAFETY: both handles are live and member is a writable result.
                unsafe { IsProcessInJob(process.get(), Some(self.0.get()), &mut member) }
                    .map_err(|error| format!("check test VMM membership: {error}"))?;
                if !member.as_bool() {
                    return Err(format!(
                        "test VMM {} is outside the cleanup job",
                        entry.th32ProcessID
                    ));
                }
                vmms.push((entry.th32ParentProcessID, process));
            }
            // SAFETY: the snapshot and entry are still live.
            next = unsafe { Process32NextW(snapshot.get(), &mut entry) };
        }
        for child in children {
            if require_all && !vmms.iter().any(|(parent, _)| *parent == child.id()) {
                return Err(format!("no owned VMM observed for worker {}", child.id()));
            }
        }
        Ok(vmms.into_iter().map(|(_, handle)| handle).collect())
    }
}

struct SharedRun {
    directory: Option<tempfile::TempDir>,
    children: Vec<Child>,
    job: TestJob,
    vmms: Vec<OwnedHandle>,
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

impl SharedRun {
    fn cleanup(&mut self) -> Result<(), String> {
        if self.complete {
            return Ok(());
        }
        let mut workers_stopped = true;
        for child in &mut self.children {
            match child.try_wait() {
                Ok(Some(_)) => continue,
                Ok(None) => {}
                Err(error) => {
                    eprintln!("failed to inspect worker {}: {error}", child.id());
                }
            }
            if !terminate_child(child) {
                workers_stopped = false;
            }
        }
        let mut outcome = Ok(());
        match self.job.observe_vmm_members(&self.children, false) {
            Ok(vmms) => self.vmms.extend(vmms),
            Err(error) => {
                eprintln!("could not verify test VMMs during cleanup: {error}");
                outcome = Err(error);
            }
        }
        if let Some(directory) = self.directory.take() {
            let directory = directory.keep();
            if workers_stopped {
                snapshot_records(&directory);
                cleanup_known_containers(&directory);
            } else {
                eprintln!("worker exit was not confirmed; skipping graceful cleanup");
            }
            if let Err(error) = self.job.terminate_and_wait() {
                eprintln!(
                    "test-owned process cleanup failed: {error}; state retained at {directory:?}"
                );
                outcome = Err(error);
            }
            for child in &mut self.children {
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    match child.try_wait() {
                        Ok(Some(_)) => break,
                        Ok(None) if Instant::now() < deadline => {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        Ok(None) => {
                            outcome = Err(format!("worker {} exit was not confirmed", child.id()));
                            break;
                        }
                        Err(error) => {
                            outcome = Err(format!("could not reap worker {}: {error}", child.id()));
                            break;
                        }
                    }
                }
            }
            for vmm in &self.vmms {
                // SAFETY: this is a retained handle for a verified test-owned VMM.
                if unsafe { WaitForSingleObject(vmm.get(), 30_000) } != WAIT_OBJECT_0 {
                    outcome = Err("test-owned VMM exit was not confirmed".to_owned());
                }
            }
            if !workers_stopped {
                snapshot_records(&directory);
            }
            eprintln!(
                "shared lifecycle test failed; diagnostics and remaining state at {directory:?}"
            );
        }
        self.complete = true;
        outcome
    }
}

impl Drop for SharedRun {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup() {
            eprintln!("shared lifecycle cleanup incomplete: {error}");
        }
    }
}

fn redact_strings(value: &mut Value) {
    match value {
        Value::String(value) => *value = "<redacted>".to_owned(),
        Value::Array(values) => values.iter_mut().for_each(redact_strings),
        Value::Object(values) => values.values_mut().for_each(redact_strings),
        _ => {}
    }
}

fn snapshot_records(directory: &Path) {
    let root = directory.join(r"Microsoft\MXC\nvx");
    let output = directory.join("sandbox-diagnostics");
    if let Err(error) = std::fs::create_dir_all(&output) {
        eprintln!("could not create sandbox diagnostics: {error}");
        return;
    }
    for index in 0..2 {
        let id = match std::fs::read_to_string(directory.join(format!("worker-{index}.id"))) {
            Ok(id) => id,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                eprintln!("could not read worker {index} identity for diagnostics: {error}");
                continue;
            }
        };
        let Some(token) = id.strip_prefix("microvm:") else {
            eprintln!("invalid worker {index} sandbox identity");
            continue;
        };
        if token.len() != 32 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            eprintln!("invalid worker {index} sandbox identity");
            continue;
        }
        let sandbox = root.join(token);
        let entries = match std::fs::read_dir(&sandbox) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                eprintln!("could not read sandbox diagnostics for worker {index}: {error}");
                continue;
            }
        };
        let target = output.join(format!("worker-{index}"));
        if let Err(error) = std::fs::create_dir_all(&target) {
            eprintln!("could not create diagnostics for worker {index}: {error}");
            continue;
        }
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    eprintln!("could not inspect sandbox diagnostic: {error}");
                    continue;
                }
            };
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
                continue;
            }
            match entry.file_type() {
                Ok(kind) if kind.is_file() => {}
                Ok(_) => continue,
                Err(error) => {
                    eprintln!("could not inspect {path:?}: {error}");
                    continue;
                }
            }
            match entry.metadata() {
                Ok(metadata) if metadata.len() <= 1024 * 1024 => {}
                Ok(_) => {
                    eprintln!("sandbox diagnostic too large to copy: {path:?}");
                    continue;
                }
                Err(error) => {
                    eprintln!("could not inspect {path:?}: {error}");
                    continue;
                }
            }
            let result = (|| -> Result<(), Box<dyn std::error::Error>> {
                let mut bytes = Vec::new();
                std::fs::File::open(&path)?
                    .take(1024 * 1024 + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() > 1024 * 1024 {
                    return Err("diagnostic grew beyond the size limit".into());
                }
                let mut record: Value = serde_json::from_slice(&bytes)?;
                redact_strings(&mut record);
                std::fs::write(
                    target.join(entry.file_name()),
                    serde_json::to_vec_pretty(&record)?,
                )?;
                Ok(())
            })();
            if let Err(error) = result {
                eprintln!("could not copy sandbox diagnostic {path:?}: {error}");
            }
        }
    }
}

fn cleanup_known_containers(directory: &Path) {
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
            let job = match TestJob::new() {
                Ok(job) => job,
                Err(error) => {
                    eprintln!("could not create cleanup job for {id}: {error}");
                    continue 'containers;
                }
            };
            let ready = directory.join("cleanup-ready");
            let start = directory.join("cleanup-start");
            let descendant_path = directory.join("cleanup-descendant.pid");
            for path in [&ready, &start, &descendant_path] {
                if path.exists() {
                    if let Err(error) = std::fs::remove_file(path) {
                        eprintln!("could not remove {path:?}: {error}");
                        continue 'containers;
                    }
                }
            }
            let mut child = match Command::new(std::env::current_exe().expect("test executable"))
                .args(["--exact", TEST_NAME, "--ignored", "--nocapture"])
                .env(CLEANUP_ENV, phase)
                .env("MXC_NVX_SHARED_LIFECYCLE_ID", &id)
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
            if let Err(error) = job.assign(&child) {
                eprintln!("could not assign cleanup helper for {id}: {error}");
                let _ = terminate_child(&mut child);
                continue 'containers;
            }
            let deadline = Instant::now()
                + if std::env::var_os(FAILURE_TEST_ENV).is_some() {
                    Duration::from_secs(2)
                } else {
                    Duration::from_secs(30)
                };
            while !ready.is_file() {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        eprintln!("{phase} {id} helper exited before ready: {status}");
                        continue 'containers;
                    }
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Ok(None) => {
                        eprintln!("{phase} {id} helper did not become ready");
                        if let Err(error) = job.terminate_and_wait() {
                            eprintln!("cleanup job did not stop: {error}");
                            return;
                        }
                        continue 'containers;
                    }
                    Err(error) => {
                        eprintln!("could not inspect {phase} helper for {id}: {error}");
                        if let Err(error) = job.terminate_and_wait() {
                            eprintln!("cleanup job did not stop: {error}");
                            return;
                        }
                        continue 'containers;
                    }
                }
            }
            if let Err(error) = std::fs::write(&start, b"start") {
                eprintln!("could not release {phase} helper for {id}: {error}");
                if let Err(error) = job.terminate_and_wait() {
                    eprintln!("cleanup job did not stop: {error}");
                    return;
                }
                continue 'containers;
            }
            let mut descendant: Option<OwnedHandle> = None;
            loop {
                if std::env::var_os(FAILURE_TEST_ENV).is_some()
                    && phase == "stop"
                    && descendant.is_none()
                    && descendant_path.is_file()
                {
                    let result = (|| -> Result<OwnedHandle, String> {
                        let pid: u32 = std::fs::read_to_string(&descendant_path)
                            .map_err(|error| error.to_string())?
                            .parse()
                            .map_err(|error: std::num::ParseIntError| error.to_string())?;
                        // SAFETY: the PID is published by the test-owned cleanup helper.
                        let handle = OwnedHandle::new(
                            unsafe {
                                OpenProcess(
                                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                                    false,
                                    pid,
                                )
                            }
                            .map_err(|error| error.to_string())?,
                        );
                        let mut member = windows::core::BOOL::default();
                        // SAFETY: both handles are live and member is writable.
                        unsafe { IsProcessInJob(handle.get(), Some(job.0.get()), &mut member) }
                            .map_err(|error| error.to_string())?;
                        if !member.as_bool() {
                            return Err("cleanup descendant is outside the job".to_owned());
                        }
                        Ok(handle)
                    })();
                    match result {
                        Ok(handle) => descendant = Some(handle),
                        Err(error) => eprintln!("could not verify cleanup descendant: {error}"),
                    }
                }
                match child.try_wait() {
                    Ok(Some(status)) => {
                        if !status.success() {
                            eprintln!("{phase} {id} failed: {status}");
                        }
                        match job.active() {
                            Ok(0) => {}
                            Ok(_) => {
                                if let Err(error) = job.terminate_and_wait() {
                                    eprintln!("cleanup job did not stop: {error}");
                                    return;
                                }
                            }
                            Err(error) => {
                                eprintln!("could not inspect cleanup job: {error}");
                                if let Err(error) = job.terminate_and_wait() {
                                    eprintln!("cleanup job did not stop: {error}");
                                    return;
                                }
                            }
                        }
                        break;
                    }
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Ok(None) => {
                        eprintln!("{phase} {id} timed out");
                        if let Err(error) = job.terminate_and_wait() {
                            eprintln!("cleanup job did not stop: {error}");
                            return;
                        }
                        if let Some(descendant) = &descendant {
                            // SAFETY: the descendant handle was opened and verified above.
                            if unsafe { WaitForSingleObject(descendant.get(), 30_000) }
                                == WAIT_OBJECT_0
                            {
                                eprintln!("test-owned cleanup descendant exited");
                            } else {
                                eprintln!("test-owned cleanup descendant exit was not confirmed");
                            }
                        }
                        eprintln!("remaining cleanup for {id} skipped; outcome is unknown");
                        continue 'containers;
                    }
                    Err(error) => {
                        eprintln!("could not wait for {phase} {id}: {error}");
                        if let Err(error) = job.terminate_and_wait() {
                            eprintln!("cleanup job did not stop: {error}");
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
    if let Some(operation) = std::env::var_os(CLEANUP_ENV) {
        let directory = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
        std::fs::write(directory.join("cleanup-ready"), b"ready").unwrap();
        wait_for_file(&directory.join("cleanup-start"));
        if operation == "descendant" {
            std::thread::sleep(Duration::from_secs(120));
            return;
        }
        if std::env::var_os(FAILURE_TEST_ENV).is_some() && operation == "stop" {
            let mut child = Command::new(std::env::current_exe().expect("test executable"))
                .args(["--exact", TEST_NAME, "--ignored", "--nocapture"])
                .env(CLEANUP_ENV, "descendant")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn cleanup descendant");
            publish_file(
                &directory,
                "cleanup-descendant.pid",
                child.id().to_string().as_bytes(),
            );
            child.wait().expect("wait for cleanup descendant");
        }
        let status = Command::new(executor())
            .args(["--experimental", "--operation"])
            .arg(operation)
            .arg("--container-id")
            .arg(std::env::var_os("MXC_NVX_SHARED_LIFECYCLE_ID").unwrap())
            .arg(directory.join("cleanup.json"))
            .stdin(Stdio::null())
            .status()
            .expect("run cleanup executor");
        assert!(status.success(), "cleanup executor failed: {status}");
        return;
    }
    if let Some(index) = std::env::var_os(CHILD_ENV) {
        let index: usize = index.to_str().unwrap().parse().unwrap();
        assert!(index < 2);
        worker(index, Path::new(&std::env::var_os("LOCALAPPDATA").unwrap()));
        return;
    }

    let _ = executor();
    let mut run = SharedRun {
        directory: Some(shared_tempdir()),
        children: Vec::new(),
        job: TestJob::new().expect("create shared lifecycle job"),
        vmms: Vec::new(),
        complete: false,
    };
    let directory = run.directory.as_ref().unwrap().path().to_owned();
    for index in 0..2 {
        let stdout =
            std::fs::File::create(directory.join(format!("worker-{index}.stdout"))).unwrap();
        let stderr =
            std::fs::File::create(directory.join(format!("worker-{index}.stderr"))).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST_NAME, "--ignored", "--nocapture"])
            .env(CHILD_ENV, index.to_string())
            .env("LOCALAPPDATA", &directory)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .expect("spawn shared lifecycle worker");
        run.children.push(child);
        run.job
            .assign(run.children.last().unwrap())
            .expect("assign worker to test job");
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
    let mut verified_ownership = false;
    while !finished.iter().all(|finished| *finished) {
        if !verified_ownership
            && (0..2).all(|index| directory.join(format!("read-{index}")).is_file())
        {
            run.vmms = run
                .job
                .observe_vmm_members(&run.children, true)
                .expect("verify test VMM ownership");
            assert!(run.vmms.len() >= 2);
            if std::env::var_os(FAILURE_TEST_ENV).is_some() {
                run.cleanup().expect("stop and verify test-owned VMMs");
                let diagnostics = directory.join("sandbox-diagnostics");
                for index in 0..2 {
                    let record = diagnostics
                        .join(format!("worker-{index}"))
                        .join("runtime.json");
                    let content = std::fs::read(&record).expect("preserved runtime record");
                    let value: Value =
                        serde_json::from_slice(&content).expect("redacted runtime JSON");
                    let mut redacted = value.clone();
                    redact_strings(&mut redacted);
                    assert_eq!(
                        value, redacted,
                        "runtime record contains unredacted strings"
                    );
                }
                println!(
                    "VM_EXECUTED shared lifecycle timeout preserves records and stops owned VMMs"
                );
                return;
            }
            std::fs::write(directory.join("verified-ownership"), b"verified").unwrap();
            verified_ownership = true;
        }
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
    assert!(verified_ownership, "test VMM ownership was not verified");
    assert_eq!(
        run.job.active().expect("query shared lifecycle job"),
        0,
        "test-owned processes remain after cleanup"
    );
    for vmm in &run.vmms {
        // SAFETY: this is a retained handle for a verified test-owned VMM.
        assert_eq!(
            unsafe { WaitForSingleObject(vmm.get(), 30_000) },
            WAIT_OBJECT_0,
            "test-owned VMM exit was not confirmed"
        );
    }
    run.complete = true;
    println!("VM_EXECUTED shared lifecycle concurrent provision isolated guest state and cleanup");
}

#[test]
#[ignore = "VM: requires separately built wxc-exec.exe, WHP and exact signed official bundle"]
fn shared_lifecycle_failure_preserves_records_and_stops_owned_vmms() {
    struct Witness(Child);
    impl Drop for Witness {
        fn drop(&mut self) {
            if !matches!(self.0.try_wait(), Ok(Some(_))) && !terminate_child(&mut self.0) {
                eprintln!("could not terminate the unrelated-process control");
            }
        }
    }

    let temp = tempfile::Builder::new()
        .prefix("mxc-nvx-failure-control-")
        .tempdir()
        .expect("failure control directory");
    let temp = temp.keep();
    let witness_dir = temp.join("unrelated-control");
    std::fs::create_dir(&witness_dir).unwrap();
    std::fs::write(witness_dir.join("cleanup-start"), b"start").unwrap();
    let mut witness = Witness(
        Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", TEST_NAME, "--ignored", "--nocapture"])
            .env(CLEANUP_ENV, "descendant")
            .env("LOCALAPPDATA", &witness_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("unrelated-process control"),
    );
    wait_for_file(&witness_dir.join("cleanup-ready"));
    assert!(
        witness.0.try_wait().unwrap().is_none(),
        "control exited early"
    );
    let stdout = temp.join("stdout");
    let stderr = temp.join("stderr");
    let mut child = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", TEST_NAME, "--ignored", "--nocapture"])
        .env(FAILURE_TEST_ENV, "1")
        .env("TEMP", &temp)
        .env("TMP", &temp)
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&stdout).unwrap())
        .stderr(std::fs::File::create(&stderr).unwrap())
        .spawn()
        .expect("failure control");
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match child.try_wait().expect("failure control status") {
            Some(status) => {
                let out = std::fs::read_to_string(&stdout).unwrap();
                let err = std::fs::read_to_string(&stderr).unwrap();
                assert!(
                    status.success(),
                    "failure control failed: {status}\n{out}\n{err}"
                );
                assert!(
                    err.contains("stop microvm:") && err.contains("timed out"),
                    "{err}"
                );
                assert_eq!(
                    err.matches("test-owned cleanup descendant exited").count(),
                    2,
                    "{err}"
                );
                assert!(
                    out.contains("VM_EXECUTED shared lifecycle timeout preserves records and stops owned VMMs"),
                    "{out}"
                );
                break;
            }
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            None => {
                assert!(
                    terminate_child(&mut child),
                    "failure control could not be terminated"
                );
                panic!("failure control timed out; its test job must be inspected");
            }
        }
    }
    assert!(
        witness.0.try_wait().unwrap().is_none(),
        "cleanup terminated an unrelated process"
    );
    assert!(
        terminate_child(&mut witness.0),
        "unrelated control did not exit"
    );
    drop(witness);
    std::fs::remove_dir_all(&temp).expect("remove verified failure-control state");
    println!("VM_EXECUTED shared lifecycle failure timeout and owned VMM cleanup");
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

#[test]
fn copied_records_redact_string_values() {
    let mut record = json!({
        "request": {"proxy": "secret", "memoryMib": 512},
        "nested": ["sensitive path", {"token": "credential", "active": true}]
    });
    redact_strings(&mut record);
    assert_eq!(
        record,
        json!({
            "request": {"proxy": "<redacted>", "memoryMib": 512},
            "nested": ["<redacted>", {"token": "<redacted>", "active": true}]
        })
    );
}

#[test]
fn snapshot_copies_redacted_sandbox_json_before_cleanup() {
    let directory = shared_tempdir();
    let id = "microvm:0123456789abcdef0123456789abcdef";
    publish_id(directory.path(), 0, id);
    let root = directory.path().join(r"Microsoft\MXC\nvx");
    let sandbox = lifecycle_sandbox_directory(&root, id);
    std::fs::create_dir_all(&sandbox).unwrap();
    let original = json!({"runtime": "secret", "memoryMib": 512});
    std::fs::write(sandbox.join("runtime.json"), original.to_string()).unwrap();

    snapshot_records(directory.path());
    let copied: Value = serde_json::from_slice(
        &std::fs::read(
            directory
                .path()
                .join("sandbox-diagnostics")
                .join("worker-0")
                .join("runtime.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(copied, json!({"runtime": "<redacted>", "memoryMib": 512}));
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(sandbox.join("runtime.json")).unwrap())
            .unwrap(),
        original
    );
}
