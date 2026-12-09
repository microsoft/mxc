// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Native standard-user launch with ownership established before execution.

use std::io::Read;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use mxc_sdk::mxc_common::{process_util::create_std_pipes, system_dir};
use mxc_sdk::windows_sandbox_common::guest_paths;
use windows::core::{w, PCWSTR, PWSTR};
use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{
    CreateProcessWithLogonW, GetExitCodeProcess, ResumeThread, TerminateProcess,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    LOGON_WITH_PROFILE, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};

use crate::identity::{wide, WorkloadIdentity};
use crate::job::Job;

#[derive(serde::Serialize, serde::Deserialize)]
struct WorkloadCommand {
    script: String,
    directory: String,
}

struct LaunchData(PathBuf);

impl Drop for LaunchData {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_file(&self.0) {
            if error.kind() != std::io::ErrorKind::NotFound {
                eprintln!("[guest] remove workload launch data: {error}");
            }
        }
    }
}

/// This mode never initializes controller authority and refuses elevated callers.
pub(crate) fn run_workload(path: &std::path::Path) -> Result<i32> {
    crate::identity::verify_workload_caller()?;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(512 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 512 * 1024,
        "workload launch data exceeds limit"
    );
    let data: WorkloadCommand = serde_json::from_slice(&bytes)?;
    std::fs::remove_file(path).context("consume workload launch data")?;
    let mut command = std::process::Command::new(system_dir::system_directory().join("cmd.exe"));
    command.arg("/C").raw_arg(data.script);
    if !data.directory.is_empty() {
        command.current_dir(data.directory);
    }
    let status = command.status().context("start standard-user command")?;
    Ok(status.code().unwrap_or(-1))
}

struct Suspended {
    process: Option<OwnedHandle>,
    thread: OwnedHandle,
}

impl Suspended {
    fn resume(
        mut self,
        establish_ownership: impl FnOnce(HANDLE) -> Result<()>,
    ) -> Result<OwnedHandle> {
        let process = self
            .process
            .as_ref()
            .context("missing suspended process handle")?;
        establish_ownership(HANDLE(process.as_raw_handle()))?;
        // SAFETY: this is the original primary thread of the suspended, assigned child.
        let previous = unsafe { ResumeThread(HANDLE(self.thread.as_raw_handle())) };
        if previous == u32::MAX {
            return Err(windows::core::Error::from_thread()).context("resume assigned workload");
        }
        ensure!(
            previous == 1,
            "unexpected workload suspend count {previous}"
        );
        self.process
            .take()
            .context("missing resumed process handle")
    }
}

impl Drop for Suspended {
    fn drop(&mut self) {
        if let Some(process) = &self.process {
            // SAFETY: this is the original handle to a process that has not been resumed.
            if let Err(error) = unsafe { TerminateProcess(HANDLE(process.as_raw_handle()), 1) } {
                eprintln!("[guest] terminate failed suspended launch: {error}");
            }
        }
    }
}

pub(crate) struct Child {
    process: OwnedHandle,
    job: Job,
    pub(crate) stdin: Option<tokio::fs::File>,
    pub(crate) stdout: Option<tokio::fs::File>,
    pub(crate) stderr: Option<tokio::fs::File>,
    _launch_data: LaunchData,
}

impl Child {
    pub(crate) fn spawn(
        identity: &WorkloadIdentity,
        script: &str,
        directory: &str,
    ) -> Result<Self> {
        // The logon API has a 1,024-character command limit. An unprivileged mode
        // of this same immutable binary preserves the original raw cmd /C behavior.
        ensure!(
            wide(script)?.len() < 32760,
            "workload command exceeds Windows command-line limit"
        );
        let application_path = std::path::Path::new(guest_paths::PAYLOAD).join(guest_paths::BINARY);
        let application = wide(&application_path.to_string_lossy())?;
        let launch_data = LaunchData(
            std::path::Path::new(guest_paths::WORK)
                .join(format!(".mxc-{}.json", uuid::Uuid::new_v4())),
        );
        let data = serde_json::to_vec(&WorkloadCommand {
            script: script.to_owned(),
            directory: directory.to_owned(),
        })?;
        use std::io::Write;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&launch_data.0)?
            .write_all(&data)
            .context("stage standard-user workload command")?;
        let mut command = wide(&format!(
            "\"{}\" --workload \"{}\"",
            application_path.display(),
            launch_data.0.display()
        ))?;
        let directory = wide(guest_paths::WORK)?;
        let job = Job::new()?;
        let (input_read, input_write) = create_std_pipes(false)?;
        let (output_read, output_write) = create_std_pipes(true)?;
        let (error_read, error_write) = create_std_pipes(true)?;
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: input_read.get(),
            hStdOutput: output_write.get(),
            hStdError: error_write.get(),
            ..Default::default()
        };
        let mut info = PROCESS_INFORMATION::default();
        // CreateProcessWithLogonW duplicates the three STARTF_USESTDHANDLES handles,
        // not arbitrary inheritable controller handles. Do not replace it with an
        // inherit-all CreateProcess call.
        // SAFETY: all buffers and child-side pipes remain live throughout creation.
        unsafe {
            CreateProcessWithLogonW(
                PCWSTR(identity.name.as_ptr()),
                w!("."),
                identity.password(),
                LOGON_WITH_PROFILE,
                PCWSTR(application.as_ptr()),
                Some(PWSTR(command.as_mut_ptr())),
                CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                Some(identity.environment()),
                PCWSTR(directory.as_ptr()),
                &startup,
                &mut info,
            )
        }
        .context("create suspended standard-user workload")?;
        // SAFETY: successful creation returns uniquely owned process/thread handles.
        let suspended = Suspended {
            process: Some(unsafe { OwnedHandle::from_raw_handle(info.hProcess.0) }),
            thread: unsafe { OwnedHandle::from_raw_handle(info.hThread.0) },
        };
        drop((input_read, output_write, error_write));
        let stdin = tokio::fs::File::from_std(std::fs::File::from(
            input_write.try_into_std_owned_handle()?,
        ));
        let stdout = tokio::fs::File::from_std(std::fs::File::from(
            output_read.try_into_std_owned_handle()?,
        ));
        let stderr =
            tokio::fs::File::from_std(std::fs::File::from(error_read.try_into_std_owned_handle()?));
        let process = suspended.resume(|handle| {
            job.assign(handle)?;
            identity.validate_process(handle)
        })?;
        Ok(Self {
            process,
            job,
            stdin: Some(stdin),
            stdout: Some(stdout),
            stderr: Some(stderr),
            _launch_data: launch_data,
        })
    }

    pub(crate) async fn wait(&self) -> Result<i32> {
        loop {
            // SAFETY: the retained process handle cannot be reused during this borrow.
            match unsafe { WaitForSingleObject(HANDLE(self.process.as_raw_handle()), 0) } {
                WAIT_OBJECT_0 => {
                    let mut code = 0;
                    unsafe { GetExitCodeProcess(HANDLE(self.process.as_raw_handle()), &mut code) }
                        .context("read workload exit status")?;
                    return Ok(code as i32);
                }
                WAIT_TIMEOUT => tokio::time::sleep(Duration::from_millis(20)).await,
                _ => return Err(windows::core::Error::from_thread()).context("wait for workload"),
            }
        }
    }

    pub(crate) fn terminate(&self) -> Result<()> {
        self.job.terminate()
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if let Err(error) = self.job.terminate() {
            eprintln!("[guest] workload cleanup on drop: {error:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::JobObjects::AssignProcessToJobObject;
    use windows::Win32::System::Threading::CreateProcessW;

    fn suspended_marker(path: &std::path::Path) -> Suspended {
        let application = wide(
            &system_dir::system_directory()
                .join("cmd.exe")
                .to_string_lossy(),
        )
        .unwrap();
        let mut command = wide(&format!(
            "cmd.exe /D /C echo must-not-run>\"{}\"",
            path.display()
        ))
        .unwrap();
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut info = PROCESS_INFORMATION::default();
        // SAFETY: an owned test-only child; its guard always terminates it unless resumed.
        unsafe {
            CreateProcessW(
                PCWSTR(application.as_ptr()),
                Some(PWSTR(command.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_SUSPENDED | CREATE_NO_WINDOW,
                None,
                PCWSTR::null(),
                &startup,
                &mut info,
            )
        }
        .unwrap();
        Suspended {
            process: Some(unsafe { OwnedHandle::from_raw_handle(info.hProcess.0) }),
            thread: unsafe { OwnedHandle::from_raw_handle(info.hThread.0) },
        }
    }

    fn assert_terminated(process: &OwnedHandle, marker: &std::path::Path) {
        assert_eq!(
            unsafe { WaitForSingleObject(HANDLE(process.as_raw_handle()), 2000) },
            WAIT_OBJECT_0
        );
        assert!(
            !marker.exists(),
            "workload ran before mandatory launch checks completed"
        );
    }

    #[test]
    fn native_job_assignment_failure_terminates_without_resume() {
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("unexpected.txt");
        let child = suspended_marker(&marker);
        let process = child.process.as_ref().unwrap().try_clone().unwrap();
        let result = child.resume(|handle| {
            unsafe { AssignProcessToJobObject(HANDLE::default(), handle) }
                .context("native job assignment failure")
        });
        assert!(result.is_err());
        assert_terminated(&process, &marker);
    }

    #[test]
    fn validation_failure_terminates_assigned_child_without_resume() {
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("unexpected.txt");
        let child = suspended_marker(&marker);
        let process = child.process.as_ref().unwrap().try_clone().unwrap();
        let job = Job::new().unwrap();
        let result = child.resume(|handle| {
            job.assign(handle)?;
            anyhow::bail!("injected token validation failure")
        });
        assert!(result.is_err());
        assert_terminated(&process, &marker);
    }
}
