// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Native standard-user launch with ownership established before execution.

use std::io::{Read, Seek, Write};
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
    status: PathBuf,
}

#[derive(serde::Serialize, serde::Deserialize)]
enum LaunchStatus {
    Pending,
    Started,
    Failed(String),
}

struct LaunchData {
    command: PathBuf,
    status: PathBuf,
    status_file: std::fs::File,
}

impl Drop for LaunchData {
    fn drop(&mut self) {
        for path in [&self.command, &self.status] {
            if let Err(error) = std::fs::remove_file(path) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    eprintln!("[guest] remove workload launch data: {error}");
                }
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
    let result = (|| {
        std::fs::remove_file(path).context("consume workload launch data")?;
        let mut command =
            std::process::Command::new(system_dir::system_directory().join("cmd.exe"));
        command.arg("/C").raw_arg(data.script);
        if !data.directory.is_empty() {
            command.current_dir(data.directory);
        }
        let mut child = command.spawn().context("start standard-user command")?;
        std::fs::write(&data.status, serde_json::to_vec(&LaunchStatus::Started)?)
            .context("report standard-user command launch")?;
        let status = child.wait().context("wait for standard-user command")?;
        Ok(status.code().unwrap_or(-1))
    })();
    if let Err(error) = &result {
        std::fs::write(
            &data.status,
            serde_json::to_vec(&LaunchStatus::Failed(format!("{error:#}")))?,
        )
        .with_context(|| format!("report workload launcher failure: {error:#}"))?;
    }
    result
}

fn check_launch_status(mut file: &std::fs::File) -> Result<()> {
    let mut bytes = Vec::new();
    file.rewind()
        .context("rewind owned workload launch status")?;
    file.take(8193).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 8192, "workload launch status exceeds 8 KiB");
    match serde_json::from_slice(&bytes).context("decode workload launch status")? {
        LaunchStatus::Started => Ok(()),
        LaunchStatus::Pending => anyhow::bail!("workload launcher exited before command startup"),
        LaunchStatus::Failed(message) => anyhow::bail!("workload launcher failed: {message}"),
    }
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
    launch_data: LaunchData,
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
        let path = std::path::Path::new(guest_paths::WORK)
            .join(format!(".mxc-{}.json", uuid::Uuid::new_v4()));
        let status = path.with_extension("status");
        // Never reopen a workload-writable path with controller authority.
        let status_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&status)
            .context("create owned workload launch status")?;
        let launch_data = LaunchData {
            status,
            command: path,
            status_file,
        };
        (&launch_data.status_file)
            .write_all(&serde_json::to_vec(&LaunchStatus::Pending)?)
            .context("stage workload launch status")?;
        let data = serde_json::to_vec(&WorkloadCommand {
            script: script.to_owned(),
            directory: directory.to_owned(),
            status: launch_data.status.clone(),
        })?;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&launch_data.command)?
            .write_all(&data)
            .context("stage standard-user workload command")?;
        let mut command = wide(&format!(
            "\"{}\" --workload \"{}\"",
            application_path.display(),
            launch_data.command.display()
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
            launch_data,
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
                    check_launch_status(&self.launch_data.status_file)?;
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
    fn incomplete_or_failed_launch_is_not_an_ordinary_command_exit() {
        for status in [
            LaunchStatus::Pending,
            LaunchStatus::Failed("start standard-user command: access denied".to_owned()),
        ] {
            let file = tempfile::tempfile().unwrap();
            serde_json::to_writer(&file, &status).unwrap();
            assert!(check_launch_status(&file).is_err());
        }
    }

    #[test]
    fn launch_status_is_read_from_the_retained_file_not_a_replacement_path() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("status");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        serde_json::to_writer(&file, &LaunchStatus::Pending).unwrap();
        std::fs::rename(&path, directory.path().join("original")).unwrap();
        std::fs::write(&path, serde_json::to_vec(&LaunchStatus::Started).unwrap()).unwrap();
        assert!(check_launch_status(&file).is_err());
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
