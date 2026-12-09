// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Mandatory process-tree ownership, established before a workload can execute.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use anyhow::{Context, Result};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

pub(crate) struct Job(OwnedHandle);

impl Job {
    pub(crate) fn new() -> Result<Self> {
        // SAFETY: anonymous job, no inherited handles or borrowed security descriptor.
        let handle = unsafe { CreateJobObjectW(None, None) }.context("create workload job")?;
        // SAFETY: ownership of the newly created handle is transferred exactly once.
        let job = Self(unsafe { OwnedHandle::from_raw_handle(handle.0) });
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: info is initialized and matches the information class and size.
        unsafe {
            SetInformationJobObject(
                job.handle(),
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                size_of_val(&info) as u32,
            )
        }
        .context("require kill-on-close workload job")?;
        Ok(job)
    }

    fn handle(&self) -> HANDLE {
        HANDLE(self.0.as_raw_handle())
    }

    pub(crate) fn assign(&self, process: HANDLE) -> Result<()> {
        // SAFETY: the caller retains the original handle to its suspended process.
        unsafe { AssignProcessToJobObject(self.handle(), process) }
            .context("assign suspended workload to job")
    }

    pub(crate) fn terminate(&self) -> Result<()> {
        // SAFETY: the owned job handle remains valid throughout the call.
        unsafe { TerminateJobObject(self.handle(), 1) }.context("terminate workload process tree")
    }
}
