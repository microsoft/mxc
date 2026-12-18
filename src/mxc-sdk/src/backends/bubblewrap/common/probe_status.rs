// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ProbeStage {
    Executing,
    Preparing,
    Opening,
    Confirming,
}

// Keep this layout in sync with process_probe.c.
#[repr(C)]
struct Status {
    sequence: AtomicU32,
    stage: AtomicU32,
    error: AtomicI32,
    complete: AtomicU32,
    pid: AtomicU32,
}

const STATUS_BYTES: usize = 20;
const _: () = assert!(size_of::<Status>() == STATUS_BYTES);

pub(super) struct ProbeStatus {
    memory: NonNull<Status>,
    file: File,
}

// SAFETY: the mapping contains only naturally aligned, cross-process atomics.
// Its descriptor and mapping remain owned until the last shared owner exits.
unsafe impl Send for ProbeStatus {}
// SAFETY: every concurrent access to the shared mapping uses atomic operations.
unsafe impl Sync for ProbeStatus {}

pub(super) fn anonymous_file() -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_TMPFILE)
        .open(std::env::temp_dir())
}

impl ProbeStatus {
    pub(super) fn new() -> io::Result<Self> {
        let mut file = anonymous_file()?;
        file.write_all(&[0; STATUS_BYTES])?;
        // SAFETY: the file owns STATUS_BYTES bytes; mmap supplies page alignment.
        let memory = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                STATUS_BYTES,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if memory == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(memory) = NonNull::new(memory.cast::<Status>()) else {
            // SAFETY: mmap succeeded, so the zero-address mapping still needs cleanup.
            unsafe { libc::munmap(memory, STATUS_BYTES) };
            return Err(io::Error::other("process probe mapping has no address"));
        };
        Ok(Self { memory, file })
    }

    fn status(&self) -> &Status {
        // SAFETY: the mapping is aligned, initialized to valid zero atomics and
        // retained by self. The native peer uses the same fixed-width layout.
        unsafe { self.memory.as_ref() }
    }

    pub(super) fn output(&self) -> io::Result<File> {
        self.file.try_clone()
    }

    pub(super) fn stage(&self) -> io::Result<ProbeStage> {
        match self.status().stage.load(Ordering::Acquire) {
            0 => Ok(ProbeStage::Executing),
            1 => Ok(ProbeStage::Preparing),
            2 => Ok(ProbeStage::Opening),
            3 => Ok(ProbeStage::Confirming),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "process probe reported an invalid stage",
            )),
        }
    }

    pub(super) fn pid(&self) -> io::Result<u32> {
        let pid = self.status().pid.load(Ordering::Acquire);
        if pid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "process probe omitted its PID",
            ));
        }
        Ok(pid)
    }

    pub(super) fn result(&self) -> io::Result<()> {
        if self.status().complete.load(Ordering::Acquire) == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        match self.status().error.load(Ordering::Acquire) {
            0 => Ok(()),
            error => Err(io::Error::from_raw_os_error(error)),
        }
    }

    pub(super) fn sequence(&self) -> u32 {
        self.status().sequence.load(Ordering::Acquire)
    }

    pub(super) fn wait(&self, sequence: u32, remaining: Duration) -> io::Result<()> {
        let timeout = libc::timespec {
            tv_sec: remaining.as_secs().try_into().map_err(io::Error::other)?,
            tv_nsec: remaining.subsec_nanos().into(),
        };
        // SAFETY: the aligned atomic remains mapped for the entire wait.
        let result = unsafe {
            libc::syscall(
                libc::SYS_futex,
                self.status().sequence.as_ptr(),
                libc::FUTEX_WAIT,
                sequence,
                &timeout,
            )
        };
        if result == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EAGAIN | libc::EINTR | libc::ETIMEDOUT) => Ok(()),
            _ => Err(error),
        }
    }

    pub(super) fn notify(&self) {
        self.status().sequence.fetch_add(1, Ordering::Release);
        // SAFETY: the shared atomic is valid and aligned for futex wake.
        if unsafe {
            libc::syscall(
                libc::SYS_futex,
                self.status().sequence.as_ptr(),
                libc::FUTEX_WAKE,
                i32::MAX,
            )
        } < 0
        {
            let _ = writeln!(
                io::stderr(),
                "Bubblewrap: could not notify process probe completion: {}",
                io::Error::last_os_error()
            );
        }
    }
}

impl Drop for ProbeStatus {
    fn drop(&mut self) {
        // SAFETY: self owns this mapping and no shared owner can still access it.
        unsafe { libc::munmap(self.memory.as_ptr().cast(), STATUS_BYTES) };
    }
}
